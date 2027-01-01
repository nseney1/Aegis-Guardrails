# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Assess bounded reports for one host without consulting a clock or a reader."""
from calendar import monthrange
from datetime import datetime, timedelta, timezone
from typing import NamedTuple, Optional, Union

from aegis_core.primitives import parse_utc, utc_stamp
from aegis_core.team_capacity_policy import CAPACITY_DEFAULTS, capacity_thresholds, window_duration
from aegis_core.team_profile import MAX_CAPACITY_WINDOWS
from aegis_core.team_profile_schema import MAX_ROUTE_TIERS, MAX_ROUTE_TIMESTAMP

__all__ = ["assess", "bounded_reading"]

DEFAULT_FRESH_S = 1800
CLOCK_SKEW_S = 60
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_FORMS = ("window", "windows", "credits_left")


def _number(value, limit):
    # The closed interval excludes infinities and NaN without converting large integers.
    return type(value) in (int, float) and 0 <= value <= limit


def _header(reading):
    return type(reading) is dict and len(reading) <= 16 and all(type(k) is str for k in reading)


def _scalar(value):
    return value if type(value) in (str, int, float) else None


def _fields(row):
    if type(row) is dict:
        return {key: _scalar(row.get(key)) for key in ("used_pct", "resets_at")}
    return None


def bounded_reading(reading):
    """Bound the service's defensive copy, including ignored fields of malformed snapshots."""
    if not _header(reading):
        return None
    result = {key: _scalar(value) for key, value in reading.items()}
    if "window" in reading:
        result["window"] = _fields(reading["window"])
    rows = reading.get("windows")
    if type(rows) is dict and len(rows) <= MAX_CAPACITY_WINDOWS:
        result["windows"] = {name if type(name) is str else None: _fields(row) for name, row in rows.items()}
    return result


def _form(reading, source):
    if not _header(reading):
        return None
    forms = [key for key in _FORMS if key in reading]
    if len(forms) != 1:
        return None
    key = forms[0]
    if key == "credits_left":
        return key if source == "credits" and _number(reading[key], 10**15) else None
    if source == "subscription-window":
        return key
    return None


def _latest(observed, duration):
    if duration is None:
        return MAX_ROUTE_TIMESTAMP
    unit, count = duration
    if unit == "s":
        return observed + count + CLOCK_SKEW_S
    start = _EPOCH + timedelta(seconds=observed)
    years, month = divmod(start.month - 1 + count, 12)
    year = start.year + years
    if year > datetime.max.year:
        return MAX_ROUTE_TIMESTAMP
    day = min(start.day, monthrange(year, month + 1)[1])
    end = start.replace(year=year, month=month + 1, day=day)
    return int(end.timestamp()) + CLOCK_SKEW_S


def _reset(text, observed, stamped, duration):
    if type(text) is not str or len(text) != 20 or not text.isascii():
        return None
    parsed = parse_utc(text)
    if parsed is None or utc_stamp(parsed) != text:
        return None
    seconds = int(parsed.timestamp())
    if (stamped and seconds < observed) or seconds > _latest(observed, duration):
        return None
    return seconds


class _Sample(NamedTuple):
    value: Union[int, float]
    reset: Optional[int]
    observed: int
    valid_time: bool


def _windows(value, single, observed, stamped, gaps):
    rows = {None: value} if single else value
    if type(rows) is not dict or not 1 <= len(rows) <= MAX_CAPACITY_WINDOWS:
        return {}
    clean = {}
    for label, row in rows.items():
        duration = window_duration(label)
        if ((not single and duration is None) or type(row) is not dict
                or not _number(row.get("used_pct"), 100)):
            gaps["damaged"] = observed
            continue
        reset = _reset(row.get("resets_at"), observed, stamped, duration)
        clean[label] = (row["used_pct"], reset)
    return clean


def _missing(capacity, rows, ended, observed, gaps):
    """An expired spelling matters only if no equivalent window remains active."""
    missing = []
    for name in capacity.get("window_thresholds", {}):
        duration = window_duration(name)
        matched = [label for label in rows if window_duration(label) == duration]
        if not matched:
            missing.append(name)
        if all(label in ended for label in matched):
            since = max((ended[label] for label in matched), default=observed)
            gaps["missing"] = min(since, gaps.get("missing", since))
    return sorted(missing)


def _shape(rows):
    result = {"window": rows.pop(None)} if None in rows else {}
    if rows:
        result["windows"] = rows
    return result


def _gap(gaps, name, since):
    gaps[name] = min(since, gaps.get(name, since))


def _old(sample, fresh, now, gaps):
    if now - sample.observed <= fresh:
        return False
    _gap(gaps, "old", sample.observed + fresh + 1)
    return True


def _answer(reason, gaps, observed=None, last=None, current=None, headroom=None, until=None,
            missing=None, ended=None):
    return {"held": reason in ("limit", "uncertain", "credits", "policy"), "reason": reason,
            "until": until, "since": min(gaps.values(), default=None), "gaps": sorted(gaps),
            "observed_at": observed, "last": last or {}, "current": current, "headroom": headroom,
            "missing": missing or [], "ended": ended or []}


def _window_answer(capacity, rows, threshold, now, gaps, counters, fresh):
    observed = max(row.observed for row in rows.values())
    named = {label: row for label, row in rows.items() if label is not None}
    ended = {label: row.reset for label, row in rows.items() if row.reset is not None and row.reset <= now}
    missing = []
    if named:
        missing = _missing(capacity, named, ended, max(row.observed for row in named.values()), gaps)
    if len(ended) == len(rows):
        gaps["ended"] = max(ended.values())
    last, current, room = {}, {}, {}
    blockers = []
    for label, sample in rows.items():
        share, reset = sample.value, sample.reset
        stamp = None if reset is None else utc_stamp(_EPOCH + timedelta(seconds=reset))
        last[label] = {"used_pct": share, "resets_at": stamp}
        if label in ended:
            continue
        limit = capacity_thresholds(capacity, window=label)[threshold]
        if share >= limit:
            blockers.append(reset)
        old = _old(sample, fresh, now, gaps)
        if reset is None:
            _gap(gaps, "uncertain", sample.observed)
        elif not old:
            current[label] = dict(last[label])
            room[label] = {"remaining_pct": max(limit - share, 0), "resets_at": stamp}

    reason = _default_reason(capacity, gaps)
    until = None
    if None in blockers:
        reason = "uncertain"
    elif blockers:
        reason, until = "limit", max(blockers)
    return _answer(reason, gaps, observed, {**_shape(last), **counters},
                   {**_shape(current), **counters} if current else None,
                   _shape(room) if room else None, until, missing, sorted(named.keys() & ended.keys()))


def _default_reason(capacity, gaps):
    if not gaps:
        return "available"
    return "policy" if capacity.get("hold_unknown") else "unknown"


def _winner(samples, now, paid):
    # An invalid clock can contest the newest row, but cannot outrank it by time.
    newest = max((s.observed for s in samples if s.valid_time), default=now)

    def rank(sample):
        time = sample.observed if sample.valid_time else newest
        if paid:
            return time, -sample.value, not sample.valid_time
        active = sample.reset is None or sample.reset > now
        return time, active, sample.value, sample.reset is None, sample.reset, sample.valid_time

    return max(samples, key=rank)


def _counters(reading, gaps, observed):
    counters = {}
    for key in ("runs", "tokens"):
        if key in reading:
            value = reading[key]
            if type(value) is int and 0 <= value <= 10**15:
                counters[key] = value
            else:
                gaps["damaged"] = observed
    return counters


def _collect(readings, source, now, gaps):
    groups = {}
    counters = None
    for reading in readings:
        form = _form(reading, source)
        supplied = reading.get("observed_at", now) if form else now
        valid = type(supplied) is int and 0 <= supplied <= min(now + CLOCK_SKEW_S, MAX_ROUTE_TIMESTAMP)
        observed = min(now, supplied) if valid else now
        damage = {}
        counts = _counters(reading, damage, observed) if _header(reading) else {}
        counters = counts if counters is None else {k: v for k, v in counters.items() if counts.get(k) == v}

        rows = {}
        if form == "credits_left":
            rows = {None: (reading[form], None)}
        elif form:
            rows = _windows(reading[form], form == "window", observed, valid and "observed_at" in reading, damage)
        if not rows:
            if source == "subscription-window":
                gaps["absent"] = now
            continue
        if damage or not valid or any(k not in (form, "tokens", "runs", "observed_at") for k in reading):
            _gap(gaps, "damaged", observed)
        for label, (value, reset) in rows.items():
            groups.setdefault(label, []).append(_Sample(value, reset, observed, valid))
    return groups, counters


def assess(capacity, readings, threshold, now):
    """Return last evidence, usable measurements and the independent capacity decision."""
    if (type(threshold) is not str or threshold not in CAPACITY_DEFAULTS
            or type(readings) is not tuple or len(readings) > MAX_ROUTE_TIERS):
        raise ValueError("invalid capacity request")
    if type(now) is not int or not 0 <= now <= MAX_ROUTE_TIMESTAMP:
        raise ValueError("invalid capacity clock")
    source = capacity.get("usage_source", "none")
    gaps = {}
    groups, counters = _collect(readings, source, now, gaps)
    paid = source == "credits"
    if not groups:
        held = paid or capacity.get("hold_unknown")
        return _answer("policy" if held else "unknown", {"absent": now})

    fresh = capacity.get("fresh_s", DEFAULT_FRESH_S)
    if paid:
        sample = _winner(groups[None], now, paid)
        balance = sample.value
        last = {"credits_left": balance, **counters}
        if not sample.valid_time or _old(sample, fresh, now, gaps):
            reason = "policy"
        else:
            reason = "credits" if balance == 0 else _default_reason(capacity, gaps)
        return _answer(reason, gaps, sample.observed, last, None if gaps else dict(last),
                       None if gaps else {"credits_left": balance})

    rows = {label: _winner(samples, now, paid) for label, samples in groups.items()}
    return _window_answer(capacity, rows, threshold, now, gaps, counters, fresh)
