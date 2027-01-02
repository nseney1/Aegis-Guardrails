# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Validate one host snapshot and decide capacity without consulting a reader or clock."""
import json
import math
import re
from typing import Protocol

from aegis_core.primitives import parse_utc
from aegis_core.team_availability import CLOCK_SKEW_S, DEFAULT_FRESH_S, assess
from aegis_core.team_capacity_policy import capacity_thresholds, window_duration
from aegis_core.team_profile import MAX_CAPACITY_WINDOWS
from aegis_core.team_profile_schema import ALIAS_PATTERN, CAUSES, MAX_ROUTE_TIMESTAMP

__all__ = ["UsageReader", "checked_state", "evaluate_state", "match_cause"]


class UsageReader(Protocol):
    """Supply sanitized evidence only, never the diagnostic that produced it."""

    def read_state(self, host: str) -> dict:
        ...


def _require(valid):
    if not valid:
        raise ValueError("invalid_capacity")


def _fields(row, required, optional=()):
    _require(type(row) is dict and len(required) <= len(row) <= len(required) + len(optional))
    _require(all(type(k) is str and (k in required or k in optional) for k in row))
    _require(all(k in row for k in required))


def _array(rows, limit):
    _require(type(rows) is list and len(rows) <= limit)


def _model(value):
    return type(value) is str and len(value) <= 128 and re.fullmatch(r"[A-Za-z0-9_.-]+", value) is not None


def _identifier(value):
    return type(value) is str and len(value) <= 64 and re.fullmatch(ALIAS_PATTERN, value) is not None


def _time(value):
    return type(value) is int and 0 <= value <= MAX_ROUTE_TIMESTAMP


def _number(value, maximum):
    return type(value) in (int, float) and 0 <= value <= maximum


def _scope(row):
    if "model" in row:
        _require("group" not in row and _model(row["model"]))
        return "model", row["model"]
    if "group" in row:
        _require(_identifier(row["group"]))
        return "group", row["group"]
    return None


def _hold(row, observed):
    _fields(row, ("cause", "start"), ("check", "reset", "model", "group"))
    cause, start = row["cause"], row["start"]
    reset, check = row.get("reset"), row.get("check")
    _require(type(cause) is str and cause in CAUSES and _time(start) and start <= observed)
    _require(check is None or _identifier(check))
    scope = _scope(row)
    if cause == "host_unauthenticated":
        _require(scope is None and check is not None and reset is None)
    elif not _time(reset) or reset <= start:
        # Keep damaged timed evidence only as a check-bound, indefinite hold.
        _require(check is not None and (reset is None or type(reset) in (bool, int)
                 or type(reset) is float and math.isfinite(reset)
                 or type(reset) is str and len(reset) <= 128))
        reset = None
    return {**row, "reset": reset, "check": check}


def _cost(row, observed):
    _fields(row, ("amount", "unit", "period_s", "observed_at", "resets_at"))
    period, start, end = row["period_s"], row["observed_at"], row["resets_at"]
    _require(_number(row["amount"], 10**15) and _identifier(row["unit"]))
    _require(type(period) is int and 1 <= period <= 1000000)
    _require(_time(start) and start <= observed and _time(end) and start < end <= start + period + CLOCK_SKEW_S)
    return dict(row)


def _window(row, observed):
    _fields(row, ("window", "used_pct", "observed_at"), ("resets_at", "model", "group"))
    _require(_scope(row) is not None and window_duration(row["window"]) is not None)
    _require(_number(row["used_pct"], 100) and _time(row["observed_at"]) and row["observed_at"] <= observed)
    reset = row.get("resets_at")
    if reset is not None:
        _require(type(reset) is str and len(reset) <= 128)
        if (not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", reset)
                or parse_utc(reset) is None):
            reset = None
    return {**row, "resets_at": reset}


def checked_state(state, now) -> dict:
    """Return a bounded, detached snapshot. Absence has one explicit representation."""
    if not _time(now):
        raise ValueError("invalid capacity clock")
    if state is None:
        state = {"source": "unknown", "observed_at": None}
    _fields(state, ("source", "observed_at"), ("login", "paid_fallback", "offered", "holds", "cost", "windows"))
    source, observed = state["source"], state["observed_at"]
    login, paid = state.get("login", "unknown"), state.get("paid_fallback")
    offered, cost = state.get("offered"), state.get("cost")
    holds, windows = state.get("holds", []), state.get("windows", [])
    _array(holds, 32)
    _array(windows, MAX_CAPACITY_WINDOWS)
    _require(type(source) is str and source in ("reader", "owner", "unknown"))
    _require(type(login) is str and login in ("in", "out", "unknown"))
    _require(paid is None or type(paid) is bool)
    if source == "unknown":
        _require(observed is None and login == "unknown" and paid is offered is cost is None and not holds and not windows)
    else:
        _require(_time(observed) and observed <= now + CLOCK_SKEW_S)
    _require(source == "reader" or (cost is None and login != "in"))
    if offered is not None:
        _array(offered, 64)
        _require(all(_model(name) for name in offered) and len(set(offered)) == len(offered))
        offered = list(offered)
    return {"source": source, "observed_at": observed, "login": login, "paid_fallback": paid,
            "offered": offered, "cost": None if cost is None else _cost(cost, observed),
            "holds": [_hold(row, observed) for row in holds],
            "windows": [_window(row, observed) for row in windows]}


def match_cause(text, policy):
    """Map an isolated diagnostic to the first configured literal match."""
    _require(type(text) is str and len(text) <= 4096)
    for cause in CAUSES:
        row = policy.get("causes", {}).get(cause)
        if row and any(literal in text for literal in row["match"]):
            return row["id"]
    return None


class _Candidate:
    """Per-call host identities. Only a proven mismatch can rule out evidence."""

    def __init__(self, bindings, role_models, model, group):
        _require(model is None or _model(model))
        _require(group is None or _identifier(group))
        _require(type(bindings) is tuple and len(bindings) <= 64)
        _require(type(role_models) is tuple and len(role_models) <= 5 and all(_model(m) for m in role_models))
        self.aliases = {}
        classes = {}
        for row in bindings:
            if row.get("host_status") == "planned" or not any(
                    level is not None and row["admission"].get(key) == "admitted"
                    for key, level in row["levels"].items()):
                continue
            classes[row["model"]] = row["class"]
            for alias in row.get("served_aliases", ()):
                self.aliases[alias] = row["model"]
        self.known = {"model": set(classes), "group": set(classes.values())}
        self.bases = set(classes).union(self.base(name) for name in role_models)
        model = self.base(model)
        if model not in self.bases:
            model = None
        if model in classes:
            if group is not None and group != classes[model]:
                model = group = None
            else:
                group = classes[model]
        self.coordinates = {"model": model, "group": group if group in self.known["group"] else None}

    def base(self, name):
        return self.aliases.get(name, name)

    def excludes_candidate(self, offered):
        if offered is None:
            return False
        names = {self.base(name) for name in offered}
        _require(len(names) == len(offered) and names <= self.bases)
        model = self.coordinates["model"]
        return not names or (model is not None and model not in names)

    def selector(self, row):
        kind, name = _scope(row)
        if kind == "model":
            name = self.base(name)
        candidate = self.coordinates[kind]
        if name in self.known[kind] and candidate is not None and candidate != name:
            return None
        return kind, name


def _scoped(candidate, policy, windows, threshold, now):
    if policy.get("usage_source") != "subscription-window":
        return []
    rules, readings = {}, {}
    for rule in policy.get("scoped_thresholds", ()):
        key = candidate.selector(rule)
        if key is not None:
            rules.setdefault(key, {})[rule["window"]] = capacity_thresholds(rule)
    for row in windows:
        key = candidate.selector(row)
        if key is not None:
            sample = {"used_pct": row["used_pct"], "resets_at": row["resets_at"]}
            readings.setdefault(key, []).append({"observed_at": row["observed_at"],
                                                 "windows": {row["window"]: sample}})

    result = []
    for key in sorted(rules.keys() | readings.keys()):
        kind, name = key
        known = name in candidate.known[kind]
        capacity = {"usage_source": "subscription-window", "fresh_s": policy.get("fresh_s", DEFAULT_FRESH_S),
                    "hold_unknown": policy.get("hold_unknown", False),
                    "thresholds": {} if known else policy.get("thresholds", {}),
                    "window_thresholds": rules.get(key, {}) if known else {}}
        answer = assess(capacity, tuple(readings.get(key, ())), threshold, now)
        result.append({kind: name, "answer": answer})
    return result


def _priority(answer):
    reason = answer["reason"]
    if reason == "uncertain":
        return 4, 0
    if reason == "limit":
        return 3, answer["until"]
    if answer["held"]:
        return 2, 0
    return int(reason == "unknown"), 0


def _hold_order(row):
    return row["start"], json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _active_holds(state, policy, candidate, now):
    active = {}
    for row in state["holds"]:
        reason = row["cause"]
        configured = policy.get("causes", {}).get(reason)
        if configured and row["check"] is not None:
            _require(row["check"] == configured["check"])
        if row["reset"] is not None and now >= row["reset"]:
            continue
        if ("model" in row or "group" in row) and candidate.selector(row) is None:
            continue
        if reason not in active or _hold_order(row) < _hold_order(active[reason]):
            active[reason] = row
    return active


def _blockers(state, policy, candidate, fresh, now):
    """Explicit evidence survives derived facts, including a positive refresh."""
    active = _active_holds(state, policy, candidate, now)
    observed = state["observed_at"]
    since = now if observed is None else observed

    def derive(reason, start=since, reset=None):
        check = policy.get("causes", {}).get(reason, {}).get("check")
        active.setdefault(reason, {"start": start, "reset": reset, "check": check})

    if state["login"] == "out":
        derive("host_unauthenticated")
    if candidate.excludes_candidate(state["offered"]) and fresh:
        derive("model_unavailable")
    cap, cost = policy.get("cap"), state["cost"]
    if cap:
        fresh_s = policy.get("fresh_s", DEFAULT_FRESH_S)
        if (cost is None or now >= cost["resets_at"] or now - cost["observed_at"] > fresh_s
                or cost["unit"] != cap["unit"] or cost["period_s"] != cap["period_s"]):
            derive("admission_cap")
        elif cost["amount"] >= cap["amount"]:
            derive("admission_cap", cost["observed_at"], cost["resets_at"])
    return active


def evaluate_state(state, policy, *, model, group, now, readings=(), threshold="hold_pct",
                   bindings=(), role_models=()) -> dict:
    """Assess all applicable meters independently, then give state blockers precedence."""
    usage = assess(policy, readings, threshold, now)
    state = checked_state(state, now)
    candidate = _Candidate(bindings, role_models, model, group)
    observed = state["observed_at"]
    age = None if observed is None else max(0, now - observed)
    fresh = age is not None and age <= policy.get("fresh_s", DEFAULT_FRESH_S)
    active = _blockers(state, policy, candidate, fresh, now)
    scoped = _scoped(candidate, policy, state["windows"], threshold, now)
    answers = [entry["answer"] for entry in scoped]
    if not scoped or readings or policy.get("window_thresholds"):
        answers.insert(0, usage)
    winner = max(answers, key=_priority)
    login = "in" if fresh and state["login"] == "in" else "unknown"
    result = {"source": state["source"], "observed_at": observed, "age_s": age, "login": login,
              "warning": "paid_fallback" if state["paid_fallback"] else None,
              "cause_id": None, "action": None, "check": None, "usage": usage, "scoped": scoped,
              **{k: winner[k] for k in ("held", "reason", "until", "since")}}
    for reason in CAUSES:
        if reason in active:
            row = active[reason]
            result.update(held=True, reason=reason, until=row["reset"], since=row["start"], check=row["check"],
                          cause_id=policy.get("causes", {}).get(reason, {}).get("id"))
            if reason == "host_unauthenticated":
                result.update(login="out", action=policy.get("login_action"))
            break
    return result
