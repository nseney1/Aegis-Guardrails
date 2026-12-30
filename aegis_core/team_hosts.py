"""Read-only capacity advice from resolved policy and injected usage adapters.

Adapters return bounded Python snapshots, never paths or credential material.
Subscription snapshots contain a legacy window or several measured windows
with UTC RFC3339 resets_at and used_pct in [0, 100];
credits snapshots use nonnegative credits_left (zero holds). Optional tokens
and runs are per-host counters. No cross-host totals are calculated.

Check exit codes: 0 go, 3 hold, 4 fallback, 5 skip; profile refusals remain 1
and invalid host/KIND arguments remain 2. Advice does not authorize execution.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from importlib import import_module
import math
import re
from threading import Lock

from aegis_core import hosts as host_registry, team_capacity_policy, team_profile
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.team_host_adapter import (
    HostAdapter as HostAdapter, HostAdapterError as HostAdapterError, copy_environment,
)
from aegis_core.team_profile import NEXT_ACTION_TEMPLATES as NEXT_ACTION_TEMPLATES
from aegis_core.team_profile_schema import MAX_ROUTE_TIERS, MAX_ROUTE_TIMESTAMP, UNPROVEN_WRITERS, writer_boundary_allowed


__all__ = [
    "EXIT_CODES",
    "FakeUsageAdapter",
    "HostCapacity",
    "HostAdapter",
    "HostAdapterError",
    "NEXT_ACTION_TEMPLATES",
    "UnconfiguredUsageAdapter",
    "WRITER_UNPROVEN",
    "writer_refusal",
    "normalize_usage",
    "route_advice",
    "queued_route",
    "valid_queued_route",
    "valid_queued_routes",
    "usage_adapter",
    "host_adapter",
    "scrub_child_environment",
]


EXIT_CODES = {"go": 0, "hold": 3, "fallback": 4, "skip": 5, "refused": 1, "usage": 2}
WRITER_UNPROVEN = "writer host has no proven OS write limit; name its kind in " + UNPROVEN_WRITERS
_WRITER_ACTION = ("Choose another writer or name the host kind in " + UNPROVEN_WRITERS +
                  ". Obtain approval for the profile change before merge.")


def writer_refusal(profile, host):
    """Return the boundary refusal for a declared host in a validated profile."""
    kind = profile["model_settings"]["hosts"][host]["kind"]
    listed = profile["policy"]["write_boundary"]["unproven_writers"]
    if writer_boundary_allowed(team_profile.PRESET_DATA["hosts"][kind], kind, listed):
        return None
    return WRITER_UNPROVEN


def scrub_child_environment(environment):
    """Return a bounded private snapshot and a child free of all host controls.

    Both results are private process inputs, never display/evidence payloads.
    The adapter may deliberately re-add its selected credential and markers
    after this single registry-driven, case-insensitive scrub. Returning the
    snapshot separately permits that selection without importing this service
    from a lower-layer adapter or rereading a mutable caller Mapping.
    """
    snapshot = copy_environment(environment)
    names, prefixes = set(), []
    for spec in host_registry.all_hosts():
        names.update(name.upper() for name in (*spec.billing_variables, spec.session_variable,
                                               *spec.session_markers, *spec.environment_overrides) if name)
        prefixes.extend(prefix.upper() for prefix in spec.session_marker_prefixes)
    prefixes = tuple(prefixes)
    child = {key: value for key, value in snapshot.items()
             if key.upper() not in names and not key.upper().startswith(prefixes)}
    return snapshot, child


def host_adapter(host_kind):
    """Resolve an explicitly registered adapter; never select another provider."""
    action = "Select a registered host with a candidate adapter; no provider fallback is permitted."
    if type(host_kind) is not str or len(host_kind) > 128:
        raise HostAdapterError("host_adapter_unavailable", action, exit_code=2)
    try:
        spec = host_registry.get(host_registry.resolve(host_kind))
    except KeyError:
        raise HostAdapterError("host_adapter_unavailable", action, exit_code=2) from None
    if not spec.team_adapter:
        raise HostAdapterError("host_adapter_unavailable", action)
    # The module path is trusted registry data, never profile or model input.
    try:
        adapter = import_module(spec.team_adapter).Adapter(scrub_environment=scrub_child_environment)
    except (ImportError, AttributeError):
        raise HostAdapterError("host_adapter_unavailable", action) from None
    if not isinstance(adapter, HostAdapter):
        raise HostAdapterError("host_adapter_unavailable", action)
    return adapter


class UnconfiguredUsageAdapter:
    """Extension point for a qualified registry kind; performs no host I/O.

    A real adapter implements read(host_alias, usage_source) and bounds reads
    before parsing, using its own trusted descriptor-based storage boundary.
    """

    def read(self, host, usage_source):
        raise NotImplementedError("usage adapter not configured")


def usage_adapter(host_kind):
    """Reader extension point for every qualified host kind in the registry.

    Integrators supply a kind-specific adapter here or inject one into
    HostCapacity. This ships no credential readers and launches no processes.
    """
    return UnconfiguredUsageAdapter()


class FakeUsageAdapter:
    """Deterministic adapter with per-alias snapshots or injected exceptions."""

    def __init__(self, snapshots):
        self.snapshots = snapshots
        self.calls = []

    def read(self, host, usage_source):
        self.calls.append((host, usage_source))
        value = self.snapshots[host]
        if isinstance(value, Exception):
            raise value
        return value


def _number(value, maximum):
    if type(value) not in (int, float) or not 0 <= value <= maximum or not math.isfinite(value):
        raise ValueError("invalid usage number")
    return value


def _normalize_window(window):
    if (type(window) is not dict or len(window) != 2
            or any(type(key) is not str or key not in ("used_pct", "resets_at") for key in window)):
        raise ValueError("invalid usage window")
    reset = window["resets_at"]
    if type(reset) is not str or len(reset) != 20:
        raise ValueError("invalid usage reset")
    # Refuse multiline and noncanonical resets without exposing parser input.
    try:
        parsed = datetime.strptime(reset, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("invalid usage reset") from None
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != reset:
        raise ValueError("invalid usage reset")
    return {"used_pct": _number(window["used_pct"], 100), "resets_at": reset}


def _normalize_windows(windows):
    if type(windows) is not dict or not 1 <= len(windows) <= team_profile.MAX_CAPACITY_WINDOWS:
        raise ValueError("invalid usage windows")
    if any(team_capacity_policy.window_duration(name) is None for name in windows):
        raise ValueError("invalid usage window name")
    return {name: _normalize_window(window) for name, window in windows.items()}


def normalize_usage(value, source):
    """Validate bounded shapes before copying or parsing adapter data."""
    if type(value) is not dict or len(value) > 3 or any(type(key) is not str for key in value):
        raise ValueError("invalid usage snapshot")
    if type(source) is not str or source not in ("subscription-window", "credits"):
        raise ValueError("invalid usage source")
    expected = "credits_left"
    if source == "subscription-window":
        expected = "windows" if "windows" in value else "window"
    if expected not in value or any(key not in (expected, "tokens", "runs") for key in value):
        raise ValueError("invalid usage fields")
    if expected == "windows":
        result = {"windows": _normalize_windows(value["windows"])}
    elif expected == "window":
        result = {"window": _normalize_window(value["window"])}
    else:
        result = {"credits_left": _number(value["credits_left"], 10**15)}
    for counter in ("tokens", "runs"):
        if counter in value:
            if type(value[counter]) is not int or not 0 <= value[counter] <= 10**15:
                raise ValueError("invalid usage counter")
            result[counter] = value[counter]
    return result


def _blocking_resets(windows, effective_thresholds):
    """Keep the latest blocking reset for each role threshold."""
    blockers = {}
    for name, window in windows.items():
        reset = window["resets_at"]
        for key, limit in effective_thresholds[name].items():
            if window["used_pct"] >= limit and reset > blockers.get(key, ""):
                blockers[key] = reset
    return blockers


def _threshold_key(kind, voting):
    return "hold_pct" if kind == "writer" else ("route_pct" if voting else "flex_route_pct")


def _tier_usage(capacity, tier, measured, observed_at, threshold):
    window = tier.get("window")
    source = capacity.get("usage_source", "none")
    if source == "none":
        return None, False
    try:
        usage = normalize_usage(measured, source)
    except ValueError:
        return None, False
    if source == "credits":
        return usage, usage["credits_left"] == 0
    readings = {name: reading for name, reading in
                team_capacity_policy.matching_windows(usage.get("windows", {}), window)
                if reading["resets_at"] > observed_at}
    if not readings:
        return None, False
    thresholds = team_profile.capacity_thresholds(capacity, window=window)
    usage["windows"] = readings
    return usage, any(reading["used_pct"] >= thresholds[threshold] for reading in readings.values())


def _family(kind):
    return team_profile.PRESET_DATA["hosts"][kind]["family"]


def _writer_families(profile):
    settings = profile["model_settings"]
    if not settings["roles"].get("writer", {}).get("hosts"):
        return set()
    writer = team_profile.plan(profile, "writer")
    admitted = set(writer["admitted"])
    starts = (team_profile.plan(profile, "writer", start_host=host) for host in writer["admitted"])
    destinations = team_profile.writer_destinations(starts, admitted)
    return {_family(settings["hosts"][host]["kind"]) for host in destinations}


_ROUTE_REASONS = {
    "historical": "The attempt is settled or expired.",
    "refused": "Route policy refuses the request.",
    "unavailable": "No usable capacity observation for an eligible route.",
    "hold": "A configured tier has reached its capacity limit.",
    "route": "The configured route has current capacity.",
}


def _advice(decision, *, attempt=None, disposition=None, role=None, held=(), reason=None, **selected):
    return {"decision": decision, "reason": reason or _ROUTE_REASONS[decision], "attempt": attempt,
            "disposition": disposition, "role": role, "held_tiers": list(held),
            **{"binding": None, "usage": None, "provenance": {}, **selected}}


def _tier_decision(resolved, registry, job, capacity, now, excluded_families):
    from aegis_core import team_route_policy

    settings = resolved["profile"]["model_settings"]
    role = job["kind"]
    ordered, overridden = team_route_policy.tier_order(registry, role, job["pinned"], now)
    threshold = _threshold_key(role, job["voting"])
    instant = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=now)
    observed_at = instant.isoformat(timespec="seconds").replace("+00:00", "Z")
    held, eligible, held_usage = [], False, None
    unproven = False
    measurements_ok = (type(capacity) is dict and len(capacity) <= MAX_ROUTE_TIERS
                       and all(team_route_policy.identifier(name) and name in registry["tiers"] for name in capacity))
    for name in ordered:
        tier = registry["tiers"][name]
        host = tier["host"]
        kind = settings["hosts"][host]["kind"]
        family = _family(kind)
        if family in excluded_families:
            continue
        eligible = True
        if role == "writer" and writer_refusal(resolved["profile"], host):
            held.append(name)
            unproven = True
            if name == ordered[0]:
                overridden = False
            continue
        if not measurements_ok:
            continue
        usage, blocked = _tier_usage(settings["capacity"].get(host, {}), tier, capacity.get(name),
                                     observed_at, threshold)
        if blocked:
            held.append(name)
            if held_usage is None:
                held_usage = usage
        elif usage is not None:
            return "route", held, team_route_policy.binding(registry, name, kind, family), usage, overridden, None
    decision = "hold" if held else ("unavailable" if eligible else "refused")
    reason = None
    if unproven:
        reason = (_ROUTE_REASONS["hold"] + " " if held_usage is not None else "") + WRITER_UNPROVEN
    return decision, held, None, held_usage, False, reason


def route_advice(resolved, role, capacity, attempt, *, now, writer_family=None, blind=False):
    """Resolve a route from validated profile policy and caller-owned attempt and usage snapshots."""
    return _route_advice(resolved, role, capacity, attempt, now=now, writer_family=writer_family, blind=blind,
                         include_held_usage=False)


def _route_advice(resolved, role, capacity, attempt, *, now, writer_family, blind, include_held_usage):
    from aegis_core import team_route_policy

    disposition = team_route_policy.attempt_disposition(attempt, now, max_timestamp=MAX_ROUTE_TIMESTAMP)
    if disposition is None:
        return _advice("refused")
    context = {"attempt": attempt["id"], "disposition": disposition}
    if disposition == "historical":
        return _advice("historical", **context)
    if (not team_route_policy.identifier(role) or type(blind) is not bool or
            (writer_family is not None and not team_route_policy.identifier(writer_family))):
        return _advice("refused", **context)
    try:
        team_profile.validate_resolved(resolved)
        profile = resolved["profile"]
        registry = profile["model_settings"].get("route_policy")
        if registry is None:
            return _advice("refused", **context)
        job = team_profile.plan(profile, registry.get("aliases", {}).get(role, role))
    except team_profile.ProfileError:
        return _advice("refused", **context)
    kind = job["kind"]
    independent = blind or (job["voting"] and profile["policy"]["review"]["require_cross_family"]
                            and not (kind == "reviewer.security" and job["pinned"]))
    excluded_families = _writer_families(profile) if independent else set()
    if (kind not in registry["chains"] or (blind and not job["voting"])
            or (independent and writer_family not in excluded_families)):
        return _advice("refused", role=kind, **context)
    decision, held, chosen, usage, overridden, reason = _tier_decision(
        resolved, team_route_policy.indexed_registry(registry), job, capacity, now, excluded_families)
    if chosen is None and not include_held_usage:
        usage = None
    evidence = (team_route_policy.provenance(resolved, kind, role if role != kind else None,
                                            chosen, overridden)
                if chosen is not None else {})
    return _advice(decision, role=kind, held=held, reason=reason, binding=chosen, usage=usage, provenance=evidence, **context)


_RESERVATIONS = {"reserved": "hold", "published": "hold", "acknowledged": "hold",
                 "failed": "historical", "released": "historical"}
_ROUTE_FIELDS = {"attempt", "session", "role", "decision", "reservation", "stop", "proposal",
                 "configured_weight", "measurement", "execution"}
_PROPOSAL_FIELDS = {"tier", "host", "model", "family"}
_EXECUTION_FIELDS = {"model", "family"}
_STOP_FIELDS = {"type", "disposition"}
_UNKNOWN = "unknown"


def _route_token(value, limit=64):
    # The ASCII grammar is already canonical and single-line. Refuse a value
    # that display redaction would change so identity can round-trip exactly.
    return (type(value) is str and 0 < len(value) <= limit and
            re.fullmatch(r"[A-Za-z0-9_.-]+", value) is not None and
            receipt_value(value, limit=limit, identifier=True) == value)


def _evidence_fields(value, fields):
    return (type(value) is dict and len(value) == len(fields) and value.keys() == fields and
            all(_route_token(entry, 128 if field == "model" else 64) for field, entry in value.items()))


def _unknown(value):
    return type(value) is str and value == _UNKNOWN


def _valid_reservation(value):
    return value is None or (type(value) is str and len(value) <= 12 and value in _RESERVATIONS)


def valid_queued_route(attempt, record):
    """Validate a bounded route record or an attempt-only lookup at the queue boundary."""
    if not _route_token(attempt, 128):
        return False
    if record is None:
        return True
    if (type(record) is not dict or len(record) != len(_ROUTE_FIELDS) or record.keys() != _ROUTE_FIELDS or
            not _route_token(record["attempt"], 128) or record["attempt"] != attempt or
            not _route_token(record["session"], 128) or not _route_token(record["role"])):
        return False
    decision, reservation, stop = (record[field] for field in ("decision", "reservation", "stop"))
    proposal, weight, measurement, execution = (
        record[field] for field in ("proposal", "configured_weight", "measurement", "execution"))
    if (type(decision) is not str or decision not in ("stopped", "historical", "route", "hold", "unavailable") or
            not _valid_reservation(reservation) or
            (stop is not None and not _evidence_fields(stop, _STOP_FIELDS)) or
            (decision == "stopped") != (stop is not None) or
            (reservation is not None and stop is None and decision != _RESERVATIONS[reservation]) or
            (not _unknown(execution) and not _evidence_fields(execution, _EXECUTION_FIELDS))):
        return False
    try:
        if decision == "route":
            if not _evidence_fields(proposal, _PROPOSAL_FIELDS):
                return False
            _number(weight, 1000000)
        elif proposal is not None or not _unknown(weight):
            return False
        if not _unknown(measurement):
            if type(measurement) is not dict or decision not in ("route", "hold") or reservation is not None:
                return False
            normalize_usage(measurement, "credits" if "credits_left" in measurement else "subscription-window")
        elif decision == "route":
            return False
    except ValueError:
        return False
    return True


def valid_queued_routes(records, limit):
    """Validate the bounded set of published decisions on one claim revision."""
    return (type(records) is dict and len(records) <= limit and
            all(record is not None and valid_queued_route(key, record) for key, record in records.items()))


def queued_route(resolved, role, capacity, attempt, *, session, now, reservation=None, stop=None,
                 execution=None, writer_family=None, blind=False):
    """Evaluate a queued attempt using caller-owned snapshots, without reserving or executing work."""
    from aegis_core import team_route_policy

    invalid = {"refused": True, "reason": "invalid_route_evidence"}
    disposition = team_route_policy.attempt_disposition(attempt, now, max_timestamp=MAX_ROUTE_TIMESTAMP)
    if (disposition is None or not _route_token(attempt["id"], 128) or not _route_token(session, 128) or
            not _route_token(role) or (stop is not None and not _evidence_fields(stop, _STOP_FIELDS)) or
            (execution is not None and not _evidence_fields(execution, _EXECUTION_FIELDS)) or
            not _valid_reservation(reservation)):
        return invalid
    result = {"attempt": attempt["id"], "session": session, "role": role, "reservation": reservation,
              "stop": dict(stop) if stop is not None else None, "proposal": None, "configured_weight": _UNKNOWN,
              "measurement": _UNKNOWN, "execution": dict(execution) if execution is not None else _UNKNOWN}
    if stop is not None:
        return {**result, "decision": "stopped"}
    if reservation is not None:
        return {**result, "decision": _RESERVATIONS[reservation]}
    advice = _route_advice(resolved, role, capacity, attempt, now=now, writer_family=writer_family, blind=blind,
                           include_held_usage=True)
    if advice["decision"] == "refused":
        return {"refused": True, "reason": "route_policy_refused"}
    result.update(decision=advice["decision"], role=advice["role"] or role, measurement=advice["usage"] or _UNKNOWN)
    binding = advice["binding"]
    if binding is not None:
        result.update(proposal={field: binding[field] for field in _PROPOSAL_FIELDS}, configured_weight=binding["weight"])
    return result if valid_queued_route(attempt["id"], result) else invalid


def _active_overrides(resolved, registry, now):
    from aegis_core import team_route_policy

    indexed = team_route_policy.indexed_registry(registry)
    active = {}
    for role, override in indexed["overrides"].items():
        if not override["starts_at"] <= now < override["expires_at"]:
            continue
        job = team_profile.plan(resolved["profile"], role)
        _, preferred = team_route_policy.tier_order(indexed, role, job["pinned"], now)
        if preferred:
            tier = indexed["tiers"][override["tier"]]
            source = team_route_policy.provenance(
                resolved, role, None, {"host": tier["host"], "tier": tier["name"]}, True)
            active[role] = (tier.get("window"), {**override, "host": tier["host"],
                                                "provenance": source["override"]})
    return active


def _check_action(host, kind):
    prefix, separator, suffix = NEXT_ACTION_TEMPLATES["check"]
    return [prefix, {"identifier": host}, separator, {"identifier": kind}, suffix]


def _capacity_evidence(snapshot_form, *, thresholds=None):
    return {"snapshot_form": snapshot_form, "effective_thresholds": {} if thresholds is None else thresholds,
            "missing_windows": [], "expired_windows": []}


def _plural_evidence(windows, current, capacity):
    effective = {name: team_profile.capacity_thresholds(capacity, window=name) for name in windows}
    evidence = _capacity_evidence("windows", thresholds=effective)
    duration = team_capacity_policy.window_duration
    measured = {duration(name) for name in windows}
    required = {name: duration(name) for name in capacity.get("window_thresholds", {})}
    evidence["missing_windows"] = sorted(name for name, identity in required.items() if identity not in measured)
    evidence["expired_windows"] = sorted(windows.keys() - current.keys())
    return evidence, set(required.values()) <= {duration(name) for name in current}


class HostCapacity:
    """One command's private per-host measurements at a fixed observation time."""

    def __init__(self, resolved, *, adapter=None, now=None):
        team_profile.validate_resolved(resolved)
        self.profile = resolved["profile"]
        self.settings = self.profile["model_settings"]
        self.adapter = adapter
        self._snapshots = {}
        self._snapshot_lock = Lock()
        if now is not None and (type(now) is not datetime or now.utcoffset() is None):
            raise ValueError("capacity clock must be an aware datetime")
        observed_at = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
        self._observed_at = observed_at.isoformat(timespec="seconds").replace("+00:00", "Z")
        self._route_policy = self.settings.get("route_policy")
        self._overrides = (_active_overrides(resolved, self._route_policy,
                                            int(observed_at.replace(microsecond=0).timestamp()))
                           if self._route_policy and self._route_policy.get("overrides") else {})

    def effective_overrides(self):
        """Show live preferences from the resolved profile without consulting adapters."""
        return [deepcopy(override) for _, override in self._overrides.values()]

    def _current_windows(self, usage):
        return {name: window for name, window in usage["windows"].items()
                if window["resets_at"] > self._observed_at}

    def _observation(self, host):
        with self._snapshot_lock:
            if host not in self._snapshots:
                self._snapshots[host] = self._read_host(host)
            return self._snapshots[host]

    def _read_host(self, host):
        binding = self.settings["hosts"][host]
        capacity = self.settings["capacity"].get(host, {})
        source = capacity.get("usage_source", "none")
        blockers = {}
        row = {"host": host, "host_kind": binding["kind"], "usage_source": source,
               "thresholds": team_profile.capacity_thresholds(capacity), "usage": {},
               "capacity_evidence": _capacity_evidence("disabled" if source == "none" else "unavailable"),
               "usage_status": "none", "reason": "usage tracking disabled by profile",
               "next_action": "Configure a usage source and its adapter to obtain capacity advice."}
        if source != "none":
            try:
                reader = self.adapter if self.adapter is not None else usage_adapter(binding["kind"])
                row["usage"] = normalize_usage(reader.read(host, source), source)
            except Exception:
                # Exception text and partial snapshots stay inside the adapter boundary.
                row.update(usage_status="unknown", usage={}, reason="unknown: usage adapter unavailable or invalid snapshot",
                           next_action="Configure or repair this host kind's usage adapter; capacity advice alone does not block work.")
            else:
                row.update(usage_status="known", reason="per-host usage snapshot available",
                           next_action="Use aegis team hosts check HOST KIND --json before starting work.")
                if "windows" in row["usage"]:
                    current = self._current_windows(row["usage"])
                    evidence, complete = _plural_evidence(row["usage"]["windows"], current, capacity)
                    row["capacity_evidence"] = evidence
                    blockers = _blocking_resets(current, evidence["effective_thresholds"])
                    if not current:
                        row.update(usage_status="unknown", reason="unknown: no current usage windows")
                    elif not complete:
                        row.update(usage_status="unknown", reason="unknown: configured usage window evidence missing or expired")
                    if row["usage_status"] == "unknown":
                        row["next_action"] = "Refresh the host's usage snapshot, then recheck."
                elif "window" in row["usage"]:
                    row["capacity_evidence"] = _capacity_evidence("window", thresholds={"window": dict(row["thresholds"])})
                else:
                    row["capacity_evidence"] = _capacity_evidence("credits")
        return row, blockers

    def _rule(self, observation, kind, voting):
        row, blockers = observation
        usage = row["usage"]
        threshold_key = _threshold_key(kind, voting)
        if "windows" in usage:
            reset = blockers.get(threshold_key)
            if reset:
                next_action = "Wait for the window reset at " + reset + "; rerun this check."
                return True, "usage reaches capacity threshold", next_action
            if row["usage_status"] == "known":
                return False, "usage below capacity threshold", row["next_action"]
        if row["usage_status"] != "known":
            return False, row["reason"], row["next_action"]
        if "credits_left" in usage:
            held = usage["credits_left"] == 0
            return held, "credits exhausted" if held else "credits available", "Replenish this host's credits, then recheck."
        held = usage["window"]["used_pct"] >= row["thresholds"][threshold_key]
        reason = "usage reaches capacity threshold" if held else "usage below capacity threshold"
        return held, reason, "Wait for the window reset at " + usage["window"]["resets_at"] + "; rerun this check."

    def _headroom(self, host, plan, *, window=None):
        row, _ = self._observation(host)
        usage = row["usage"]
        if "credits_left" in usage:
            return {"credits_left": usage["credits_left"]}
        threshold = _threshold_key(plan["kind"], plan["voting"])
        if "windows" in usage:
            current = self._current_windows(usage)
            matched = current.items() if window is None else team_capacity_policy.matching_windows(current, window)
            effective = row["capacity_evidence"]["effective_thresholds"]
            windows = {
                name: {"remaining_pct": max(0, effective[name][threshold] - value["used_pct"]),
                       "resets_at": value["resets_at"]} for name, value in matched
            }
            return {"windows": windows} if windows else None
        if window is None and "window" in usage and usage["window"]["resets_at"] > self._observed_at:
            value = usage["window"]
            return {"window": {"remaining_pct": max(0, row["thresholds"][threshold] - value["used_pct"]),
                               "resets_at": value["resets_at"]}}
        return None

    def _override_decision(self, host, plan, override, window, passed):
        target = override["host"]
        if plan["kind"] == "writer" and writer_refusal(self.profile, target):
            passed[target] = WRITER_UNPROVEN
            return None, None
        headroom = self._headroom(target, plan, window=window)
        if headroom is None:
            # Without tier evidence, retain any hold established by the ordinary host rule.
            blocked, _, _ = self._rule(self._observation(target), plan["kind"], plan["voting"])
        elif "credits_left" in headroom:
            blocked = headroom["credits_left"] == 0
        else:
            blocked = any(reading["remaining_pct"] == 0 for reading in headroom["windows"].values())
        if blocked:
            passed[target] = ("credits exhausted" if headroom and "credits_left" in headroom
                              else "usage reaches capacity threshold")
            return None, None
        reason = "active timed route override"
        if headroom is None:
            reason += "; headroom unknown"
        if target == host:
            return ("go", reason, "Confirm host availability before starting work.", target), headroom
        return ("fallback:" + target, reason, _check_action(target, plan["kind"]), target), headroom

    def check(self, host, kind):
        if type(host) is not str or len(host) > 64 or host not in self.settings["hosts"]:
            raise team_profile.ProfileError("unknown host; use hosts status for declared aliases", exit_code=2,
                                           layer="flags", file="<command-line>")
        plan = team_profile.plan(self.profile, kind, start_host=host)
        window, override = self._overrides.get(plan["kind"], (None, None))
        choice, headroom = None, None
        passed = {}
        if override and not plan["pinned"] and override["host"] in plan["admitted"]:
            choice, headroom = self._override_decision(host, plan, override, window, passed)
        decision, reason, next_action, selected = choice or self._decide(host, plan, passed)
        row, _ = self._observation(host)
        result = {"host": host, "kind": plan["kind"], "decision": decision, "reason": reason,
                  "next_action": next_action, "selected_host": selected,
                  "exit_code": EXIT_CODES[decision.split(":", 1)[0]], "usage": deepcopy(row)}
        if self._route_policy is not None:
            result["headroom"] = headroom if choice else self._headroom(selected, plan)
            if override is not None:
                result["override"] = {**deepcopy(override), "applied": choice is not None}
        if type(next_action) is list:
            result["next_action_parts"] = next_action
            result["next_action"] = "".join(part if type(part) is str else part["identifier"] for part in next_action)
        if plan["kind"] == "writer":
            binding = self.settings["hosts"][selected]
            facts = team_profile.PRESET_DATA["hosts"][binding["kind"]]
            boundary = facts["boundary"]
            enforced = facts.get("os_enforced")
            allowed_by = None if enforced is True or writer_refusal(self.profile, selected) else UNPROVEN_WRITERS
            result.update(write_scope=["write scope: " + boundary],
                          write_boundary={"host": selected, "kind": binding["kind"], "boundary": boundary,
                                          "os_enforced": enforced if type(enforced) is bool else None,
                                          "allowed_by": allowed_by})
            if WRITER_UNPROVEN in passed.values():
                result["passed_over"] = [
                    {"host": name, "host_kind": self.settings["hosts"][name]["kind"], "reason": cause}
                    for name, cause in passed.items() if decision == "hold" or name != selected]
        return result

    def _decide(self, host, plan, passed):
        held_reason, held_action = "", ""
        for entry in plan["entries"]:
            if "terminal" in entry:
                if entry["terminal"] == "skip":
                    return "skip", held_reason + "; declared non-voting skip", "Record this job as skipped; continue the remaining required jobs.", host
                break
            target = entry["host"]
            if plan["kind"] == "writer" and writer_refusal(self.profile, target):
                held, reason, next_action = True, WRITER_UNPROVEN, _WRITER_ACTION
            else:
                observation = self._observation(target)
                held, reason, next_action = self._rule(observation, plan["kind"], plan["voting"])
            if not held:
                if target == host:
                    row, _ = observation
                    if row["usage_status"] == "known":
                        prefix, suffix = NEXT_ACTION_TEMPLATES["start"]
                        next_action = [prefix, {"identifier": host}, suffix]
                    return "go", reason, next_action, host
                action = _check_action(target, plan["kind"])
                return "fallback:" + target, held_reason + "; fallback " + reason, action, target
            passed[target] = reason
            if not held_reason:
                held_reason, held_action = reason, next_action
            if plan["pinned"]:
                return "hold", reason + "; pinned role or lens cannot fall back", next_action, host
        return "hold", held_reason + "; fallback chain exhausted or held", held_action, host

    def usage(self):
        """Per-host measurements, with no aggregation across host accounts."""
        return [deepcopy(self._observation(host)[0]) for host in self.settings["hosts"]]

    def writer_capacity(self):
        """Pair each measured row with its writer capacity state before routing."""
        result = []
        for host in self.settings["hosts"]:
            observation = self._observation(host)
            row, _ = observation
            held, _, _ = self._rule(observation, "writer", False)
            state = "at_limit" if held else "available" if row["usage_status"] == "known" else "unknown"
            result.append((deepcopy(row), state))
        return result

    def status(self):
        """List the same effective role decisions exposed by direct checks."""
        kinds = [name for name, role in self.settings["roles"].items() if role["hosts"]]
        kinds += [lens["name"] for lens in self.profile["policy"]["review"]["lenses"]]
        plans = {kind: team_profile.plan(self.profile, kind) for kind in kinds}
        result = []
        for host in self.settings["hosts"]:
            jobs = [kind for kind, plan in plans.items()
                    if host in plan["admitted"]]
            decisions = [self.check(host, kind) for kind in [*jobs, "doc"]]
            row, _ = self._observation(host)
            result.append({**deepcopy(row), "decisions": decisions})
        return result
