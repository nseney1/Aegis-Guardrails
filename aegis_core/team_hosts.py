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
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from importlib import import_module
import math
from pathlib import Path
import re
from threading import Lock
from typing import Optional

from aegis_core import hosts as host_registry, team_availability, team_capacity_policy, team_profile
from aegis_core.primitives import utc_stamp
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.team_escape_proof import Binding, Verdict, SCOPE, LIMIT, MAX_AGE, assess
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
    "WriterFacts",
    "writer_facts",
    "writer_refusal",
    "normalize_usage",
    "route_usage",
    "threshold_key",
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
    observed_at is the time of the evidence; leave it out for a reading taken during the call.
    """

    def read(self, host, usage_source):
        raise NotImplementedError("usage adapter not configured")


def usage_adapter(host_kind):
    """Reader extension point for every qualified host kind in the registry.

    Integrators supply a kind-specific adapter here or inject one into
    HostCapacity. This ships no credential readers and launches no processes.
    """
    return UnconfiguredUsageAdapter()


@dataclass(frozen=True)
class WriterFacts:
    """Private record directory, binding, lock program availability and age limit in seconds."""

    root: Path
    binding: Optional[Binding]
    available: bool
    max_age: int = MAX_AGE


def writer_facts(host, mode) -> Optional[WriterFacts]:
    """Return None while this host kind has no lock settings row.

    Settings integration will supply facts for each mode, with binding=None
    when the local context cannot be measured.
    """
    return None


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


def threshold_key(kind, voting):
    """Map a job to its configured capacity limit."""
    return "hold_pct" if kind == "writer" else ("route_pct" if voting else "flex_route_pct")


def route_usage(answer):
    """Expose a complete current assessment only when it fits the queue's strict snapshot format."""
    current = answer["current"]
    if answer["gaps"] or current is None:
        return None
    try:
        return normalize_usage(current, "credits" if "credits_left" in current else "subscription-window")
    except ValueError:
        # Joining separate reports can produce both window forms or too many labels.
        return None


def _host_readings(tiers, capacity):
    from aegis_core import team_route_policy

    if (type(capacity) is not dict or len(capacity) > MAX_ROUTE_TIERS or
            not all(team_route_policy.identifier(name) and name in tiers for name in capacity)):
        return None
    grouped = {}
    for name, tier in tiers.items():
        if name in capacity:
            grouped.setdefault(tier["host"], []).append(team_availability.bounded_reading(capacity[name]))
    return grouped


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
    "unavailable": "No eligible route is available.",
    "hold": "A configured tier has reached its capacity limit.",
    "route": "The configured route has current capacity.",
}


def _advice(decision, *, attempt=None, disposition=None, role=None, held=(), reason=None, **selected):
    return {"decision": decision, "reason": reason or _ROUTE_REASONS[decision], "attempt": attempt,
            "disposition": disposition, "role": role, "held_tiers": list(held),
            **{"binding": None, "usage": None, "availability": None, "provenance": {}, **selected}}


def _tier_decision(resolved, registry, job, capacity, now, excluded_families, allowed_hosts):
    from aegis_core import team_route_policy

    settings = resolved["profile"]["model_settings"]
    role = job["kind"]
    ordered, overridden = team_route_policy.tier_order(registry, role, job["pinned"], now)
    threshold = threshold_key(role, job["voting"])
    readings = _host_readings(registry["tiers"], capacity)
    answers = {}
    held, eligible, first_hold = [], False, None
    unproven = False
    for name in ordered:
        tier = registry["tiers"][name]
        host = tier["host"]
        kind = settings["hosts"][host]["kind"]
        family = _family(kind)
        if family in excluded_families:
            continue
        eligible = True
        if allowed_hosts is not None and host not in allowed_hosts:
            continue
        if role == "writer" and writer_refusal(resolved["profile"], host):
            held.append(name)
            unproven = True
            continue
        if readings is None:
            continue
        if host not in answers:
            answers[host] = team_availability.assess(
                settings["capacity"].get(host, {}), tuple(readings.get(host, ())), threshold, now)
        answer = answers[host]
        if answer["held"]:
            held.append(name)
            if first_hold is None:
                first_hold = answer
            continue
        binding = team_route_policy.binding(registry, name, kind, family)
        return "route", held, binding, answer, overridden and name == ordered[0], None
    decision = "hold" if held else ("unavailable" if eligible else "refused")
    reason = None
    if unproven:
        reason = (_ROUTE_REASONS["hold"] + " " if first_hold is not None else "") + WRITER_UNPROVEN
    return decision, held, None, first_hold, False, reason


def route_advice(resolved, role, capacity, attempt, *, now, writer_family=None, blind=False, allowed_hosts=None):
    """Resolve a route from validated profile policy and caller-owned attempt and usage snapshots."""
    return _route_advice(resolved, role, capacity, attempt, now=now, writer_family=writer_family, blind=blind,
                         include_held_usage=False, allowed_hosts=allowed_hosts)


def _route_advice(resolved, role, capacity, attempt, *, now, writer_family, blind, include_held_usage, allowed_hosts=None):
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
    hosts = profile["model_settings"]["hosts"]
    if allowed_hosts is not None and (
            type(allowed_hosts) is not frozenset or len(allowed_hosts) > len(hosts) or
            not all(team_route_policy.identifier(host) and host in hosts for host in allowed_hosts)):
        return _advice("refused", **context)
    kind = job["kind"]
    independent = blind or (job["voting"] and profile["policy"]["review"]["require_cross_family"]
                            and not (kind == "reviewer.security" and job["pinned"]))
    excluded_families = _writer_families(profile) if independent else set()
    if (kind not in registry["chains"] or (blind and not job["voting"])
            or (independent and writer_family not in excluded_families)):
        return _advice("refused", role=kind, **context)
    decision, held, chosen, answer, overridden, reason = _tier_decision(
        resolved, team_route_policy.indexed_registry(registry), job, capacity, now, excluded_families, allowed_hosts)
    availability = usage = None
    if answer is not None:
        availability = {key: answer[key] for key in ("held", "reason", "until", "since")}
        if chosen is not None or include_held_usage:
            usage = route_usage(answer)
    if chosen is not None and usage is None:
        reason = "The configured route is available; its current usage is unknown."
    evidence = (team_route_policy.provenance(resolved, kind, role if role != kind else None,
                                            chosen, overridden)
                if chosen is not None else {})
    return _advice(decision, role=kind, held=held, reason=reason, binding=chosen, usage=usage,
                   availability=availability, provenance=evidence, **context)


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
            active[role] = {**override, "host": tier["host"], "provenance": source["override"]}
    return active


def _check_action(host, kind):
    prefix, separator, suffix = NEXT_ACTION_TEMPLATES["check"]
    return [prefix, {"identifier": host}, separator, {"identifier": kind}, suffix]


def _capacity_evidence(snapshot_form, *, thresholds=None):
    return {"snapshot_form": snapshot_form, "effective_thresholds": {} if thresholds is None else thresholds,
            "missing_windows": [], "expired_windows": []}


_REFRESH = "Refresh the host's usage snapshot, then recheck."
_GAP_REASONS = {
    "ended": "unknown: no current usage windows",
    "old": "unknown: usage reading is older than its freshness bound",
    "uncertain": "unknown: a usage window has no believable reset",
    "missing": "unknown: configured usage window evidence missing or expired",
    "damaged": "unknown: part of the usage reading is unreadable",
}


def _time_text(seconds):
    if seconds is None:
        return None
    return utc_stamp(datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds))


def _usage_advice(source, answer):
    if source == "none":
        return "usage tracking disabled by profile", "Configure a usage source and its adapter to obtain capacity advice."
    if "absent" in answer["gaps"]:
        action = "Configure or repair this host kind's usage adapter"
        action += ", then recheck." if answer["held"] else "; capacity advice alone does not block work."
        return "unknown: usage adapter unavailable or invalid snapshot", action
    for gap, reason in _GAP_REASONS.items():
        if gap in answer["gaps"]:
            return reason, _REFRESH
    return "per-host usage snapshot available", "Use aegis team hosts check HOST KIND --json before starting work."


def _evidence(capacity, answer, source):
    usage = answer["last"]
    if "windows" in usage:
        limits = {name: team_profile.capacity_thresholds(capacity, window=name) for name in usage["windows"]}
        return {"snapshot_form": "windows", "effective_thresholds": limits,
                "missing_windows": answer["missing"], "expired_windows": answer["ended"]}
    if "window" in usage:
        return _capacity_evidence("window", thresholds={"window": team_profile.capacity_thresholds(capacity)})
    if "credits_left" in usage:
        return _capacity_evidence("credits")
    return _capacity_evidence("disabled" if source == "none" else "unavailable")


class HostCapacity:
    """One command's private per-host measurements at a fixed observation time."""

    def __init__(self, resolved, *, adapter=None, now=None):
        team_profile.validate_resolved(resolved)
        self.profile = resolved["profile"]
        self.settings = self.profile["model_settings"]
        self.adapter = adapter
        self._snapshots = {}
        self._writer_proofs = {}
        self._snapshot_lock = Lock()
        if now is not None and (type(now) is not datetime or now.utcoffset() is None):
            raise ValueError("capacity clock must be an aware datetime")
        observed_at = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
        self._now = int(observed_at.replace(microsecond=0).timestamp())
        self._route_policy = self.settings.get("route_policy")
        self._overrides = (_active_overrides(resolved, self._route_policy, self._now)
                           if self._route_policy and self._route_policy.get("overrides") else {})

    def effective_overrides(self):
        """Show live preferences from the resolved profile without consulting adapters."""
        return deepcopy(list(self._overrides.values()))

    def _observation(self, host):
        with self._snapshot_lock:
            if host not in self._snapshots:
                self._snapshots[host] = self._read_host(host)
            return self._snapshots[host]

    def _writer_proof(self, selected):
        with self._snapshot_lock:
            if selected not in self._writer_proofs:
                self._writer_proofs[selected] = self._read_writer_proof(self.settings["hosts"][selected])
            return deepcopy(self._writer_proofs[selected])

    def _read_writer_proof(self, entry):
        modes = {}
        for mode in ("new", "resume"):
            facts = writer_facts(entry.copy(), mode)
            if facts is None:
                verdict = Verdict("not proven", "not_tested", (
                    "Not tested yet: Aegis has no lock test for this host kind. Without a proven limit, "
                    + UNPROVEN_WRITERS + " decides whether it may write."))
            else:
                binding = (replace(facts.binding, kind=entry["kind"], mode=mode)
                           if facts.binding is not None else None)
                verdict = assess(facts.root, binding, now=self._now, available=facts.available, max_age=facts.max_age)
            modes[mode] = {"label": verdict.label, "reason": verdict.reason, "next_action": verdict.next_action}
        proven = modes["new"]["label"] == modes["resume"]["label"] == "proven"
        return {"label": "proven" if proven else "not proven", **modes,
                "scope": SCOPE if proven else None, "limit": LIMIT if proven else None}

    def _read_host(self, host):
        binding = self.settings["hosts"][host]
        capacity = self.settings["capacity"].get(host, {})
        source = capacity.get("usage_source", "none")
        readings = ()
        if source != "none":
            try:
                reader = self.adapter if self.adapter is not None else usage_adapter(binding["kind"])
                readings = (deepcopy(team_availability.bounded_reading(reader.read(host, source))),)
            except Exception:
                # Exception text and partial snapshots stay inside the adapter boundary.
                readings = ()
        answers = {key: team_availability.assess(capacity, readings, key, self._now)
                   for key in team_profile.CAPACITY_DEFAULTS}
        answer = answers["hold_pct"]
        observed = answer["observed_at"]
        reason, action = _usage_advice(source, answer)
        row = {"host": host, "host_kind": binding["kind"], "usage_source": source,
               "thresholds": team_profile.capacity_thresholds(capacity), "usage": answer["last"],
               "capacity_evidence": _evidence(capacity, answer, source),
               "usage_status": "unknown" if answer["gaps"] else "known", "reason": reason, "next_action": action,
               "observed_at": _time_text(observed), "unknown_since": _time_text(answer["since"]),
               "age_s": None if observed is None else self._now - observed}
        return row, answers

    def assessment(self, host, threshold):
        """Return an independent copy of this command's answer for the requested role limit."""
        return deepcopy(self._observation(host)[1][threshold])

    def _rule(self, observation, kind, voting):
        row, answers = observation
        answer = answers[threshold_key(kind, voting)]
        reason = answer["reason"]
        if reason == "limit":
            return True, "usage reaches capacity threshold", (
                "Wait for the window reset at " + _time_text(answer["until"]) + "; rerun this check.")
        if reason == "uncertain":
            return (True, "usage reaches capacity threshold; reset unknown",
                    "Reset unknown. Refresh this host's usage before retrying.")
        if reason == "policy":
            action = row["next_action"] if row["usage_source"] == "none" else _REFRESH
            return True, row["reason"] + "; current evidence is required", action
        if reason == "unknown":
            return False, row["reason"], row["next_action"]
        if reason == "credits":
            return True, "credits exhausted", "Replenish this host's credits, then recheck."
        text = "credits available" if row["usage_source"] == "credits" else "usage below capacity threshold"
        return False, text, row["next_action"]

    def _override_decision(self, host, plan, override, passed):
        target = override["host"]
        if plan["kind"] == "writer" and writer_refusal(self.profile, target):
            passed[target] = WRITER_UNPROVEN
            return None
        observation = self._observation(target)
        blocked, reason, _ = self._rule(observation, plan["kind"], plan["voting"])
        if blocked:
            passed[target] = reason
            return None
        reason = "active timed route override"
        if observation[1][threshold_key(plan["kind"], plan["voting"])]["headroom"] is None:
            reason += "; headroom unknown"
        if target == host:
            return "go", reason, "Confirm host availability before starting work.", target
        return "fallback:" + target, reason, _check_action(target, plan["kind"]), target

    def check(self, host, kind):
        if type(host) is not str or len(host) > 64 or host not in self.settings["hosts"]:
            raise team_profile.ProfileError("unknown host; use hosts status for declared aliases", exit_code=2,
                                           layer="flags", file="<command-line>")
        plan = team_profile.plan(self.profile, kind, start_host=host)
        override = self._overrides.get(plan["kind"])
        choice = None
        passed = {}
        if override and not plan["pinned"] and override["host"] in plan["admitted"]:
            choice = self._override_decision(host, plan, override, passed)
        decision, reason, next_action, selected = choice or self._decide(host, plan, passed)
        row, _ = self._observation(host)
        result = {"host": host, "kind": plan["kind"], "decision": decision, "reason": reason,
                  "next_action": next_action, "selected_host": selected,
                  "exit_code": EXIT_CODES[decision.split(":", 1)[0]], "usage": deepcopy(row)}
        answer = self.assessment(selected, threshold_key(plan["kind"], plan["voting"]))
        result["availability"] = {"held": answer["held"], "reason": answer["reason"],
                                  "until": _time_text(answer["until"]), "since": _time_text(answer["since"])}
        if self._route_policy is not None:
            result["headroom"] = answer["headroom"]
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
                                          "allowed_by": allowed_by, "proof": self._writer_proof(selected)})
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
            row, answers = self._observation(host)
            state = "at_limit" if answers["hold_pct"]["held"] else "available"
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
