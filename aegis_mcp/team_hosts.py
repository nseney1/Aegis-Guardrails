"""Private read projection of installed Teams host policy and measurements."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from aegis_core import team_hosts, team_profile, team_route_policy

__all__ = ["project_hosts"]


class _CurrentUsage:
    """Keep expired measurements separate from the capacity service's inputs."""

    def __init__(self, hosts, observed_at):
        self.hosts = hosts
        self.observed_at = observed_at
        self.stale = {}

    def read(self, host, source):
        reader = team_hosts.usage_adapter(self.hosts[host]["kind"])
        usage = team_hosts.normalize_usage(reader.read(host, source), source)
        if "window" in usage and usage["window"]["resets_at"] <= self.observed_at:
            self.stale[host] = usage
            raise ValueError("usage window expired")
        if "windows" in usage:
            expired = {name: window for name, window in usage["windows"].items()
                       if window["resets_at"] <= self.observed_at}
            if expired:
                current = {name: window for name, window in usage["windows"].items() if name not in expired}
                if not current:
                    self.stale[host] = usage
                    raise ValueError("usage windows expired")
                self.stale[host] = {"windows": expired}
                usage["windows"] = current
        return usage


_REFRESH = "Refresh the host's usage snapshot, then recheck."


def _host_checks(rows, stale):
    observations = {}
    for row in rows:
        observation = {key: value for key, value in row.items() if key != "decisions"}
        if row["host"] in stale:
            observation["stale_usage"] = stale[row["host"]]
            if not row["usage"]:
                observation.update(usage_status="stale", reason="usage snapshot expired", next_action=_REFRESH)
        observations[row["host"]] = observation

    for row in rows:
        row.update(observations[row["host"]])
        for check in row["decisions"]:
            check["usage"] = observations[row["host"]]
            selected = observations[check["selected_host"]]
            override = check.get("override")
            missing_override_window = override and override["applied"] and check.get("headroom") is None
            positive = check["exit_code"] in (team_hosts.EXIT_CODES["go"], team_hosts.EXIT_CODES["fallback"])
            if (positive and "stale_usage" in selected
                    and (selected["usage_status"] != "known" or missing_override_window)):
                check.update(decision="hold", reason="current capacity evidence required", next_action=_REFRESH,
                             exit_code=team_hosts.EXIT_CODES["hold"])
                check.pop("next_action_parts", None)
                if "headroom" in check:
                    check["headroom"] = None
                if override is not None:
                    override["applied"] = False
    return observations


def _family(settings, host):
    return team_profile.PRESET_DATA["hosts"][settings["hosts"][host]["kind"]]["family"]


def _writer_families(profile):
    settings = profile["model_settings"]
    if not settings["roles"].get("writer", {}).get("hosts"):
        return set()
    admitted = team_profile.plan(profile, "writer")["admitted"]
    starts = (team_profile.plan(profile, "writer", start_host=host) for host in admitted)
    return {_family(settings, host) for host in team_profile.writer_destinations(starts, set(admitted))}


def _tier_measurement(usage, name, limits, threshold):
    if "credits_left" in usage:
        return usage, usage["credits_left"] == 0
    reading = usage.get("windows", {}).get(name)
    if reading is None:
        return None, False
    measured = {**usage, "windows": {name: reading}}
    return measured, reading["used_pct"] >= team_profile.capacity_thresholds(limits, window=name)[threshold]


def _role_tier(profile, registry, role, observations, seconds, writer_families):
    # This profile-wide view lacks a queued attempt. Derive independence from
    # all admitted writer families and use the installed tier order.
    settings = profile["model_settings"]
    job = team_profile.plan(profile, role)
    independent = (job["voting"] and profile["policy"]["review"]["require_cross_family"]
                   and not (role == "reviewer.security" and job["pinned"]))
    result = {"role": role, "decision": "refused", "binding": None, "usage": None,
              "held_tiers": [], "override_applied": False}
    if independent and not writer_families:
        return result
    ordered, preferred = team_route_policy.tier_order(registry, role, job["pinned"], seconds)
    threshold = "hold_pct" if role == "writer" else ("route_pct" if job["voting"] else "flex_route_pct")
    for name in ordered:
        tier = registry["tiers"][name]
        host, window = tier["host"], tier.get("window")
        family = _family(settings, host)
        if independent and family in writer_families:
            continue
        if role == "writer" and team_hosts.writer_refusal(profile, host):
            result["held_tiers"].append(name)
            continue
        result["decision"] = "unavailable"
        usage, held = _tier_measurement(observations[host]["usage"], window,
                                        settings["capacity"].get(host, {}), threshold)
        if held:
            result["held_tiers"].append(name)
        elif usage is not None:
            binding = team_route_policy.binding(registry, name, settings["hosts"][host]["kind"], family)
            return {**result, "decision": "route", "binding": binding, "usage": usage,
                    "override_applied": preferred and name == ordered[0]}
    if result["held_tiers"]:
        result["decision"] = "hold"
    return result


def _role_tiers(profile, observations, seconds):
    policy = profile["model_settings"].get("route_policy")
    if policy is None:
        return []
    registry = team_route_policy.indexed_registry(policy)
    writer_families = _writer_families(profile)
    return [_role_tier(profile, registry, role, observations, seconds, writer_families)
            for role in registry["chains"]]


def _override_references(source, rendered):
    # The installed profile validates these bounded ASCII identities. The CLI
    # renderer masks them in override records, so preserve the typed references.
    rendered.update(host=source["host"], role=source["role"], tier=source["tier"])


def _display(payload):
    rendered = team_profile.display_profile(payload, capacity=True)
    for source, shown in zip(payload["effective_overrides"], rendered["effective_overrides"]):
        _override_references(source, shown)
    for source, shown in zip(payload["hosts"], rendered["hosts"]):
        for decision, shown_decision in zip(source["decisions"], shown["decisions"]):
            if "override" in decision:
                _override_references(decision["override"], shown_decision["override"])
    for source, shown in zip(payload["role_tiers"], rendered["role_tiers"]):
        shown.update(role=source["role"], held_tiers=source["held_tiers"])
        if source["binding"] is not None:
            shown["binding"]["tier"] = source["binding"]["tier"]
    return rendered


def _project(root, now):
    if now is not None and (type(now) is not datetime or now.utcoffset() is None):
        raise ValueError("capacity clock must be an aware datetime")
    instant = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
    instant = instant.replace(microsecond=0)
    resolved = team_profile.load(root)
    profile = resolved["profile"]
    observed_at = instant.isoformat(timespec="seconds").replace("+00:00", "Z")
    reader = _CurrentUsage(profile["model_settings"]["hosts"], observed_at)
    service = team_hosts.HostCapacity(resolved, adapter=reader, now=instant)
    rows = service.status()
    observations = _host_checks(rows, reader.stale)
    return _display({"status": "done", "hosts": rows, "effective_overrides": service.effective_overrides(),
                     "role_tiers": _role_tiers(profile, observations, int(instant.timestamp()))})


def project_hosts(root: Path, arguments: object, *, now: Optional[datetime] = None) -> dict:
    """Report effective routes and per-host usage for a server-bound workspace.

    The only client input is an empty object. Invalid arguments return
    invalid_arguments (2). Profile, clock or projection failures return
    profile_unavailable (1). Usage adapter failures remain per-host unknowns.
    """
    if type(arguments) is not dict or arguments:
        return {"status": "refused", "reason": "invalid_arguments", "exit_code": 2}
    try:
        return _project(root, now)
    except (OSError, OverflowError, RuntimeError, ValueError):
        return {"status": "refused", "reason": "profile_unavailable", "exit_code": 1}
