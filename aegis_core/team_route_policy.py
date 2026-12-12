"""Shared validation and projection for repository-declared route advice."""
from __future__ import annotations

import re

__all__ = [
    "PREFIX", "attempt_disposition", "binding",
    "identifier", "indexed_registry", "provenance", "tier_order", "validate_registry",
]

PREFIX = ("model_settings", "route_policy")
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
# Semantic effort order in the aegis.model-bindings/v1 contract.
_EFFORT_ORDER = ("light", "standard", "deep", "extended", "max", "ultra")
_IMPLEMENTER_JOBS = ("writer", "research", "doc")


def identifier(value, limit=64):
    return type(value) is str and 0 < len(value) <= limit and _TOKEN.fullmatch(value) is not None


def _timestamp(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def attempt_disposition(attempt, now, *, max_timestamp):
    """Validate the caller's record and enforce the deadline for current advice."""
    if (not _timestamp(now, max_timestamp) or type(attempt) is not dict or len(attempt) != 3
            or attempt.keys() != {"id", "status", "deadline"}
            or not identifier(attempt["id"], 128) or not _timestamp(attempt["deadline"], max_timestamp)
            or type(attempt["status"]) is not str or len(attempt["status"]) > 7
            or attempt["status"] not in ("current", "settled", "expired")):
        return None
    return "current" if attempt["status"] == "current" and now < attempt["deadline"] else "historical"


def _tier_routes(registry, settings, rows, refuse):
    names, identities = set(), set()
    for index, tier in enumerate(registry["tiers"]):
        at = ("tiers", str(index))
        for key in ("name", "host", "class", "effort"):
            if key not in tier:
                refuse("route tier field is required", *at, key)
        if tier["name"] in names:
            refuse("duplicate route tier name", *at, "name")
        names.add(tier["name"])
        host, model_class, effort = tier["host"], tier["class"], tier["effort"]
        row = rows.get((host, model_class))
        if host not in settings["hosts"]:
            refuse("route tier references an undeclared host", *at, "host")
        if row is None or row.get("host_status") == "planned":
            refuse("route tier requires a selectable model binding", *at, "class")
        if row["levels"].get(effort) is None or row["admission"].get(effort) != "admitted":
            refuse("route effort is unsupported or unadmitted", *at, "effort")
        window = tier.get("window")
        source = settings["capacity"].get(host, {}).get("usage_source", "none")
        if (source == "subscription-window") != (window is not None):
            refuse("route window must match the host usage source", *at, "window")
        identity = (host, model_class, effort, window)
        if identity in identities:
            refuse("route tier duplicates an existing binding and window", *at)
        identities.add(identity)


def _chain_routes(registry, plans, roles, refuse):
    pinned = {}
    for role, chain in sorted(registry["chains"].items()):
        if role not in plans or not chain:
            refuse("route chain requires an enabled role and at least one tier", "chains", role)
        job = plans[role]
        declaration = roles["implementer" if role in _IMPLEMENTER_JOBS else "reviewer"]
        band = declaration["band"]
        floor, ceiling = _EFFORT_ORDER.index(band["floor"]), _EFFORT_ORDER.index(band["ceiling"])
        hosts = {row["host"]: index for index, row in enumerate(job["entries"]) if "host" in row}
        used, previous = set(), -1
        pinned[role] = job["pinned"]
        for index, name in enumerate(chain):
            tier = registry["tiers"].get(name)
            at = ("chains", role, str(index))
            if tier is None or name in used:
                refuse("route chain requires distinct declared tiers", *at)
            host = tier["host"]
            if (host not in hosts or hosts[host] < previous or
                    (job["pinned"] and host != job["binding"][0])):
                refuse("route tier is outside the role host chain", *at)
            if tier["class"] != declaration["model_class"]:
                refuse("route tier class differs from the binding role class", *at)
            if not floor <= _EFFORT_ORDER.index(tier["effort"]) <= ceiling:
                refuse("route tier effort is outside the binding role band", *at)
            used.add(name)
            previous = hosts[host]
    return pinned


def _overrides(registry, pinned, refuse):
    roles = set()
    for index, override in enumerate(registry.get("overrides", ())):
        at = ("overrides", str(index))
        for key in ("role", "tier", "starts_at", "expires_at"):
            if key not in override:
                refuse("route override field is required", *at, key)
        role = override["role"]
        if role not in pinned or role in roles:
            refuse("route override requires a distinct declared chain", *at, "role")
        roles.add(role)
        chain = registry["chains"][role]
        if override["tier"] not in (chain[:1] if pinned[role] else chain):
            refuse("route override tier is outside the effective chain", *at, "tier")
        if override["starts_at"] >= override["expires_at"]:
            refuse("route override expiry must follow its start", *at, "expires_at")


def validate_registry(profile, *, plan, validate_bindings, reserved, refusal):
    """Reconcile validated shapes with admitted model rows and existing host chains."""
    settings = profile["model_settings"]
    registry = settings["route_policy"]

    def refuse(reason, *path):
        raise refusal(reason, path=".".join((*PREFIX, *path)))

    for key in ("bindings", "tiers", "chains"):
        if key not in registry or not registry[key]:
            refuse("route registry field is required", key)
    try:
        roles, rows = validate_bindings(registry["bindings"], probe=True)
    except ValueError:
        refuse("invalid route model bindings", "bindings")
    for index, row in enumerate(registry["bindings"]["hosts"]):
        if row["host"] not in settings["hosts"]:
            refuse("route model binding references an undeclared host", "bindings", "hosts", str(index), "host")
    _tier_routes(registry, settings, rows, refuse)
    enabled = [role for role, entry in settings["roles"].items() if entry["hosts"]]
    lenses = [lens["name"] for lens in profile["policy"]["review"]["lenses"]]
    plans = {role: plan(profile, role) for role in (*enabled, *lenses, "doc") if settings["hosts"]}
    pinned = _chain_routes(indexed_registry(registry, overrides=False), plans, roles, refuse)
    names = settings["roles"].keys() | plans.keys()
    for alias, role in sorted(registry.get("aliases", {}).items()):
        if alias in names or alias in reserved or role not in pinned:
            refuse("route alias collides with a job name or lacks a declared chain", "aliases", alias)
    _overrides(registry, pinned, refuse)


def tier_order(registry, role, pinned, now):
    """Apply a live preference within the admitted chain."""
    chain = registry["chains"][role]
    override = registry.get("overrides", {}).get(role)
    if pinned:
        return chain[:1], False
    if override is not None and override["starts_at"] <= now < override["expires_at"]:
        tier = override["tier"]
        return [tier, *(name for name in chain if name != tier)], True
    return chain, False


def indexed_registry(registry, *, overrides=True):
    """Index bounded validated records by their configured names."""
    return {**registry, "tiers": {row["name"]: row for row in registry["tiers"]},
            "overrides": ({row["role"]: row for row in registry.get("overrides", ())} if overrides else {})}


def binding(registry, tier_name, host_kind, family):
    """Project the exact validated model row without constructing launch arguments."""
    tier = registry["tiers"][tier_name]
    row = next(row for row in registry["bindings"]["hosts"]
               if (row["host"], row["class"]) == (tier["host"], tier["class"]))
    intent = tier["effort"]
    return {"tier": tier_name, "host": tier["host"], "host_kind": host_kind, "family": family,
            "class": tier["class"], "model": row["model"], "effort": row["levels"][intent],
            "intent": intent, "effort_encoding": row.get("effort_encoding", "flag"),
            "window": tier.get("window"), "weight": tier.get("weight", 1)}


def provenance(resolved, role, alias, selected, overridden):
    """Project source paths and layers without echoing copied provenance values."""
    tier = selected["tier"]
    profile = resolved["profile"]
    registry = profile[PREFIX[0]][PREFIX[1]]
    tier_index = next(index for index, row in enumerate(registry["tiers"]) if row["name"] == tier)
    tier_path = (*PREFIX, "tiers", str(tier_index))
    host_path = ("model_settings", "hosts", selected["host"], "kind")
    model_path = (*PREFIX, "bindings", "hosts")
    chain_path = (*PREFIX, "chains", role)
    records = {tuple(row["path"]): row for row in resolved["values"].values()}
    fields = {"role": chain_path, "tier": chain_path, "host": (*tier_path, "host"),
              "host_kind": host_path, "family": host_path, "class": (*tier_path, "class"),
              "intent": (*tier_path, "effort"), "effort": model_path, "model": model_path,
              "effort_encoding": model_path, "window": (*tier_path, "window"), "weight": (*tier_path, "weight")}
    if alias is not None:
        fields["alias"] = (*PREFIX, "aliases", alias)
    if overridden:
        index = next(index for index, row in enumerate(registry["overrides"]) if row["role"] == role)
        fields["override"] = (*PREFIX, "overrides", str(index), "tier")
    return {name: {"path": list(path), "layer": _source_layer(profile, path, records)}
            for name, path in fields.items()}


def _source_layer(profile, path, records):
    current = profile
    record_path, record_value = path, None
    for key in path:
        if type(current) is list:
            current = current[int(key)]
        elif key not in current:
            return "defaults"
        else:
            current = current[key]
        if type(current) is list and path[:2] == PREFIX and path[2] in ("tiers", "overrides"):
            record_path, record_value = path[:3], current
    record = records.get(record_path)
    expected = ("repo", "preset:" + profile["preset"]) if path[1] == "hosts" else ("repo",)
    if (record is not None and record.get("layer") in expected
            and record["value"] == (current if record_path == path else record_value)):
        return record["layer"]
    return "unknown"
