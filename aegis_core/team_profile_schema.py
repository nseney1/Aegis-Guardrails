"""Shared bounded profile traversal, native roots and display/provenance copies.

Both profile resolution and supervisor policy consume this lower validation gate.
This module performs no filesystem I/O and imports neither consumer.
"""
from __future__ import annotations

import math
import os
from pathlib import Path
import re

from aegis_core.git_tree_path import MAX_PATH_BYTES, tree_path_components
from aegis_core.team_capacity_policy import first_threshold_violation, window_duration

__all__ = ["ALIAS_PATTERN", "MAX_HOSTS", "MAX_WEIGHT", "accounting_schema",
           "MAX_ROUTE_TIERS", "MAX_ROUTE_TIMESTAMP", "UNPROVEN_WRITERS", "SupervisorError", "landing_key_advice",
           "require_distinct_writers", "route_policy_schema", "validate_input", "writer_boundary_allowed",
           "writer_destinations", "OWNER_WAIVER", "CAUSES", "capacity_schema", "check_scopes"]

MAX_HOSTS = 16
MAX_WEIGHT = 1000000
MAX_ROUTE_TIERS = 32
MAX_ROUTE_TIMESTAMP = 253402300799  # Last second representable as an RFC3339 UTC date.
UNPROVEN_WRITERS = "policy.write_boundary.unproven_writers"

ALIAS_PATTERN = r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
_IDENT = re.compile(ALIAS_PATTERN)
_NATIVE_PATH_TYPE = type(Path())


class SupervisorError(ValueError):
    """Documented refusal. The message is a fixed reason or a closed schema path."""

    def __init__(self, reason, *, layer=None, path=None):
        super().__init__(reason)
        self.layer = layer
        self.path = path


def _owner_waiver(entry):
    if entry.keys() != {"person", "signers_sha256"}:
        raise SupervisorError("invalid value: policy.owner_waiver", path="policy.owner_waiver")


OWNER_WAIVER = {
    "type": "object", "additionalProperties": False, "after": _owner_waiver,
    "required": ["person", "signers_sha256"],
    "properties": {
        "person": {"type": "string", "maxLength": 64, "pattern": _IDENT.pattern},
        "signers_sha256": {"type": "string", "maxLength": 64, "pattern": "^[0-9a-f]{64}$"},
    },
}


def _landing_line(value):
    return type(value) is str and bool(value) and not any(char in value for char in "\n\r\x00")


def _marker_component(part):
    return (0 < len(part) <= 255 and part != "." and 0 < len(part.encode("utf-8")) <= 255
            and 0 < len(os.fsencode(part)) <= 255)


def _landing_path(value, kind):
    """Check a schema-bounded string against its consuming path grammar."""
    if not _landing_line(value) or ".." in value or value[0] in "/\\":
        return False
    if len(value) > 1 and value[1] == ":" and value[0].isalpha():
        return False
    try:
        if kind == "marker":
            # Confined storage allows 128 components including the attempt filename.
            return "\\" not in value and value.count("/") < 127 and all(
                _marker_component(part) for part in value.split("/"))
        if len(value.encode("utf-8")) > MAX_PATH_BYTES:
            return False
        return tree_path_components(os.fsencode(value)) is not None
    except UnicodeError:
        return False


def _check_landing_field(value, spec, path, layer, refusal):
    if ("landing_path" in spec and not _landing_path(value, spec["landing_path"])
            or spec.get("landing_line") and not _landing_line(value)):
        raise refusal("invalid value: " + path, layer=layer, path=path)


def _finish_landing(value, spec, path, layer, records, registry_fields):
    refusal = spec.get("landing_refusal", SupervisorError)
    # A copied value can start at a field of a landing record.
    _check_landing_field(value, spec, path, layer, refusal)
    # Stable order puts registry rows first and retains array and sorted map order.
    for record, record_spec, at in sorted(records, key=lambda entry: entry[1]["landing_order"]):
        # Landing records declare required fields in semantic refusal order.
        for name, field in record_spec["properties"].items():
            field_at = at + "." + name
            if name not in record:
                raise refusal("invalid value: " + field_at, layer=layer, path=field_at)
            _check_landing_field(record[name], field, field_at, layer, refusal)
            if registry_fields is not None and "registry_display" in field:
                registry_fields.setdefault(id(record), {})[name] = field["registry_display"]


_META_PATH = {"type": "array", "items": {"type": "string", "maxLength": 64}, "maxItems": 17}
_META_TEXT = {"type": "string", "maxLength": 4096}
_PROVENANCE_META = {"type": "object", "additionalProperties": False, "required_first": True, "properties": {
    "path": _META_PATH, "layer": _META_TEXT, "frozen_at_run_start": {"type": "boolean"},
    "status": _META_TEXT, "reason": _META_TEXT,
    "applied_to": {"type": "array", "items": _META_TEXT, "maxItems": 64},
    "applied_paths": {"type": "array", "items": _META_PATH, "maxItems": 64},
}}


def _field_schema(schema, path):
    schema_path = []
    for part in path:
        properties = schema.get("properties", {})
        child = properties.get(part)
        if child is None:
            patterns = schema.get("patternProperties", {})
            child = next((patterns[key] for key in sorted(patterns) if re.fullmatch(key, part)), None)
        if child is None:
            return None, ()
        schema_path.append(part if part in properties else "*")
        schema = child
    return schema, tuple(schema_path)


def landing_key_advice(reason, path, schema):
    """Project a landing unknown-key refusal using the closed profile schema."""
    if reason != "profile_unavailable" or type(path) is not str:
        return {}
    landing = schema["properties"]["policy"]["properties"]["landing"]
    sections = landing["properties"]
    if path == "policy.landing":
        fields = sections
    elif path == "policy.landing.publish":
        fields = sections["publish"]["properties"]
    elif path in ("policy.landing.jobs", "policy.landing.jobs.*"):
        fields = next(iter(sections["jobs"]["patternProperties"].values()))["properties"]
        if path == "policy.landing.jobs":
            action = (f"In {path}, use job names starting with a letter and containing up to 64 ASCII letters, "
                      "digits, dots, underscores or hyphens. Use only " + ", ".join(fields) + " in each job entry.")
            return {"path": path, "next_action": action + " Correct the indicated file, then retry."}
    else:
        index = re.fullmatch(r"policy\.landing\.registries\.(0|[1-9][0-9]?)", path)
        if index is None or int(index[1]) >= sections["registries"]["maxItems"]:
            return {}
        fields = sections["registries"]["items"]["properties"]
    action = f"Use only {', '.join(fields)} in {path}. Correct the indicated file, then retry."
    return {"path": path, "next_action": action}


def writer_destinations(plans, admitted):
    """Collect admitted writer hosts from the plans for all legal starts."""
    return {entry["host"] for route in plans
            for entry in (route["entries"][:1] if route["pinned"] else route["entries"])
            if entry.get("host") in admitted}


def writer_boundary_allowed(row, kind, listed):
    """Only a proven limit exempts a qualified writer from the repository list."""
    return row.get("os_enforced") is True or kind in listed


def require_distinct_writers(listed, refusal):
    """Check the bounded, schema-validated list even when there are no writers."""
    if len(set(listed)) != len(listed):
        raise refusal("duplicate writer kind: " + UNPROVEN_WRITERS, path=UNPROVEN_WRITERS)


def accounting_schema(closed, mapping, identifier):
    """Check row shape before repository policy and host references."""
    row = closed({
        "value": {"type": "number", "minimum": 0, "maximum": MAX_WEIGHT},
        "source": {"type": "string", "maxLength": 128, "pattern": r"(?=.*[!-~])[ -~]+"},
    })
    return closed({"baseline_host": identifier, "weights": mapping(row, MAX_HOSTS)})


CAUSES = ("host_unauthenticated", "rate_limit", "admission_cap", "provider_quota",
          "credits_exhausted", "model_unavailable")


def _require_policy(valid):
    if not valid:
        raise SupervisorError("invalid host policy", path="model_settings.capacity")


def _check_causes(causes):
    ids = set()
    for row in causes.values():
        _require_policy(row.keys() == {"id", "match", "check"})
        _require_policy(row["id"] not in ids and len(set(row["match"])) == len(row["match"]))
        ids.add(row["id"])


def _check_rules(rows):
    seen = set()
    for row in rows:
        kind = "model" if "model" in row else "group"
        _require_policy(row.keys() == {"window", "thresholds", kind})
        key = window_duration(row["window"]), kind, row[kind]
        _require_policy(key not in seen and not first_threshold_violation(row)[0])
        seen.add(key)


def capacity_schema(obj, array, mapping, ident, integer, boolean, thresholds, user, limit, window):
    """Extend the user preferences with closed repository-only host policy."""
    text = {"type": "string", "maxLength": 128, "pattern": r"[ -~]+"}
    cause = obj({"id": ident, "match": array(text, 8), "check": ident})
    cap = obj({"unit": ident, "amount": {**integer, "maximum": 10**15}, "period_s": integer})
    scope = obj({"model": {**text, "pattern": r"[A-Za-z0-9_.-]+"}, "group": ident,
                 "window": {"type": "string", "maxLength": 10, "pattern": window}, "thresholds": thresholds})
    return obj({
        **user["properties"], "fresh_s": integer, "hold_unknown": boolean,
        "window_thresholds": {**mapping(thresholds, limit, pattern=window),
                              "unknown_key_refusal": "invalid capacity window name"},
        "causes": {**obj(dict.fromkeys(CAUSES, cause)), "after": _check_causes},
        "login_action": text,
        "cap": {**cap, "after": lambda row: _require_policy(row.keys() == cap["properties"].keys())},
        "scoped_thresholds": {**array(scope, limit), "after": _check_rules},
    })


def check_scopes(settings, error):
    """Match base names and classes only within the validated host's bindings."""
    rows = settings.get("route_policy", {}).get("bindings", {}).get("hosts", ())
    admitted = {(row["host"], kind, row[field]) for row in rows
                if row.get("host_status") != "planned" and any(v is not None for v in row["levels"].values())
                for kind, field in (("model", "model"), ("group", "class"))}
    for alias, entry in sorted(settings["capacity"].items()):
        for rule in entry.get("scoped_thresholds", ()):
            kind = "model" if "model" in rule else "group"
            if (alias, kind, rule[kind]) not in admitted:
                raise error("invalid host policy", path="model_settings.capacity." + alias + ".scoped_thresholds")


def route_policy_schema(object_schema, array, mapping, identifier, window, chain_limit):
    """Bound and close the profile spelling before binding and route validation."""
    model = {"type": "string", "maxLength": 128, "pattern": r"[A-Za-z0-9_.-]+"}
    timestamp = {"type": "integer", "minimum": 0, "maximum": MAX_ROUTE_TIMESTAMP}
    levels = {"type": ["string", "null"], "maxLength": 64, "pattern": identifier["pattern"]}
    bindings = object_schema({
        "schema": {"type": "string", "enum": ["aegis.model-bindings/v1"]},
        "roles": array(object_schema({
            "kind": identifier, "model_class": identifier,
            "band": object_schema(dict.fromkeys(("floor", "default", "ceiling"), identifier)),
        }), 5),
        "hosts": array(object_schema({
            "host": identifier, "class": identifier, "model": model,
            "levels": mapping(levels, 6), "admission": mapping(identifier, 6),
            "effort_encoding": identifier, "served_aliases": array(model, 64), "host_status": identifier,
        }), 64),
    })
    return object_schema({
        "bindings": bindings,
        "aliases": mapping(identifier, MAX_ROUTE_TIERS),
        "tiers": array(object_schema({
            "name": identifier, "host": identifier, "class": identifier, "effort": identifier,
            "window": {"type": "string", "maxLength": 10, "pattern": window},
            "weight": {"type": "number", "minimum": 0, "maximum": MAX_WEIGHT},
        }), MAX_ROUTE_TIERS),
        "chains": mapping(array(identifier, chain_limit), MAX_ROUTE_TIERS),
        "overrides": array(object_schema({
            "role": identifier, "tier": identifier, "starts_at": timestamp, "expires_at": timestamp,
        }), MAX_ROUTE_TIERS),
    })


def _provenance_input(records, schema, layer, registry_fields):
    """Check bounded metadata and each copied value under its actual field schema."""
    def invalid():
        raise SupervisorError("invalid value: profile provenance", layer=layer, path="values")

    if type(records) is not dict or len(records) > 4096:
        invalid()
    if any(type(key) is not str or len(key) > 4096 for key in records):
        invalid()
    seen = set()
    for key in sorted(records):
        record = records[key]
        if type(record) is not dict or len(record) > 8 or "value" not in record or "path" not in record:
            invalid()
        if any(name != "value" and name not in _PROVENANCE_META["properties"] for name in record):
            invalid()
        meta = {name: value for name, value in record.items() if name != "value"}
        validate_input(meta, _PROVENANCE_META, "values", layer)
        path = meta["path"]
        if not path or tuple(path) in seen:
            invalid()
        seen.add(tuple(path))
        user = path[0] == "user"
        source_path = path[1:] if user else path
        if not source_path:
            invalid()
        field, schema_path = _field_schema(schema["user_schema"] if user else schema["schema"], source_path)
        if field is None:
            invalid()
        # A copied value belongs to one bounded input document. Its metadata and
        # other copies do not consume that document's validation budget.
        validate_input(record["value"], field, ".".join(source_path), layer, resolved=True,
                       landing=True, registry_fields=registry_fields, schema_path=schema_path)


def _root_input(value, schema, path, layer):
    """Convert only exact strings/native paths; custom conversion hooks are not input."""
    reason = schema["refusal"]
    if type(value) not in (str, _NATIVE_PATH_TYPE):
        raise SupervisorError(reason, layer=layer, path=path)
    spelling = str(value) if type(value) is _NATIVE_PATH_TYPE else value
    if not 1 <= len(spelling) <= schema.get("maxLength", 32768) or "\x00" in spelling:
        raise SupervisorError(reason, layer=layer, path=path)
    try:
        os.fsencode(spelling)
        candidate = Path(spelling)
        if not candidate.is_absolute() or ".." in candidate.parts:
            raise SupervisorError(reason, layer=layer, path=path)
    except (OSError, RuntimeError, ValueError):
        raise SupervisorError(reason, layer=layer, path=path) from None
    return candidate


def _display_input(value, profile_keys):
    """Copy bounded native JSON and identify its optional strict profile projection."""
    budget = [1048576, 67108864]
    def refuse():
        raise SupervisorError("invalid value: profile display", path="display")
    def copy(item, depth=0):
        budget[0] -= 1
        if depth > 16 or budget[0] < 0: refuse()
        kind = type(item)
        if kind is dict:
            if len(item) > 4096 or 2 * len(item) > budget[0] or any(type(key) is not str for key in item): refuse()
            return {copy(key, depth + 1): copy(child, depth + 1) for key, child in item.items()}
        if kind is list:
            if len(item) > 4096 or len(item) > budget[0]: refuse()
            return [copy(child, depth + 1) for child in item]
        if kind is str:
            budget[1] -= len(item)
            if len(item) > 131072 or budget[1] < 0: refuse()
        elif kind is float:
            if not math.isfinite(item): refuse()
        elif kind is int:
            if item.bit_length() > 4096: refuse()
        elif kind is not bool and item is not None: refuse()
        return item
    shown = copy(value)
    data = shown if type(shown) is dict else {}
    schema = data.get("schema")
    if schema == "aegis.team.config.init/v1" and data.get("status") != "refused":
        if "values" in data or "write_scope" in data: refuse()
        snapshot = {"profile": data.get("profile"), "values": {}, "write_scope": []}
    elif schema == "aegis.team.config.show/v1" and data.get("status") != "refused":
        snapshot = {key: data[key] for key in ("profile", "values", "write_scope", "repository_profile_exists") if key in data}
    elif "profile" in data or "values" in data:
        snapshot = data
    elif any(key in data for key in profile_keys):
        snapshot = {"profile": data, "values": {}, "write_scope": []}
    else:
        snapshot = None
    return shown, snapshot


def _after_input(item, spec, path, layer, records, registry_fields):
    if records is not None and "landing_order" in spec:
        records.append((item, spec, path))
    if "landing_refusal" in spec:
        _finish_landing(item, spec, path, layer, records, registry_fields)
    if "after" in spec:
        spec["after"](item)


def _object_keys(item, spec, at, expected, refuse):
    if len(item) > spec.get("maxProperties", 64):
        refuse("profile object size limit exceeded", at)
    if any(type(key) is not str for key in item):
        refuse("profile keys must be strings", at)
    if any(len(key) > 4096 for key in item):
        refuse("profile string size limit exceeded", at)
    priority = {key: index for index, key in enumerate(spec.get("validation_order", ()))}
    return sorted(item.keys() | expected.keys(), key=lambda key: (priority.get(key, len(priority)), key))


def _refuse_unknown_key(key, spec, at, schema_path, refuse):
    reason = spec.get("unknown_key_refusal")
    if reason == "profile_unavailable":
        refuse(reason, ".".join(schema_path))
    # Only identifier-shaped unknown keys can extend other refusal paths.
    safe = _IDENT.fullmatch(key) is not None
    child_at = (at + "." + key if at else key) if safe else (at or "profile")
    refuse(spec.get("unknown_key_refusal", "unknown key: " + child_at), child_at)


def validate_input(value, schema, path="", layer="repo", *, required=None, resolved=False,
                   landing=False, registry_fields=None, schema_path=()):
    """The shared closed-schema gate for profile fragments, resolved values and roots.

    Required leaves use a trusted template; partial inputs omit it. Limits precede walks and allocation.
    Roots return a native Path; display returns a native copy. validation_order sets field priorities;
    remaining fields use identifier order, and error_path marks an embedded schema root.
    schema_path omits mapping keys and can start at a copied provenance field.
    An embedded schema with landing_refusal collects and checks its records before its after callback.
    """
    from aegis_core.team_profile_display import reject_terminal_hosts
    budget = [4096]
    landing_records = [] if landing else None

    def refuse(reason, at):
        raise SupervisorError(reason, layer=layer, path=at)

    def check(item, spec, at, template, depth, remaining, records, schema_at):
        if "error_path" in spec:
            remaining, depth = [spec.get("node_budget", 4096)], 0
            at = spec["error_path"]
            schema_at = tuple(at.split(".")) if at else ()
        remaining[0] -= 1
        if depth > 16 or remaining[0] < 0:
            refuse("profile nesting or node limit exceeded", at)
        if spec["type"] == "root":
            return _root_input(item, spec, at, layer)
        if spec["type"] == "provenance":
            return _provenance_input(item, spec, layer, registry_fields)
        if spec["type"] == "display":
            return _display_input(item, spec["profile_keys"])
        if at == "supervisor" and layer == "flags":
            refuse("supervisor settings are owner-file only", at)
        if "invalid_refusal" in spec and (type(item) is not int or item not in spec["enum"]):
            refuse(spec["invalid_refusal"], at)
        types = spec["type"]
        types = [types] if type(types) is str else types
        actual = {dict: "object", list: "array", str: "string", bool: "boolean", int: "integer",
                  float: "number", type(None): "null"}.get(type(item))
        if actual not in types and not (actual == "integer" and "number" in types):
            refuse("wrong type: " + (at or "profile"), at)
        if spec.get("user_layer_only") and layer != "user" and not resolved:
            refuse("user-only key: " + at, at)
        if actual == "string" and len(item) > spec.get("maxLength", 4096):
            refuse("profile string size limit exceeded", at)
        if "enum" in spec and item not in spec["enum"]:
            reason = "unregistered host kind" if at.endswith(".kind") else "invalid value"
            refuse(reason + ": " + at, at)
        if actual == "string" and "pattern" in spec and re.fullmatch(spec["pattern"], item) is None:
            refuse("invalid identifier: " + at, at)
        if type(item) in (int, float):
            if not spec.get("minimum", 0) <= item <= spec.get("maximum", 1000000):
                refuse("value out of range: " + at, at)
        records = [] if "landing_refusal" in spec else records
        if actual == "object":
            expected = template if type(template) is dict else {}
            keys = _object_keys(item, spec, at, expected, refuse)
            reject_terminal_hosts(keys, SupervisorError, at)
            if spec.get("required_first") and expected.keys() - item.keys():
                refuse("invalid value: " + (at or "profile"), at)
            if at == "supervisor" and _pause_clear(item):
                refuse("supervisor pause cannot be cleared by the repository layer", at)
            for key in keys:
                if key not in item:
                    refuse("invalid value: " + (at or key), at or key)
                child = item[key]
                child_spec = spec.get("properties", {}).get(key)
                schema_key = key if child_spec is not None else "*"
                if child_spec is None and spec.get("additionalProperties") is True:
                    child_spec = {"type": ["object", "array", "string", "boolean", "integer", "number", "null"],
                                  "additionalProperties": True, "maxItems": 64}
                    child_spec["items"] = child_spec
                if child_spec is None:
                    patterns = spec.get("patternProperties", {})
                    child_spec = next((patterns[pattern] for pattern in sorted(patterns)
                                       if re.fullmatch(pattern, key)), None)
                if child_spec is None:
                    _refuse_unknown_key(key, spec, at, schema_at, refuse)
                child_at = at + "." + key if at else key
                child_template = template.get(key) if type(template) is dict else None
                check(child, child_spec, child_at, child_template, depth + 1, remaining, records, (*schema_at, schema_key))
        elif actual == "array":
            if len(item) > spec["maxItems"]:
                refuse("profile array size limit exceeded: " + at, at)
            for index, child in enumerate(item):
                check(child, spec["items"], at + "." + str(index), None, depth + 1, remaining, records,
                      (*schema_at, str(index)))
            if at == "supervisor.pauses" and len(set(item)) != len(item):
                refuse("invalid value: supervisor.pauses", at)
        _after_input(item, spec, at, layer, records, registry_fields)

    try:
        result = check(value, schema, path, required, 0, budget, landing_records, schema_path)
        if landing_records is not None:
            _finish_landing(value, schema, path, layer, landing_records, registry_fields)
        return result
    except SupervisorError as error:
        if error.layer is None:
            error.layer = layer
        raise


def _pause_clear(fragment):
    if any(name in fragment for name in ("clear", "unpause")) or fragment.get("paused") is False:
        return True
    if "pauses" in fragment:
        pauses = fragment["pauses"]
        if type(pauses) is dict or pauses is None or type(pauses) is bool:
            return True
        if type(pauses) is list and any(type(item) is bool for item in pauses):
            return True
    components = fragment.get("components")
    if type(components) is not dict:
        return False
    for spec in components.values():
        if type(spec) is not dict:
            continue
        if "clear" in spec or "unpause" in spec or spec.get("paused") is False:
            return True
        restart = spec.get("restart")
        if type(restart) is dict and ("clear" in restart or "unpause" in restart or restart.get("paused") is False):
            return True
    return False
