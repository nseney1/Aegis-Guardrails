"""Read the owner declaration for a single server-pinned isolation report."""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import stat

from aegis_core import pathlookup_fence, storage_confined, team_host_registry, team_isolation_capability, team_roles
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.primitives import DuplicateKeyError, json_preflight, strict_loads
from aegis_core.storage_confined import ConfinedFile, descriptor_supported, open_directory

__all__ = ["ReportConfig", "ReportConfigRefusal", "load_report_config", "load_resolved_report"]

_FILE = "team-isolation.json"
_MAX_BYTES = 131072
_MAX_DEPTH = 8
_MAX_NODES = 8192
_MAX_ITEMS = 256
_MAX_STRING = 4096
_MAX_ATOM = 64
_PROFILE_TYPES = {"mcp_tools": (list,), "prohibited_call_tools": (dict,), "file_tools": (list, type(None))}
# Resolution checks file tools, call mapping, then MCP inventory.
_ELEMENT_FIELDS = {
    "invalid_file_tools": "file_tools",
    "invalid_prohibited_call_tools": "prohibited_call_tools",
    "invalid_mcp_tools": "mcp_tools",
}
_STORAGE_CODES = {"missing": "missing_config", "unsupported": "unsupported_platform"}
_FILE_LIMIT = f"at most {_MAX_BYTES // 1024} KiB"
_LIMIT_ACTIONS = {
    "size": f"Reduce the owner declaration file to {_FILE_LIMIT}.",
    "nesting": f"Limit JSON nesting in the owner declaration to {_MAX_DEPTH} levels.",
    "nodes": f"Reduce the number of JSON nodes in the owner declaration to at most {_MAX_NODES}.",
    "container": f"Limit each JSON array or object in the owner declaration to {_MAX_ITEMS} entries.",
    "string": f"Limit JSON strings in the owner declaration to {_MAX_STRING} units (each escape counts as one).",
    "atom": f"Limit unquoted JSON tokens in the owner declaration to {_MAX_ATOM} characters.",
}
_DOCUMENT_ACTIONS = {
    "root_fields": "Use only version and workspaces in the top-level JSON object.",
    "workspace_record": "Set the selected workspace record to an object with only hosts and profiles.",
    "hosts": "Set hosts in the selected workspace record to an object.",
    "profiles": "Set profiles in the selected workspace record to an object.",
    "role_entry": "Set the selected role entry in profiles to an object keyed by host.",
    "profile_record": (
        "Set the selected role-host profile to an object with only mcp_tools, prohibited_call_tools, and file_tools."
    ),
    "mcp_tools": "Set mcp_tools in the selected role-host profile to an array.",
    "prohibited_call_tools": "Set prohibited_call_tools in the selected role-host profile to an object.",
    "file_tools": "Set file_tools in the selected role-host profile to an array or null.",
    "projection_failure": "Report a failure validating the generated isolation capability document.",
}
_STAGE_ACTIONS = {
    "type": _DOCUMENT_ACTIONS,
    "text": {
        field: f"Replace the invalid Unicode character in {field} in the selected role-host profile."
        for field in _PROFILE_TYPES
    },
    "elements": {
        "mcp_tools": "Use strings for the tool labels in mcp_tools in the selected role-host profile.",
        "prohibited_call_tools": (
            "Set each prohibited_call_tools entry in the selected role-host profile to an array of capability strings."
        ),
        "file_tools": "Use strings for the tool names in file_tools in the selected role-host profile.",
    },
}
_ACTIONS = {
    "unsupported_platform": "Use a platform with descriptor-relative no-follow filesystem support.",
    "missing_config": "Create the owner declaration at ~/.config/aegis/team-isolation.json.",
    "unsafe_config": "Restore a readable, owner-controlled, symlink-free ~/.config/aegis/team-isolation.json.",
    "invalid_workspace": "Supply the server's exact canonical workspace pin.",
    "workspace_not_configured": "Declare the server's canonical workspace in the owner file.",
    "pair_not_configured": "Declare both the host and the selected role-host pair in the owner file.",
    "unknown_role": "Select an installed Teams session role.",
    "ineligible_role": "Select an installed role with a session endpoint and provision settings.",
    "unknown_host": "Select a canonical host from the installed Teams host registry.",
    "unqualified_host": "Select an installed Teams host qualified for the requested role.",
    "registry_unavailable": "Restore the installed Teams role registry and retry.",
    "ambiguous": "Remove the duplicate key from the selected owner declaration.",
    "invalid_document": ("Repair the selected owner declaration using the documented v1 JSON object with "
                         "integer version 1 and a workspaces object."),
    "oversized": (f"Keep the owner declaration file to {_FILE_LIMIT} and reduce the size or nesting "
                  "of the selected JSON structure."),
    "uncovered_prohibited_calls": ("In the selected role-host profile, add a capability list to prohibited_call_tools "
                                   "for every call the role denies."),
}


class ReportConfigRefusal(ValueError):
    """A fixed refusal code with an input-free operator action."""

    def __init__(self, code, *, limit=None, boundary=None, stage="type"):
        catalog = team_isolation_capability.REFUSALS
        if type(code) is not str or (code not in _ACTIONS and code not in catalog):
            code = "internal"
        self.code = code
        command = _ACTIONS.get(code) or catalog[code]
        if code == "oversized" and type(limit) is str:
            command = _LIMIT_ACTIONS.get(limit, command)
        elif type(boundary) is str and type(stage) is str:
            if code == "invalid_document" or _ELEMENT_FIELDS.get(code) == boundary:
                command = _STAGE_ACTIONS.get(stage, {}).get(boundary, command)
        self.next_action = {"actor": "operator", "command": command}
        super().__init__(code)


@dataclass(frozen=True)
class ReportConfig:
    document: str
    vocabulary: dict
    hosts: dict


def _owner_home():
    # Path.home() and expanduser consult the environment. The account's home
    # is the authority here, including when a child can set HOME.
    import pwd

    home = pwd.getpwuid(os.getuid()).pw_dir
    if not 0 < len(home) <= 32768 - len("/.config/aegis") or "\x00" in home:
        raise ReportConfigRefusal("unsafe_config")
    return Path(home)


def _require_owner(uid, mode, owner):
    if uid != owner or mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ReportConfigRefusal("unsafe_config")


def _open_owner_directory(name, _flags, *, dir_fd):
    # Use the shared read-only, no-follow opener at every step of the anchor.
    return pathlookup_fence.open_directory(dir_fd, name)


def _read_owner():
    try:
        home = _owner_home()
        owner = os.getuid()
        with open_directory(_open_owner_directory, home / ".config" / "aegis", retain_ancestors=True) as parent:
            home_uid, home_mode = parent.observations[-3][2:]
            _require_owner(home_uid, home_mode, 0 if home == Path("/") else owner)
            for _, _, uid, mode in parent.observations[-2:]:
                _require_owner(uid, mode, owner)

            def check_leaf(info):
                _require_owner(info.st_uid, info.st_mode, owner)

            leaf = ConfinedFile(parent.fd, _FILE)
            data, _ = leaf.read_checked(_MAX_BYTES, policy=check_leaf)
            parent.check()
            return data
    except storage_confined.ConfinedFileError as error:
        if error.directory_stage != "check" and error.reason == "too_large":
            raise ReportConfigRefusal("oversized", limit="size") from None
        code = _STORAGE_CODES.get(error.reason, "unsafe_config")
        raise ReportConfigRefusal("unsafe_config" if error.directory_stage == "check" else code) from None
    except (ImportError, KeyError, OSError, UnicodeError):
        raise ReportConfigRefusal("unsafe_config") from None


def _parse(data):
    try:
        text = json_preflight(data, max_bytes=_MAX_BYTES, max_depth=_MAX_DEPTH, max_nodes=_MAX_NODES,
                              max_items=_MAX_ITEMS, max_string=_MAX_STRING, max_atom=_MAX_ATOM)
    except ValueError as error:
        limit = error.args[0]
        if limit in _LIMIT_ACTIONS:
            raise ReportConfigRefusal("oversized", limit=limit) from None
        raise ReportConfigRefusal("invalid_document") from None
    try:
        return strict_loads(text)
    except DuplicateKeyError:
        raise ReportConfigRefusal("ambiguous") from None
    except (ValueError, RecursionError):
        raise ReportConfigRefusal("invalid_document") from None


def _selected_profile(value):
    if type(value) is not dict:
        raise ReportConfigRefusal("invalid_document", boundary="profile_record")
    for key in _PROFILE_TYPES:
        if key not in value:
            raise ReportConfigRefusal("invalid_document", boundary=key)
    if len(value) != len(_PROFILE_TYPES):
        raise ReportConfigRefusal("invalid_document", boundary="profile_record")
    return value


def _for_pair(data, workspace, role, host):
    if type(data) is not dict:
        raise ReportConfigRefusal("invalid_document", boundary="root_fields")
    version, workspaces = data.get("version"), data.get("workspaces")
    if type(version) is not int or version != 1 or type(workspaces) is not dict:
        raise ReportConfigRefusal("invalid_document")
    if data.keys() != {"version", "workspaces"}:
        raise ReportConfigRefusal("invalid_document", boundary="root_fields")
    if workspace not in workspaces:
        raise ReportConfigRefusal("workspace_not_configured")
    selected = workspaces[workspace]
    if type(selected) is not dict:
        raise ReportConfigRefusal("invalid_document", boundary="workspace_record")
    hosts, profiles = selected.get("hosts"), selected.get("profiles")
    if type(hosts) is not dict:
        raise ReportConfigRefusal("invalid_document", boundary="hosts")
    if type(profiles) is not dict:
        raise ReportConfigRefusal("invalid_document", boundary="profiles")
    if selected.keys() != {"hosts", "profiles"}:
        raise ReportConfigRefusal("invalid_document", boundary="workspace_record")
    for_role = profiles.get(role, {})
    if type(for_role) is not dict:
        raise ReportConfigRefusal("invalid_document", boundary="role_entry")
    if host not in hosts or host not in for_role:
        raise ReportConfigRefusal("pair_not_configured")
    return {host: hosts[host]}, _selected_profile(for_role[host])


def _has_invalid_unicode(value):
    # The owner read and preflight have bounded the bytes, tree and depth.
    if type(value) is str:
        return not value.isascii() and any(0xD800 <= ord(char) <= 0xDFFF for char in value)
    if type(value) is list:
        return any(_has_invalid_unicode(item) for item in value)
    if type(value) is dict:
        return any(_has_invalid_unicode(key) or _has_invalid_unicode(item) for key, item in value.items())
    return False


def _has_wrong_element_type(field, value):
    if field == "prohibited_call_tools":
        return any(type(labels) is not list or any(type(label) is not str for label in labels)
                   for labels in value.values())
    return value is not None and any(type(item) is not str for item in value)


def _projected_document_boundary(profile, code):
    if code == "invalid_document":
        # JSON serialization visits the fields in profile order. Its scalar
        # preflight precedes the validator's fixed-order field type checks.
        for field, value in profile.items():
            if _has_invalid_unicode(value):
                return field, "text"
        for field, types in _PROFILE_TYPES.items():
            if type(profile[field]) not in types:
                return field, "type"
        fields = _ELEMENT_FIELDS.values()
    else:
        # A field-specific resolution code has already passed both stages.
        fields = (_ELEMENT_FIELDS[code],)
    for field in fields:
        if _has_wrong_element_type(field, profile[field]):
            return field, "elements"
    if code == "invalid_document":
        return "projection_failure", "type"
    return None, None


def _installed_role(role, host):
    if type(role) is not str or not 0 < len(role) <= 64:
        raise ReportConfigRefusal("unknown_role")
    try:
        entry = team_roles.registry()["roles"].get(role)
    except team_roles.RoleRefusal:
        raise ReportConfigRefusal("registry_unavailable") from None
    if entry is None:
        raise ReportConfigRefusal("unknown_role")
    if entry["endpoint"] is None or entry["provision"] is None:
        raise ReportConfigRefusal("ineligible_role")
    if type(host) is not str or not 0 < len(host) <= 64 or host not in team_host_registry.HOST_KINDS:
        raise ReportConfigRefusal("unknown_host")
    if host not in team_host_registry.TEAM_HOSTS:
        raise ReportConfigRefusal("unqualified_host")
    try:
        team_host_registry.qualify(host, team_roles.writer(entry))
    except team_host_registry.HostRefusal:
        raise ReportConfigRefusal("unqualified_host") from None
    return entry


def _check_public_labels(profile):
    # The validator has checked the structure, length and spelling. Reject
    # labels a presentation boundary would have to redact or canonicalize.
    for label in profile["mcp_tools"]:
        if receipt_value(label, limit=len(label)) != label:
            raise ReportConfigRefusal("invalid_mcp_tools")
    admitted = set(profile["mcp_tools"])
    for labels in profile["prohibited_call_tools"].values():
        for label in labels:
            if label in admitted:
                continue
            if receipt_value(label, limit=len(label)) != label:
                raise ReportConfigRefusal("invalid_prohibited_call_tools")
            admitted.add(label)


def load_report_config(workspace, role, host):
    """Return separate validator inputs for a canonical server pin and one installed role-host pair.

    The pin is a string lookup key. A missing, unsafe, or invalid declaration
    raises ReportConfigRefusal. Every successful call owns its returned tables.
    """
    config, _ = _load_report(workspace, role, host)
    return config


def load_resolved_report(workspace, role, host):
    """Return the resolved capability report after checking public labels.

    Uses the same owner binding, validation and typed refusals as load_report_config.
    """
    _, report = _load_report(workspace, role, host)
    return report


def _load_report(workspace, role, host):
    if not descriptor_supported():
        raise ReportConfigRefusal("unsupported_platform")
    if type(workspace) is not str or not 0 < len(workspace) <= 4096 or "\x00" in workspace:
        raise ReportConfigRefusal("invalid_workspace")
    pin = PurePosixPath(workspace)
    if pin.root != "/" or ".." in pin.parts or str(pin) != workspace:
        raise ReportConfigRefusal("invalid_workspace")
    entry = _installed_role(role, host)
    hosts, profile = _for_pair(_parse(_read_owner()), workspace, role, host)
    vocabulary = team_roles.capability_vocabulary()
    document = json.dumps({"v": 1, "entry": entry, "host": host, **profile},
                          ensure_ascii=False, separators=(",", ":"))
    report = team_isolation_capability.capability_report(document, vocabulary=vocabulary, hosts=hosts)
    if report["status"] != "resolved":
        code = report["code"]
        if code == "invalid_document" or code in _ELEMENT_FIELDS:
            boundary, stage = _projected_document_boundary(profile, code)
            raise ReportConfigRefusal(code, boundary=boundary, stage=stage)
        raise ReportConfigRefusal(code)
    _check_public_labels(profile)
    return ReportConfig(document, vocabulary, hosts), report
