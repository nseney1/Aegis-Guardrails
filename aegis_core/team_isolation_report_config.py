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

__all__ = ["ReportConfig", "ReportConfigRefusal", "load_report_config"]

_FILE = "team-isolation.json"
_MAX_BYTES = 131072
_PROFILE_KEYS = {"mcp_tools", "prohibited_call_tools", "file_tools"}
_LIMIT_REASONS = {"size", "nesting", "nodes", "container", "string", "atom"}
_STORAGE_CODES = {"missing": "missing_config", "too_large": "oversized", "unsupported": "unsupported_platform"}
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
}


class ReportConfigRefusal(ValueError):
    """A fixed refusal code with an input-free operator action."""

    def __init__(self, code):
        catalog = team_isolation_capability.REFUSALS
        if type(code) is not str or (code not in _ACTIONS and code not in catalog):
            code = "internal"
        self.code = code
        command = _ACTIONS.get(code) or catalog[code]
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
        code = _STORAGE_CODES.get(error.reason, "unsafe_config")
        raise ReportConfigRefusal("unsafe_config" if error.directory_stage == "check" else code) from None
    except (ImportError, KeyError, OSError, UnicodeError):
        raise ReportConfigRefusal("unsafe_config") from None


def _parse(data):
    try:
        text = json_preflight(data, max_bytes=_MAX_BYTES, max_depth=8, max_nodes=8192,
                              max_items=256, max_string=4096, max_atom=64)
    except ValueError as error:
        code = "oversized" if error.args[0] in _LIMIT_REASONS else "invalid_document"
        raise ReportConfigRefusal(code) from None
    try:
        return strict_loads(text)
    except DuplicateKeyError:
        raise ReportConfigRefusal("ambiguous") from None
    except (ValueError, RecursionError):
        raise ReportConfigRefusal("invalid_document") from None


def _closed_map(value, keys):
    if type(value) is not dict or value.keys() != keys:
        raise ReportConfigRefusal("invalid_document")
    return value


def _for_pair(data, workspace, role, host):
    body = _closed_map(data, {"version", "workspaces"})
    if type(body["version"]) is not int or body["version"] != 1 or type(body["workspaces"]) is not dict:
        raise ReportConfigRefusal("invalid_document")
    if workspace not in body["workspaces"]:
        raise ReportConfigRefusal("workspace_not_configured")
    selected = _closed_map(body["workspaces"][workspace], {"hosts", "profiles"})
    hosts, profiles = selected["hosts"], selected["profiles"]
    if type(hosts) is not dict or type(profiles) is not dict:
        raise ReportConfigRefusal("invalid_document")
    for_role = profiles.get(role, {})
    if type(for_role) is not dict:
        raise ReportConfigRefusal("invalid_document")
    if host not in hosts or host not in for_role:
        raise ReportConfigRefusal("pair_not_configured")
    return {host: hosts[host]}, _closed_map(for_role[host], _PROFILE_KEYS)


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
        raise ReportConfigRefusal(report["code"])
    _check_public_labels(profile)
    return ReportConfig(document, vocabulary, hosts)
