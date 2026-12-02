"""Propose an offline manager registration for a caller-selected host scope."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re

from aegis_core import team_host_registry
from aegis_core.config import ENV_WORKSPACE, manager_registration_env
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.manager_policy import ManagerError
from aegis_core.storage_confined import descriptor_supported

__all__ = ["HostScope", "RegistrationError", "RegistrationPreview", "preview", "apply", "inspect", "rollback"]

_SERVER = "aegis-manager"
_MAX_PATH_CHARS = 4096
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_PROPOSED = "aegis-manager: proposed (unverified)"
_UNAVAILABLE = "registration_verification_unavailable"
_RECOVERY = "Use host-native registration controls after reviewing the current host configuration."


class RegistrationError(ManagerError):
    """A fixed registration refusal with operator recovery text."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code
        self.recovery = _RECOVERY


@dataclass(frozen=True, repr=False)
class HostScope:
    """Explicit host, supported placement, and supplied home and project paths."""

    host: str
    scope: str
    home: Path
    project: Path


@dataclass(frozen=True, repr=False)
class _Binding:
    executable: str
    config: Path
    digest: str

    def entry(self):
        return {"command": self.executable, "args": ["-I", "-m", "aegis_mcp"],
                "env": manager_registration_env(self.config, self.digest)}


@dataclass(frozen=True)
class RegistrationPreview:
    """An offline candidate computed from the supplied inputs."""

    scope: HostScope = field(repr=False)
    target: Path = field(repr=False)
    state: str = field(default="unverified", init=False)
    diff: str = field(default=_PROPOSED, init=False)

    def render(self):
        """Render the bounded, redacted target and fixed candidate label."""
        scope, target = _location(self.scope)
        if type(self.target) is not type(target) or self.target != target:
            raise ManagerError("invalid_preview")
        label = receipt_value(str(target), limit=_MAX_PATH_CHARS)
        return f"{scope.host} {scope.scope} {label}\n{_PROPOSED}"


def _path(value):
    if isinstance(value, Path):
        value = str(value)
    if (type(value) is not str or not 1 <= len(value) <= _MAX_PATH_CHARS
            or not value.isprintable() or "\\" in value
            or not os.path.isabs(value) or os.path.normpath(value) != value or value.startswith("//")):
        raise ManagerError("invalid_path")
    try:
        os.fsencode(value)
    except UnicodeError:
        raise ManagerError("invalid_path") from None
    result = Path(value)
    if len(result.parts) > 128:
        raise ManagerError("invalid_path")
    return result


def _location(scope):
    if type(scope) is not HostScope or type(scope.host) is not str or type(scope.scope) is not str:
        raise ManagerError("invalid_scope")
    home, project = _path(scope.home), _path(scope.project)
    scope = HostScope(scope.host, scope.scope, home, project)
    if scope.host == team_host_registry.CODEX and scope.scope in ("user", "project"):
        folder = team_host_registry.entry(scope.host)["home"]["owner_folder"]
        locations = {"user": home / "config.toml", "project": project / folder / "config.toml"}
        if locations["user"] == locations["project"]:
            raise ManagerError("ambiguous_scope")
    elif scope.host == team_host_registry.CLAUDE and scope.scope in ("user", "local", "project"):
        folder = team_host_registry.entry(scope.host)["home"]["owner_folder"]
        config = home / (folder + ".json")
        locations = {"user": config, "local": config, "project": project / ".mcp.json"}
    else:
        raise ManagerError("invalid_scope")
    for path in locations.values():
        _path(path)
    return scope, locations[scope.scope]


def _environment(scope, environment):
    if type(environment) is not dict:
        raise ManagerError("invalid_environment")
    if ENV_WORKSPACE in environment:
        raise ManagerError("conflicting_manager_scope")
    settings = team_host_registry.entry(scope.host)["home"]
    override = settings["variable"]
    if override in environment:
        home = _path(environment[override])
    elif "HOME" in environment:
        home = _path(environment["HOME"])
        if scope.host == team_host_registry.CODEX:
            home /= settings["owner_folder"]
    else:
        raise ManagerError("host_home_unknown")
    if home != scope.home:
        raise ManagerError("host_home_mismatch")


def _binding(registration, executable, config_path, config_digest):
    if (type(config_digest) is not str or len(config_digest) != 64 or not _SHA256.fullmatch(config_digest)
            or type(registration) is not dict or len(registration) != 1
            or type(next(iter(registration))) is not str or _SERVER not in registration):
        raise ManagerError("registration_mismatch")
    entry = registration[_SERVER]
    if (type(entry) is not dict or len(entry) != 3 or any(type(key) is not str for key in entry)
            or set(entry) != {"command", "args", "env"}):
        raise ManagerError("registration_mismatch")
    env = entry["env"]
    if type(env) is dict and ENV_WORKSPACE in env:
        raise ManagerError("conflicting_manager_scope")
    if (type(entry["command"]) is not str or type(entry["args"]) is not list or len(entry["args"]) != 3
            or any(type(arg) is not str for arg in entry["args"]) or type(env) is not dict or len(env) != 2
            or any(type(key) is not str or type(value) is not str for key, value in env.items())):
        raise ManagerError("registration_mismatch")
    binding = _Binding(str(_path(executable)), _path(config_path), config_digest)
    if entry != binding.entry():
        raise ManagerError("registration_mismatch")
    return binding


def _supported():
    if not descriptor_supported():
        raise ManagerError("unsupported_platform")


def _owner(approved):
    if approved is not True:
        raise ManagerError("owner_approval_required")


def _verification_unavailable():
    _supported()
    raise RegistrationError(_UNAVAILABLE)


def preview(scope, *, registration, executable, config_path, config_digest, manager, environment):
    """Validate the supplied init entry and propose an unverified target."""
    _supported()
    scope, target = _location(scope)
    _environment(scope, environment)
    binding = _binding(registration, executable, config_path, config_digest)
    if binding.config == target or binding.config in target.parents:
        raise ManagerError("conflicting_manager_scope")
    return RegistrationPreview(scope, target)


def inspect(plan, *, manager, environment):
    """Refuse live inspection before accessing any host or manager state."""
    _verification_unavailable()


def apply(plan, *, backup_root, owner_approved, manager, environment):
    """Check owner approval and refuse apply before accessing live state."""
    _owner(owner_approved)
    _verification_unavailable()


def rollback(scope, *, backup_root, receipt, owner_approved):
    """Check owner approval and refuse rollback before accessing live state."""
    _owner(owner_approved)
    _verification_unavailable()
