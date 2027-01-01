# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Measure an owner-bound wake recipe offline, without binding or starting a host.

The owner supplies registered operations, complete ordered implementation chains,
non-secret policy, and an independently verified reservation or real binding.
The owner excludes concurrent slot writers and protects roots through use.
The measurements describe the observed names and bytes, not a future launch.
"""
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
from typing import NamedTuple, Protocol

from aegis_core import team_install_files
from aegis_core.storage_confined import open_directory
from aegis_core.team_mailbox_primitives import bounded_tree, digest, fields, integer, safe_path, text
from aegis_core.team_wake_adapters import WakeAdapter, select
from aegis_core.team_wake_proof import MAX_AGE, Facts, Verdict, assess

__all__ = ["measure", "inspect_wake", "WakeFactsRefusal", "Reader", "Inputs", "Binding",
           "Recipe", "Code", "File"]

_ACTIONS = {
    "wake_adapter_missing": "Supply the bound host's wake adapter.",
    "invalid_record": "Check the wake recipe and bound profile.",
    "wake_liveness_missing": "Supply the tested session liveness operation.",
    "facts_unavailable": "Restore the current wake inputs and measure again.",
}
_OBSERVERS = frozenset(("process", "table", "folder", "transcript", "delivery", "control",
                        "ack", "timing", "settlement"))
_EXECUTABLE = ("exec", "wrapper", "interpreter")
_MAX_ITEMS = 256
_CHUNK = 1024 * 1024
_FILE_LIMIT = 256 * _CHUNK
_TOTAL_LIMIT = 512 * _CHUNK
_REQUIRED = {"schema", "endpoint", "host", "session", "generation", "argv", "cwd",
             "timeout_seconds", "prompt_via"}
_OPTIONAL = {"mode", "control", "launch_ack"}


class WakeFactsRefusal(ValueError):
    def __init__(self, reason):
        self.reason = reason if type(reason) is str and reason in _ACTIONS else "facts_unavailable"
        self.next_action = _ACTIONS[self.reason]
        super().__init__(self.reason)


@dataclass(frozen=True)
class Binding:
    session: str
    generation: int
    endpoint: str
    cwd: str
    isolated: bool


@dataclass(frozen=True)
class Recipe:
    argv: tuple
    control: tuple
    cwd: str
    timeout: int
    route: str
    role: str
    model: str
    effort: str
    sandbox: str
    home: str
    account: str
    environment: tuple
    settings: tuple


@dataclass(frozen=True)
class Code:
    operation: object
    entry: str
    policy: str
    files: tuple


@dataclass(frozen=True)
class File:
    role: str
    path: str
    resolved: str
    version: str


@dataclass(frozen=True)
class Inputs:
    row: WakeAdapter
    kind: str
    run_kind: str
    project: str
    workspace_id: str
    installation: str
    package: str
    binding: Binding
    recipe: Recipe
    launch: tuple
    control: tuple
    binder: Code
    observers: tuple


class Reader(Protocol):
    def read(self, alias: str, target: str) -> Inputs:
        """Return fresh registrations, binding and real policy for an opaque ID."""
        ...


def _check(condition):
    if not condition:
        raise ValueError("facts_unavailable")


def _record(condition):
    if not condition:
        raise WakeFactsRefusal("invalid_record") from None


def _path(value):
    path = PurePosixPath(text(value, "path"))
    _check(path.anchor == "/" and str(path) == value and ".." not in path.parts)
    return path


def _items(value, *, empty=False):
    _check(type(value) is tuple and len(value) <= _MAX_ITEMS and (empty or value))
    return value


def _profile(row, profile):
    _check(type(profile) is dict and len(profile) <= len(_REQUIRED) + len(_OPTIONAL))
    _check(all(type(key) is str and len(key) <= 128 for key in profile))
    fields(profile, _REQUIRED, _OPTIONAL)
    _check(text(profile["schema"], "schema") == "aegis.hierarchy-wake-profile/v1")
    text(profile["host"], "host", 128)
    text(profile["session"], "session", 256)
    text(profile["endpoint"], "endpoint", 256)
    integer(profile["generation"], "generation")
    integer(profile["timeout_seconds"], "timeout", maximum=86400)
    _path(profile["cwd"])
    if os.name == "posix":
        safe_path(profile["cwd"])
    route = text(profile["prompt_via"], "route")
    mode = text(profile.get("mode", "print"), "mode")
    _check(route in ("argv", "stdin") and mode in row.modes)
    if mode == "background":
        _check(route == "argv" and "control" in profile)
        if "launch_ack" in profile:
            _check(text(profile["launch_ack"], "ack") == "aegis.detached-launch/v1")
    else:
        _check("control" not in profile and "launch_ack" not in profile)
    result = profile.copy()
    for key in ("argv", "control"):
        if key in result:
            args = result[key]
            _check(type(args) is list and 0 < len(args) <= 10000)
            bounded_tree(args)
            result[key] = tuple(text(item, key) for item in args)
    _check(profile["session"] in result["argv"])
    return result


def _admit(row, profile):
    try:
        _check(type(row) is WakeAdapter)
        host = text(row.host, "host", 128)
        alias = profile.get("host") if type(profile) is dict else None
        _check(select(alias if type(alias) is str else host, {host: row}) is row)
    except Exception:
        raise WakeFactsRefusal("wake_adapter_missing") from None
    try:
        snapshot = _profile(row, profile)
    except Exception:
        raise WakeFactsRefusal("invalid_record") from None
    _record(snapshot["host"] == host)
    if not callable(row.bind):
        raise WakeFactsRefusal("wake_liveness_missing") from None
    return snapshot


def _pairs(pairs):
    previous = ""
    for pair in _items(pairs, empty=True):
        _check(type(pair) is tuple and len(pair) == 2)
        key, value = pair
        _check(text(key, "key") > previous)
        text(value, "value")
        previous = key


def _expand(template, actual, binding, *, launch=False):
    _items(template, empty=not launch)
    _record(len(template) == len(actual))
    slots = {"session": binding.session, "generation": str(binding.generation),
             "endpoint": binding.endpoint, "cwd": binding.cwd}
    session = False
    for index, (part, given) in enumerate(zip(template, actual)):
        if type(part) is str:
            _record(text(part, "argument") == given)
        else:
            _record(index > 0 and type(part) is tuple and len(part) == 1)
            key = text(part[0], "slot")
            _record(key in slots and slots[key] == given)
            session = session or key == "session"
    _record(not launch or session)


def _recipe(data, profile):
    b, r = data.binding, data.recipe
    _check(type(b) is Binding and type(r) is Recipe)
    text(b.session, "session", 256)
    integer(b.generation, "generation")
    text(b.endpoint, "endpoint", 256)
    _path(b.cwd)
    _check(type(b.isolated) is bool)
    _record((b.session, b.generation, b.endpoint, b.cwd) ==
            (profile["session"], profile["generation"], profile["endpoint"], profile["cwd"]))
    _path(r.cwd)
    _record(b.isolated or r.cwd == b.cwd)
    integer(r.timeout, "timeout", maximum=86400)
    for value in (r.route, r.role, r.model, r.effort, r.sandbox, r.home, r.account):
        text(value, "policy")
    _record(r.timeout == profile["timeout_seconds"] and r.route == profile["prompt_via"])
    _expand(r.argv, profile["argv"], b, launch=True)
    _expand(r.control, profile.get("control", ()), b)
    _pairs(r.environment)
    _pairs(r.settings)


def _files(items, files, *, code=False, empty=False):
    chain = _items(items, empty=empty)
    _check(len(files) + len(chain) <= _MAX_ITEMS)
    payload = ""
    for index, item in enumerate(chain):
        _check(type(item) is File)
        role = text(item.role, "role")
        _check(_path(item.path).name and _path(item.resolved).name)
        text(item.version, "version")
        if code:
            _check(role == "code")
        elif index == 0:
            _check(role == "exec")
        elif role == "payload":
            _check(item.path >= payload)
            payload = item.path
        else:
            _check(not payload and role in ("wrapper", "interpreter"))
    files.extend(chain)


def _code(code, files):
    _check(type(code) is Code and callable(code.operation))
    entry = text(code.entry, "entry")
    text(code.policy, "policy")
    _files(code.files, files, code=True, empty=entry.partition(".")[0] in team_install_files.PACKAGES)


def _validate(data, row, profile):
    _check(type(data) is Inputs and data.row is row)
    for value in (data.kind, data.run_kind, data.workspace_id, data.installation):
        text(value, "source", 128)
    _check(data.kind == data.run_kind)
    _path(data.project)
    _path(data.package)
    _recipe(data, profile)
    files = []
    _files(data.launch, files)
    _record(data.launch[0].path == profile["argv"][0])
    _files(data.control, files, empty=True)
    _record(bool(data.control) == ("control" in profile))
    if data.control:
        _record(data.control[0].path == profile["control"][0])
    _code(data.binder, files)
    _check(data.binder.operation is row.bind)
    _check(len(_items(data.observers)) == len(_OBSERVERS))
    seen = set()
    for pair in data.observers:
        _check(type(pair) is tuple and len(pair) == 2)
        name, code = pair
        _check(text(name, "observer") in _OBSERVERS and name not in seen)
        seen.add(name)
        _code(code, files)
    return files


class _Mark(NamedTuple):
    device: int
    inode: int
    mode: int
    size: int
    mtime_ns: int
    ctime_ns: int


def _mark(info):
    return _Mark(info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _named(path, *, link=False, execute=False):
    with open_directory(None, path.parent, retain_ancestors=True) as parent:
        info = os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)
        target = None
        if link:
            _check(stat.S_ISLNK(info.st_mode))
            target = os.readlink(path.name, dir_fd=parent.fd)
        else:
            _check(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= _FILE_LIMIT)
            if execute:
                _check(info.st_size > 0)
                _check(os.access(path.name, os.X_OK, dir_fd=parent.fd, follow_symlinks=False))
        parent.check()
        return parent.identity, _mark(info), target


def _observe(item):
    selected = None
    if item.path != item.resolved:
        selected = _named(Path(item.path), link=True)
        _check(selected[2] == item.resolved)
    resolved = _named(Path(item.resolved), execute=item.role in _EXECUTABLE)
    return selected, resolved


def _file_digest(path, observed):
    identity, mark, _ = observed
    with open_directory(None, path.parent, retain_ancestors=True) as parent:
        _check(parent.identity == identity)
        parent.check()
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent.fd)
        try:
            _check(_mark(os.fstat(fd)) == mark)
            remaining = mark.size
            result = hashlib.sha256()
            while remaining:
                block = os.read(fd, min(_CHUNK, remaining))
                _check(0 < len(block) <= remaining)
                result.update(block)
                remaining -= len(block)
            _check(os.read(fd, 1) == b"")
            _check(_mark(os.fstat(fd)) == mark)
            parent.check()
            return result.hexdigest()
        finally:
            os.close(fd)


def _capture(files):
    marks = []
    total = 0
    for item in files:
        observation = _observe(item)
        _, (_, mark, _) = observation
        total += mark.size
        _check(total <= _TOTAL_LIMIT)
        marks.append(observation)
    return marks


def _facts(data, profile, project, cwd, identity, hashes):
    def chain(items):
        return [[item.role, item.path, item.resolved, item.version, next(hashes)] for item in items]

    def code(value):
        return [value.entry, value.policy, chain(value.files)]

    row, r = data.row, data.recipe
    recipe = [r.argv, r.control, r.cwd, r.timeout, r.route, r.role, r.model, r.effort,
              r.sandbox, r.home, r.account, r.environment, r.settings]
    u = os.uname()
    for value in (u.machine, u.sysname, u.release, u.version):
        text(value, "system")
    return Facts(
        profile["host"], data.kind, profile.get("mode", "print"), profile.get("launch_ack", "none"),
        digest([data.project, data.workspace_id, *project.identity]),
        digest([data.installation, os.getuid(), u.machine]),
        digest([chain(data.launch), chain(data.control)]),
        digest([data.package, identity, code(data.binder), row.modes, row.label, row.stop]),
        digest([recipe, *cwd.identity]),
        digest([[name, code(observer)] for name, observer in data.observers]),
        digest([u.sysname, u.release, u.version]),
    )


def _read(owner, alias, target):
    try:
        return owner.read(alias, target)
    except Exception:
        raise WakeFactsRefusal("facts_unavailable") from None


def _measure(row, original, profile, owner, target):
    text(target, "target", 128)
    _check(os.name == "posix")
    data = _read(owner, profile["host"], target)
    files = _validate(data, row, profile)
    with ExitStack() as stack:
        folders = [stack.enter_context(open_directory(None, path, retain_ancestors=True))
                   for path in (data.project, data.recipe.cwd, data.binding.cwd)]
        marks = _capture(files)
        identity = team_install_files.measure(data.package).identity
        hashes = (_file_digest(Path(item.resolved), resolved)
                  for item, (_, resolved) in zip(files, marks))
        facts = _facts(data, profile, folders[0], folders[1], identity, hashes)
        again = _read(owner, profile["host"], target)
        try:
            _validate(again, row, profile)
        except WakeFactsRefusal:
            # A conflicting second reading invalidates the entire measurement.
            raise WakeFactsRefusal("facts_unavailable") from None
        _check(all(left.operation is right.operation
                   for (_, left), (_, right) in zip(data.observers, again.observers)))
        _check(data == again and _profile(row, original) == profile)
        _check(team_install_files.measure(data.package).identity == identity)
        _check(_capture(files) == marks)
        for folder in folders:
            folder.check()
        return facts


def measure(row: WakeAdapter, profile: dict, owner: Reader, *, target: str) -> Facts:
    """Measure local inputs between two readings of the same owner registration."""
    snapshot = _admit(row, profile)
    try:
        return _measure(row, profile, snapshot, owner, target)
    except WakeFactsRefusal:
        raise
    except Exception:
        raise WakeFactsRefusal("facts_unavailable") from None


def inspect_wake(slot: Path, row: WakeAdapter, profile: dict, owner: Reader, *,
                 target: str, now: int, max_age: int = MAX_AGE) -> Verdict:
    """Compare under the owner's offline slot exclusion, without issuing a pass."""
    facts = measure(row, profile, owner, target=target)
    return assess(slot, facts, now=now, max_age=max_age)
