"""Owner-home writer identity for one lane claim. Leases are not liveness.

The leaf is ``<passwd home>/.config/aegis/writer-bindings.json``. ``bind`` re-reads
the current lease itself. ``observe`` reads without the lock and never writes.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import contextvars
from dataclasses import dataclass
import json
import logging
import os
from os import fstat as _fstat
from pathlib import Path
import re
import stat
import time

from aegis_core import gitsafe, kernel_identity, storage, storage_confined, team
from aegis_core.storage_confined import open_directory
from aegis_core.primitives import json_preflight, sanitize_display
from aegis_core.redaction import redact_command_secrets
from aegis_core.team_lease_lock import common_exclusion
from aegis_core.team_supervisor import read_owned_leaf
from aegis_core.workspace.layout import WorkspaceLayout

__all__ = [
    "NAME", "MAX_BYTES", "descriptor_supported", "process_identity", "bind", "load", "observe",
    "observation_token", "observation_since", "judge", "BindingLockRefused", "claim_exclusion",
    "BindingAttempt",
]

NAME = "writer-bindings.json"
MAX_BYTES = 68379
_ANCHOR = ("writer-binding-workspace",)
_RECORD_KEYS = {"boot_id", "claim_id", "gen", "pid", "pid_namespace", "start_ticks"}
_BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_CLAIM = re.compile(r"[0-9a-f]{16}")
_NAMESPACE = re.compile(r"pid:\[[0-9]{1,20}\]")
_BREAKS = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
_REASONS = {
    "unsupported_platform": "unsupported platform: writer binding unavailable",
    "state_unavailable": "unsafe or unreadable writer binding",
    "state_locked": "writer binding is locked",
    "identity_unavailable": "writer process identity unavailable",
    "identity_ambiguous": "writer binding scope is ambiguous",
    "lease_unavailable": "writer lease is unavailable",
    "invalid_lane": "invalid writer lane",
}
_UNKNOWN_ORDER = ("identity_unavailable", "binding_scope_mismatch",
                  "no_bound_liveness_source", "writer_bound")


@dataclass(frozen=True)
class BindingAttempt:
    """Original charge and a fresh, non-reentrant reader under the caller's fence."""
    attempt: object
    read_current: object
    chain: tuple = ()


class _Refusal(ValueError):
    def __init__(self, code):
        super().__init__(_REASONS[code])
        self.code = code


class BindingLockRefused(ValueError):
    """Fixed state_locked or lease_unavailable failure acquiring claim exclusion."""

    def __init__(self, code):
        super().__init__(_REASONS[code])
        self.code = code


class _ConfigAbsent(Exception):
    """The binding config path is descriptor-proven missing. Not a storage failure."""


def _git_marker_above(workspace):
    """Prove absence up the bounded root spelling; unsafe probes are uncertain."""
    def present(root, name):
        try:
            with storage_confined.confined_file(root, (name,)) as handle:
                handle.read_bytes(0)
        except storage_confined.ConfinedFileError as error:
            if error.reason == "missing":
                return False
        return True
    for root in (workspace, *workspace.parents):
        if present(root, ".git") or (present(root, "HEAD") and present(root, "objects")):
            return True
    return False


@contextmanager
def claim_exclusion(workspace, *, validated_workspace=False, identity=None):
    """Serialize bind/unclaim for Git refs shared by every linked worktree.

    Acquire after the workspace lock and retain through the whole mutation.
    The queue passes its validated root; binding callers retain their stricter
    path contract. A Git common directory is independent of workspace depth.
    Outside Git there is no real lease for bind to select or publish against.
    Only acquisition failures are translated; consumer refusals pass unchanged.
    """
    with ExitStack() as stack:
        try:
            if not validated_workspace:
                workspace = _root(workspace)
            if identity is None:
                common = gitsafe.common_dir(Path(workspace).resolve())
                opener = storage_confined.confined_file
            else:
                common, expected = identity
                if not isinstance(common, Path) or not common.is_absolute() or ".." in common.parts:
                    raise _Refusal("lease_unavailable")

                @contextmanager
                def opener(root, parts):
                    with storage_confined.confined_file(root, parts) as handle:
                        if _identity(handle.parent_stat()) != expected:
                            raise _Refusal("lease_unavailable")
                        yield handle

            if common is None and _git_marker_above(workspace):
                # Layout discovery also returns None on some Git failures. A
                # marked repository must never bypass its shared exclusion.
                raise _Refusal("lease_unavailable")
            if common is not None:
                stack.enter_context(common_exclusion(
                    common, strict_root=None if validated_workspace else _root,
                    confined_file=opener, file_lock=storage.file_lock))
        except storage.LockTimeoutError:
            raise BindingLockRefused("state_locked") from None
        except Exception:
            raise BindingLockRefused("lease_unavailable") from None
        yield


def descriptor_supported():
    """Linux start ticks and no-follow directory descriptors; no PID-file fallback."""
    return kernel_identity.descriptor_supported()


def _refused(code):
    return {"status": "refused", "code": code, "reason": _REASONS[code]}


def _current_uid():
    return os.getuid()


def _confined_file(root, parts):
    return storage_confined.confined_file(root, parts)


def _selected_lease(workspace, lane):
    """The one lane ref. Other lane refs are not listed."""
    oid = gitsafe.read_ref(workspace, team.lane_ref(lane))
    if type(oid) is not str:
        raise _Refusal("lease_unavailable")
    return team.parse_lease(gitsafe.read_object(workspace, oid, team.MAX_LEASE_BYTES), lane, oid)


def _preflight(data):
    # 256 widest records: depth 3, 2051 nodes, 63-byte lane, 20-digit ticks.
    return json_preflight(data, max_bytes=MAX_BYTES, max_depth=3, max_nodes=4096,
                          max_items=256, max_string=63, string_units="escaped", max_atom=20)


def _json_loads(text):
    return json.loads(text, object_pairs_hook=_pairs)


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if type(key) is not str or key in value:
            raise _Refusal("state_unavailable")
        value[key] = item
    return value


def _root(value):
    if isinstance(value, Path):
        spelling = str(value)
    elif type(value) is str:
        spelling = value
    else:
        raise _Refusal("state_unavailable")
    if (not 1 <= len(spelling) <= 32740 or any(char in spelling for char in "\x00\r\n")
            or spelling.count("/") + spelling.count("\\") > 128):
        raise _Refusal("state_unavailable")
    try:
        os.fsencode(spelling)
        path = Path(spelling)
    except (OSError, ValueError, UnicodeError):
        raise _Refusal("state_unavailable") from None
    if not path.is_absolute() or ".." in path.parts:
        raise _Refusal("state_unavailable")
    return path


def _owned(info):
    return info.st_uid == _current_uid() and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _identity(info):
    return info.st_dev, info.st_ino


def _record_ok(record):
    if type(record) is not dict or set(record) != _RECORD_KEYS:
        return False
    boot, claim, gen = record["boot_id"], record["claim_id"], record["gen"]
    pid, namespace, ticks = record["pid"], record["pid_namespace"], record["start_ticks"]
    return (type(boot) is str and _BOOT.fullmatch(boot) is not None
            and type(claim) is str and _CLAIM.fullmatch(claim) is not None
            and type(gen) is int and 1 <= gen <= 2 ** 53
            and type(pid) is int and 1 <= pid <= 2147483647
            and type(namespace) is str and len(namespace) <= 26 and _NAMESPACE.fullmatch(namespace) is not None
            and type(ticks) is int and 0 <= ticks < 10 ** 20)


def _schema(value):
    if (type(value) is not dict or set(value) != {"version", "bindings"}
            or type(value["version"]) is not int or value["version"] != 1
            or type(value["bindings"]) is not dict or len(value["bindings"]) > 256):
        raise _Refusal("state_unavailable")
    records = {}
    for lane, record in value["bindings"].items():
        if not team.valid_lane(lane) or not _record_ok(record):
            raise _Refusal("state_unavailable")
        records[lane] = {key: record[key] for key in _RECORD_KEYS}
    return records


def _decode(data):
    """Refuse before parsing when the byte cap is already exceeded."""
    if type(data) is not bytes or len(data) > MAX_BYTES:
        raise _Refusal("state_unavailable")
    try:
        value = _json_loads(_preflight(data))
    except _Refusal:
        raise
    except Exception:
        raise _Refusal("state_unavailable") from None
    return _schema(value)


def _read_map(directory):
    try:
        data = read_owned_leaf(directory, NAME, MAX_BYTES)
    except _Refusal:
        raise
    except Exception:
        raise _Refusal("state_unavailable") from None
    return {} if data is None else _decode(data)


def _dump(records):
    data = (json.dumps({"version": 1, "bindings": records}, sort_keys=True,
                       separators=(",", ":")) + "\n").encode("utf-8")
    if len(data) > MAX_BYTES:
        raise _Refusal("state_unavailable")
    return data


def _publish_leaf(directory, data):
    if type(data) is not bytes or len(data) > MAX_BYTES:
        raise _Refusal("state_unavailable")
    storage_confined.ConfinedFile(directory, NAME).publish_bytes(data, replace=True, mode=0o600)


@contextmanager
def _directory(home):
    """Lend the named config directory through the lifetime of its owner."""
    try:
        with _confined_file(home, (".config", "aegis", NAME)) as handle:
            info = handle.parent_stat()
            if not stat.S_ISDIR(info.st_mode) or not _owned(info):
                raise _Refusal("state_unavailable")
            yield storage_confined.ConfinedParent(home, (".config", "aegis"), lambda: handle.parent_fd)
    except _Refusal:
        raise
    except Exception:
        raise _Refusal("state_unavailable") from None


def _home_path(home):
    """Return the original spelling and validated lexical path for the home.

    The length is decided before ``Path`` or ``fsencode``. Newlines may name a
    real directory; NUL, a relative path, and ``..`` may not.
    """
    if isinstance(home, Path):
        spelling = str(home)
    elif type(home) is str:
        spelling = home
    else:
        raise _Refusal("state_unavailable")
    if not 1 <= len(spelling) <= 32768 or "\x00" in spelling:
        raise _Refusal("state_unavailable")
    try:
        os.fsencode(spelling)
        path = Path(spelling)
    except (OSError, ValueError, UnicodeError):
        raise _Refusal("state_unavailable") from None
    if not path.is_absolute() or ".." in path.parts:
        raise _Refusal("state_unavailable")
    return spelling, path


def _fact_field(fact, index, name):
    if type(fact) is tuple and len(fact) == 4:
        return fact[index]
    return getattr(fact, name, None)


def _directory_mode(fact):
    mode = _fact_field(fact, 3, "st_mode")
    if type(mode) is not int or not stat.S_ISDIR(mode):
        return None
    return mode


def _trusted_directory(fact, *, system_root=False):
    """Require an owner-private directory, allowing UID 0 at the system root."""
    mode = _directory_mode(fact)
    uid = _fact_field(fact, 2, "st_uid")
    return (mode is not None and not mode & (stat.S_IWGRP | stat.S_IWOTH)
            and type(uid) is int and (uid == _current_uid() or (system_root and uid == 0)))


def _close_owned(fds):
    """Close descriptors this walk opened. A close error must not replace the refusal."""
    if type(fds) is int:
        fds = [fds]
    while fds:
        fd = fds.pop()
        try:
            os.close(fd)
        except OSError:
            pass


def _open_config_child(parent, name):
    """Open one fixed name relative to a held directory descriptor."""
    if name not in (".config", "aegis"):
        raise _Refusal("state_unavailable")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=parent)
    except FileNotFoundError:
        raise
    except OSError:
        raise _Refusal("state_unavailable") from None
    owned = True
    try:
        info = _fstat(fd)
        entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if ((info.st_dev, info.st_ino) != (entry.st_dev, entry.st_ino)
                or not stat.S_ISDIR(info.st_mode) or not stat.S_ISDIR(entry.st_mode)):
            raise _Refusal("state_unavailable")
        owned = False
        return fd, info
    except OSError:
        raise _Refusal("state_unavailable") from None
    finally:
        if owned:
            _close_owned(fd)


def _child_or_absent(parent, name, home_info, *ancestors, system_root):
    try:
        return _open_config_child(parent, name)
    except FileNotFoundError:
        if (_trusted_directory(home_info, system_root=system_root)
                and all(_trusted_directory(fact) for fact in ancestors)):
            raise _ConfigAbsent() from None
        raise _Refusal("state_unavailable") from None


def _descend_binding(anchor, spelling, opened, *, system_root):
    """Descend ``.config`` then ``aegis`` from the held home descriptor."""
    if not anchor.observations:
        raise _Refusal("state_unavailable")
    home_info = anchor.observations[-1]
    config_fd, config_info = _child_or_absent(anchor.fd, ".config", home_info, system_root=system_root)
    opened.append(config_fd)
    leaf_fd, leaf_info = _child_or_absent(config_fd, "aegis", home_info, config_info, system_root=system_root)
    opened.append(leaf_fd)
    if not _trusted_directory(leaf_info):
        raise _Refusal("state_unavailable")
    _root(spelling)


@contextmanager
def _observed_config(home):
    """Walk the passwd home, then the two fixed names from its held descriptor.

    Absence requires owner-private parent directories. The home alone may be
    the canonical ``/`` owned by UID 0 with no group or other write access.
    A present owner-private ``aegis`` leaf uses bind/load's spelling and owner
    rules. A missing home, a writable absence ancestor, or an indeterminate
    directory is a storage refusal.
    """
    spelling, path = _home_path(home)
    opened = []
    try:
        with open_directory(os.open, path, close_fd=os.close, stat_fd=os.fstat, stat_entry=os.stat) as anchor:
            _descend_binding(anchor, spelling, opened, system_root=path == Path("/"))
            yield opened[-1]
    finally:
        _close_owned(opened)


@contextmanager
def _locked(directory):
    try:
        with kernel_identity.owner_directory_lock(directory):
            yield
    except kernel_identity.IdentityError as error:
        code = "state_locked" if error.reason == "locked" else "state_unavailable"
        raise _Refusal(code) from None


def process_identity(pid):
    """Kernel identity for one pid, retaining the binding refusal contract."""
    if not descriptor_supported():
        raise _Refusal("unsupported_platform")
    try:
        return kernel_identity.process_identity(pid, confined_file=_confined_file)
    except kernel_identity.IdentityError as error:
        code = "unsupported_platform" if error.reason == "unsupported" else "identity_unavailable"
        raise _Refusal(code) from None


def _scope():
    try:
        return kernel_identity.scope(confined_file=_confined_file, readlink=os.readlink)
    except kernel_identity.IdentityError:
        raise _Refusal("identity_unavailable") from None


def _lease_for(workspace, lane):
    try:
        with _confined_file(workspace, _ANCHOR) as handle:
            identity = _identity(handle.parent_stat())
            chosen = _selected_lease(workspace, lane)
            with _confined_file(workspace, _ANCHOR) as again:
                if _identity(again.parent_stat()) != identity:
                    raise _Refusal("lease_unavailable")
    except _Refusal:
        raise
    except Exception:
        raise _Refusal("lease_unavailable") from None
    if not isinstance(chosen, team.Lease):
        raise _Refusal("lease_unavailable")
    return chosen


def _decision(stored, record):
    """Return keep or publish. A different live pid in this scope is ambiguous."""
    if stored is None:
        return "publish"
    same_scope = stored["boot_id"] == record["boot_id"] and stored["pid_namespace"] == record["pid_namespace"]
    if not same_scope:
        return "publish"
    if stored["pid"] == record["pid"] and stored["start_ticks"] == record["start_ticks"]:
        same_claim = stored["claim_id"] == record["claim_id"] and stored["gen"] == record["gen"]
        return "keep" if same_claim else "publish"
    live = process_identity(stored["pid"])
    if live == {"pid": stored["pid"], "start_ticks": stored["start_ticks"]}:
        raise _Refusal("identity_ambiguous")
    if live is None or type(live) is dict:
        return "publish"
    raise _Refusal("identity_unavailable")


def _bind_locked(directory, workspace, lane, pid):
    current = _read_map(directory.lend())
    identity = process_identity(pid)
    if identity is None:
        raise _Refusal("identity_unavailable")
    scope = _scope()
    chosen = _lease_for(workspace, lane)
    if _scope() != scope:
        raise _Refusal("identity_unavailable")
    record = {
        **scope, **identity, "claim_id": chosen.claim_id, "gen": chosen.gen,
    }
    if _decision(current.get(lane), record) == "keep":
        return {"status": "ok"}
    updated = dict(current)
    updated[lane] = record
    if len(updated) > 256:
        raise _Refusal("state_unavailable")
    _publish_leaf(directory, _dump(updated))
    return {"status": "ok"}


def _claim_directory(workspace, components, walk):
    """Hold the lock's folder below the projected checkout and create it only there."""

    def missing(parent, name, observations):
        # A checkout that took the place of the projected one gets no folder.
        if tuple(item[:2] for item in observations[:len(walk)]) != walk:
            raise _Refusal("lease_unavailable")
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        os.fsync(parent)

    return open_directory(None, workspace, components=components, retain_ancestors=True, on_missing=missing)


@contextmanager
def _workspace_locked(workspace, *, project=None):
    """Share unclaim's lock inode, opened through a held directory descriptor."""
    with ExitStack() as stack:
        try:
            target = WorkspaceLayout(workspace).lock_file
            parts = target.relative_to(workspace).parts
            parent = None
            if project is None:
                held = stack.enter_context(storage_confined.confined_file(
                    workspace, parts, create_parents=True)).parent_fd
            else:
                walk = project()[2]
                parent = stack.enter_context(_claim_directory(workspace, parts[:-1], walk))
                if tuple(item[:2] for item in parent.observations[:len(walk)]) != walk:
                    raise _Refusal("lease_unavailable")
                project()
                parent.check()
                held = parent.fd
            stack.enter_context(storage.file_lock(target, timeout=0, dir_fd=held))
            if parent is not None:
                project()
                parent.check()
        except storage.LockTimeoutError:
            raise _Refusal("state_locked") from None
        except Exception:
            raise _Refusal("lease_unavailable") from None
        yield parent


def _live_observation(context):
    from aegis_core import team_writer_attempt as survey

    observed = None

    def reader(original):
        nonlocal observed
        observed = context.read_current(original)
        return observed

    try:
        decision = survey.evaluate_attempt(context.attempt, reader, chain=context.chain)
    except Exception:
        # OSError from the reader has already become unavailable evidence.
        raise _Refusal("state_unavailable") from None
    if (decision.state, decision.reason) != ("live", "writer_live"):
        if decision.reason in ("state_unavailable", "lease_unavailable"):
            raise _Refusal(decision.reason)
        raise _Refusal("identity_unavailable")
    # Only a live decision proves the shape and uniqueness of the ordered pairs.
    return dict(observed)


def _kernel_scope():
    try:
        scope = _scope()
        if (type(scope) is dict and len(scope) == 2 and type(scope.get("boot_id")) is str
                and type(scope.get("pid_namespace")) is str):
            return scope["boot_id"], scope["pid_namespace"]
    except Exception:
        raise _Refusal("identity_unavailable") from None
    raise _Refusal("identity_unavailable")


def _candidate(context, read, lane, pid, *, parent=None):
    observed = _live_observation(context)
    scope = _kernel_scope()
    try:
        snapshot = read(team.lane_ref(lane), team.MAX_LEASE_BYTES)
        if parent is not None:
            parent.check()
    except Exception:
        raise _Refusal("lease_unavailable") from None
    try:
        child = process_identity(pid)
    except Exception:
        raise _Refusal("identity_unavailable") from None
    if (scope != _kernel_scope() or type(child) is not dict or len(child) != 2
            or type(child.get("pid")) is not int or child["pid"] != pid
            or type(child.get("start_ticks")) is not int):
        raise _Refusal("identity_unavailable")
    process = scope + (pid, child["start_ticks"])
    if observed["binding"][3] != process or observed["probe"] != process:
        raise _Refusal("identity_unavailable")
    if snapshot != observed["current"]:
        raise _Refusal("lease_unavailable")
    current = dict(snapshot)
    try:
        lease = team.parse_lease(current["blob"], lane, current["oid"])
    except ValueError:
        raise _Refusal("lease_unavailable") from None
    if lease.expired(int(time.time())):
        raise _Refusal("lease_unavailable")
    record = dict(boot_id=scope[0], pid_namespace=scope[1], pid=pid, start_ticks=process[3],
                  claim_id=lease.claim_id, gen=lease.gen)
    return snapshot, record


def _checked_project(project, snapshot, parent=None):
    try:
        repository, top, walk, common = project()
        if parent is not None:
            parent.check()
    except Exception:
        raise _Refusal("lease_unavailable") from None
    if (repository, top, walk) != (snapshot["repository"], snapshot["top_id"], snapshot["walk"]):
        raise _Refusal("lease_unavailable")
    return repository, top, walk, common


def _verified_bind(home, workspace, lane, pid, context):
    from aegis_core import team_lease_custody

    committed = False
    try:
        with team_lease_custody.claim_repository(workspace) as (project, read):
            candidate = _candidate(context, read, lane, pid)
            snapshot, record = candidate
            current = dict(snapshot)

            def projection():
                return _checked_project(project, current)

            def recheck():
                if _candidate(context, read, lane, pid, parent=parent) != candidate:
                    raise _Refusal("lease_unavailable")

            with _workspace_locked(workspace, project=projection) as parent:
                repository, _, _, common = _checked_project(project, current, parent)
                identity = common, dict(repository)["common_dir_id"]
                with claim_exclusion(workspace, identity=identity):
                    _checked_project(project, current, parent)
                    recheck()
                    with _directory(home) as directory, _locked(directory.lend()):
                        records = _read_map(directory.lend())
                        update = _decision(records.get(lane), record) == "publish"
                        if update:
                            records[lane] = record
                            if len(records) > 256:
                                raise _Refusal("state_unavailable")
                            data = _dump(records)
                        recheck()
                        if update:
                            # _directory reports a failure in here as state_unavailable.
                            _publish_leaf(directory, data)
                            committed = True
    except Exception as error:
        # A completed durable publication cannot be undone by teardown.
        if not committed:
            if isinstance(error, (_Refusal, BindingLockRefused)):
                raise
            raise _Refusal("lease_unavailable") from None
        logging.getLogger(__name__).warning("writer binding committed but cleanup failed")
    return {"status": "ok"}


def bind(user_root, workspace_root, lane, pid, *, attempt=None):
    """Store this pid for the lane's current lease. The caller does not pass the triple."""
    try:
        if not descriptor_supported():
            return _refused("unsupported_platform")
        if not team.valid_lane(lane):
            return _refused("invalid_lane")
        if type(pid) is not int or not 1 <= pid <= 2147483647:
            return _refused("identity_unavailable")
        home, workspace = _root(user_root), _root(workspace_root)
        if attempt is not None:
            from aegis_core import team_lease_custody as custody
            if not custody.descriptor_supported():
                return _refused("unsupported_platform")
            from aegis_core import team_writer_attempt as survey
            if (type(attempt) is not BindingAttempt or type(attempt.attempt) is not survey.Attempt
                    or not callable(attempt.read_current) or type(attempt.chain) is not tuple):
                return _refused("state_unavailable")
            original = attempt.attempt
            try:
                survey.prepare_attempt(original.origin, original.custody)
            except survey.AttemptRefusal as error:
                return _refused(error.code)
            owner = dict(original.origin.owner)
            spelling = workspace_root if type(workspace_root) is str else str(workspace_root)
            if spelling != owner["project"] or type(lane) is not str or lane != dict(owner["done"])["lease"]:
                return _refused("lease_unavailable")
            return _verified_bind(home, workspace, lane, pid, attempt)
        # Workspace first, then owner directory: selection and publication must
        # not straddle unclaim's judgement, release, or final queue publication.
        with _workspace_locked(workspace), claim_exclusion(workspace), _directory(home) as directory:
            with _locked(directory.lend()):
                return _bind_locked(directory, workspace, lane, pid)
    except (_Refusal, BindingLockRefused) as error:
        return _refused(error.code)
    except Exception:
        return _refused("state_unavailable")


def load(user_root):
    """Read the binding map. A missing file is empty. This does not lock or write."""
    if not descriptor_supported():
        raise _Refusal("unsupported_platform")
    with _directory(_root(user_root)) as directory:
        return _read_map(directory.lend())


def _binding_map(user_root):
    """Read the binding map once. Absence is a missing child of a verified home.

    Storage descriptors prove the walk. Linux process identity is required only
    after a present config directory; it does not turn proven absence into storage.
    """
    if not storage_confined.descriptor_supported():
        return "storage_unsafe", None
    try:
        with _observed_config(user_root) as directory:
            records = _read_map(directory)
    except _ConfigAbsent:
        return "no_binding_config", None
    except Exception:
        return "storage_unsafe", None
    if not descriptor_supported():
        return "storage_unsafe", None
    return "ready", records


# The token helpers track judge calls for existing callers. Consumers of
# binding evidence and verdict together use the value returned by observe.
_OBSERVED = contextvars.ContextVar("aegis_writer_binding_observation", default=None)
_OBSERVED_EPOCH = contextvars.ContextVar("aegis_writer_binding_observation_epoch", default=0)


def observation_token():
    """Capture the current epoch for a later ``judge`` publication lookup."""
    return _OBSERVED_EPOCH.get()


def observation_since(token):
    """Observation published after ``token``, or None when ``judge`` did not run.

    A replacement ``judge`` leaves the epoch unchanged, so an older observation
    cannot be mistaken for the verdict just returned.
    """
    if _OBSERVED_EPOCH.get() == token:
        return None
    current = _OBSERVED.get()
    return current if type(current) is dict else None


def observe(user_root, found, summary):
    """Observe binding facts for these leases. Never writes and never raises.

    ``binding`` is ``no_binding_config`` when a config component is missing
    beneath trusted home and config directories. A present owner-private
    binding directory stays authoritative. Missing home, untrusted absence
    ancestry or indeterminate storage yields ``storage_unsafe``. Both facts
    come from this call. Use ``judge`` for the verdict alone.
    """
    safe = summary if type(summary) is dict else {}
    unavailable = {"binding": "storage_unsafe", "verdict": _unavailable(safe)}
    try:
        if (type(summary) is not dict or not isinstance(found, team.LeaseSet)
                or type(found.leases) is not tuple or type(found.unreadable) is not tuple
                or len(found.leases) + len(found.unreadable) > 256):
            return unavailable
        kind, records = _binding_map(user_root)
        if kind == "no_binding_config":
            return {"binding": "no_binding_config", "verdict": _unavailable(safe)}
        if kind != "ready":
            return unavailable
        return {"binding": "ready", "verdict": _assemble(records, found, summary)}
    except Exception:
        return unavailable


def _judge_one(records, scope, lease):
    record = records.get(lease.lane) if type(lease.lane) is str else None
    if record is None or record.get("claim_id") != lease.claim_id or record.get("gen") != lease.gen:
        return "unknown", "no_bound_liveness_source"
    if scope is None:
        return "unknown", "identity_unavailable"
    if record["boot_id"] != scope["boot_id"] or record["pid_namespace"] != scope["pid_namespace"]:
        return "unknown", "binding_scope_mismatch"
    try:
        witness = process_identity(os.getpid())
    except _Refusal:
        return "unknown", "identity_unavailable"
    if type(witness) is not dict or witness.get("pid") != os.getpid():
        return "unknown", "identity_unavailable"
    try:
        live = process_identity(record["pid"])
    except _Refusal:
        return "unknown", "identity_unavailable"
    if live is None:
        return "dead", "writer_absent"
    if (type(live) is not dict or live.get("pid") != record["pid"]
            or live.get("start_ticks") != record["start_ticks"]):
        return "dead", "writer_replaced"
    return "unknown", "writer_bound"


def _lane_text(lane):
    # A line break is refused before sanitize can strip it and join the sides.
    if type(lane) is not str or _BREAKS.search(lane) is not None:
        return None
    canonical = sanitize_display(lane, max_len=None)
    if type(canonical) is not str or _BREAKS.search(canonical) is not None:
        return None
    shown = sanitize_display(redact_command_secrets(canonical), max_len=63)
    if type(shown) is not str or _BREAKS.search(shown) is not None:
        return None
    return shown


def _top(rows, unreadable):
    visible = [{"lane": shown, "state": state, "reason": reason}
               for state, reason, shown in rows if shown is not None]
    if unreadable:
        return "unknown", "unreadable_lease", visible
    if not rows or not all(state == "dead" for state, reason, shown in rows):
        for reason in _UNKNOWN_ORDER:
            if any(item == reason for state, item, shown in rows):
                return "unknown", reason, visible
        return "unknown", "no_bound_liveness_source", visible
    reason = "writer_absent" if any(item == "writer_absent" for state, item, shown in rows) else "writer_replaced"
    return "dead", reason, visible


def _assemble(records, found, summary):
    try:
        scope = _scope()
    except _Refusal:
        scope = None
    rows = []
    ordered = sorted(found.leases, key=lambda item: item.lane if type(getattr(item, "lane", None)) is str else "")
    for lease in ordered:
        if not isinstance(lease, team.Lease):
            raise _Refusal("state_unavailable")
        state, reason = _judge_one(records, scope, lease)
        rows.append((state, reason, _lane_text(lease.lane)))
    state, reason, lanes = _top(rows, bool(found.unreadable))
    return {"state": state, "reason": reason, "leases": summary, "lanes": lanes}


def _unavailable(summary):
    return {"state": "unknown", "reason": "bindings_unavailable", "leases": summary}


def judge(user_root, found, summary):
    """Judge current leases against the binding file. Never writes and never raises.

    The returned dict is only the verdict. The same call publishes the full
    observation for ``observation_since``; callers that replace ``judge`` do not.
    """
    observed = observe(user_root, found, summary)
    _OBSERVED.set(observed)
    _OBSERVED_EPOCH.set(_OBSERVED_EPOCH.get() + 1)
    return observed["verdict"]
