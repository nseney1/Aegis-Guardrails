# SPDX-License-Identifier: Apache-2.0
"""Private team state. Command exclusion encloses work, state exclusion encloses one publication."""
from contextlib import contextmanager, ExitStack
import errno
from hashlib import sha256
import json
import os
import stat

from aegis_core.primitives import json_preflight
from aegis_core.storage_confined import ConfinedFile, ConfinedFileError, confined_file, descriptor_supported, open_directory
from aegis_core.team_host_plan import PLAN_FILE, SHA256, validate_plan
from aegis_core.team_host_registry import CODEX, HOST_KINDS, TEAM_HOSTS
from aegis_core.team_mailbox_primitives import (
    MAX_BYTES, MAX_JSON_DEPTH, MAX_JSON_ITEMS, MAX_JSON_NODES, bounded_tree, strict_json,
)
from aegis_core.team_run_config import HOME_KEYS, TeamRunRefusal
from aegis_core.team_run_homes import revalidate_homes, revalidate_run

__all__ = ["TeamStateRefusal", "PROVEN_ABSENT", "PRE_PROVISION", "as_json", "custody", "load_state", "current_state",
           "init_complete", "require_init", "writer_lock", "state_lock", "save_state", "update_state", "require_owner_plan"]

PROVEN_ABSENT, PRE_PROVISION = object(), object()
_STATE, _LOCK = "team-state.json", ".state.lock"
_HISTORY = "history_unavailable"


class TeamStateRefusal(TeamRunRefusal):
    actions = {
        "busy": "Retry the command with fresh state.",
        "lock_unavailable": "Check the run folder and lock ownership and permissions.",
        "unsupported_platform": "Use a platform with descriptor-relative storage and flock.",
        "init_required": "Complete init first.",
        "state_invalid": "Restore a valid state from a trusted backup.",
        "state_unreadable": "Check access to the run state.",
        "teardown_started": "Use a new run folder.",
        "invalid_update": "Supply one owned state change.",
        "plan_mismatch": "Restore the plan matching the run configuration.",
        "plan_missing": "Restore the issued plan before continuing.",
        "history_unavailable": "Check the plan and evidence history.",
        "index_invalid": "Repair the evidence index from a trusted copy.",
        "state_write_failed": "Inspect the saved state before retrying.",
    }

    def __init__(self, reason, place="", *, record_command=True, legacy_disposition="refused"):
        super().__init__(reason, place)
        self.record_command = record_command
        self.legacy_disposition = legacy_disposition


def _refuse(reason, place=_STATE, record=True):
    disposition = "failed" if reason == "state_write_failed" else "refused"
    raise TeamStateRefusal(reason, place, record_command=record, legacy_disposition=disposition) from None


@contextmanager
def _errors(default, place, record=False):
    try:
        yield
    except TeamRunRefusal:
        raise
    except ConfinedFileError as error:
        if error.reason == "unsupported":
            _refuse("unsupported_platform", place, False)
        if default in (_HISTORY, "state_unreadable") and error.reason == "changed":
            _refuse("busy", place, record)
        if default == "state_unreadable":
            if error.reason == "missing":
                _refuse("init_required", place, record)
            if error.reason in ("unsafe", "too_large", "invalid_path"):
                _refuse("state_invalid", place, record)
        if default == "state_write_failed":
            if error.reason == "exists":
                _refuse("busy")
            if error.reason == "unsafe":
                _refuse("state_invalid")
        _refuse(default, place, record)
    except (ImportError, NotImplementedError):
        _refuse("unsupported_platform", place, False)
    except (ValueError, OSError) as error:
        if isinstance(error, OSError) and error.errno in (errno.ENOSYS, errno.ENOTSUP):
            _refuse("unsupported_platform", place, False)
        _refuse(default, place, record)


def as_json(value, *, limit=MAX_BYTES, place=_STATE):
    if type(limit) is not int or limit <= 0:
        _refuse("state_invalid", place)
    with _errors("state_invalid", place, True):
        bounded_tree(value, limit=limit, ascii_strings=True)
        raw = bytearray()
        for part in json.JSONEncoder(indent=1, sort_keys=True, allow_nan=False).iterencode(value):
            if len(part) >= limit - len(raw):
                _refuse("state_invalid", place)
            raw.extend(part.encode("utf-8"))
        raw.append(10)
        data = bytes(raw)
        if strict_json(data, limit=limit) != value:  # tuples are not JSON arrays
            _refuse("state_invalid", place)
        return data


def custody(run):
    doc = run.document
    keys = ("run", "project", "source", "base", "branch", "initiative", "lanes", "roles", HOME_KEYS[CODEX])
    result = {key: doc.get(key) for key in keys}
    result.update((key, doc[key]) for key in ("hosts", *HOME_KEYS.values()) if key in doc)
    return result


def _progress(value, stamp, *maps):
    if type(value) is not dict or any(type(value.get(key, {})) is not dict for key in maps):
        return False
    when = value.get(stamp)
    return when is None or (type(when) is str and bool(when))


def _validate(state, record=True):
    if (type(state) is not dict or not _progress(state.get("init"), "complete_at", "steps", "done")
            or not _progress(state.get("down", {}), "started_at", "done") or type(state.get("logins", {})) is not dict):
        _refuse("state_invalid", _STATE, record)
    return state


def _read(run, record, held=None):
    with _errors("state_unreadable", _STATE, record), ExitStack() as stack:
        name = run.state_path.name
        handle = ConfinedFile(held.fd, name) if held else stack.enter_context(confined_file(run.run, (name,)))
        raw = handle.read_checked(MAX_BYTES)[0]
        with _errors("state_invalid", _STATE, record):
            return _validate(strict_json(raw), record)


def load_state(run):
    try:
        return _read(run, True)
    except TeamStateRefusal as error:
        if error.reason != "init_required":
            raise
        return None


def current_state(run, *, record_command=True):
    return _read(run, record_command)


def init_complete(state):
    return state is not None and bool(_validate(state)["init"].get("complete_at"))


def _teardown(state):
    down = state.get("down", {})
    return down.get("started_at") or down.get("done")


def require_init(run, *, state=None, record_command=True):
    current = _read(run, record_command) if state is None else _validate(state, record_command)
    if not init_complete(current):
        _refuse("init_required", _STATE, record_command)
    if _teardown(current):
        _refuse("teardown_started", _STATE, record_command)
    return current


def run_directory(path):
    return open_directory(os.open, path, retain_ancestors=True)


def flock(fd, command=None, shared=False):
    import fcntl
    if not hasattr(fcntl, "flock"):
        raise NotImplementedError
    try:
        fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | (fcntl.LOCK_NB if command else 0))
    except BlockingIOError:
        if command:
            _refuse("busy", "", command == "turn")
        raise


@contextmanager
def writer_lock(path, command=None, *, shared=False, admit=None):
    stack = ExitStack()
    try:
        with _errors("lock_unavailable", ""):
            directory = stack.enter_context(run_directory(path))
            directory.check()
            flock(directory.fd, command, shared)
            directory.check()
        yield current_state(admit, record_command=command == "turn") if admit is not None else None
        with _errors("lock_unavailable", ""):
            directory.check()
    finally:
        with _errors("lock_unavailable", ""):
            stack.close()


def _private(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        _refuse("lock_unavailable", _LOCK, False)
    return info


class _StateTransaction:
    def __init__(self, held, lock_fd):
        self.held = held
        self.lock_fd = lock_fd
        self.may_have_committed = False

    def check(self):
        # A named lock can still be replaced between the last check and the rename.
        with _errors("lock_unavailable", _LOCK):
            self.held.check()
            info = _private(self.lock_fd)
            if not os.path.samestat(info, os.stat(_LOCK, dir_fd=self.held.fd, follow_symlinks=False)):
                _refuse("lock_unavailable", _LOCK, False)


@contextmanager
def _transaction(run, *, writing):
    stack = ExitStack()
    transaction = None
    completed = False
    try:
        with _errors("lock_unavailable", _LOCK):
            if not descriptor_supported():
                _refuse("unsupported_platform", _LOCK, False)
            revalidate_run(run)
            held = stack.enter_context(run_directory(run.run))
            held.check()
            try:
                fd = os.open(_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CREAT | os.O_EXCL,
                             0o600, dir_fd=held.fd)
            except FileExistsError:
                fd = os.open(_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=held.fd)
                stack.callback(os.close, fd)
            else:
                stack.callback(os.close, fd)
                os.fchmod(fd, 0o600)
            _private(fd)
            flock(fd)
            candidate = _StateTransaction(held, fd)
            candidate.check()
        transaction = candidate
        yield transaction
        completed = True
    finally:
        try:
            with _errors("lock_unavailable", _LOCK), stack:
                if completed:
                    transaction.check()
        except TeamRunRefusal:
            if transaction is not None and transaction.may_have_committed:
                _refuse("state_write_failed")
            # Preserve an exception thrown by the public lock caller, even if close failed.
            if writing or completed or transaction is None:
                raise


@contextmanager
def state_lock(run):
    with _transaction(run, writing=False) as transaction:
        yield transaction.held


def _publish(run, transaction, state, *, replace):
    data = as_json(_validate(state))
    record = ConfinedFile(transaction.held.fd, run.state_path.name)
    transaction.check()
    try:
        with _errors("state_write_failed", _STATE, True):
            transaction.may_have_committed = True
            record.publish_bytes(data, replace=replace, mode=0o600)
    except TeamStateRefusal as error:
        transaction.may_have_committed = error.reason == "state_write_failed"
        raise
    except BaseException:
        # An interrupted publication skips the transaction's normal exit check.
        try:
            transaction.check()
        except TeamStateRefusal:
            _refuse("state_write_failed")
        raise


def save_state(run, state):
    """First publication only. Caller holds exclusive init command exclusion."""
    with _transaction(run, writing=True) as transaction:
        _publish(run, transaction, state, replace=False)


def optional(folder, name):
    with _errors(_HISTORY, PLAN_FILE), run_directory(folder) as parent:
        parent.check()
        try:
            return ConfinedFile(parent.fd, name).read_checked(MAX_BYTES)[0]
        except ConfinedFileError as error:
            if error.reason != "missing":
                raise
            return None
        finally:
            parent.check()


def _absence(run, issued):
    raw = optional(run.evidence, "index.json")
    try:
        index = strict_json(raw)
    except ValueError:
        if raw is not None and not issued and optional(run.evidence, PLAN_FILE) is None:
            try:
                json.loads(json_preflight(raw.decode("utf-8"), max_bytes=MAX_BYTES, max_depth=MAX_JSON_DEPTH,
                                          max_nodes=MAX_JSON_NODES, max_items=MAX_JSON_ITEMS,
                                          max_string=MAX_BYTES, max_atom=64))
            except (UnicodeDecodeError, json.JSONDecodeError):
                _refuse("index_invalid", PLAN_FILE)
        raise
    if (type(index) is not dict or index.get("schema") != "aegis.team-evidence-index/v1"
            or type(index.get("files")) is not dict):
        _refuse(_HISTORY, PLAN_FILE, False)
    if issued or PLAN_FILE in index["files"] or optional(run.evidence, PLAN_FILE) is not None:
        _refuse("plan_missing", PLAN_FILE, False)
    return None, None


def _digest(value):
    return type(value) is str and SHA256.fullmatch(value) is not None


def require_owner_plan(run, state, *, front_door_host, prior_sha256=None):
    with _errors(_HISTORY, PLAN_FILE):
        if not descriptor_supported():
            _refuse("unsupported_platform", PLAN_FILE, False)
        if (type(state) is not dict or state.get("host_plan_issued", True) is not True
                or type(front_door_host) is not str or front_door_host not in HOST_KINDS
                or prior_sha256 is not None and not _digest(prior_sha256)):
            _refuse(_HISTORY, PLAN_FILE, False)
        v2 = "hosts" in run.document
        raw = optional(run.base, PLAN_FILE)
        if raw is not None:
            plan = validate_plan(strict_json(raw))
            digest = sha256(raw).hexdigest()
            config = optional(run.config_path.parent, run.config_path.name) if v2 else None
            if v2 and not config:
                _refuse(_HISTORY, PLAN_FILE, False)
            if (prior_sha256 is not None and digest != prior_sha256 or plan["hierarchy"] != run.id
                    or any(plan[key] != host for key, host in run.hosts.items())
                    or plan["stand_ins"] != {run.endpoint("front-door"): front_door_host}
                    or v2 and plan["config_sha256"] != sha256(config).hexdigest()):
                _refuse("plan_mismatch" if v2 else _HISTORY, PLAN_FILE, False)
            return plan, digest
        if v2:
            _refuse("plan_mismatch", PLAN_FILE, False)
        issued = prior_sha256 is not None or "host_plan_issued" in state
        if not issued:
            with run_directory(run.base) as parent:
                parent.check()
                try:
                    info = os.stat("sessions", dir_fd=parent.fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    if not stat.S_ISDIR(info.st_mode):
                        _refuse(_HISTORY, PLAN_FILE, False)
                    issued = True
                parent.check()
        return _absence(run, issued)


def _invalid():
    _refuse("invalid_update")


def _change_json(value):
    try:
        as_json(value)
    except TeamStateRefusal:
        _invalid()


def _arguments(run, slot, value, admission, front, kind, expected):
    if type(slot) is not str or slot not in ("root", "up", "logins", "init", "down"):
        _invalid()
    if slot == "logins":
        if type(kind) is not str or kind not in TEAM_HOSTS or not run.uses(kind):
            _invalid()
    elif kind is not None:
        _invalid()
    if type(value) is not dict and not (value is None and slot == "logins"):
        _invalid()
    _change_json(value)
    if slot == "init":
        if (type(expected) is not dict or not _progress(value, "complete_at", "steps", "done")
                or not {"steps", "done"} <= value.keys()):
            _invalid()
        _change_json(expected)
    elif expected is not None:
        _invalid()
    if slot == "down" and (not value or value.keys() - {"started_at", "done"}
                           or not _progress(value, "started_at", "done")
                           or "started_at" in value and value["started_at"] is None):
        _invalid()
    if admission is PRE_PROVISION:
        if slot not in ("init", "down") or front is not None:
            _invalid()
    elif (type(front) is not str or front not in HOST_KINDS
          or not (_digest(admission) or admission is PROVEN_ABSENT and "hosts" not in run.document)):
        _invalid()


def _transition(state, value, expected, admission):
    old = state["init"]
    if old != expected:
        _refuse("busy")
    if _teardown(state):
        _refuse("teardown_started")
    if init_complete(state) or not {"steps", "done"} <= old.keys():
        _invalid()
    had, has = "provision" in old["steps"], "provision" in value["steps"]
    if not has and (had or value.get("complete_at")):
        _invalid()
    if has and not had and not _digest(admission):
        _invalid()
    return has and not had


def _admit(run, state, admission, front):
    if admission is PRE_PROVISION:
        steps = state["init"].get("steps")
        if init_complete(state) or steps is None or "provision" in steps or "host_plan_issued" in state:
            _invalid()
        return
    prior = None if admission is PROVEN_ABSENT else admission
    plan, _ = require_owner_plan(run, state, front_door_host=front, prior_sha256=prior)
    if admission is PROVEN_ABSENT and plan is not None:
        _refuse("busy", PLAN_FILE, False)


def update_state(run, *, slot, value, admission, front_door_host=None, kind=None, expected_init=None):
    """Commit a single owned delta. Init and down callers hold the exclusive command lock."""
    _arguments(run, slot, value, admission, front_door_host, kind, expected_init)
    with _transaction(run, writing=True) as transaction:
        state = _read(run, True, transaction.held)
        crossing = slot == "init" and _transition(state, value, expected_init, admission)
        if slot in ("root", "up", "logins"):
            require_init(run, state=state)
        _admit(run, state, admission, front_door_host)
        if slot == "down":
            down = state.setdefault("down", {})
            if not down.get("started_at"):
                if "started_at" not in value:
                    _invalid()
                down["started_at"] = value["started_at"]
            if "done" in value:
                down.setdefault("done", {}).update(value["done"])
        elif slot == "logins":
            if value is None:
                state.get("logins", {}).pop(kind, None)
            else:
                state.setdefault("logins", {})[kind] = value
            revalidate_homes(run)
        else:
            state[slot] = value
            if crossing:
                state["host_plan_issued"] = True
        _publish(run, transaction, state, replace=True)
        return state
