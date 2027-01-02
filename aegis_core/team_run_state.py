# SPDX-License-Identifier: Apache-2.0
"""Private team state. Command exclusion encloses work, state exclusion encloses one publication."""
from contextlib import contextmanager, ExitStack, suppress
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys

from aegis_core.primitives import json_preflight
from aegis_core.storage_confined import ConfinedFile, ConfinedFileError, confined_file, descriptor_supported, open_directory
from aegis_core.team_host_plan import PLAN_FILE, SHA256, validate_plan
from aegis_core.team_host_registry import CODEX, HOST_KINDS, TEAM_HOSTS
from aegis_core.team_mailbox_primitives import (
    MAX_BYTES, MAX_JSON_DEPTH, MAX_JSON_ITEMS, MAX_JSON_NODES, bounded_tree, strict_json,
)
from aegis_core.team_run_config import HOME_KEYS, TeamRunRefusal, parse_object, read_file
from aegis_core.team_run_homes import OWNER_MARK, ownership, revalidate_homes, revalidate_run
from aegis_core.team_workspace_store import timestamp

__all__ = ["TeamStateRefusal", "PROVEN_ABSENT", "PRE_PROVISION", "as_json", "custody", "load_state", "current_state",
           "init_complete", "require_init", "writer_lock", "state_lock", "save_state", "update_state", "require_owner_plan",
           "check_resume", "step_homes", "once", "default_python_recovery", "sha_file", "write_atomic",
           "save", "publish_turn_log"]

PROVEN_ABSENT, PRE_PROVISION = object(), object()
_STATE, _LOCK = "team-state.json", ".state.lock"
_HISTORY = "history_unavailable"
_INDEX_SCHEMA = "aegis.team-evidence-index/v1"
_FAILED = {"state_write_failed", "home_write_failed", "step_uncertain", "evidence_failed", "turn_log_failed"}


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
    "old_run_path": "Keep both folders. Use a fresh run and fresh homes.",
    "home_write_failed": "Keep the folder and inspect the owner mark.",
    "step_uncertain": "Inspect durable records before continuing.",
    "evidence_failed": "Inspect the evidence and index before retrying.",
    "turn_log_failed": "Preserve the log and inspect the retained wake before retrying.",
    }

    def __init__(self, reason, place="", *, record_command=True, legacy_disposition="refused"):
        super().__init__(reason, place)
        self.record_command = record_command
        self.legacy_disposition = legacy_disposition


def _refuse(reason, place=_STATE, record=True):
    disposition = "failed" if reason in _FAILED else "refused"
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
    if not _valid_index(index):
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
    if as_json(old) != as_json(expected):  # Python calls 1, 1.0 and True equal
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


def default_python_recovery(run):
    try:
        recipes_exist = run.recipes.is_file()
    except OSError:
        return ("cannot inspect recipes.json; repair access to recipes.json, then run init --continue; "
                "alternatively, restore team-state.json from a trusted backup")
    setting = ("set recipes.python to the python recorded in recipes.json" if recipes_exist else
               "set recipes.python explicitly")
    return setting + ", then run init --continue; alternatively, restore team-state.json from a trusted backup"


def once(run, key, action, *, admission, front_door_host=None):
    """The command lock spans the action. Each state lock spans only one commit."""
    init = current_state(run)["init"]
    if not {"steps", "done"} <= init.keys():
        _refuse("state_invalid")
    if type(key) is not str or not key:
        _invalid()
    if key in init["done"]:
        result = init["done"][key]
        if type(result) is not dict:
            _refuse("state_invalid")
        return result
    if init.get("pending"):
        _refuse("step_uncertain", "")
    proof = dict(slot="init", admission=admission, front_door_host=front_door_host)
    intent = update_state(run, value=dict(init, pending=key), expected_init=init, **proof)["init"]
    result = action()
    if not isinstance(result, dict):
        result = {"at": timestamp()}
    completed = dict(intent, done={**intent["done"], key: result})
    del completed["pending"]
    update_state(run, value=completed, expected_init=intent, **proof)
    return result


@contextmanager
def _file_errors(reason):
    with _errors(reason, "", True):
        if not descriptor_supported():
            _refuse("unsupported_platform", "", False)
        try:
            yield
        except ConfinedFileError as error:
            if error.reason == "unsupported":
                _refuse("unsupported_platform", "", False)
            _refuse("busy" if error.reason == "changed" else reason, "")


@contextmanager
def _effect_errors(reason):
    with _errors(reason, "", True):
        try:
            yield
        except TeamStateRefusal as error:
            if error.reason not in ("state_invalid", "state_write_failed", "state_unreadable", "busy"):
                raise
            _refuse(reason, "")


def _destination(path):
    # Choose an existing root. Only the no-follow walk may open or create anything.
    if not path.is_absolute() or not path.name:
        raise ConfinedFileError("invalid_path")
    root = path.parent
    while root != root.parent:
        try:
            root.lstat()
            break
        except FileNotFoundError:
            root = root.parent
    return confined_file(root, path.relative_to(root).parts, create_parents=True)


def write_atomic(path, raw, *, replace=True):
    with _file_errors("state_write_failed"), _destination(path) as handle:
        handle.publish_bytes(raw, replace=replace)


def _generation(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def sha_file(path):
    digest = sha256()
    with _file_errors("state_unreadable"), run_directory(path.parent) as parent:
        parent.check()
        initial = os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)
        if not stat.S_ISREG(initial.st_mode):
            _refuse("state_unreadable", "")
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent.fd)
            try:
                if _generation(os.fstat(fd)) != _generation(initial):
                    _refuse("busy", "")
                remaining = initial.st_size
                while remaining:
                    data = os.read(fd, min(remaining, 1 << 20))
                    if not data:
                        _refuse("busy", "")
                    digest.update(data)
                    remaining -= len(data)
                named = os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)
                if not _generation(named) == _generation(initial) == _generation(os.fstat(fd)):
                    _refuse("busy", "")
                parent.check()
            finally:
                os.close(fd)
        except FileNotFoundError:
            _refuse("busy", "")
    return digest.hexdigest()


def _check_mark(run, kind, display):
    try:
        ownership(run, kind)
    except TeamRunRefusal as foreign:
        if foreign.reason != "home_foreign":
            raise
        field = HOME_KEYS[kind]
        try:
            mark = parse_object(read_file(run.checked_homes[kind] / OWNER_MARK, field), field)
        except TeamRunRefusal as error:
            if error.reason in ("invalid_json", "file_too_large"):
                raise foreign from None
            raise
        configured = str(Path(run.document["run"]))
        if configured != str(run.run) and mark.get("initiative") == run.id and mark.get("run") == configured:
            error = TeamStateRefusal("old_run_path", "", record_command=False)
            error.run_paths = (display(configured), display(str(run.run)))
            raise error from None
        raise


def _resume(run, display):
    if not descriptor_supported():
        _refuse("unsupported_platform", "", False)
    revalidate_run(run)
    revalidate_homes(run)
    state = load_state(run)
    if state is not None and state["init"].get("pending"):
        _refuse("step_uncertain", "")
    missing = []
    for kind, home in run.checked_homes.items():
        if run.uses(kind):
            with _errors("home_write_failed", "", True):
                try:
                    home.lstat()
                except FileNotFoundError:
                    missing.append(home)
                else:
                    _check_mark(run, kind, display)
    return missing


def check_resume(run, *, display):
    """Under init exclusion, check even homes of previously completed steps."""
    _resume(run, display)


def step_homes(run, *, display):
    missing = _resume(run, display)
    with _effect_errors("home_write_failed"):
        for home in missing:
            mark = as_json(dict(run=str(run.run), initiative=run.id, created_at=timestamp()))
            with _destination(home) as target:
                os.mkdir(home.name, 0o700, dir_fd=target.parent_fd)
                try:
                    # chmod with follow_symlinks=False is refused on some systems, when the folder already exists.
                    fd = os.open(home.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=target.parent_fd)
                    try:
                        os.fchmod(fd, 0o700)
                    finally:
                        os.close(fd)
                    write_atomic(home / OWNER_MARK, mark, replace=False)
                except BaseException:
                    # An empty home without a mark would stop every later start. One with content stays.
                    with suppress(OSError):
                        os.rmdir(home.name, dir_fd=target.parent_fd)
                    raise
    return {HOME_KEYS[k]: str(home) for k, home in run.checked_homes.items() if run.uses(k)}


def _valid_index(index):
    return type(index) is dict and index.get("schema") == _INDEX_SCHEMA and type(index.get("files")) is dict


def _read_index(handle):
    # A "missing" from the final name check of read_checked is not a fresh index.
    try:
        existing = os.stat("index.json", dir_fd=handle.parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return {"schema": _INDEX_SCHEMA, "files": {}}, False
    raw = handle.read_checked(MAX_BYTES, expected=existing)[0]
    index = strict_json(raw)
    if not _valid_index(index):
        raise ValueError
    return index, True


def _evidence_path(run, name):
    if not descriptor_supported():
        _refuse("unsupported_platform", "", False)
    # Use the storage leaf contract before creating even the evidence directory.
    with confined_file(run.run, (name,)):
        if name == "index.json":
            raise ValueError
        return run.evidence / name


@contextmanager
def _evidence(run, path):
    with writer_lock(run.evidence), confined_file(run.evidence, ("index.json",)) as handle:
        index, replace = _read_index(handle)
        row = {"sha256": "0" * 64, "at": timestamp()}
        index["files"][path.name] = row
        as_json(index)  # Reserve the exact encoded width before touching data.
        yield row
        row["sha256"] = sha_file(path)
        handle.publish_bytes(as_json(index), replace=replace)


def save(run, name, value):
    with _effect_errors("evidence_failed"):
        path = _evidence_path(run, name)
        if type(value) is bytes:
            raw = value
        else:
            # Payloads may exceed the state budget. Bound the tree before measuring its ASCII encoding.
            bounded_tree(value, limit=sys.maxsize, ascii_strings=True)
            encoder = json.JSONEncoder(indent=1, sort_keys=True, allow_nan=False)
            raw = as_json(value, limit=1 + sum(len(part) for part in encoder.iterencode(value)))
        with confined_file(run.run, (run.evidence.name, "index.json"), create_parents=True):
            pass
        with _evidence(run, path) as row:
            write_atomic(path, raw)
        return {"path": str(path), "sha256": row["sha256"]}


def publish_turn_log(run, name, raw, *, governed):
    with _effect_errors("turn_log_failed" if governed else "evidence_failed"):
        path = _evidence_path(run, name)
        if type(raw) is not bytes:
            raise ValueError
        with _evidence(run, path), run_directory(run.evidence) as parent:
            parent.check()
            fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_APPEND | os.O_CREAT,
                         0o600, dir_fd=parent.fd)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                    raise ValueError
                view = memoryview(raw)
                while view:
                    count = os.write(fd, view)
                    if count <= 0:
                        raise ValueError
                    view = view[count:]
                os.fsync(fd)
                parent.check()
                if not os.path.samestat(info, os.stat(name, dir_fd=parent.fd, follow_symlinks=False)):
                    raise ValueError
            finally:
                os.close(fd)
        return path
