# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One durable record for each program a team run starts.

The record is written before the program exists and closed only with a proof
that holds in its own process namespace, or with a stated setting aside.
A valid closing file is never rewritten. Unreadable bytes are never absent.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import NamedTuple

from aegis_core import kernel_identity
from aegis_core import storage_confined
from aegis_core.team_session_census import (
    POLL_SECONDS,
    PROCESS_IDENTITY_FIELDS,
    SessionRefused,
    integer,
    metadata_json,
    process_identity,
    quoted,
    require,
    safe_path,
    text,
    validate_pid_namespace,
)

__all__ = ("ExecutionRecords", "ExecutionRefused", "OpenExecution", "OPERATIONS", "END_PROOFS")
SCHEMA = "aegis.team-session-execution/v1"
OPERATIONS = ("start", "turn")
END_PROOFS = ("group_gone", "number_reused", "other_boot", "not_started", "session_gone", "set_aside")
MAX_BYTES = 16384
MAX_OPEN = 64
MAX_NAMES = 1024
_ID = re.compile(r"[0-9]{8}T[0-9]{12}Z-[0-9a-f]{32}\Z")
_HOST = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_TIME = re.compile(r"[0-9]{1,20}\Z")
_RECORD_KEYS = frozenset(
    {"schema", "id", "endpoint", "operation", "host", "session", "generation", "pid_namespace", "starter", "process"}
)
_CLOSED_KEYS = frozenset({"schema", "id", "endpoint", "record", "end"})
_END_KEYS = frozenset({"by", "proof"})
_IDENTITY_KEYS = frozenset(PROCESS_IDENTITY_FIELDS)
_PROCESS_KEYS = _IDENTITY_KEYS | {"cmdline_sha256"}
_ACTORS = ("starter", "stop", "owner")
_ENDED = ("Z", "X", "x")
_REASONS = {
    "execution_open": "an execution record is open",
    "execution_unreadable": "an execution record cannot be read",
    "execution_mismatch": "the execution record does not match",
    "execution_unproven": "the execution end is unproven",
    "execution_unpublished": "the execution record was not published",
    "unsupported_platform": "execution records need descriptor support",
}
_COMMANDS = {
    "execution_open": (
        "wait for its end, or run stop, then try again; if it stays open, "
        "preserve the evidence and have the owner reconcile it"
    ),
    "execution_unreadable": "run stop; if this stays, preserve the evidence and have the owner reconcile it",
    "execution_mismatch": "preserve the evidence and run stop",
    "execution_unproven": "run stop",
    "execution_unpublished": "make the run folder writable and try again",
    "unsupported_platform": "use a host with descriptor support",
}


def descriptor_supported():
    """Linux process facts and folder descriptors, patched as one probe."""
    return kernel_identity.descriptor_supported()


def _descriptors(runtime):
    try:
        if descriptor_supported() is not True:
            return False
        return runtime.launch_descriptor_capable() is True
    except Exception:
        return False


class ExecutionRefused(SessionRefused):
    """Fixed code, reason and next step. No path, file byte or system text."""

    def __init__(self, code):
        self.code = code
        self.reason = _REASONS[code]
        self.next_action = {"actor": "owner", "command": _COMMANDS[code]}
        ValueError.__init__(self, self.reason)


class OpenExecution(NamedTuple):
    identifier: object
    record: object
    state: object
    proof: object


_LIST_ROW = OpenExecution(None, None, "unreadable", None)


def _refuse(code):
    raise ExecutionRefused(code) from None


def _require_id(identifier):
    if type(identifier) is not str or _ID.fullmatch(identifier) is None:
        _refuse("execution_mismatch")


def _parent_private(info):
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise storage_confined.ConfinedFileError("unsafe")


def _bytes(document):
    payload = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(payload) > MAX_BYTES:
        _refuse("execution_mismatch")
    return payload


def _matches(snapshot, stored):
    if type(stored) is not dict:
        return False
    identity = process_identity(snapshot)
    for key in PROCESS_IDENTITY_FIELDS:
        if getattr(identity, key) != stored.get(key):
            return False
    return True


def _present(observation):
    if observation is None or observation.kind != "PRESENT" or observation.snapshot is None:
        return None
    return observation.snapshot


def _ranges(value):
    pid = value["pid"]
    if type(pid) is not int or not 0 < pid < 2**22:
        _refuse("execution_mismatch")
    start = value["start_time"]
    if type(start) is not str or _TIME.fullmatch(start) is None or not 0 < int(start) < 2**64:
        _refuse("execution_mismatch")
    for key in ("uid", "euid"):
        number = value[key]
        if type(number) is not int or not 0 <= number <= 2**32 - 2:
            _refuse("execution_mismatch")


def _identity_map(snapshot):
    mapped = {key: getattr(process_identity(snapshot), key) for key in PROCESS_IDENTITY_FIELDS}
    _ranges(mapped)
    return mapped


def _digest(snapshot):
    cmdline = snapshot.cmdline
    if type(cmdline) is not bytes or len(cmdline) > 262144:
        return None
    return hashlib.sha256(cmdline).hexdigest()


def _host(value):
    if type(value) is not str or _HOST.fullmatch(value) is None:
        _refuse("execution_mismatch")


def _text_field(value, label, limit):
    try:
        text(value, label, limit)
    except SessionRefused:
        _refuse("execution_mismatch")


def _session_field(operation, value):
    if value is None:
        if operation != "start":
            _refuse("execution_mismatch")
        return
    _text_field(value, "session", 256)


def _generation_field(operation, value):
    if operation == "start":
        if value is not None:
            _refuse("execution_mismatch")
        return
    try:
        integer(value, "generation", minimum=1, maximum=2**31 - 1)
    except SessionRefused:
        _refuse("execution_mismatch")


def _namespace_field(value):
    if type(value) is not dict or set(value) != {"device", "inode", "boot"}:
        _refuse("execution_mismatch")
    try:
        validate_pid_namespace(value)
    except SessionRefused:
        _refuse("execution_mismatch")
    if type(value.get("boot")) is not str:
        _refuse("execution_mismatch")


def _identity_field(value):
    if type(value) is not dict or set(value) != _IDENTITY_KEYS:
        _refuse("execution_mismatch")
    _ranges(value)


def _process_field(value):
    if value is None:
        return
    if type(value) is not dict or set(value) != _PROCESS_KEYS:
        _refuse("execution_mismatch")
    _ranges(value)
    digest = value["cmdline_sha256"]
    if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
        _refuse("execution_mismatch")


def _open_document(value, identifier, endpoint):
    if type(value) is not dict or set(value) != _RECORD_KEYS:
        _refuse("execution_mismatch")
    if value["schema"] != SCHEMA or value["id"] != identifier or value["endpoint"] != endpoint:
        _refuse("execution_mismatch")
    if value["operation"] not in OPERATIONS:
        _refuse("execution_mismatch")
    _host(value["host"])
    _session_field(value["operation"], value["session"])
    _generation_field(value["operation"], value["generation"])
    _namespace_field(value["pid_namespace"])
    _identity_field(value["starter"])
    _process_field(value["process"])
    return value


def _end_fits(record, by, proof):
    """Whether this actor can have written this proof about this record."""
    if proof == "set_aside":
        return by == "owner" or (by == "stop" and record is None)
    if record is None or by == "owner":
        return False
    noted = record["process"] is not None
    if proof in ("group_gone", "number_reused"):
        return noted
    if proof == "not_started":
        return by == "starter" and not noted
    if proof == "session_gone":
        return by == "stop" and not noted and record["session"] is not None
    return True


def _closed_document(value, identifier, endpoint):
    if type(value) is not dict or set(value) != _CLOSED_KEYS:
        _refuse("execution_mismatch")
    if value["schema"] != SCHEMA or value["id"] != identifier or value["endpoint"] != endpoint:
        _refuse("execution_mismatch")
    end = value["end"]
    if type(end) is not dict or set(end) != _END_KEYS:
        _refuse("execution_mismatch")
    if end["by"] not in _ACTORS or end["proof"] not in END_PROOFS:
        _refuse("execution_mismatch")
    if value["record"] is not None:
        _open_document(value["record"], identifier, endpoint)
    if not _end_fits(value["record"], end["by"], end["proof"]):
        _refuse("execution_mismatch")
    return value


def _identifier(name):
    if type(name) is not str or not name.endswith(".json"):
        return None
    stem = name[:-5]
    if _ID.fullmatch(stem) is None:
        return None
    return stem


def _session_set(value):
    if type(value) not in (set, frozenset, list, tuple) or len(value) > MAX_NAMES:
        return None
    sessions = set()
    for item in value:
        if type(item) is not str or not 0 < len(item) <= 256 or "\0" in item:
            return None
        sessions.add(item)
    return sessions


def _group_answer(runtime, pid, namespace):
    answer = runtime.process_group_exited(pid, namespace)
    if answer is True:
        return "gone", "group_gone"
    if answer is False:
        return "running", None
    return "unknown", None


def _closed_ok(found, identifier):
    item = found.get(("closed", identifier))
    return item is not None and item[0] == "ok"


class ExecutionRecords:
    """Records under BASE/launches/<endpoint>/.executions.
    begin, the start of the program, and note_process run under one holding
    of the endpoint lock. A stop that holds the lock sees no start under way.
    A row without a process means the start is over and no process was noted (a refused start, a failed note_process, or a killed starter).
    """

    def __init__(self, runtime, base, endpoint):
        self.runtime = runtime
        self.base = base
        self.endpoint = endpoint

    def look(self):
        """Open rows, oldest id first. Never raises."""
        try:
            if not _descriptors(self.runtime):
                return self._unsupported_look()
            return self._look()
        except Exception:
            return [_LIST_ROW]

    def require_none(self):
        """For start and resume. Unreadable is refused before any open row."""
        rows = self.look()
        for row in rows:
            if row.identifier is None or row.state == "unreadable":
                _refuse("execution_unreadable")
        if rows:
            _refuse("execution_open")

    def begin(self, fence, identifier, operation, host, *, session=None, generation=None):
        """Write the private record. The caller starts the program only after this returns."""
        if not _descriptors(self.runtime):
            _refuse("unsupported_platform")
        fence.check()
        self.require_none()
        record = self._draft(identifier, operation, host, session, generation)
        if self._occupied(identifier):
            _refuse("execution_mismatch")
        record["pid_namespace"] = self._namespace()
        record["starter"] = self._starter()
        if not self._same_namespace(record):
            _refuse("execution_unproven")
        payload = _bytes(record)
        fence.check()
        self._create(identifier, payload)
        fence.check()
        return record

    def note_process(self, fence, identifier, pid):
        """Bind a child of the caller that leads its own group. The same identity may be repeated."""
        fence.check()
        record = self._live(identifier)
        if type(pid) is not int or not 0 < pid < 2**22:
            _refuse("execution_mismatch")
        observed = self._child(record, pid)
        current = record.get("process")
        if current is not None and any(current[key] != observed[key] for key in PROCESS_IDENTITY_FIELDS):
            _refuse("execution_mismatch")
        if current is not None and current.get("cmdline_sha256") == observed["cmdline_sha256"]:
            fence.check()
            return record
        updated = dict(record)
        updated["process"] = observed
        self._rewrite(fence, identifier, updated)
        return updated

    def note_session(self, fence, identifier, session):
        """Set the session once, and renew the digest when the same program still runs."""
        fence.check()
        _text_field(session, "session", 256)
        record = self._live(identifier)
        if record.get("session") not in (None, session):
            _refuse("execution_mismatch")
        process = record.get("process")
        renewed = self._renewed(record)
        changed = record.get("session") != session
        if process is not None and renewed is not None and process.get("cmdline_sha256") != renewed:
            process = dict(process)
            process["cmdline_sha256"] = renewed
            changed = True
        if not changed:
            fence.check()
            return record
        updated = dict(record)
        updated["session"] = session
        if process is not None:
            updated["process"] = process
        self._rewrite(fence, identifier, updated)
        return updated

    def finish(self, fence, identifier, *, started=True):
        """Close with the starter's proof, or accept a close that already happened.

        It proves only the end of the group of the noted program. A caller whose
        program can leave a session behind (a turn in the background) calls finish
        only after it has proved the end of the session itself.
        """
        fence.check()
        _require_id(identifier)
        existing = self._valid_closing(identifier)
        if existing is not None:
            fence.check()
            return existing
        if not self._name_exists("open", identifier) and self._name_exists("closed", identifier):
            fence.check()
            return existing
        row = self._open_row(identifier)
        if row.state == "unreadable" or row.record is None:
            _refuse("execution_unreadable")
        if started is False:
            if row.record.get("process") is not None:
                _refuse("execution_mismatch")
            return self._close(fence, identifier, row.record, "starter", "not_started", True)
        if row.state != "gone" or row.proof not in END_PROOFS:
            _refuse("execution_unproven")
        return self._close(fence, identifier, row.record, "starter", row.proof, True)

    def settle(self, fence, gone_sessions):
        """Close rows whose own session and process this stop has proved. Raises nothing."""
        try:
            return self._settle(fence, gone_sessions)
        except Exception:
            return self.look()

    def set_aside(self, fence, identifier, by):
        """Free a row nobody can judge. Stop only sets aside an unreadable row."""
        fence.check()
        if by not in ("stop", "owner"):
            _refuse("execution_mismatch")
        _require_id(identifier)
        row = self._open_row(identifier)
        if row.state != "unreadable" and (by, row.state) != ("owner", "unknown"):
            _refuse("execution_mismatch")
        return self._close(fence, identifier, row.record, by, "set_aside", row.record is not None)

    def _open_row(self, identifier):
        """The open row of this id. A list that cannot be read says nothing about it."""
        rows = self.look()
        for row in rows:
            if row.identifier == identifier:
                return row
        _refuse("execution_unreadable" if _LIST_ROW in rows else "execution_mismatch")

    def _unsupported_look(self):
        try:
            self.runtime.endpoint_parts(self.endpoint)
            # A Windows path has backslashes, which safe_path keeps out of the spelling of a stored path.
            base = Path(text(str(self.base), "path", 32768))
            require(base.is_absolute() and ".." not in base.parts)
            folder = base / "launches" / quoted(self.endpoint) / ".executions" / "open"
        except Exception:
            return [_LIST_ROW]
        if folder.is_dir():
            return [_LIST_ROW]
        return []

    def _root(self):
        self.runtime.endpoint_parts(self.endpoint)
        return safe_path(self.base)

    def _parts(self, kind, identifier):
        return ("launches", quoted(self.endpoint), ".executions", kind, identifier + ".json")

    def _dir_parts(self, kind):
        return ("launches", quoted(self.endpoint), ".executions", kind)

    def _names(self, kind):
        try:
            with storage_confined.open_directory(None, self._root(), components=self._dir_parts(kind)) as anchor:
                names = []
                with os.scandir(anchor.fd) as scan:
                    for count, entry in enumerate(scan):
                        if count >= MAX_NAMES:
                            return None
                        names.append(entry.name)
                return names
        except storage_confined.ConfinedFileError as error:
            if error.reason == "missing":
                return []
            raise

    def _attempt(self, kind, identifier):
        try:
            raw, _info = storage_confined.read_checked_file(
                self._root(),
                self._parts(kind, identifier),
                MAX_BYTES,
                owner_uid=os.geteuid(),
                parent_policy=_parent_private,
            )
        except storage_confined.ConfinedFileError as error:
            if error.reason == "missing":
                return "missing", None
            return "retry", None
        except Exception:
            return "retry", None
        try:
            parsed = metadata_json(raw, "launch record")
            if kind == "closed":
                document = _closed_document(parsed, identifier, self.endpoint)
            else:
                document = _open_document(parsed, identifier, self.endpoint)
        except Exception:
            return "retry", None
        return "ok", document

    def _resolve(self, identifiers, closed_names):
        """Read each closing file and then each open one, at most three times.

        None means that more rows than MAX_OPEN have no valid closing file. It is
        said after one look at the closing files and before any open file is read.
        """
        found = {}
        retry = []
        for name in sorted(closed_names):
            identifier = name[: -len(".json")]
            status, document = self._attempt("closed", identifier)
            if status == "retry":
                retry.append(("closed", identifier))
            else:
                found[("closed", identifier)] = (status, document)
        unclosed = [("open", identifier) for identifier in identifiers if not _closed_ok(found, identifier)]
        if len(unclosed) > MAX_OPEN:
            return None
        pending = unclosed
        for round_index in (0, 1, 2):
            for kind, identifier in pending:
                if kind == "open" and _closed_ok(found, identifier):
                    continue
                status, document = self._attempt(kind, identifier)
                if status == "retry":
                    retry.append((kind, identifier))
                else:
                    found[(kind, identifier)] = (status, document)
            pending = [
                (kind, identifier)
                for kind, identifier in retry
                if not (kind == "open" and _closed_ok(found, identifier))
            ]
            if not pending or round_index == 2:
                break
            retry = []
            self.runtime.time.sleep(POLL_SECONDS)
        for kind, identifier in pending:
            found[(kind, identifier)] = ("invalid", None)
        return found

    def _rows(self, identifiers, found):
        rows = []
        for identifier in identifiers:
            if _closed_ok(found, identifier):
                continue
            opened = found.get(("open", identifier))
            if opened is None or opened[0] == "missing":
                continue
            if opened[0] != "ok":
                rows.append(OpenExecution(identifier, None, "unreadable", None))
                continue
            state, proof = self._judge(opened[1])
            rows.append(OpenExecution(identifier, opened[1], state, proof))
        return rows

    def _look(self):
        opened = self._names("open")
        if opened is None:
            return [_LIST_ROW]
        if not opened:
            return []
        identifiers = []
        closed_names = set()
        for name in opened:
            identifier = _identifier(name)
            if identifier is None:
                continue
            identifiers.append(identifier)
            # The name cap is on open/ only. Old closed files are not a list failure.
            if self._name_exists("closed", identifier):
                closed_names.add(identifier + ".json")
        identifiers.sort()
        found = self._resolve(identifiers, closed_names)
        return [_LIST_ROW] if found is None else self._rows(identifiers, found)

    def _judge(self, record):
        try:
            return self._state(record)
        except Exception:
            return "unknown", None

    def _state(self, record):
        current = self.runtime.current_pid_namespace()
        if type(current) is not dict:
            return "unknown", None
        recorded = record["pid_namespace"]
        if current.get("boot") != recorded.get("boot"):
            return "gone", "other_boot"
        if current.get("device") != recorded.get("device") or current.get("inode") != recorded.get("inode"):
            return "unknown", None
        process = record.get("process")
        if process is None:
            answer = self._starter_state(record["starter"])
        else:
            answer = self._process_state(process, current)
        # The facts count only when they came from the namespace that was compared.
        return answer if self.runtime.current_pid_namespace() == current else ("unknown", None)

    def _starter_state(self, starter):
        snapshot = _present(self.runtime.read_process(starter["pid"]))
        if snapshot is None or snapshot.state in _ENDED or not _matches(snapshot, starter):
            return "unknown", None
        return "starting", None

    def _process_state(self, process, namespace):
        observation = self.runtime.read_process(process["pid"])
        if observation.kind == "CONFIRMED_ABSENT":
            return _group_answer(self.runtime, process["pid"], namespace)
        snapshot = _present(observation)
        if snapshot is None:
            return "unknown", None
        # A reused number is not the recorded program. Do not ask about its group.
        if snapshot.start_time != process.get("start_time"):
            return "gone", "number_reused"
        if not _matches(snapshot, process):
            return "unknown", None
        return "running", None

    def _draft(self, identifier, operation, host, session, generation):
        _require_id(identifier)
        if operation not in OPERATIONS:
            _refuse("execution_mismatch")
        _host(host)
        _session_field(operation, session)
        _generation_field(operation, generation)
        return {
            "schema": SCHEMA,
            "id": identifier,
            "endpoint": self.endpoint,
            "operation": operation,
            "host": host,
            "session": session,
            "generation": generation,
            "pid_namespace": None,
            "starter": None,
            "process": None,
        }

    def _namespace(self):
        try:
            current = self.runtime.current_pid_namespace()
        except Exception:
            _refuse("execution_unproven")
        if type(current) is not dict:
            _refuse("execution_unproven")
        copied = {"device": current.get("device"), "inode": current.get("inode"), "boot": current.get("boot")}
        try:
            _namespace_field(copied)
        except ExecutionRefused:
            _refuse("execution_unproven")
        return copied

    def _starter(self):
        try:
            snapshot = _present(self.runtime.read_process(self.runtime.os.getpid()))
            if snapshot is None:
                _refuse("execution_unproven")
            return _identity_map(snapshot)
        except ExecutionRefused as refused:
            if refused.code == "execution_unproven":
                raise
            _refuse("execution_unproven")
        except Exception:
            _refuse("execution_unproven")

    def _child(self, record, pid):
        # Before and after the reads: facts that were read in between came from the recorded namespace.
        if not self._same_namespace(record):
            _refuse("execution_unproven")
        try:
            parent = self.runtime.read_process(self.runtime.os.getpid())
            child = self.runtime.read_process(pid)
        except Exception:
            _refuse("execution_unproven")
        parent_snapshot = _present(parent)
        child_snapshot = _present(child)
        if parent_snapshot is None or child_snapshot is None or not self._same_namespace(record):
            _refuse("execution_unproven")
        if not _matches(parent_snapshot, record.get("starter")):
            _refuse("execution_mismatch")
        starter_pid = record["starter"]["pid"]
        if child_snapshot.ppid != starter_pid or child_snapshot.pgid != pid or child_snapshot.pid != pid:
            _refuse("execution_mismatch")
        try:
            identity = _identity_map(child_snapshot)
        except ExecutionRefused:
            _refuse("execution_unproven")
        known = record.get("process")
        if known is not None and child_snapshot.state in _ENDED:
            # An ended program has no command line any more. Keep the digest of the living one.
            digest = known.get("cmdline_sha256")
        else:
            digest = _digest(child_snapshot)
            if digest is None:
                _refuse("execution_unproven")
        identity["cmdline_sha256"] = digest
        return identity

    def _renewed(self, record):
        """The digest of the same living program, or None. An ended one has no command line any more."""
        process = record.get("process")
        if process is None or not self._same_namespace(record):
            return None
        try:
            snapshot = _present(self.runtime.read_process(process["pid"]))
        except Exception:
            return None
        if snapshot is None or snapshot.state in _ENDED or not _matches(snapshot, process):
            return None
        return _digest(snapshot) if self._same_namespace(record) else None

    def _name_exists(self, kind, identifier):
        try:
            storage_confined.read_checked_file(
                self._root(), self._parts(kind, identifier), 0, owner_uid=os.geteuid(), parent_policy=_parent_private
            )
        except storage_confined.ConfinedFileError as error:
            return error.reason != "missing"
        except Exception:
            return True
        return True

    def _occupied(self, identifier):
        return self._name_exists("open", identifier) or self._name_exists("closed", identifier)

    def _valid_closing(self, identifier):
        for attempt in (0, 1, 2):
            status, document = self._attempt("closed", identifier)
            if status == "ok":
                return document
            if status == "missing":
                return None
            if attempt < 2:
                self.runtime.time.sleep(POLL_SECONDS)
        return None

    def _live(self, identifier):
        _require_id(identifier)
        if self._valid_closing(identifier) is not None:
            _refuse("execution_mismatch")
        status, document = self._attempt("open", identifier)
        if status == "ok":
            return document
        if status == "missing":
            _refuse("execution_mismatch")
        _refuse("execution_unreadable")

    def _create(self, identifier, payload):
        try:
            with storage_confined.confined_file(
                self._root(), self._parts("open", identifier), create_parents=True
            ) as handle:
                handle.publish_bytes(payload, replace=False, mode=0o600)
        except storage_confined.ConfinedFileError as error:
            if error.reason != "exists":
                self._drop("open", identifier)
            _refuse("execution_mismatch" if error.reason == "exists" else "execution_unpublished")

    def _replace(self, kind, identifier, payload):
        try:
            with storage_confined.confined_file(
                self._root(), self._parts(kind, identifier), create_parents=True
            ) as handle:
                handle.publish_bytes(payload, replace=True, mode=0o600)
        except storage_confined.ConfinedFileError:
            _refuse("execution_unpublished")

    def _drop(self, kind, identifier):
        try:
            with storage_confined.confined_file(
                self._root(), self._parts(kind, identifier), create_parents=False
            ) as handle:
                handle.remove()
        except Exception:
            return

    def _rewrite(self, fence, identifier, record):
        payload = _bytes(record)
        fence.check()
        self._replace("open", identifier, payload)
        fence.check()

    def _close(self, fence, identifier, record, by, proof, drop):
        existing = self._valid_closing(identifier)
        if existing is not None:
            return existing
        document = {
            "schema": SCHEMA,
            "id": identifier,
            "endpoint": self.endpoint,
            "record": record,
            "end": {"by": by, "proof": proof},
        }
        payload = _bytes(document)
        fence.check()
        self._replace("closed", identifier, payload)
        fence.check()
        if drop and record is not None:
            self._drop("open", identifier)
        return document

    def _same_namespace(self, record):
        try:
            current = self.runtime.current_pid_namespace()
        except Exception:
            return False
        recorded = record.get("pid_namespace")
        if type(current) is not dict or type(recorded) is not dict:
            return False
        return (
            current.get("device") == recorded.get("device")
            and current.get("inode") == recorded.get("inode")
            and current.get("boot") == recorded.get("boot")
            and type(recorded.get("boot")) is str
        )

    def _decision(self, row, sessions):
        record = row.record
        session = None if record is None else record.get("session")
        if row.state == "gone" and row.proof in END_PROOFS:
            if session is None or (type(session) is str and session in sessions):
                return row.proof
            return None
        if record is None or record.get("process") is not None:
            return None
        if row.state not in ("starting", "unknown"):
            return None
        if type(session) is not str or session not in sessions:
            return None
        if not self._same_namespace(record):
            return None
        return "session_gone"

    def _settle(self, fence, gone_sessions):
        try:
            fence.check()
        except SessionRefused:
            return self.look()
        sessions = _session_set(gone_sessions)
        if sessions is None:
            return self.look()
        for row in self.look():
            if row.identifier is None:
                continue
            proof = self._decision(row, sessions)
            if proof is None:
                continue
            try:
                self._close(fence, row.identifier, row.record, "stop", proof, row.record is not None)
            except ExecutionRefused:
                continue
            except SessionRefused:
                return self.look()
        return self.look()
