"""Confined append-only manager audit records, separate from repository ledgers.

The store is same-uid audit evidence, not authenticated or tamper-resistant authority.
Every event has a sequence and canonical SHA256 chain. Replay rejects every malformed
or torn row without repairing history. Bounds are 16 MiB per audit and 1 MiB per row.
The bounded lock serializes transactions and locking readers across processes.
Read-only snapshots verify the bytes present at the start of the read. File and
directory fsyncs complete before a transaction acknowledges its append.
POSIX creation, lock and audit opens are anchored to directory descriptors. Windows
rejects existing path escapes; concurrent same-user ancestor swaps are unsupported.
"""
from __future__ import annotations

import copy
import hashlib
import os
import re
import stat
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path

from aegis_core import storage
from aegis_core.config import read_capped
from aegis_core.errors import LockTimeoutError, PathTraversalError
from aegis_core.manager_policy import ManagerError, canonical
from aegis_core.primitives import strict_loads
from aegis_core.storage_confined import ConfinedFileError, open_directory

__all__ = ["MAX_AUDIT_BYTES", "MAX_ROW_BYTES", "ManagerStore", "in_git_worktree", "resolve_placement_path"]

MAX_AUDIT_BYTES = 16 * 1024 * 1024
MAX_ROW_BYTES = 1024 * 1024
_RESERVED = frozenset({"seq", "prev", "hash"})
_EVENT_TIMES = {"decision": "served_at", "outcome": "reported_at"}
_TIME_FIELDS = frozenset(_EVENT_TIMES.values())
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_FLAGS = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


def _placement_error(root, code):
    error = ManagerError(code)
    error.path = root  # Diagnostic data only; the fixed refusal text never echoes it.
    return error


def resolve_placement_path(root: Path, *, unsafe_code="unsafe_store") -> Path:
    """Strictly resolve the longest existing prefix, preserving only missing tails."""
    if os.fspath(root) == "." or any(part in (".", "..") for part in root.parts):
        raise _placement_error(root, unsafe_code)
    prefix = root
    missing = []
    while True:
        try:
            os.lstat(prefix)
            break
        except (FileNotFoundError, NotADirectoryError) as exc:
            if prefix.parent == prefix:
                raise _placement_error(root, unsafe_code) from exc
            missing.append(prefix.name)
            prefix = prefix.parent
        except (OSError, ValueError) as exc:
            raise _placement_error(root, unsafe_code) from exc
    try:
        physical = prefix.resolve(strict=True)
        directory = not missing or stat.S_ISDIR(os.stat(physical).st_mode)
    except (OSError, RuntimeError, ValueError) as exc:
        raise _placement_error(root, unsafe_code) from exc
    if not directory:
        raise _placement_error(root, unsafe_code)
    return physical.joinpath(*reversed(missing))


def _git_component(part):
    return part.split(":")[0].rstrip(". ").casefold() == ".git"


def in_git_worktree(root: Path, *, unsafe_code="unsafe_store") -> bool:
    """Check reserved components and physical ancestors; uncertainty raises unsafe_code."""
    if any(_git_component(part) for part in root.parts):
        return True
    physical = resolve_placement_path(root, unsafe_code=unsafe_code)
    if any(_git_component(part) for part in physical.parts):
        return True
    for ancestor in (physical, *physical.parents):
        try:
            os.lstat(ancestor / ".git")
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError) as exc:
            raise _placement_error(root, unsafe_code) from exc
        return True
    return False



def _private(info, directory=False):
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    mode = 0o700 if directory else 0o600
    if not expected(info.st_mode) or (not directory and info.st_nlink != 1):
        raise ManagerError("unsafe_store")
    if os.name == "posix" and (stat.S_IMODE(info.st_mode) != mode or info.st_uid != os.getuid()):
        raise ManagerError("unsafe_store")


def _sync_directory(path):
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _FLAGS)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _event_time_field(row):
    kind = row.get("kind")
    return _EVENT_TIMES.get(kind) if type(kind) is str else None


def _check_event_time(row):
    present = _TIME_FIELDS.intersection(row)
    if not present:
        return  # Pre-timestamp audit history remains valid.
    field = _event_time_field(row)
    if present != {field}:
        raise ValueError("invalid event time field")
    value = row[field]
    if type(value) is not str or len(value) != 32 or not value.endswith("+00:00") \
            or datetime.fromisoformat(value).isoformat(timespec="microseconds") != value:
        raise ValueError("invalid event time")


class ManagerStore:
    def __init__(self, root: Path, forbidden_roots=()):
        raw = Path(root)
        if not raw.is_absolute() or ".." in raw.parts:
            raise ManagerError("unsafe_store")
        self.root = raw
        self.forbidden_roots = tuple(Path(item).resolve() for item in forbidden_roots)

    def _placement(self):
        for forbidden in self.forbidden_roots:
            if self.root == forbidden or forbidden in self.root.parents or self.root in forbidden.parents:
                raise ManagerError("store_in_worktree")
        # Placement protects audit history from worktree cleanup, regardless of
        # the operator's ceiling for workspace discovery.
        if in_git_worktree(self.root):
            raise ManagerError("store_in_worktree")

    def _check(self, create=False):
        self._placement()
        for path in reversed((self.root, *self.root.parents)):
            try:
                info = path.lstat()
            except FileNotFoundError:
                if not create:
                    return False
                try:
                    path.mkdir(mode=0o700)
                    _sync_directory(path.parent)
                except FileExistsError:
                    pass  # Another writer may create this same directory under its lock.
                info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or path.resolve() != path:
                raise ManagerError("unsafe_store")
        _private(self.root.lstat(), directory=True)
        for name in ("audit.lock", "audit.jsonl"):
            try:
                _private((self.root / name).lstat())
            except FileNotFoundError:
                pass
        return True

    def _anchor_check(self, chain):
        self._placement()
        for path, identity in chain:
            try:
                info = path.lstat()
            except OSError as exc:
                raise ManagerError("unsafe_store") from exc
            if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != identity:
                raise ManagerError("unsafe_store")

    def _entries(self, directory):
        for name in ("audit.lock", "audit.jsonl"):
            try:
                _private(os.stat(name, dir_fd=directory, follow_symlinks=False))
            except FileNotFoundError:
                pass

    @contextmanager
    def _anchor(self, create=False):
        self._placement()
        if os.name != "posix":
            if not self._check(create=create):
                yield None
                return
            yield None, ()
            return
        paths = list(reversed((self.root, *self.root.parents)))

        def chain_for(observations):
            return [(path, info[:2]) for path, info in zip(paths, observations)]

        def missing(parent, part, observations):
            if not create:
                raise ConfinedFileError("missing")
            self._anchor_check(chain_for(observations))
            try:
                os.mkdir(part, mode=0o700, dir_fd=parent)
                os.fsync(parent)
            except FileExistsError:
                pass

        held = None
        try:
            # A missing-directory handler is registered only when this call will
            # create. A read maps the walk's missing result to an empty anchor
            # and does not require descriptor-relative mkdir.
            with open_directory(os.open, self.root, policy=lambda info: _private(info, directory=True),
                                on_missing=missing if create else None,
                                close_fd=os.close, stat_fd=os.fstat, stat_entry=os.stat) as held:
                directory, chain = held.fd, chain_for(held.observations)
                self._anchor_check(chain)
                self._entries(directory)
                yield directory, chain
        except ConfinedFileError as exc:
            if exc.directory_anchor is not held:
                raise
            if exc.reason == "missing" and not create and exc.directory_stage in ("open", "create"):
                yield None
                return
            if exc.os_error is not None and exc.directory_stage not in ("open", "verify"):
                raise exc.os_error from None
            raise ManagerError("unsafe_store") from exc

    @contextmanager
    def _lock_at(self, anchor):
        directory, chain = anchor
        kwargs = {"dir_fd": directory} if directory is not None else {}
        try:
            with storage.file_lock(self.root / "audit.lock", timeout=5.0, **kwargs):
                if directory is None:
                    self._check()
                else:
                    self._anchor_check(chain)
                    self._entries(directory)
                yield anchor
        except LockTimeoutError as exc:
            raise ManagerError("store_busy") from exc
        except PathTraversalError as exc:
            raise ManagerError("unsafe_store") from exc

    @contextmanager
    def _locked(self):
        with self._anchor(create=True) as anchor, self._lock_at(anchor):
            yield anchor

    @contextmanager
    def _audit(self, flags, anchor):
        directory, chain = anchor
        if directory is not None:
            self._anchor_check(chain)
        fd = None
        try:
            target = "audit.jsonl" if directory is not None else self.root / "audit.jsonl"
            kwargs = {"dir_fd": directory} if directory is not None else {}
            fd = os.open(target, flags | _FLAGS, 0o600, **kwargs)
            _private(os.fstat(fd))
            yield fd
        finally:
            if fd is not None:
                os.close(fd)

    def _read(self, anchor):
        try:
            with self._audit(os.O_RDONLY, anchor) as fd:
                size = os.fstat(fd).st_size
                if size > MAX_AUDIT_BYTES:
                    raise ManagerError("audit_limit")
                # read_capped permits one overflow byte. Stop at the captured
                # size so a later append cannot extend this snapshot.
                raw = read_capped(fd, size - 1) if size else b""
        except FileNotFoundError:
            return []
        if len(raw) != size or (raw and not raw.endswith(b"\n")):
            raise ManagerError("audit_corrupt")
        rows = []
        previous = "0" * 64
        start = 0
        while start < size:
            end = raw.find(b"\n", start, start + MAX_ROW_BYTES)
            if end == -1:
                raise ManagerError("audit_limit")
            try:
                row = strict_loads(raw[start:end])
                if not isinstance(row, dict) or not _RESERVED <= set(row) \
                        or type(row["seq"]) is not int or row["seq"] != len(rows) + 1 \
                        or row["prev"] != previous or not isinstance(row["hash"], str) \
                        or not _SHA.fullmatch(row["hash"]):
                    raise ValueError("invalid envelope")
                body = {key: value for key, value in row.items() if key != "hash"}
                if hashlib.sha256(canonical(body)).hexdigest() != row["hash"]:
                    raise ValueError("invalid chain")
                _check_event_time(row)
            except (ValueError, UnicodeError, RecursionError) as exc:
                raise ManagerError("audit_corrupt") from exc
            rows.append(row)
            previous = row["hash"]
            start = end + 1
        return rows

    def read(self, *, lock=True):
        """Read a verified audit snapshot. Read-only observers can bypass the lock."""
        try:
            with self._anchor() as anchor:
                if anchor is None:
                    return []
                directory, chain = anchor
                if lock:
                    try:
                        if directory is None:
                            (self.root / "audit.jsonl").stat()
                        else:
                            os.stat("audit.jsonl", dir_fd=directory, follow_symlinks=False)
                    except FileNotFoundError:
                        return []
                with self._lock_at(anchor) if lock else nullcontext():
                    rows = self._read(anchor)
                if not lock and directory is not None:
                    self._anchor_check(chain)
                return rows
        except OSError as exc:
            if lock:
                raise
            raise ManagerError("unsafe_store") from exc

    def _event(self, payload, rows):
        if type(payload) is not dict or _RESERVED.intersection(payload) or _TIME_FIELDS.intersection(payload):
            raise ManagerError("invalid_event")
        row = {**payload, "seq": len(rows) + 1, "prev": rows[-1]["hash"] if rows else "0" * 64}
        try:
            field = _event_time_field(row)
            if field is not None:
                row[field] = datetime.now(timezone.utc).isoformat(timespec="microseconds")
            row["hash"] = hashlib.sha256(canonical(row)).hexdigest()
            raw = canonical(row) + b"\n"
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise ManagerError("invalid_event") from exc
        if len(raw) > MAX_ROW_BYTES:
            raise ManagerError("audit_limit")
        return row, raw

    def _append(self, payload, rows, anchor):
        row, raw = self._event(payload, rows)
        with self._audit(os.O_RDWR | os.O_CREAT | os.O_APPEND, anchor) as fd:
            if os.fstat(fd).st_size + len(raw) > MAX_AUDIT_BYTES:
                raise ManagerError("audit_limit")
            offset = 0
            while offset < len(raw):
                written = os.write(fd, raw[offset:])
                if written <= 0:
                    raise OSError("manager audit write made no progress")
                offset += written
            os.fsync(fd)
        if anchor[0] is None:
            _sync_directory(self.root)
            self._check()
        else:
            os.fsync(anchor[0])
            self._anchor_check(anchor[1])
            self._entries(anchor[0])
        return row

    def transaction(self, callback):
        with self._locked() as anchor:
            rows = self._read(anchor)
            payload, result = callback(copy.deepcopy(rows))
            if self._read(anchor) != rows:
                raise ManagerError("audit_conflict")
            if payload is not None:
                self._append(payload, rows, anchor)
            return result

    def append(self, payload):
        with self._locked() as anchor:
            return self._append(payload, self._read(anchor), anchor)
