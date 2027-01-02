"""Mailbox storage: held roots, bounded reads, exclusive publication and locks.

Only owner-selected roots are trusted; components open relative to held parents
with O_NOFOLLOW. Reads never create state; only singly linked regular files are
readable, and exact staging names vanishing before first stat are ignored.
"""
from contextlib import contextmanager, nullcontext
import errno
from functools import partial
import hashlib
import os
from pathlib import Path
import stat
from threading import Lock, local
import uuid
import weakref
try:
    import pwd
except ImportError:
    pwd = None

from aegis_core.workspace.layout import UserLayout
from aegis_core.storage_confined import ConfinedFileError, open_directory
from aegis_core.team_mailbox_refusals import rebuild_mailbox_refusal
from aegis_core.team_mailbox_primitives import (
    BusyError, LockAdvice, LockReleaseWarning, MAX_BYTES, MAX_RECORDS, MAX_RELEASE_WARNINGS, MAX_STATUS_EVIDENCE_BYTES,
    MailboxRefusal, SHA256, SLUG, lock_path, matching, render_mailbox_refusal, require, safe_path, strict_json,
    validate_warnings,
)

__all__ = ["Store", "descriptor_supported", "initialize_store"]


class _LockReservation:
    def __init__(self):
        self.advice = None

    def prepare(self, path):
        if self.advice is None:
            self.advice = LockAdvice(path)
        return self.advice


def descriptor_supported():
    names = {function.__name__ for function in os.supports_dir_fd}
    return (os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
            and {"open", "mkdir", "link", "unlink", "stat", "rmdir"} <= names and os.scandir in os.supports_fd)


@contextmanager
def refusals():
    try:
        yield
    except OSError as error:
        reason = {errno.ENOENT: "missing", errno.EEXIST: "exists", errno.ELOOP: "unsafe_path",
                  errno.ENOTDIR: "unsafe_path"}.get(error.errno, "io")
        raise MailboxRefusal(reason) from None


def _close_all(descriptors):
    for fd in descriptors:
        try:
            os.close(fd)
        except OSError:
            pass

class _DetachedPrefix(Exception):
    """The held prefix was removed. Carry its lexical parent's path and sampled identity."""


class _ChangedPrefix(Exception):
    """A held directory no longer matches a component of its lexical path."""


def _verify_prefix(path, fd, parent, ancestors):
    """Borrow the selected fd and consume the parent fd while checking names back to the root."""
    selected = fd
    try:
        for expected_parent in reversed(ancestors):
            if parent is None:
                parent, _ = _open_absolute(Path(".."), relative_to=fd)
            if not os.path.samestat(os.fstat(parent), expected_parent):
                raise _ChangedPrefix()
            named = _optional_stat(parent, path.name)
            held = os.fstat(fd)
            if named is not None and not os.path.samestat(named, held):
                raise _ChangedPrefix()
            if held.st_nlink == 0:
                raise _DetachedPrefix(path.parent, expected_parent)
            if named is None:
                raise _ChangedPrefix()
            previous, fd, parent = fd, parent, None
            if previous != selected:
                os.close(previous)
            path = path.parent
    finally:
        _close_all(owned for owned in (fd, parent) if owned is not None and owned != selected)


def _open_absolute(path, *, allow_missing=False, relative_to=None, verify_names=False, retry_identity=None):
    """Open from the filesystem root, or take the fixed parent step used by verification."""
    if not allow_missing and relative_to is None and not verify_names and retry_identity is None:
        try:
            with open_directory(os.open, path, leaf_only=True, close_fd=os.close,
                                stat_fd=os.fstat, stat_entry=os.stat) as held:
                return held.detach(), path
        except ConfinedFileError as error:
            if error.os_error is not None:
                raise error.os_error from None
            reason = {"unsupported": "unsupported_platform", "invalid_path": "unsafe_path",
                      "unsafe": "unsafe_path"}.get(error.reason, "io")
            raise MailboxRefusal(reason) from None
    ancestors = []
    parent = None
    fd = os.open(path.parts[0], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=relative_to)
    try:
        for component in path.parts[1:]:
            try:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not allow_missing:
                    raise
                break
            previous, parent, fd = parent, fd, child
            if previous is not None:
                os.close(previous)
            if allow_missing or verify_names:
                ancestors.append(os.fstat(parent))
            else:
                os.close(parent)
                parent = None
        # A retry must reach the sampled parent itself, even if a higher prefix exists.
        if retry_identity is not None and (len(ancestors) + 1 != len(path.parts)
                                           or not os.path.samestat(os.fstat(fd), retry_identity)):
            raise _ChangedPrefix()
        if allow_missing:
            path = Path(*path.parts[:len(ancestors) + 1])
        if allow_missing or verify_names:
            held_parent, parent = parent, None
            _verify_prefix(path, fd, held_parent, ancestors)
        if allow_missing and _private_directory(fd).st_nlink == 0:
            require(bool(ancestors), reason="missing")
            raise _DetachedPrefix(path.parent, ancestors[-1])
        return fd, path
    except BaseException:
        os.close(fd)
        raise
    finally:
        if parent is not None:
            _close_all((parent,))


def _open_prefix(path, before_retry):
    retry_identity = None
    while True:
        try:
            return _open_absolute(path, allow_missing=True, retry_identity=retry_identity)
        except _ChangedPrefix:
            raise MailboxRefusal("unsafe_path") from None
        except _DetachedPrefix as detached:
            # Each retry removes at least one component from the bounded input path.
            path, retry_identity = detached.args
            if before_retry is not None:
                before_retry()

def _regular(info):
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, reason="unsafe_path")

_STAGING_PREFIX, _STAGING_MARKS = ".pending-", "0123456789abcdef"

def _exact_staging_name(name):
    return (type(name) is str and len(name) == 41 and name.startswith(_STAGING_PREFIX)
            and all(ch in _STAGING_MARKS for ch in name[len(_STAGING_PREFIX):]))

def _optional_stat(parent, name):
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None

def _ctime_key(info):
    ns = getattr(info, "st_ctime_ns", None)
    return (int(info.st_ctime * 1000000000) if ns is None else int(ns)) & ((1 << 64) - 1)

def _census(parent, raw_limit):
    with os.scandir(parent) as scanned:
        names = []
        for entry in scanned:
            require(len(names) < raw_limit, reason="too_large")
            names.append(entry.name)
    present, seen = 0, set()
    for name in names:
        info = _optional_stat(parent, name)
        if info is None:
            require(_exact_staging_name(name), reason="missing")
            continue
        _regular(info)
        key = (info.st_dev, info.st_ino)
        require(key not in seen, reason="unsafe_path")
        seen.add(key)
        require(present < MAX_RECORDS, reason="too_large")
        present += 1
        yield name

def _sample(parent, name, observed):
    _regular(observed)
    current = _optional_stat(parent, name)
    require(current is not None and os.path.samestat(current, observed), reason="unsafe_path")
    _regular(current)
    return current

def _verify_read(parent, name, before, after, size):
    require(os.path.samestat(before, after), reason="unsafe_path")
    # Re-stat the directory entry after reading so loss, replacement or extra links refuse unsafe_path.
    _sample(parent, name, after)
    require(size == before.st_size and
            (before.st_mode, before.st_size, before.st_mtime_ns, _ctime_key(before)) ==
            (after.st_mode, after.st_size, after.st_mtime_ns, _ctime_key(after)),
            reason="invalid_record")

def _private_directory(fd, *, mode=None):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and not info.st_mode & 0o022 and (mode is None or stat.S_IMODE(info.st_mode) == mode),
            reason="unsafe_path")
    return info

def _account_home():
    require(pwd is not None, reason="missing")
    try:
        record = pwd.getpwuid(os.geteuid())
    except (KeyError, OSError):
        raise MailboxRefusal("missing") from None
    home = getattr(record, "pw_dir", None)
    require(type(home) is str and bool(home), reason="missing")
    try:
        return safe_path(home)
    except MailboxRefusal as error:
        render_mailbox_refusal(error)
        raise MailboxRefusal("missing") from None

def _emit(fd, raw):
    view = memoryview(raw)
    while view:
        count = os.write(fd, view)
        require(count > 0, reason="io")
        view = view[count:]

def _write(fd, raw):
    _emit(fd, raw)
    os.fsync(fd)


class _WitnessStage(str):
    """A synchronous host port can write only through its live stage descriptor."""
    def __new__(cls, path, store, fd):
        stage = super().__new__(cls, str(path))
        stage.store, stage.fd = store, fd
        return stage

    def _publish(self, raw, sha256):
        store = self.store
        require(getattr(store._local, "stage", None) is self and self.fd in getattr(store._local, "directories", ())
                and getattr(store._local, "evidence", None) is not None)
        path = Path(self) / (sha256 + ".status")
        if not store.exists(path, parent=self.fd):
            store.publish(path, raw, limit=MAX_STATUS_EVIDENCE_BYTES, parent=self.fd)
        require(hashlib.sha256(store.read(path, limit=MAX_STATUS_EVIDENCE_BYTES, parent=self.fd)).hexdigest() == sha256)
        return str(path)


class Store:
    """Use as a context or close explicitly. Paths are lexical names under held roots."""
    def __init__(self, root, *, delivery_roots=()):
        self._initialize(root, delivery_roots=delivery_roots, parent_anchor=False)
    @classmethod
    def from_parent(cls, parent, *, allow_missing=False, before_retry=None):
        """Bind a parent or its existing prefix, checking before each detached-prefix retry."""
        require(type(allow_missing) is bool)
        require(before_retry is None or allow_missing and callable(before_retry))
        store = cls.__new__(cls)
        store._initialize(parent, delivery_roots=(), parent_anchor=True, allow_missing=allow_missing,
                          before_retry=before_retry)
        return store
    @staticmethod
    def directory_name_status(path, held):
        """Return verified, moved or unverified for an absolute name and borrowed directory."""
        if not descriptor_supported():
            return "unverified"
        path = safe_path(path)
        require(type(held) is int and held >= 0)
        named = None
        try:
            named, _ = _open_absolute(path, verify_names=True)
            info = os.fstat(named)
            if info.st_nlink == 0 or not os.path.samestat(info, os.fstat(held)):
                return "moved"
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                return "unverified"
            return "verified"
        except (_ChangedPrefix, _DetachedPrefix):
            return "moved"
        except OSError as error:
            return "moved" if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP) else "unverified"
        finally:
            if named is not None:
                _close_all((named,))
    def _initialize(self, root, *, delivery_roots, parent_anchor, allow_missing=False, before_retry=None):
        require(descriptor_supported(), reason="unsupported_platform")
        self.root, self._parent_anchor = safe_path(root), parent_anchor
        require(type(delivery_roots) in (tuple, list) and len(delivery_roots) <= 256)
        self.delivery_roots = tuple(safe_path(path) for path in delivery_roots)
        self.fd = self.parent_fd = None
        self._local, self.warnings, self._warnings_guard, self._warning_reservations = local(), [], Lock(), 0
        try:
            with refusals():
                if allow_missing:
                    self.fd, self.root = _open_prefix(self.root, before_retry)
                else:
                    self.parent_fd, _ = _open_absolute(self.root if parent_anchor else self.root.parent)
                    _private_directory(self.parent_fd)
                    if parent_anchor:
                        before = os.fstat(self.parent_fd)
                        self.fd, _ = _open_absolute(self.root)
                        require(os.path.samestat(before, os.fstat(self.fd)), reason="unsafe_path")
                    else:
                        self.fd = os.open(self.root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.parent_fd)
                    _private_directory(self.fd)
            owned = (self.fd,) if self.parent_fd is None else (self.fd, self.parent_fd)
            self._finalizer = weakref.finalize(self, _close_all, owned)
        except BaseException:
            _close_all(fd for fd in (self.fd, self.parent_fd) if fd is not None)
            self.fd = self.parent_fd = None
            raise
    def __enter__(self):
        require(self.fd is not None, reason="closed")
        return self
    def __exit__(self, *error):
        self.close()
    def close(self):
        if self.fd is not None:
            self._finalizer()
            self.fd = self.parent_fd = None
    def _parts(self, path):
        require(self.fd is not None, reason="closed")
        path = safe_path(path)
        try:
            return self.fd, path.relative_to(self.root).parts
        except ValueError:
            require(not self._parent_anchor, reason="unsafe_path")
            try:
                return self.parent_fd, path.relative_to(self.root.parent).parts
            except ValueError:
                raise MailboxRefusal("unsafe_path") from None
    @contextmanager
    def creation(self, kind):
        require(type(kind) is str and kind in ("mailbox", "delivery-ledger", "evidence-destination"))
        previous = getattr(self._local, "creation_kind", "evidence-destination")
        self._local.creation_kind = kind
        try:
            yield
        finally:
            self._local.creation_kind = previous
    def _leaf_only(self):
        return getattr(self._local, "creation_kind", "evidence-destination") == "evidence-destination"
    @contextmanager
    def _warning_listener(self, warnings):
        validate_warnings(warnings, limit=MAX_RELEASE_WARNINGS)
        previous = getattr(self._local, "warning_listeners", ())
        if warnings is None or warnings is self.warnings or any(warnings is sink for sink in previous):
            yield
            return
        self._local.warning_listeners = (*previous, warnings)
        try:
            yield
        finally:
            self._local.warning_listeners = previous
    def drain_warnings(self):
        with self._warnings_guard:
            result = self.warnings[:]
            self.warnings.clear()
            return result
    @contextmanager
    def _release_slot(self, path, reservation=None):
        current = getattr(self._local, "release_slot", None)
        if current is not None and current["advice"].path == path:
            yield current
            return
        with self._warnings_guard:
            require(len(self.warnings) + self._warning_reservations < MAX_RELEASE_WARNINGS, reason="too_large")
            for sink in getattr(self._local, "warning_listeners", ()):
                require(len(sink) + self._warning_reservations < MAX_RELEASE_WARNINGS, reason="too_large")
            self._warning_reservations += 1
        slot = None
        try:
            advice = LockAdvice(path) if reservation is None else reservation.prepare(path)
            slot = {"advice": advice, "warning": LockReleaseWarning(path).as_dict(advice=advice), "recorded": False}
            self._local.release_slot = slot
            yield slot
        finally:
            self._local.release_slot = current
            with self._warnings_guard:
                if slot is None or not slot["recorded"]:
                    self._warning_reservations -= 1
    def _record_release_warning(self, slot):
        with self._warnings_guard:
            if slot["recorded"]:
                return
            self.warnings.append(slot["warning"])
            self._warning_reservations -= 1
            slot["recorded"] = True
        for sink in getattr(self._local, "warning_listeners", ()):
            sink.append(slot["warning"])
    @contextmanager
    def evidence_transaction(self, warnings=None):
        with self._warning_listener(warnings):
            transaction = getattr(self._local, "evidence", None)
            if transaction is not None:
                yield transaction
                return
            transaction = {"committed": False}
            with self.owner_lock(transaction):
                self._local.evidence = transaction
                try:
                    yield transaction
                    transaction["committed"] = True
                finally:
                    self._local.evidence = None
    @contextmanager
    def _mutation_directory(self, path, create, **options):
        with self.evidence_transaction():
            if (create and not options.get("exclusive") and self._leaf_only()
                    and path not in (self.root, self.root.parent) and options.get("parent") is None):
                options.pop("parent", None)
                with self.directory(path.parent) as parent:
                    with self.directory(path, create=True, parent=parent, **options) as fd:
                        yield fd
            else:
                with self.directory(path, create=create, **options) as fd:
                    yield fd
    def _directory_parts(self, path, create, verification, temporary, temporary_parent, parent, held):
        require(verification is None or type(verification) is dict and not create)
        base, parts = self._parts(path)
        active = getattr(self._local, "directories", set())
        require(type(held) is bool and (not held or parent is not None))
        if parent is not None:
            require(type(parent) is int and parent in active and temporary_parent is None)
            base, parts = parent, () if held else (safe_path(path).name,)
        if temporary_parent is not None:
            require(temporary and type(temporary_parent) is int and temporary_parent in active and not held)
            base, parts = temporary_parent, (safe_path(path).name,)
        require(not temporary or temporary_parent is not None or create and safe_path(path).parent == self.root)
        return base, parts, active
    @contextmanager
    def directory(self, path, create=False, *, verification=None, temporary=False, undo=None, temporary_parent=None,
                  parent=None, held=False, exclusive=False):
        """Bind a directory, optionally claiming a direct child of the selected parent."""
        path = safe_path(path)
        require(type(exclusive) is bool and (not exclusive or (
            create and self._parent_anchor and path.parent == self.root
            and path != self.root and parent is None and temporary_parent is None)))
        if (create or temporary or undo is not None) and (getattr(self._local, "evidence", None) is None or
                create and not exclusive and self._leaf_only() and path not in (self.root, self.root.parent) and parent is None):
            with self._mutation_directory(path, create, verification=verification, temporary=temporary,
                                          undo=undo, temporary_parent=temporary_parent, parent=parent, held=held,
                                          exclusive=exclusive) as fd:
                yield fd
            return
        base, parts, active = self._directory_parts(path, create, verification, temporary, temporary_parent, parent, held)
        with refusals():
            fd, created, failed, ready = os.dup(base), [], True, False
            try:
                _private_directory(fd)
                if verification is not None:
                    info = os.fstat(fd)
                    verification.update(path=safe_path(path), chain=[(info.st_dev, info.st_ino)], names=[], tail=())
                for index, component in enumerate(parts):
                    if create:
                        anchor = os.dup(fd)
                        try:
                            os.mkdir(component, 0o700, dir_fd=fd)
                        except FileExistsError:
                            os.close(anchor)
                            if exclusive:
                                raise
                        except BaseException:
                            os.close(anchor)
                            raise
                        else:
                            created.append((anchor, component))
                    try:
                        child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    except FileNotFoundError:
                        if verification is None:
                            raise
                        verification["tail"] = parts[index:]
                        break
                    parent, fd = fd, child
                    os.close(parent)
                    _private_directory(fd)
                    if verification is not None:
                        info = os.fstat(fd)
                        verification["chain"].append((info.st_dev, info.st_ino))
                        verification["names"].append(component)
                require(not temporary or temporary_parent is not None or len(created) == 1, reason="exists")
                self._local.directories = active | {fd}
                ready = True
                yield fd
                failed = False
            finally:
                try:
                    if failed and undo is not None:
                        for name in reversed(undo):
                            os.unlink(name, dir_fd=fd)
                    if temporary and ready:
                        with os.scandir(fd) as entries:
                            for entry in entries:
                                if entry.is_dir(follow_symlinks=False):
                                    with self.directory(safe_path(path) / entry.name, temporary=True, temporary_parent=fd):
                                        pass
                                else:
                                    os.unlink(entry.name, dir_fd=fd)
                        if temporary_parent is not None:
                            os.rmdir(parts[0], dir_fd=base)
                        else:
                            os.rmdir(created[-1][1], dir_fd=created[-1][0])
                            failed = False
                    if failed:
                        for parent, name in reversed(created):
                            os.rmdir(name, dir_fd=parent)
                finally:
                    self._local.directories = getattr(self._local, "directories", set()) - {fd}
                    _close_all((fd, *(parent for parent, _name in created)))
    def mkdir(self, path):
        with self.directory(path, create=True):
            pass
    def disjoint_directories(self, first, second):
        left, right = {}, {}
        def inside(parent, child):
            if parent["path"] == child["path"] or parent["path"] in child["path"].parents:
                return True
            anchor = parent["chain"][-1]
            if anchor not in child["chain"]:
                return False
            index = child["chain"].index(anchor)
            suffix = tuple(child["names"][index:]) + child["tail"]
            return suffix[:len(parent["tail"])] == parent["tail"]
        with self.directory(first, verification=left), self.directory(second, verification=right):
            require(not inside(left, right) and not inside(right, left))
    def exists(self, path, *, parent=None):
        path = safe_path(path)
        require(parent is None or type(parent) is int and parent in getattr(self._local, "directories", ()))
        try:
            with self.directory(path.parent) if parent is None else nullcontext(parent) as parent, refusals():
                info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    require(not info.st_mode & 0o022, reason="unsafe_path")
                else:
                    _regular(info)
                return True
        except MailboxRefusal as error:
            if render_mailbox_refusal(error)["reason"] == "missing":
                return False
            raise rebuild_mailbox_refusal(error) from None
    def entries(self, path, *, missing=False, parent=None):
        path, opened = safe_path(path), False
        require(parent is None or type(parent) is int and parent in getattr(self._local, "directories", ()))
        try:
            with self.directory(path) if parent is None else nullcontext(parent) as parent:
                opened = True
                with refusals():
                    return [path / name for name in sorted(_census(parent, MAX_RECORDS + 1))]
        except MailboxRefusal as error:
            if missing and render_mailbox_refusal(error)["reason"] == "missing" and not opened:
                return []
            raise rebuild_mailbox_refusal(error) from None
    def append_inventory(self, parent, *, raw_limit, record_pattern):
        """Count validated entries and identify staging names under the caller's writer lock."""
        require(type(parent) is int and parent in getattr(self._local, "directories", ()), reason="unsafe_path")
        require(type(raw_limit) is int and 0 <= raw_limit <= MAX_RECORDS + 1)
        count, pending, valid_names = 0, [], True
        with refusals():
            for name in _census(parent, raw_limit):
                count += 1
                if _exact_staging_name(name):
                    pending.append(name)
                elif record_pattern.fullmatch(name) is None:
                    valid_names = False
        return count, pending, valid_names
    def require_room(self, directory, needed=1):
        require(type(needed) is int and 0 <= needed <= MAX_RECORDS)
        directory = safe_path(directory)
        entries = self.entries(directory, missing=True)
        owned_lock = (str(directory) in getattr(self._local, "held", ())
                      and any(path.name == ".write.lock" for path in entries))
        require(len(entries) - int(owned_lock) + needed <= MAX_RECORDS, reason="too_large")
    def admit(self, path, raw, retained_bytes, max_bytes):
        require(type(raw) is bytes and type(retained_bytes) is int and type(max_bytes) is int)
        require(0 <= retained_bytes <= max_bytes and len(raw) <= MAX_BYTES
                and retained_bytes + len(raw) <= max_bytes, reason="too_large")
        self.require_room(safe_path(path).parent)
    def read(self, path, *, limit=MAX_BYTES, parent=None):
        require(type(limit) is int and 0 <= limit <= 67108864)
        path = safe_path(path)
        require(parent is None or type(parent) is int and parent in getattr(self._local, "directories", ()))
        with self.directory(path.parent) if parent is None else nullcontext(parent) as parent, refusals():
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            try:
                before = os.fstat(fd)
                _sample(parent, path.name, before)
                require(before.st_size <= limit, reason="too_large")
                raw = bytearray()
                while len(raw) <= limit:
                    chunk = os.read(fd, min(8192, limit + 1 - len(raw)))
                    if not chunk:
                        break
                    raw.extend(chunk)
                require(len(raw) <= limit, reason="too_large")
                _verify_read(parent, path.name, before, os.fstat(fd), len(raw))
                return bytes(raw)
            finally:
                os.close(fd)
    def read_json(self, path):
        return strict_json(self.read(path))
    def _mutation_publish(self, path, raw, limit, parent, undo):
        undo = [] if undo is None else undo
        with self.evidence_transaction():
            with self.directory(path.parent, create=parent is None, undo=undo,
                                parent=parent, held=parent is not None) as directory:
                self.publish(path, raw, limit=limit, parent=directory, undo=undo)
    def publish(self, path, raw, *, limit=MAX_BYTES, parent=None, undo=None):
        require(type(raw) is bytes and type(limit) is int)
        require(len(raw) <= limit <= 67108864, reason="too_large")
        path = safe_path(path)
        require(parent is None or type(parent) is int and parent in getattr(self._local, "directories", ()))
        if getattr(self._local, "evidence", None) is None or parent is None or undo is None:
            return self._mutation_publish(path, raw, limit, parent, undo)
        with refusals():
            pending = _STAGING_PREFIX + uuid.uuid4().hex
            fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            try:
                try:
                    _write(fd, raw)
                finally:
                    os.close(fd)
                os.link(pending, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                if undo is not None:
                    undo.append(path.name)
            finally:
                os.unlink(pending, dir_fd=parent)
            os.fsync(parent)
    @contextmanager
    def witness_stage(self, path, parent):
        capability = _WitnessStage(path, self, parent)
        self._local.stage = capability
        try:
            yield capability
        finally:
            self._local.stage = None
    @contextmanager
    def owner_lock(self, transaction):
        path = safe_path(UserLayout(_account_home()).aegis_dir)
        with refusals():
            parent, _ = _open_absolute(path)
            try:
                _private_directory(parent, mode=0o700)
                self._local.directories = getattr(self._local, "directories", set()) | {parent}
                self._local.owner = (path, parent)
                with self.publication_lock(path, transaction, parent=parent, owner=True):
                    yield
            finally:
                self._local.directories = getattr(self._local, "directories", set()) - {parent}
                self._local.owner = None
                _close_all((parent,))
    @contextmanager
    def witness_lock(self, directory, transaction):
        directory = safe_path(directory)
        with self.directory(directory.parent) as parent:
            with self.publication_lock(directory.parent, transaction, destination=directory, parent=parent):
                yield parent
    @contextmanager
    def publication_lock(self, directory, transaction, *, destination=None, parent=None, owner=False):
        with self._release_slot(lock_path(directory, destination, owner=owner)) as slot:
            completed = False
            try:
                with self.lock(directory, destination=destination, parent=parent, owner=owner):
                    yield
                    completed = True
            except (MailboxRefusal, OSError) as error:
                if completed:
                    self._record_release_warning(slot)
                if isinstance(error, MailboxRefusal):
                    if not completed or not transaction["committed"]:
                        raise rebuild_mailbox_refusal(error) from None
                    render_mailbox_refusal(error)
                elif not completed or not transaction["committed"]:
                    raise
    def publish_status_evidence(self, directory, raw, sha256, *, warnings=None):
        validate_warnings(warnings, limit=MAX_RELEASE_WARNINGS)
        require(type(raw) is bytes)
        require(len(raw) <= MAX_STATUS_EVIDENCE_BYTES, reason="too_large")
        matching(sha256, SHA256, "status digest")
        require(hashlib.sha256(raw).hexdigest() == sha256)
        if isinstance(directory, _WitnessStage):
            return directory._publish(raw, sha256)
        path, undo = safe_path(directory) / (sha256 + ".status"), []
        with self.creation("evidence-destination"), self.evidence_transaction(warnings), self.directory(path.parent, create=True, undo=undo) as parent:
            if self.exists(path, parent=parent):
                require(hashlib.sha256(self.read(path, limit=MAX_STATUS_EVIDENCE_BYTES, parent=parent)).hexdigest() == sha256)
            else:
                self.publish(path, raw, limit=MAX_STATUS_EVIDENCE_BYTES, parent=parent, undo=undo)
        return str(path)
    def lock_reservation(self, directory):
        """Return an attempt factory with display advice scoped to this wait."""
        return partial(self.lock, directory, _reservation=_LockReservation())

    @contextmanager
    def lock(self, directory, create=False, *, destination=None, parent=None, owner=False, _reservation=None):
        require(_reservation is None or type(_reservation) is _LockReservation)
        directory = safe_path(directory)
        if not owner and getattr(self._local, "evidence", None) is None:
            with self.evidence_transaction():
                with self.lock(directory, create=create, destination=destination, parent=parent, _reservation=_reservation):
                    yield
            return
        require(not owner or getattr(self._local, "owner", None) == (directory, parent))
        path = lock_path(directory, destination, owner=owner)
        name, key = path.name, str(directory if destination is None and not owner else path)
        held = getattr(self._local, "held", set())
        require(parent is None or type(parent) is int and parent in getattr(self._local, "directories", ()))
        if key in held:
            yield
            return
        with self._release_slot(path, _reservation) as slot:
            with self.directory(directory, create=create) if parent is None else nullcontext(parent) as parent, refusals():
                try:
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
                except FileExistsError:
                    try:
                        _regular(os.stat(name, dir_fd=parent, follow_symlinks=False))
                    except FileNotFoundError:
                        pass
                    raise BusyError(slot["advice"]) from None
                completed = False
                try:
                    os.close(fd)
                    self._local.held = held | {key}
                    yield
                    completed = True
                finally:
                    self._local.held = getattr(self._local, "held", set()) - {key}
                    try:
                        os.unlink(name, dir_fd=parent)
                    except (MailboxRefusal, OSError) as error:
                        self._record_release_warning(slot)
                        if isinstance(error, MailboxRefusal):
                            if not completed:
                                raise rebuild_mailbox_refusal(error) from None
                            render_mailbox_refusal(error)
                        elif not completed:
                            raise


def initialize_store(root, raw, folders):
    """Claim the root exclusively under its selected parent and roll back on failure."""
    require(descriptor_supported(), reason="unsupported_platform")
    root = safe_path(root)
    require(type(raw) is bytes and len(raw) <= MAX_BYTES, reason="too_large")
    require(type(folders) is list and len(folders) <= MAX_RECORDS)
    for parts in folders:
        require(type(parts) is tuple and len(parts) == 2)
        for part in parts:
            matching(part, SLUG, "folder component")
    created = []
    with Store(UserLayout(_account_home()).aegis_dir) as owner, owner.evidence_transaction():
        with Store.from_parent(root.parent) as store, refusals():
            parent = store.fd
            fd, root_created, manifest_created = None, False, False
            try:
                os.mkdir(root.name, 0o700, dir_fd=parent)
                root_created = True
                fd = os.open(root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                for parts in folders:
                    current = os.dup(fd)
                    try:
                        for part in parts:
                            anchor = os.dup(current)
                            try:
                                os.mkdir(part, 0o700, dir_fd=current)
                            except FileExistsError:
                                os.close(anchor)
                            except BaseException:
                                os.close(anchor)
                                raise
                            else:
                                created.append((anchor, part))
                            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
                            previous, current = current, child
                            os.close(previous)
                    finally:
                        os.close(current)
                record = os.open("manifest.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                manifest_created = True
                try:
                    _write(record, raw)
                finally:
                    os.close(record)
                os.fsync(fd)
                os.fsync(parent)
            except BaseException:
                if manifest_created:
                    os.unlink("manifest.json", dir_fd=fd)
                for anchor, name in reversed(created):
                    os.rmdir(name, dir_fd=anchor)
                if root_created:
                    os.rmdir(root.name, dir_fd=parent)
                raise
            finally:
                _close_all(anchor for anchor, _name in created)
                if fd is not None:
                    _close_all((fd,))
    return owner.drain_warnings()
