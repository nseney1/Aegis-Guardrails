# SPDX-License-Identifier: Apache-2.0
"""Read directory witnesses under the caller's explicit path policy."""
from contextlib import contextmanager
import errno
from functools import wraps
import os
from pathlib import Path
import stat
import threading
import unicodedata

from aegis_core.team_host_registry import describe
from aegis_core.team_path_proof import (
    CapturedPolicyError, PrivatePathError, path_guard_context,
    ABSENT, QUARANTINE, PathRefusal, ProofPathError, SymlinkPathError, close_owned,
    descriptor_capabilities, directory_mark, disposition, lexical_path, raise_global,
    reference_directory, reparse, same_mark, walk_error,
)

__all__ = [
    "CapturedPathGuard", "operation_guard", "CapturedPolicyError",
    "reference_descriptors", "close_reference_directory", "reference_parent",
    "reference_check", "PrivatePathError", "lexical_path",
]

_PROFILE_CAPACITY = 32768
_CSIDL_PROFILE = 0x28
_CASE_PROBE_LIMIT = 64


def _account(uid):
    import pwd
    return pwd.getpwuid(uid)


def _profile_api():
    import ctypes
    return ctypes.windll.shell32


def _owner_home(uid):
    if os.name == "posix":
        value = _account(uid).pw_dir
    elif os.name == "nt":
        import ctypes
        buffer = ctypes.create_unicode_buffer(_PROFILE_CAPACITY)
        result = _profile_api().SHGetFolderPathW(None, _CSIDL_PROFILE, None, 0, buffer)
        if result != 0 or not buffer.value:
            raise PathRefusal("owner_home_unavailable") from None
        value = buffer.value
    else:
        raise PathRefusal("owner_home_unavailable") from None
    return _absolute(value, "owner_home_invalid")


def _declarations():
    registry = describe()
    hosts = registry.get("hosts") if isinstance(registry, dict) else None
    if not isinstance(hosts, dict):
        raise PathRefusal("invalid_home_declaration") from None
    pairs = set()
    for host in hosts.values():
        if not isinstance(host, dict):
            raise PathRefusal("invalid_home_declaration") from None
        home = host.get("home")
        if home is None:
            continue
        if not isinstance(home, dict):
            raise PathRefusal("invalid_home_declaration") from None
        variable, folder = home.get("variable"), home.get("owner_folder")
        if not isinstance(variable, str) or not isinstance(folder, str):
            raise PathRefusal("invalid_home_declaration") from None
        pairs.add((variable, folder))
    return tuple(sorted(pairs))


def operation_guard():
    """Use the explicitly active request, or start an independent snapshot."""
    guard = path_guard_context.get()
    return guard if guard is not None else CapturedPathGuard()


class CapturedPathGuard:
    """Shared policy for one request. Local input validation belongs to each capture."""

    def __init__(self):
        self.snapshot_lock = threading.RLock()
        self.row_planned = None
        self.host_plan_witnesses = {}
        self.callbacks = []
        self.global_failure = self.identity_error = self._identities = None
        try:
            self.uid = os.getuid() if os.name == "posix" else None
            self.home = _owner_home(self.uid)
        except (ImportError, AttributeError, KeyError, OSError, OverflowError):
            raise PathRefusal("owner_home_unavailable") from None
        try:
            self.declarations = _declarations()
        except ValueError:
            raise PathRefusal("invalid_home_declaration") from None
        names = sorted({variable for variable, _ in self.declarations})
        self.environment = tuple((name, os.environ.get(name)) for name in names)
        roots = {self.home / folder for _, folder in self.declarations}
        roots.update(_absolute(value, "invalid_configured_home")
                     for _, value in self.environment if value is not None)
        self.roots = frozenset(roots)
        self.current()

    @contextmanager
    def active(self):
        """Bind this request in the caller's context for the duration of the scope."""
        token = path_guard_context.set(self)
        try:
            yield self
        finally:
            path_guard_context.reset(token)

    def latch_global(self, error):
        """Keep the first shared failure, regardless of later observations."""
        with self.snapshot_lock:
            if self.global_failure is None:
                self.global_failure = error
            self.global_failure.path_failure = True
            return self.global_failure

    def current(self):
        """Check the live uid and only the settings selected by the registry."""
        with self.snapshot_lock:
            if self.global_failure is not None:
                raise self.global_failure.with_traceback(None)
            if self.identity_error is not None:
                raise self.latch_global(self.identity_error).with_traceback(None)
            try:
                uid = os.getuid() if os.name == "posix" else None
            except (AttributeError, OSError):
                raise self.latch_global(CapturedPolicyError("host_home_changed")) from None
            if uid != self.uid or any(os.environ.get(name) != value for name, value in self.environment):
                raise self.latch_global(CapturedPolicyError("host_home_changed")) from None

    def identities(self):
        """Follow trusted root aliases once. Publish only a complete, current set."""
        with self.snapshot_lock:
            self.current()
            if self._identities is None:
                found = set()
                for root in self.roots:
                    try:
                        info = os.stat(root)
                    except (FileNotFoundError, NotADirectoryError):
                        continue
                    except OSError:
                        self.identity_error = PathRefusal("private_identity_failed")
                        raise self.latch_global(self.identity_error) from None
                    if not getattr(info, "st_ino", 0):
                        self.identity_error = PathRefusal("private_identity_unavailable")
                        raise self.latch_global(self.identity_error) from None
                    found.add((info.st_dev, info.st_ino))
                self.current()
                self._identities = frozenset(found)
            return self._identities

    def refuse(self, *paths):
        """Reject literal private names throughout the batch before probing case."""
        self.current()
        paths = tuple(lexical_path(path) for path in paths)
        roots = sorted(self.roots, key=lambda root: root.parts)
        _reject_prefixes(paths, roots)
        for path in paths:
            for root in roots:
                if _component_prefix(path, root, folded=True):
                    differences = (i for i, part in enumerate(root.parts) if part != path.parts[i])
                    if all(i == 0 or _unicode_forms(root.parts[i], path.parts[i])
                           or _case_insensitive(type(root)(*root.parts[:i]), self) for i in differences):
                        raise PrivatePathError(path)

    def __call__(self, *paths):
        self.refuse(*paths)

    def check_identity(self, path, info):
        """Refuse aliases before opening or descending into a private directory."""
        if (info.st_dev, info.st_ino) in self.identities():
            raise PrivatePathError(path)

    def check(self, path, *, scope=False):
        self.current()
        return reference_check(path, guard=self, scope=scope)

    def verify(self):
        """Revalidate shared policy and run checks in registration order.

        A callback can reenter current or identities, because the lock is an RLock.
        A callback does not call verify, and it never waits for another thread that
        uses the same guard: that thread needs the lock which verify holds.
        """
        with self.snapshot_lock:
            self.current()
            try:
                if self.home != _owner_home(self.uid) or self.declarations != _declarations():
                    raise CapturedPolicyError("owner_policy_changed") from None
                self.current()
                for check in tuple(self.callbacks):
                    check(self)
                    self.current()
            except Exception as error:
                raise_global(error, guard=self)
                raise self.latch_global(CapturedPolicyError("owner_policy_changed")) from None


def _component_prefix(path, root, *, folded=False):
    parts = path.parts[:len(root.parts)]
    if not folded:
        return parts == root.parts
    return len(parts) == len(root.parts) and all(
        _name_key(left) == _name_key(right) for left, right in zip(parts, root.parts))


def _name_key(part):
    """Map every letter case and canonical Unicode form of one name to one text."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", part).casefold())


def _unicode_forms(left, right):
    """Two forms of the same letters. A probe of letter case says nothing about them."""
    return unicodedata.normalize("NFD", left) == unicodedata.normalize("NFD", right)


def _same_entry(left, right):
    return bool(left.st_ino) and (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def _reject_prefixes(paths, roots, *, folded=False):
    for path in paths:
        if any(_component_prefix(path, root, folded=folded) for root in roots):
            raise PrivatePathError(path)


def _owner_controls(info, guard):
    """Nobody but the owner or the system can add, remove or rename a name in this directory."""
    return info.st_uid in (0, guard.uid) and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _probe_entries(directory, listing, guard):
    # Where others can exchange a sibling, no look at it proves how the volume treats letter case.
    if not _owner_controls(os.fstat(listing), guard):
        return True
    with os.scandir(listing) as entries:
        for _ in range(_CASE_PROBE_LIMIT):
            entry = next(entries, None)
            if entry is None:
                break
            name = entry.name
            alternate = name.swapcase()
            # Volumes agree on the two cases of ASCII letters only.
            if not name.isascii() or name == alternate or any(
                _component_prefix(directory / spelling, root, folded=True)
                for spelling in (name, alternate) for root in guard.roots
            ):
                continue
            before = os.fstat(listing)
            original = os.stat(name, dir_fd=listing, follow_symlinks=False)
            try:
                changed = os.stat(alternate, dir_fd=listing, follow_symlinks=False)
            except FileNotFoundError as exc:
                raise_global(exc, guard=guard)
            else:
                if not original.st_ino or not changed.st_ino or _same_entry(original, changed):
                    return True
            # The owner's own programs can still exchange the sibling between two looks.
            again = os.stat(name, dir_fd=listing, follow_symlinks=False)
            after = os.fstat(listing)
            return (not _same_entry(original, again)
                    or (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns))
    return True


def _case_insensitive(directory, guard):
    """Only positive evidence of distinct spellings rules out a private match."""
    if (not Path(directory).is_absolute() or ".." in directory.parts
            or any(_component_prefix(directory, root, folded=True) for root in guard.roots)
            or not reference_descriptors()):
        return True
    parent = listing = pending = None
    try:
        try:
            parent, _ = reference_parent(directory, guard=guard)
            listing = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                              dir_fd=parent)
            return _probe_entries(directory, listing, guard)
        except (ValueError, OSError, NotImplementedError) as exc:
            pending = exc
            raise_global(exc, guard=guard)
            if isinstance(exc, ProofPathError) and getattr(exc.__cause__, "close_fault", False):
                raise
            return True
    except BaseException as exc:
        pending = exc
        raise
    finally:
        try:
            if listing is not None:
                close_reference_directory(listing, guard=guard, error=pending)
        except BaseException as exc:
            pending = exc
            raise
        finally:
            if parent is not None:
                close_reference_directory(parent, guard=guard, error=pending)


def _preflight_private_paths(*paths, guard=None):
    """Leave malformed arguments to the caller, without probing their suffix."""
    if guard is None:
        guard = path_guard_context.get()
    if guard is not None:
        guard.current()
    paths = tuple(lexical_path(path) for path in paths)
    if guard is None:
        guard = operation_guard()
    split = next((i for i, path in enumerate(paths)
                  if not path.is_absolute() or ".." in path.parts), len(paths))
    _reject_prefixes(paths, guard.roots)
    _reject_prefixes(paths[split:], guard.roots, folded=True)
    prefix = paths[:split]
    for path in prefix:
        guard.refuse(path)
    for path in prefix:
        guard.check(path)


def _preflight_paths(*paths, guard=None):
    try:
        _preflight_private_paths(*paths, guard=guard)
    except PrivatePathError as exc:
        raise ValueError(str(exc)) from exc


def _request_context(function):
    """Bind nested calls to one policy and notify only its own operation."""
    @wraps(function)
    def requested(*args, **kwargs):
        operation = kwargs.get("_operation")
        if operation is None and args:
            operation = getattr(args[0], "operation", None)
        guard = path_guard_context.get()
        if guard is None and operation is not None:
            guard = operation.path_guard
        if guard is None:
            guard = operation_guard()
        with guard.active():
            try:
                guard.current()
                result = function(*args, **kwargs)
                guard.current()
                return result
            except (ValueError, OSError, UnicodeError, RecursionError) as exc:
                if operation is not None and operation.path_guard is not guard:
                    operation = None
                raise_global(exc, operation=operation, guard=guard)
                raise
    return requested


def reference_descriptors():
    """Return whether the system provides the directory handles required for every walk."""
    return descriptor_capabilities()


def close_reference_directory(fd, *, guard, error=None):
    """Keep an already reported close failure through outer cleanup."""
    pending = error
    if isinstance(error, ProofPathError) and getattr(error.__cause__, "close_fault", False):
        pending = error.__cause__
    try:
        close_owned(fd, guard=guard, pending=pending)
    except OSError as exc:
        raise_global(exc, guard=guard)
        if pending is not error and exc is pending:
            raise error
        raise ProofPathError("link_proof_failed") from exc


def _absolute(path, code="path_not_absolute"):
    path = lexical_path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise PathRefusal(code) from None
    return path


def reference_parent(path, *, guard, checking=False):
    """Transfer only the final directory and the ordered marks from the anchor."""
    path = _absolute(path)
    guard(path)
    if not reference_descriptors():
        raise PathRefusal("descriptors_unsupported")
    directory, marks = None, []
    current = Path(path.anchor)
    try:
        for component in path.parts:
            if directory is not None:
                current = current / component
            before = os.stat(component, dir_fd=directory, follow_symlinks=False)
            guard.check_identity(path, before)
            if directory is None or checking or reparse(before):
                reference_directory(before, current)
            elif stat.S_ISLNK(before.st_mode):
                refused = SymlinkPathError(current)
                if disposition(refused, guard=guard, seam="consume", path=path) == QUARANTINE:
                    raise refused
            # For a public component, consumption retains the native no-follow errno.
            previous = directory
            try:
                directory = os.open(component, getattr(os, "O_PATH", 0) | os.O_RDONLY | os.O_DIRECTORY
                                    | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=previous)
            except OSError as exc:
                # An observed directory disappeared or changed type before open.
                if stat.S_ISDIR(before.st_mode) and exc.errno in (errno.ENOENT, errno.ENOTDIR):
                    raise PathRefusal("ancestor_changed") from exc
                raise
            if previous is not None:
                close_reference_directory(previous, guard=guard)
            info = os.fstat(directory)
            guard.check_identity(path, info)
            mark = directory_mark(info)
            if not same_mark(mark, directory_mark(before)):
                raise PathRefusal("ancestor_changed")
            reference_directory(info, current)
            marks.append((component, mark))
        return directory, marks
    except BaseException as exc:
        if directory is not None:
            close_reference_directory(directory, guard=guard, error=exc)
        if isinstance(exc, OSError):
            disposition(exc, guard=guard, seam="parent", path=current)
            walk_error(exc, current, guard=guard, seam="parent-check" if checking else "parent")
        raise


def reference_check(path, *, guard, scope=False):
    """Check the leaf without following links. Only established absence returns None.

    Systems without directory handles get descriptors_unsupported before any lookup.
    """
    path = _absolute(path)
    directory, pending = None, None
    try:
        # The anchor is its own parent and is admitted by the walk itself.
        if path.name:
            guard(path)
        directory, ancestors = reference_parent(path.parent, guard=guard, checking=True)
        info = (os.stat(path.name, dir_fd=directory, follow_symlinks=False) if path.name
                else os.fstat(directory))
        guard.check_identity(path, info)
        if stat.S_ISLNK(info.st_mode) or reparse(info):
            raise SymlinkPathError(path)
        return info, ancestors
    except BaseException as exc:
        pending = exc
        if not isinstance(exc, (ValueError, OSError)):
            raise
        seam = "scope-check" if scope else "check"
        if disposition(exc, guard=guard, seam=seam, path=path) == ABSENT:
            return None
        walk_error(exc, path, guard=guard, seam="check")
    finally:
        if directory is not None:
            close_reference_directory(directory, guard=guard, error=pending)
