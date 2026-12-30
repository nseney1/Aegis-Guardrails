# SPDX-License-Identifier: Apache-2.0
"""Descriptor-relative path facts. Callers supply the request's privacy policy."""
from contextvars import ContextVar
import errno
from functools import lru_cache
import os
from pathlib import Path, PurePath, PureWindowsPath
import stat

__all__ = [
    "PathRefusal", "PrivatePathError", "CapturedPolicyError", "SymlinkPathError", "ProofPathError",
    "MAX_INPUT_DEPTH", "MAX_INPUT_NODES", "MAX_SYMLINK_BYTES", "MAX_EVIDENCE_BYTES",
    "path_guard_context", "raise_global", "lexical_path", "reparse", "reference_mark",
    "directory_mark", "same_mark", "same_ancestors", "descriptor_capabilities", "reference_directory",
]

MAX_INPUT_DEPTH = 64
MAX_INPUT_NODES = 1048576
MAX_SYMLINK_BYTES = 4096
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
path_guard_context = ContextVar("hierarchy_path_guard", default=None)

_NEXT = {
    "private_path": "Choose an input outside the private host folders of the owner.",
    "unsupported_anchor": "Use a path that starts with a drive letter.",
    "symlink_path": "Give the real path; links are not followed.",
    "failure_chain_limit": "Start the request again.",
    "path_not_absolute": "Give an absolute path without \"..\".",
    "descriptors_unsupported": "Use a system that opens files relative to a folder without following links.",
    "ancestor_changed": "Try again when no other program changes the folders of this path.",
    "identity_unavailable": "Use a file system that reports inode numbers.",
    "link_unprovable": "Give the real path instead of the link.",
    "link_reader_unavailable": "Give the real path instead of the link.",
    "link_changed": "Try again when no other program changes this link.",
    "link_ancestry_changed": "Try again when no other program changes the folders of this link.",
}


class PathRefusal(ValueError):
    """Only fixed refusal text goes into messages and serialized results."""

    def __init__(self, code):
        if type(code) is not str or code not in _NEXT:
            raise ValueError("unknown path refusal code")
        self.code = code
        self.reason = "path refused: " + code.replace("_", " ")
        self.next_action = _NEXT[code]
        super().__init__(self.reason)

    def as_dict(self):
        return {"status": "refused", "reason": self.reason, "code": self.code,
                "next_action": self.next_action}


class PrivatePathError(PathRefusal):
    def __init__(self, path, code="private_path"):
        super().__init__(code)
        self.path = Path(path)


class CapturedPolicyError(PathRefusal):
    """The request can no longer rely on the captured policy."""


class SymlinkPathError(PathRefusal):
    def __init__(self, path):
        super().__init__("symlink_path")
        self.path = Path(path)


class ProofPathError(PathRefusal):
    """Proof failed without establishing a public path."""


def _fatal_path_error(error, guard=None):
    """Only explicit causes belong to this request. Ignore ambient exception context."""
    identity_error = getattr(guard, "identity_error", None)
    seen = set()
    for _ in range(MAX_INPUT_DEPTH):
        if error is None or id(error) in seen:
            return None
        seen.add(id(error))
        if isinstance(error, CapturedPolicyError) or error is identity_error:
            return error
        error = error.__cause__
    return CapturedPolicyError("failure_chain_limit")


def raise_global(error, *, operation=None, guard=None):
    """Preserve the first fatal failure across all work on the same request."""
    if operation is not None:
        guard = operation.path_guard
    elif guard is None:
        guard = path_guard_context.get()
    fatal = getattr(guard, "global_failure", None) or _fatal_path_error(error, guard)
    if fatal is not None:
        latch = getattr(guard, "latch_global", None)
        if latch is not None:
            fatal = latch(fatal)
        fatal.path_failure = True
        if operation is not None:
            operation.fail(fatal)
        raise fatal


def lexical_path(value):
    path = value if isinstance(value, PurePath) else Path(value)
    if isinstance(path, PureWindowsPath) and path.anchor:
        drive = path.drive
        if not (len(drive) == 2 and drive[0].isascii() and drive[0].isalpha()
                and drive[1] == ":" and path.root == "\\"):
            raise PrivatePathError(path, "unsupported_anchor")
    return Path("/", *path.parts[1:]) if path.anchor == "//" else path


def reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def reference_mark(info):
    # Windows may synthesize executable permissions from the pathname alone.
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), reparse(info), info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def directory_mark(info):
    return reference_mark(info)[:4]


def same_mark(left, right):
    """Readers tolerate missing identity fields. Proofs compare marks exactly."""
    return left[2:] == right[2:] and all(not a or not b or a == b for a, b in zip(left[:2], right[:2]))


def same_ancestors(left, right):
    return len(left) == len(right) and all(a[0] == b[0] and same_mark(a[1], b[1]) for a, b in zip(left, right))


def descriptor_capabilities():
    names = {function.__name__ for function in os.supports_dir_fd}
    return (hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_NONBLOCK")
            and {"open", "stat"} <= names)


def reference_directory(info, path):
    if stat.S_ISLNK(info.st_mode) or reparse(info):
        raise SymlinkPathError(path)
    if not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError(errno.ENOTDIR, None, str(path))


@lru_cache(maxsize=1)
def _symlink_reader():
    """Read one extra byte to detect growth without accepting a truncated target."""
    if os.name != "posix":
        return None
    try:
        import ctypes
        function = ctypes.CDLL(None, use_errno=True).readlinkat
    except (ImportError, AttributeError):
        return None
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t)
    function.restype = ctypes.c_ssize_t

    def read(directory, name, size):
        if type(size) is not int or not 0 < size <= MAX_SYMLINK_BYTES:
            return None
        buffer = ctypes.create_string_buffer(size + 1)
        count = function(directory, os.fsencode(name), buffer, size + 1)
        return buffer.raw[:count] if count == size else None

    return read


def _open_directory(parent, name):
    return os.open(name, getattr(os, "O_PATH", 0) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                   dir_fd=parent)


def _proof_parent(path, *, guard):
    """Walk from the anchor, transferring only the last verified descriptor."""
    path = lexical_path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise PathRefusal("path_not_absolute")
    if not descriptor_capabilities():
        raise PathRefusal("descriptors_unsupported")
    guard.refuse(path)
    directory, pending = None, None
    marks = []
    current = Path(path.anchor)
    try:
        for component in path.parts:
            if directory is not None:
                current = current / component
                guard.refuse(current)
            before = os.stat(component, dir_fd=directory, follow_symlinks=False)
            guard.check_identity(current, before)
            reference_directory(before, current)
            previous = directory
            directory = _open_directory(previous, component)
            if previous is not None:
                os.close(previous)
            info = os.fstat(directory)
            guard.check_identity(current, info)
            mark = directory_mark(info)
            if directory_mark(before) != mark:
                raise PathRefusal("ancestor_changed")
            marks.append((component, mark))
        result = directory, marks
        directory = None
        return result
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            try:
                os.close(directory)
            finally:
                raise_global(pending, guard=guard)


def _admitted(path, guard):
    """Refuse a private name, and a final ".." that the walk to the parent would not see."""
    path = lexical_path(path)
    if ".." in path.parts:
        raise PathRefusal("path_not_absolute")
    guard.refuse(path)
    return path


def _proof_check(path, *, guard):
    """Inspect the final component without following it, even when it is a link."""
    path = _admitted(path, guard)
    directory, pending = None, None
    try:
        directory, ancestors = _proof_parent(path.parent, guard=guard)
        info = (os.stat(path.name, dir_fd=directory, follow_symlinks=False) if path.name
                else os.fstat(directory))
        guard.check_identity(path, info)
        if not info.st_ino or not all(mark[1] for _, mark in ancestors):
            raise PathRefusal("identity_unavailable")
        return info, ancestors
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            try:
                os.close(directory)
            finally:
                raise_global(pending, guard=guard)


def _stable_link(guard, snapshot):
    """Compare a snapshot of _link_snapshot with a fresh walk from the root."""
    path, mark, ancestors = snapshot
    path = _admitted(path, guard)
    directory, pending = None, None
    try:
        directory, current = _proof_parent(path.parent, guard=guard)
        info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        guard.check_identity(path, info)
        return ancestors == current and mark == reference_mark(info)
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            try:
                os.close(directory)
            finally:
                raise_global(pending, guard=guard)


def _link_snapshot(guard, path):
    """Bind bounded link text to both the held parent and a fresh walk from the root."""
    path = _admitted(path, guard)
    directory, pending = None, None
    try:
        directory, ancestors = _proof_parent(path.parent, guard=guard)
        before = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        guard.check_identity(path, before)
        if not (stat.S_ISLNK(before.st_mode) and not reparse(before) and before.st_ino
                and all(mark[1] for _, mark in ancestors) and 0 < before.st_size <= MAX_SYMLINK_BYTES):
            raise PathRefusal("link_unprovable")
        read = _symlink_reader()
        if read is None:
            raise PathRefusal("link_reader_unavailable")
        raw = read(directory, path.name, before.st_size)
        if raw is None or len(raw) != before.st_size or b"\0" in raw:
            raise PathRefusal("link_changed")
        after = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        mark = reference_mark(before)
        if mark != reference_mark(after):
            raise PathRefusal("link_changed")
        snapshot = path, mark, ancestors
        if not _stable_link(guard, snapshot):
            raise PathRefusal("link_ancestry_changed")
        return raw, snapshot
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            try:
                os.close(directory)
            finally:
                raise_global(pending, guard=guard)
