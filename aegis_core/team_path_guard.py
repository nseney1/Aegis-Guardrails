# SPDX-License-Identifier: Apache-2.0
"""Read directory witnesses under the caller's explicit path policy."""
import errno
import os
from pathlib import Path
import stat

from aegis_core.team_path_proof import (
    ABSENT, QUARANTINE, PathRefusal, ProofPathError, SymlinkPathError, close_owned,
    descriptor_capabilities, directory_mark, disposition, lexical_path, raise_global,
    reference_directory, reparse, same_mark, walk_error,
)

__all__ = [
    "reference_descriptors", "close_reference_directory", "reference_parent",
    "reference_check",
]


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


def _absolute(path):
    path = lexical_path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise PathRefusal("path_not_absolute")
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
