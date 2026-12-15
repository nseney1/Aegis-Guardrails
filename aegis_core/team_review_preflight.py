"""Descriptor preflight for review preparation, before Git discovery."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat

from aegis_core import storage_confined
from aegis_core.git_path_codec import path_text
from aegis_core.gitsafe_policy import GitError
from aegis_core.pathlookup_fence import open_directory

__all__ = ["validate_review_preparation"]

_MAX_METADATA_BYTES = 4096


def _git_marker_entry(parent, name):
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None

def _git_marker_line(parent, name, read_open, stack, checks, *, gitfile=False):
    fd = read_open(name, parent)
    stack.callback(os.close, fd)
    seen = os.fstat(fd)
    if not stat.S_ISREG(seen.st_mode) or not 0 < seen.st_size <= _MAX_METADATA_BYTES:
        raise ValueError("invalid Git metadata")
    raw = os.read(fd, seen.st_size + 1)
    if len(raw) != seen.st_size:
        raise ValueError("changed Git metadata")
    checks.append((parent, name, seen))
    try:
        return path_text(raw, gitfile=gitfile, record=True)
    except GitError:
        raise ValueError("invalid Git metadata") from None

def _git_marker_directory(parent, name, stack, checks):
    fd = open_directory(parent, name)
    stack.callback(os.close, fd)
    if parent is not None:
        checks.append((parent, name, os.fstat(fd)))
    return fd

def _git_marker_location(parent, value, stack, checks):
    if (not value or len(value) > _MAX_METADATA_BYTES or len(os.fsencode(value)) > _MAX_METADATA_BYTES
            or any(c in value for c in "\0\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029")):
        raise ValueError("invalid Git metadata path")
    pointer = Path(value)
    parts = pointer.parts
    # Path normalizes these endings, but the preceding component must be a directory.
    if pointer.name and value.endswith(("/", "/.")):
        parts += (".",)
    if len(parts) > 128 or pointer.anchor not in ("", "/"):
        raise ValueError("invalid Git metadata path")
    if pointer.is_absolute():
        parent = _git_marker_directory(None, "/", stack, checks)
        parts = parts[1:]
    for part in parts[:-1]:
        parent = _git_marker_directory(parent, part, stack, checks)
    return parent, parts[-1] if parts else "."

def _review_git_directory(root, marker, read_open, stack, checks):
    parent, name, info = root, ".git", marker
    if stat.S_ISLNK(info.st_mode):
        if not 0 < info.st_size <= _MAX_METADATA_BYTES:
            raise ValueError("invalid Git metadata link")
        value = os.readlink(name, dir_fd=parent)
        parent, name = _git_marker_location(root, value, stack, checks)
        info = _git_marker_entry(parent, name)
        if info is None:
            raise ValueError("missing Git metadata target")
        checks.append((parent, name, info))
    if stat.S_ISREG(info.st_mode):
        pointer = _git_marker_line(parent, name, read_open, stack, checks, gitfile=True)
        parent, name = _git_marker_location(root, pointer, stack, checks)
    return _git_marker_directory(parent, name, stack, checks)

def _check_preparation_overlap(fd, protected):
    info = os.fstat(fd)
    if (info.st_dev, info.st_ino) in protected:
        raise ValueError("preparation directory overlaps Git metadata")

def _review_git_boundaries(root, protected, read_open, stack, checks):
    marker = _git_marker_entry(root, ".git")
    checks.append((root, ".git", marker))
    if marker is None:
        bare = [(root, name, _git_marker_entry(root, name)) for name in ("HEAD", "objects", "refs")]
        checks.extend(bare)
        if not all(info is not None for _, _, info in bare):
            return
    _check_preparation_overlap(root, protected)
    admin = root if marker is None else _review_git_directory(root, marker, read_open, stack, checks)
    _check_preparation_overlap(admin, protected)
    common = _git_marker_entry(admin, "commondir")
    checks.append((admin, "commondir", common))
    if common is not None:
        pointer = _git_marker_line(admin, "commondir", read_open, stack, checks)
        parent, name = _git_marker_location(admin, pointer, stack, checks)
        _check_preparation_overlap(_git_marker_directory(parent, name, stack, checks), protected)

def _check_git_marker_entries(checks):
    for parent, name, seen in checks:
        current = _git_marker_entry(parent, name)
        if seen is None and current is None:
            continue
        if (current is None or seen is None or not os.path.samestat(current, seen)
                or not stat.S_ISDIR(seen.st_mode) and current.st_ctime_ns != seen.st_ctime_ns):
            raise ValueError("changed Git metadata")

def _review_preparation_ancestors(fd, preparation, stack, checks):
    protected = set()
    for part in reversed(preparation.parts[1:]):
        info = os.fstat(fd)
        protected.add((info.st_dev, info.st_ino))
        parent = _git_marker_directory(fd, "..", stack, checks)
        checks.append((parent, part, info))
        fd = parent
    root = _git_marker_directory(None, "/", stack, checks)
    info = os.fstat(root)
    if not os.path.samestat(info, os.fstat(fd)):
        raise ValueError("changed preparation ancestry")
    protected.add((info.st_dev, info.st_ino))
    return protected

@contextmanager
def _review_preflight_refusal():
    try:
        yield
    except (OSError, ValueError):
        raise GitError("invalid review preparation boundary", code="record_required", process_started=False) from None


def _check_preparation_owner(info):
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("preparation directory is not private")


def validate_review_preparation(repo, preparation, stack, *, walk, read_open):
    """Check every enclosing marker and referenced Git location before discovery."""
    with ExitStack() as source_owner:
        with ExitStack() as paths:
            checks, parents = [], []
            with _review_preflight_refusal():
                state = paths.enter_context(storage_confined.confined_file(preparation, (".preflight",)))
                info = state.parent_stat()
                _check_preparation_owner(info)
                protected = _review_preparation_ancestors(state.parent_fd, preparation, paths, checks)

            def inspect(fd, depth):
                with _review_preflight_refusal():
                    held = os.dup(fd)
                    paths.callback(os.close, held)
                    if parents:
                        checks.append((parents[-1], repo.parts[depth - 1], os.fstat(held)))
                    parents.append(held)
                    _review_git_boundaries(held, protected, read_open, paths, checks)

            source = walk(inspect)
            source_owner.callback(os.close, source)
            with _review_preflight_refusal():
                _check_git_marker_entries(checks)
                _check_preparation_owner(state.parent_stat())
        stack.enter_context(source_owner.pop_all())
    return source, (info.st_dev, info.st_ino)
