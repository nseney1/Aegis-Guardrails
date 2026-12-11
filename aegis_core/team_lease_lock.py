"""Common Git-directory exclusion for lease transitions across worktrees."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path

from aegis_core import gitsafe, storage, storage_confined

__all__ = ["LeaseLockUnavailable", "common_exclusion", "transfer_exclusion"]

_LOCK_NAME = "aegis-writer.lock"


class LeaseLockUnavailable(ValueError):
    """Transfer could not enter the workspace and repository exclusion."""


def _common_root(common, strict_root=None):
    if common is None:
        raise ValueError("Git common directory unavailable")
    spelling = str(common)
    if len(spelling) > (32768 if strict_root is None else 32740):
        raise ValueError("Git common directory unavailable")
    if strict_root is not None and spelling.count("/") + spelling.count("\\") > 128:
        raise ValueError("Git common directory unavailable")
    # Git can supply a lexical '..' from the physical workspace. Normalize
    # this spelling before the descriptor walk.
    normalized = os.path.abspath(spelling)
    return Path(normalized) if strict_root is None else strict_root(normalized)


@contextmanager
def common_exclusion(common, *, strict_root=None, confined_file=storage_confined.confined_file,
                     file_lock=storage.file_lock):
    """After the workspace lock, hold the common directory descriptor through unlock."""
    root = _common_root(common, strict_root)
    with confined_file(root, (_LOCK_NAME,)) as handle, (
            file_lock(root / _LOCK_NAME, timeout=0, dir_fd=handle.parent_fd)):
        yield


@contextmanager
def transfer_exclusion(workspace, *, timeout):
    """Yield the locked physical workspace and collect teardown warnings."""
    cleanup_warnings = []
    stack = ExitStack()
    try:
        try:
            workspace = workspace.resolve()
            stack.enter_context(storage.locked(workspace, timeout=timeout))
            common = gitsafe.common_dir(workspace)
            if storage.confined_descriptor_supported():
                lock = common_exclusion(common)
            else:
                lock = storage.file_lock(_common_root(common) / _LOCK_NAME, timeout=0)
            stack.enter_context(lock)
        except (OSError, ValueError, RuntimeError, gitsafe.GitError):
            raise LeaseLockUnavailable("lease_unavailable") from None
        yield workspace, cleanup_warnings
    finally:
        try:
            stack.close()
        except (OSError, storage_confined.ConfinedFileError):
            cleanup_warnings.append("lease transfer lock cleanup failed")
