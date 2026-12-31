# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Publish and verify one rendered writer brief under both cooperating locks."""
from __future__ import annotations

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
import time

from aegis_core import team_lane, team_queue
from aegis_core.pathlookup_fence import open_leaf
from aegis_core.primitives import envelope
from aegis_core.storage_confined import ConfinedFile, ConfinedFileError, open_directory
from aegis_core.team_lane_journal import JournalRefusal, open_child, runtime_base
from aegis_core.team_lane_label import display_field, path_parts
from aegis_core.team_queue_holds import block
from aegis_core.workspace.layout import WorkspaceLayout

if os.name == "posix":
    import fcntl

__all__ = ["publish_brief"]

_UNCERTAIN = "publication_uncertain"
_NEXT = {
    "invalid_arguments": "Check the workspace, clock, byte limit and old digest. Use a relative output name of "
                         "letters, digits, dots, dashes and underscores that does not look like a credential.",
    "unsupported_platform": "Use a system with no-follow descriptors and file locks.",
    "queue_io_unavailable": "Check the current workspace and its existing lock.",
    "writer_busy": "Wait for the current queue, writer or brief operation to finish, then retry.",
    "runtime_unavailable": "Choose a private artifact directory outside the checkout.",
    "brief_path_conflict": "Choose a separate file for the brief.",
    "brief_file_unavailable": "Check the parent and use a regular single-link file.",
    "brief_missing": "Check the name and omit the old digest to create.",
    "brief_too_large": "Choose another name or review the old file and increase the read limit.",
    "brief_exists": "Check the existing bytes and supply their digest or choose another name.",
    "brief_unverified": "Inspect the destination before retrying. Publication may have occurred.",
}


def _refuse(head, reason):
    fields = block(reason, _NEXT[reason], status="refused", exit_code=2 if reason == "invalid_arguments" else 1)
    return {**head, **fields}


def _lock(fd):
    # Closing the descriptor releases the lock, even on an early refusal.
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise JournalRefusal("writer_busy") from None


def _workspace_lock(stack, root):
    path = WorkspaceLayout(root).lock_file
    folder = stack.enter_context(open_directory(open_child, path.parent, retain_ancestors=True))
    fd = open_leaf(folder.fd, path.name)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise JournalRefusal("queue_io_unavailable")
    _lock(fd)

    def check():
        folder.check()
        named = os.stat(path.name, dir_fd=folder.fd, follow_symlinks=False)
        if named.st_nlink != 1 or not os.path.samestat(info, named):
            raise ConfinedFileError("unsafe")

    check()
    return folder.observations[len(root.parts) - 1][:2], check


def _output_directory(stack, root, identity, base, target):
    if target.is_relative_to(root):
        raise JournalRefusal("runtime_unavailable")
    runtime = stack.enter_context(runtime_base(base, (identity,), "runtime_unavailable"))
    parent = stack.enter_context(open_directory(None, target.parent, retain_ancestors=True))
    if any(entry[:2] == identity for entry in parent.observations):
        raise JournalRefusal("runtime_unavailable")
    if parent.observations[len(base.parts) - 1][:2] != runtime.identity:
        raise JournalRefusal("brief_file_unavailable")
    _lock(parent.fd)
    return parent


def _protect_inputs(stack, parent, name, paths):
    for path in paths:
        source = stack.enter_context(open_directory(open_child, path.parent, retain_ancestors=True))
        source.check()
        if source.identity == parent.identity and path.name.casefold() == name.casefold():
            raise JournalRefusal("brief_path_conflict")


def _existing(handle, data, consent, limit):
    """Return matching bytes for a retry, different approved bytes, or None for creation."""
    bound = max(len(data), limit)
    try:
        old, info = handle.read_checked(bound)
    except ConfinedFileError as error:
        if error.reason == "too_large":
            raise JournalRefusal("brief_too_large") from None
        if error.reason != "missing":
            raise
        if consent is not None:
            raise JournalRefusal("brief_missing") from None
        return None
    if info.st_nlink != 1:
        raise JournalRefusal("brief_file_unavailable")
    if old == data:
        return old
    if len(old) > limit:
        raise JournalRefusal("brief_too_large")
    if consent != sha256(old).hexdigest():
        raise JournalRefusal("brief_exists")
    if handle.read_checked(bound, expected=info)[0] != old:
        raise JournalRefusal("brief_file_unavailable")
    return old


def _publish(handle, data, replace, check_lock, parent):
    warning = None
    try:
        handle.publish_bytes(data, replace=replace)
    except (ConfinedFileError, OSError):
        # A directory flush may have failed after the new entry became visible.
        warning = _UNCERTAIN
    try:
        actual, info = handle.read_checked(len(data), owner_uid=os.geteuid())
        if actual != data or stat.S_IMODE(info.st_mode) != 0o600:
            raise JournalRefusal("brief_unverified")
        check_lock()
        parent.check()
    except (ConfinedFileError, OSError):
        raise JournalRefusal("brief_unverified") from None
    return actual, warning


def _install(stack, root, workspace, base, record, rendered, parts, consent, limit):
    identity, check_lock = workspace
    data = rendered["brief"].encode("utf-8")
    target = base.joinpath(*parts)
    parent = _output_directory(stack, root, identity, base, target)
    inputs = base / record, Path(rendered["body_path"]), Path(rendered["handoff"])
    _protect_inputs(stack, parent, target.name, inputs)
    handle = ConfinedFile(parent.fd, target.name)
    old = _existing(handle, data, consent, limit)
    try:
        check_lock()
    except (ConfinedFileError, OSError):
        raise JournalRefusal("queue_io_unavailable") from None
    parent.check()
    if old == data:
        return old, None
    return _publish(handle, data, old is not None, check_lock, parent)


def publish_brief(root, lane, *, claim_revision, writer_round, artifact_root,
                  round_path, round_sha256, brief_path, replace_sha256=None,
                  now=None, previous_bytes_limit=team_queue.MAX_BYTES) -> dict:
    """Return the digest read from the requested file, or a fixed refusal.

    Consent covers only different old bytes. A retry still renders the live
    round and proves the existing file while holding both locks.
    """
    moment = int(time.time()) if now is None else now
    valid_clock = type(moment) is int and 0 <= moment <= 4102444800
    head = envelope("aegis team lane brief", {}, schema="aegis.team.lane.brief/v1", now=moment if valid_clock else 0)
    spelling = str(root) if isinstance(root, Path) else root
    parts = path_parts(brief_path, locator=True)
    if (not valid_clock or not team_queue.valid_workspace_spelling(spelling) or not Path(spelling).is_absolute()
            or replace_sha256 is not None and not team_queue.valid_revision(replace_sha256)
            or type(previous_bytes_limit) is not int or not 1 <= previous_bytes_limit <= sys.maxsize
            or not parts or " " in brief_path or any(display_field(part) != part for part in parts)):
        return _refuse(head, "invalid_arguments")
    if not team_lane.descriptor_supported():
        return _refuse(head, "unsupported_platform")

    # Decide before unwinding so cleanup cannot replace a refusal or erase proof.
    stack = ExitStack()
    failure = "queue_io_unavailable"
    answer = None
    try:
        workspace = _workspace_lock(stack, Path(spelling))
        rendered = team_lane.brief(root, lane, claim_revision=claim_revision, writer_round=writer_round,
                                   artifact_root=artifact_root, round_path=round_path,
                                   round_sha256=round_sha256, now=moment)
        if rendered["refused"]:
            answer = rendered
        else:
            failure = "brief_file_unavailable"
            actual, warning = _install(stack, Path(spelling), workspace, Path(artifact_root), round_path,
                                       rendered, parts, replace_sha256, previous_bytes_limit)
            answer = dict(head, refused=False, status="done", exit_code=0, warning=warning,
                          brief_path=brief_path, brief_sha256=sha256(actual).hexdigest(),
                          claim_revision=rendered["claim_revision"], writer_round=rendered["writer_round"],
                          round_sha256=rendered["round_sha256"])
    except JournalRefusal as error:
        answer = _refuse(head, error.reason)
    except (ConfinedFileError, OSError, UnicodeError):
        answer = _refuse(head, failure)
    finally:
        try:
            stack.close()
        except (ConfinedFileError, OSError):
            if answer is not None and not answer["refused"]:
                answer["warning"] = _UNCERTAIN
    return answer
