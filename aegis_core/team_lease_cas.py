"""Compare and swap a lease ref, including a lost Git acknowledgement."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, field
import json
from pathlib import Path
import tempfile
from typing import Optional, Tuple

from aegis_core import gitops_rows, gitsafe, gitsafe_run, storage_confined
from aegis_core.errors import AegisValidationError
from aegis_core.team_gitops import GitOpsError, GitOpsJournal, descriptor_supported

__all__ = ["LeaseAttempt", "InvalidAttempt", "Refused", "bound", "compare_and_swap", "inspect_lease", "store", "lease_bytes"]


@dataclass(frozen=True)
class LeaseAttempt:
    journal: GitOpsJournal
    actor: str
    request_id: str
    expected_old: Optional[str]
    op: str
    root: Path


def lease_bytes(version, lane, role, owner, claim_id, gen, branch, paths, ts, ttl_s, limit, error):
    """Encode the original v1 field order, reserving room for the final newline."""
    fields = dict(v=version, lane=lane, role=role, owner=owner, claim_id=claim_id, gen=gen,
                  branch=branch, paths=paths, ts=ts, ttl_s=ttl_s)
    data = bytearray()
    for part in json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).iterencode(fields):
        chunk = part.encode("utf-8")
        if len(data) + len(chunk) >= limit:
            raise error(f"paths: the lease would be larger than {limit // 1024} KiB")
        data.extend(chunk)
    data.extend(b"\n")
    return bytes(data)


class InvalidAttempt(ValueError):
    """Malformed binding, before journal or Git writes."""


class Refused(Exception):
    def __init__(self, reason, current=None, request=None, lanes=()):
        self.reason, self.current, self.lanes = reason, current, lanes
        if reason == "unresolved":
            self.message = f"unresolved: lease request {gitops_rows.display_row(request)} has no proved result"
            self.action = "Reconcile this request before you ask again."
        else:
            self.message = f"{reason}: the lease change was refused"
            self.action = "Look at the current lease of this lane, then ask again with its oid."
        super().__init__(self.message)


def _validate(attempt, root, op, expect):
    if (type(attempt) is not LeaseAttempt or type(attempt.journal) is not GitOpsJournal
            or type(attempt.op) is not str or attempt.op != op
            or not gitops_rows.identifier(attempt.actor) or not gitops_rows.identifier(attempt.request_id)
            or not isinstance(attempt.root, Path) or not attempt.root.is_absolute()
            or not isinstance(root, (str, Path)) or not 0 < len(str(root)) <= 16384
            or any(c in str(root) for c in "\x00\r\n") or Path(root) != attempt.root):
        raise InvalidAttempt
    old = attempt.expected_old
    if old is not None and (type(old) is not str or gitops_rows.state(old) != old or not old.strip("0")):
        raise InvalidAttempt
    if op == "lease_renew" and (old is None or old != expect):
        raise InvalidAttempt
    if attempt.root.resolve(strict=True) != attempt.root or gitsafe_run.strict_active():
        raise InvalidAttempt


@contextmanager
def _receipt_scratch(root, common):
    with tempfile.TemporaryDirectory(prefix="aegis-lease-") as directory:
        scratch = Path(directory).resolve(strict=True)
        if any(scratch == path or path in scratch.parents for path in (root, common)):
            raise InvalidAttempt
        with gitsafe.custody(scratch=scratch, worktree_root=root, replace_env=False):
            yield


@dataclass
class _Binding:
    root: storage_confined.DirectoryAnchor
    common: storage_confined.DirectoryAnchor
    warnings: list = field(default_factory=list)

    def verify(self, attempt):
        self.root.check()
        self.common.check()
        if (gitsafe.toplevel(attempt.root) != attempt.root
                or gitsafe.common_dir(attempt.root) != attempt.journal.common_dir):
            raise InvalidAttempt


@contextmanager
def bound(attempt, root, op, expect):
    try:
        _validate(attempt, root, op, expect)
    except (ValueError, OSError, RuntimeError):
        raise InvalidAttempt from None
    from aegis_core import gitops_fds
    if not descriptor_supported() or not gitops_fds.descriptor_supported():
        raise Refused("unresolved", request=attempt.request_id)
    committed = False
    try:
        with ExitStack() as stack:
            common = attempt.journal.common_dir
            try:
                binding = _Binding(*(stack.enter_context(storage_confined.open_directory(
                    None, path, retain_ancestors=True)) for path in (attempt.root, common)))
            except (storage_confined.ConfinedFileError, FileNotFoundError):
                raise InvalidAttempt from None
            stack.enter_context(_receipt_scratch(attempt.root, common))
            binding.verify(attempt)
            yield binding
            committed = True
    except (gitsafe.GitError, OSError, RuntimeError, GitOpsError, storage_confined.ConfinedFileError):
        if not committed:
            raise Refused("unreadable") from None
        binding.warnings.append("lease committed but cleanup failed")


def _history(attempt, lane, current):
    journal = attempt.journal
    try:
        history = journal.read()
        if history.skipped or history.torn_tail:
            raise Refused("unresolved", current, attempt.request_id)
        for row in history.rows:
            if (row["request_id"] == attempt.request_id
                    or row["lane"] == lane and row.get("status") == "unknown"):
                raise Refused("unresolved", current, row["request_id"])
        pending = journal.open_intents(lane)
        if pending:
            raise Refused("unresolved", current, pending[0]["request_id"])
    except GitOpsError:
        raise Refused("unresolved", current, attempt.request_id) from None


def _observe(root, ref):
    current = gitsafe.read_ref(root, ref)
    if current is not None:
        try:
            if type(current) is not str or gitops_rows.state(current) != current or not current.strip("0"):
                raise ValueError
        except ValueError:
            raise gitsafe.GitError("invalid lease ref") from None
    return current


def inspect_lease(attempt, lane, ref, found, owner, branch, moment, normalize, admit):
    current = _observe(attempt.root, ref)
    _history(attempt, lane, current)
    lease = found.get(lane)
    if found.unreadable or (lease and lease.path_set.legacy):
        raise Refused("unreadable", current)
    if current != attempt.expected_old or current != (lease.oid if lease else None):
        raise Refused("taken" if attempt.expected_old is None and current else "stale", current)
    if lease:
        if lease.gen >= 2 ** 53:
            raise Refused("unreadable", current)
        if attempt.op == "lease_renew":
            admit(lease.owner, lease.branch)  # like the ordinary renewal: the label screen answers before the branch
        try:
            # An ordinary claim keeps the spelling it was given: refs/heads/NAME and NAME are one branch.
            stored = normalize(lease.branch)
        except AegisValidationError:
            raise Refused("foreign", current) from None
        if attempt.op == "lease_claim":
            if owner != lease.owner or branch != stored:
                raise Refused("foreign", current)
            if not lease.expired(moment):
                raise Refused("taken", current)
    return lease


def _apply(attempt, receipt, ref, data, oid, binding):
    root, old = attempt.root, attempt.expected_old
    effects = dict(effect_fds=receipt.inheritable_fds(), worktree_root=root)
    binding.verify(attempt)
    if gitsafe.write_blob(root, data, **effects) != oid:
        raise Refused("unresolved", old, attempt.request_id)
    binding.verify(attempt)
    try:
        outcome = gitsafe.update_ref(root, ref, oid, old, **effects)
    except gitsafe.RefConflict:
        outcome = "conflict"
    except gitsafe.GitError as error:
        if error.code != "ref_update_failed":
            raise
        outcome = "rejected"
    binding.verify(attempt)
    current = _observe(root, ref)
    status = "unknown"
    if current == oid:
        if gitsafe.read_object(root, oid, len(data)) != data:
            raise Refused("unresolved", current, attempt.request_id)
        if outcome == "updated":
            status = "done"
    elif current == old and outcome == "rejected":
        status = "not_applied"
    try:
        attempt.journal.record_result(attempt.request_id, status, observed=current, receipt=receipt)
    except (GitOpsError, OSError):
        raise Refused("unresolved", current, attempt.request_id) from None
    if status != "done":
        if outcome == "already" or current == oid:
            raise Refused("unresolved", current, attempt.request_id)
        raise Refused("stale", current)


def store(attempt, lane, ref, data, old, binding, recheck):
    """Reserve exactly this pair. Release admission before either effect."""
    if old != attempt.expected_old:
        raise InvalidAttempt
    oid = gitsafe.blob_oid(attempt.root, data)
    journal = attempt.journal
    committed = False
    try:
        with ExitStack() as ownership:
            with journal.admission():
                binding.verify(attempt)
                recheck()
                receipt = ownership.enter_context(journal.record_intent(
                    op=attempt.op, lane=lane, request_id=attempt.request_id,
                    expected_old=old, expected_new=oid, actor=attempt.actor))
                if not receipt.created:
                    raise Refused("unresolved", old, attempt.request_id)
            _apply(attempt, receipt, ref, data, oid, binding)
            committed = True
    except (gitsafe.GitError, GitOpsError, OSError, RuntimeError, ValueError):
        if not committed:
            raise Refused("unresolved", request=attempt.request_id) from None
        binding.warnings.append("lease committed but receipt cleanup failed")
    return oid


def compare_and_swap(root: Path, ref: str, new: Optional[str], old: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Swap ``ref`` from ``old`` to ``new`` (None: absent). (True, new) when the ref holds
    ``new`` afterwards, whether or not git acknowledged it; (False, current) when it holds
    something else. Raises GitError when git failed and the ref does not hold ``new``."""
    try:
        gitsafe.update_ref(root, ref, new, old)
    except gitsafe.RefConflict as exc:
        return exc.current == new, exc.current
    except gitsafe.RefNameError:
        raise
    except gitsafe.GitError:
        if gitsafe.read_ref(root, ref) == new:  # the write landed; its acknowledgement was lost
            return True, new
        raise
    return True, new
