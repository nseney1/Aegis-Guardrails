"""Bounded Git observations for recorded lease branches and worktrees."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Callable, Dict, Optional, Sequence, Tuple, TypeVar

from aegis_core import gitsafe
from aegis_core.team_lease_branch_read import read_branch_ref

__all__ = ["WorktreeRecord", "branch_evidence", "branch_tip", "matches_observation", "read_lease", "worktree_records"]

_Lease = TypeVar("_Lease")


def matches_observation(outcome: Any, lane: str, ref: str, oid: str, lease_type: type, unreadable_type: type) -> bool:
    """Match a result to a validated listing. A lease derives its ref from its lane."""
    if type(outcome) is unreadable_type:
        if type(outcome.ref) is not str or outcome.ref != ref or not isinstance(outcome.error, str):
            return False
    elif type(outcome) is not lease_type:
        return False
    return (type(outcome.lane) is str and outcome.lane == lane
            and type(outcome.oid) is str and outcome.oid == oid)


def read_lease(root: Path, lane: str, oid: str, read_one: Callable[[Path, str, str], _Lease]) -> Optional[_Lease]:
    """Classify one exact lease read. Transport uncertainty aborts the observation."""
    try:
        return read_one(root, lane, oid)
    except gitsafe.GitError as error:
        if error.code in ("git_failed", "git_timeout", "git_output_limit", "git_cleanup_failed"):
            raise
        return None
    except ValueError:
        return None


def _branch_ref(branch: str) -> Optional[str]:
    ref = branch if branch.startswith("refs/") else "refs/heads/" + branch
    return ref if ref.startswith(("refs/heads/", "refs/remotes/")) else None


def branch_tip(root: Any, branch: Optional[str], *, limit: int) -> Optional[str]:
    """Read the exact ref for a validated lease branch label."""
    ref = _branch_ref(branch) if branch is not None else None
    return read_branch_ref(root, ref, limit=limit) if ref is not None else None


def _branch_present(root: Path, branch: str, *, limit: int) -> bool:
    checked = gitsafe.run(["check-ref-format", branch], root)
    if checked.returncode == 1:
        return False
    if checked.returncode != 0 or checked.stdout:
        raise gitsafe.GitError("liveness_unknown", code="git_failed")
    data = gitsafe.run_checked(["for-each-ref", "--count=1", "--format=%(refname)", branch], root).stdout
    if len(data) > 2 * limit:
        raise gitsafe.GitError("liveness_unknown", code="git_output_limit")
    ref = branch.encode("utf-8")
    if data == ref + b"\n":
        return True  # One observation admits direct and symbolic refs without a type race.
    if data:
        row = data[:-1]
        if (not data.endswith(b"\n") or not row.startswith(ref + b"/")
                or re.search(rb"[\x00-\x20\x7f~^:?*\[\\]", row) or b".." in row or b"@{" in row
                or row.endswith(b".") or any(not part or part.startswith(b".") or part.endswith(b".lock")
                                             for part in row.split(b"/"))):
            raise gitsafe.GitError("liveness_unknown", code="git_failed")
    symbolic = gitsafe.run(["symbolic-ref", "-q", branch], root)
    if symbolic.returncode not in (0, 1):
        raise gitsafe.GitError("liveness_unknown", code="git_failed")
    return symbolic.returncode == 0  # A dangling symbolic declaration still exists.


@dataclass(frozen=True)
class WorktreeRecord:
    path: bytes
    head: Optional[str]
    branch: Optional[bytes]
    bare: bool = False
    detached: bool = False
    locked: bool = False
    prunable: bool = False


def worktree_records(data: bytes, *, limit: int) -> Tuple[WorktreeRecord, ...]:
    """Parse Git's NUL-delimited administrative evidence without opening reported paths."""
    if len(data) > limit or not data.endswith(b"\0\0"):
        raise gitsafe.GitError("liveness_unknown", code="git_failed")
    records = []
    for record in data[:-2].split(b"\0\0"):
        fields = record.split(b"\0")
        if not fields[0].startswith(b"worktree ") or len(fields[0]) == len(b"worktree "):
            raise gitsafe.GitError("liveness_unknown", code="git_failed")
        recorded = [field[7:] for field in fields[1:] if field.startswith(b"branch ")]
        if len(recorded) > 1 or any(not ref.startswith(b"refs/heads/") for ref in recorded):
            raise gitsafe.GitError("liveness_unknown", code="git_failed")
        heads = [field[5:] for field in fields[1:] if field.startswith(b"HEAD ")]
        if b"bare" in fields[1:]:
            if any(field not in (b"bare", b"locked", b"prunable") and not field.startswith((b"locked ", b"prunable "))
                   for field in fields[1:]):
                raise gitsafe.GitError("liveness_unknown", code="git_failed")
        elif (len(heads) != 1 or re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", heads[0]) is None or
              len(recorded) + fields[1:].count(b"detached") != 1):
            raise gitsafe.GitError("liveness_unknown", code="git_failed")
        records.append(WorktreeRecord(
            fields[0][9:], heads[0].decode("ascii") if heads else None, recorded[0] if recorded else None,
            bare=b"bare" in fields, detached=b"detached" in fields,
            locked=any(f == b"locked" or f.startswith(b"locked ") for f in fields),
            prunable=any(f == b"prunable" or f.startswith(b"prunable ") for f in fields)))
    return tuple(records)


def branch_evidence(root: Path, branches: Sequence[Tuple[str, str]], *, limit: int,
                    worktree_listing: Optional[Callable[[Path], bytes]] = None) -> Dict[str, bool]:
    """Observe branch existence or worktree attachment, keyed by exact lease OID."""
    if not branches:
        return {}
    attached = None
    if worktree_listing is not None:
        attached = {r.branch for r in worktree_records(worktree_listing(root), limit=limit) if r.branch is not None}
    evidence: Dict[str, bool] = {}
    for oid, label in branches:
        branch = _branch_ref(label)
        try:
            if branch is None:
                evidence[oid] = False
            elif attached is not None:
                evidence[oid] = branch.encode("utf-8") in attached
            else:
                evidence[oid] = _branch_present(root, branch, limit=limit)
        except gitsafe.RefNameError:
            evidence[oid] = False  # Legacy display labels need not be Git branch names.
    return evidence
