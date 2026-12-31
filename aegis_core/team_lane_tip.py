# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Plan a lane sync in private Git objects and prove the resulting review base."""
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
import os
import stat
from typing import Optional

from aegis_core import team_git
from aegis_core.git_tree_path import MAX_PATH_BYTES, tree_path_components
from aegis_core.team_git import GitRefusal

__all__ = ["TipPlan", "plan_tip", "verify_tip"]

_ACTIONS = {
    "index": "Take the staged version out of the index or bring it into the file, then plan again.",
    "head": "Resolve the named paths between the commits of the lane and the target, then plan again.",
    "work": "Change the open edits in the named paths so that they fit the target, then plan again.",
    "disk": "Move the unlisted files out of the way of the named paths, then plan again.",
    "head_moved": "Plan again on the current head of the lane.",
    "tip_missing": "Check that the target branch exists, then plan again.",
    "tip_moved": "Plan again on the new tip.",
    "invalid_review_base": "Keep the recorded base and look for the commit that was last reviewed.",
    "sync_unproved": ("Keep the old review base. Finish or undo the sync, then verify again. "
                      "If the target changed ignore rules, list the file that disappeared or move away "
                      "the file that appeared."),
}


@dataclass(frozen=True)
class TipPlan:
    branch: str = field(repr=False)
    target: str = field(repr=False)
    old_base: str
    base: str
    old_head: str
    old_work: str
    head: Optional[str] = None
    work: Optional[str] = None
    changes: tuple = field(default=(), repr=False)
    blocked: Optional[str] = None
    paths: tuple = field(default=(), repr=False)

    @property
    def next_action(self):
        return _ACTIONS.get(self.blocked)


def _refuse(code):
    raise GitRefusal(code, next_action=_ACTIONS[code])


def _index_conflicts(git, head_tree, work, *, count_missing):
    """Intersect differences from both trees, comparing the full staged mode and id."""
    index = git.index_tree(max_paths=team_git.MAX_PATHS, max_path_bytes=MAX_PATH_BYTES,
                           max_bytes=team_git.MAX_RESPONSE_BYTES)
    staged = {path for path, _, entry in git.changes(head_tree, index, limit=team_git.MAX_PATHS)
              if count_missing or entry is not None}
    if not staged:
        return ()
    return tuple(path for path, _, _ in git.changes(work, index, limit=team_git.MAX_PATHS)
                 if path in staged)


@contextmanager
def _directory(parent, name, observed):
    """Pin a no-follow directory and recheck its binding before accepting the scan."""
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if not os.path.samestat(observed, os.fstat(fd)):
            raise GitRefusal("worktree_changed")
        yield fd
        current = os.lstat(name, dir_fd=parent)
        if not os.path.samestat(observed, current) or observed.st_ctime_ns != current.st_ctime_ns:
            raise GitRefusal("worktree_changed")
    finally:
        os.close(fd)


def _foreign(parent, prefix, removed, budget, depth=0):
    """Only directories and leaves removed by this plan may occupy a new file's place."""
    if depth >= 64:
        raise GitRefusal("size_limit")
    with os.scandir(parent) as entries:
        for entry in entries:
            if not budget:
                raise GitRefusal("size_limit")
            budget -= 1
            name = os.fsencode(entry.name)
            if len(prefix) + 1 + len(name) > MAX_PATH_BYTES:
                raise GitRefusal("size_limit")
            path = prefix + b"/" + name
            observed = os.lstat(name, dir_fd=parent)
            if stat.S_ISDIR(observed.st_mode):
                with _directory(parent, name, observed) as child:
                    foreign, budget = _foreign(child, path, removed, budget, depth + 1)
                    if foreign:
                        return True, budget
            elif path not in removed:
                return True, budget
    return False, budget


def _occupied(parent, parts, prefix, removed):
    name = parts[0]
    path = prefix + b"/" + name if prefix else name
    try:
        observed = os.lstat(name, dir_fd=parent)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(observed.st_mode):
        return path not in removed
    with _directory(parent, name, observed) as child:
        if len(parts) == 1:
            return _foreign(child, path, removed, team_git.MAX_PATHS)[0]
        return _occupied(child, parts[1:], path, removed)


def _disk_conflicts(repo, changes):
    added = [path for path, old, _ in changes if old is None]
    if not added:
        return ()
    if os.scandir not in os.supports_fd:
        raise GitRefusal("unsupported_platform")
    removed = {path for path, _, new in changes if new is None}
    blocked = []
    try:
        with _directory(None, repo, os.lstat(repo)) as root:
            for path in added:
                parts = tree_path_components(path)
                if parts is None:
                    raise GitRefusal("invalid_object")
                if _occupied(root, parts, b"", removed):
                    blocked.append(path)
    except OSError as exc:
        raise GitRefusal("path_unreadable", errno=exc.errno) from None
    return tuple(blocked)


def _move(store, git, plan, identity):
    head, tip, work = plan.old_head, plan.base, plan.old_work
    original = git.tree(head)
    staged = _index_conflicts(git, original, work, count_missing=False)
    if staged:
        return replace(plan, blocked="index", paths=staged)
    if git.contains(head, tip):
        return replace(plan, head=head, work=work)
    if git.contains(tip, head):
        moved = tip
    else:
        merge = team_git.plan_merge(store, head, tip)
        if merge.status == "conflict":
            return replace(plan, blocked="head", paths=merge.paths)
        moved = team_git.commit_tested(store, merge.tree, (head, tip), "Merge target into lane\n", identity)
    if work == original:
        updated = git.tree(moved)
    else:
        pending = team_git.commit_tested(store, work, head, "Preserve open lane work\n", identity)
        pick = team_git.plan_pick(store, moved, (pending,), identity)
        if pick.status == "conflict":
            return replace(plan, blocked="work", paths=pick.paths)
        updated = pick.tree
    changes = git.changes(work, updated, limit=team_git.MAX_PATHS)
    disk = _disk_conflicts(store.repo, changes)
    if disk:
        return replace(plan, blocked="disk", paths=disk)
    return replace(plan, head=moved, work=updated, changes=changes)


def plan_tip(store, *, branch, target, base, identity):
    """Plan against exact refs, leaving the shared repository and open work untouched."""
    head = team_git.ref_oid(store, branch)
    if head is None:
        _refuse("head_moved")
    tip = team_git.ref_oid(store, target)
    if tip is None:
        _refuse("tip_missing")
    team_git.validate_oid(base)
    git = store.landing_git()
    if len(base) != len(tip) or git.missing(base):
        _refuse("invalid_review_base")
    if git.head() != head:
        _refuse("head_moved")
    if not git.contains(head, base) or not git.contains(tip, base):
        _refuse("invalid_review_base")
    plan = TipPlan(branch, target, base, tip, head, team_git.snapshot_tree(store))
    result = _move(store, git, plan, identity)
    if team_git.ref_oid(store, branch) != head or git.head() != head:
        _refuse("head_moved")
    if team_git.ref_oid(store, target) != tip:
        _refuse("tip_moved")
    return result


def verify_tip(store, plan):
    """Return the planned target only after observing the complete move.

    The caller must finish or undo the recorded plan before it plans again.
    A new plan on a half-moved lane could already contain the target.
    """
    if type(plan) is not TipPlan or plan.blocked is not None:
        _refuse("sync_unproved")
    git = store.landing_git()
    if git.head() != plan.head or team_git.ref_oid(store, plan.branch) != plan.head:
        _refuse("sync_unproved")
    for oid in (plan.base, plan.old_base, plan.old_head):
        try:
            team_git.validate_oid(oid)
        except GitRefusal:
            _refuse("sync_unproved")
        if len(oid) != len(plan.head) or git.missing(oid):
            _refuse("sync_unproved")
    if (not git.contains(plan.head, plan.base) or not git.contains(plan.head, plan.old_head)
            or not git.contains(plan.base, plan.old_base)):
        _refuse("sync_unproved")
    if team_git.snapshot_tree(store) != plan.work:
        _refuse("sync_unproved")
    moved = plan.head != plan.old_head
    if _index_conflicts(git, git.tree(plan.head), plan.work, count_missing=moved):
        _refuse("sync_unproved")
    if team_git.ref_oid(store, plan.branch) != plan.head or git.head() != plan.head:
        _refuse("sync_unproved")
    return plan.base
