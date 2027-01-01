# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Read-only checkout inventory and repeatable vacancy observations. No reservation or ACL check."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import os
from pathlib import Path
import stat
from types import MappingProxyType
from typing import Any, Callable, Mapping, Optional, Tuple

from aegis_core import gitsafe, gitsafe_policy, primitives, storage_confined, team, team_lease_custody
from aegis_core.errors import AegisError, AegisValidationError
from aegis_core.team_lease_liveness import WorktreeRecord, worktree_records

__all__ = ["LANE_PREFIX", "LaneError", "LaneGit", "LaneInventory", "LaneLimits", "VacantLane",
           "inventory", "observe_vacant"]

LANE_PREFIX = "lane/"
_EMPTY_FOLDERS = 1000
_ACTIONS = {name: (code, action) for names, code, action in (
    ("invalid_lane_name invalid_branch invalid_path invalid_arguments", 2,
     "Correct this argument, then run the command again."),
    ("unsupported_platform", 1, "Use a Linux host."),
    ("unsafe_path repository_changed", 1, "Use a checkout that lies in real folders, which only you can change."),
    ("inventory_unknown observation_unknown", 1,
     "Look at `git worktree list` and at Git's own message in the main checkout, then try again."),
    ("residual registered checked_out branch_exists taken stale", 1,
     "Look at the checkout, the branch and the lease of this lane. Resume that lane or choose another name."),
    ("unreadable legacy_paths branch_mismatch", 1, "Look at the lease of this lane and at the branch that it names."),
    ("changed", 1, "Something changed during the inspection. Keep the files and inspect again."),
) for name in names.split()}


class LaneError(AegisError):
    def __init__(self, reason: str, next_action: str, *, code: int = 1,
                 details: Optional[Mapping[str, Any]] = None):
        super().__init__(reason)
        self.reason, self.next_action, self.code = reason, next_action, code
        self.details = MappingProxyType(dict(details or {}))

    @property
    def diagnostics(self):
        result = {}
        for key, value in self.details.items():
            if isinstance(value, (str, bytes, Path, int)):
                raw = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
                text = primitives.sanitize_display(raw.encode("utf-8", "replace").decode(), None)
                result[key] = primitives.sanitize_display(primitives.redact_display_secrets(text, limit=len(text)), 200)
        return result

    def __reduce__(self):
        return _restore_error, (self.reason, self.next_action, self.code, dict(self.details))


def _restore_error(reason, action, code, details):
    return LaneError(reason, action, code=code, details=details)


def _failure(reason, next_action=None, **details):
    code, action = _ACTIONS.get(reason, (1, next_action or _ACTIONS["observation_unknown"][1]))
    return LaneError(reason, action, code=code, details=details)


@dataclass(frozen=True)
class LaneLimits:
    seconds: float = 60.0
    listing_bytes: int = 16 * 1024 * 1024


@dataclass(frozen=True)
class LaneGit:
    program: str
    root: Path

    @contextmanager
    def reading(self, reason: str, limit: int, *, next_action: Optional[str] = None):
        env = {"PATH": os.path.dirname(self.program), "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1"}
        home = os.environ.get("HOME", "")
        if os.path.isabs(home):
            env["HOME"] = home
        try:
            with gitsafe.custody(scratch=Path(self.root.anchor), env=env, replace_env=True,
                                 program=self.program, stdout_limit=limit):
                yield
        except gitsafe.GitError as error:
            raise _failure(reason, next_action, cause=error.code) from None


@dataclass(frozen=True)
class LaneInventory:
    main: Path
    common: Path
    directory: Path
    prefix: str
    registrations: Tuple[WorktreeRecord, ...]
    git: LaneGit


@dataclass(frozen=True)
class VacantLane:
    main: Path
    common: Path
    directory: Path
    path: Path
    branch: str
    lease: Optional[team.Lease]
    check: Callable[..., None] = field(repr=False, compare=False)


def _absolute(value, reason="invalid_path"):
    if not isinstance(value, (str, Path)):
        raise _failure(reason)
    text = str(value)
    if (len(text) > 16384 or text.startswith("//") or "\0" in text or text.splitlines() != [text]
            or not Path(text).is_absolute() or ".." in Path(text).parts):
        raise _failure(reason)
    try:
        os.fsencode(text)
    except UnicodeError:
        raise _failure(reason) from None
    return Path(text)


def _arguments(root, directory, prefix, lane, limits):
    if (not isinstance(limits, LaneLimits) or type(limits.seconds) not in (int, float)
            or not 0 < limits.seconds <= 300 or type(limits.listing_bytes) is not int
            or not 0 <= limits.listing_bytes <= 128 * 1024 * 1024):  # the most that gitsafe's custody captures
        raise _failure("invalid_arguments")
    if not team.valid_lane(lane):
        raise _failure("invalid_lane_name")
    if not isinstance(prefix, str) or not prefix or len(prefix) > team.LABEL_MAX or prefix.startswith("-"):
        raise _failure("invalid_branch")
    try:
        if team.normalize_branch(prefix + lane) != prefix + lane:
            raise _failure("invalid_branch")
    except team.TeamUsageError:
        raise _failure("invalid_branch") from None
    return _absolute(root), None if directory is None else _absolute(directory)


def _expect(oid):
    if oid is not None and (not isinstance(oid, str) or not gitsafe_policy.OID.fullmatch(oid)):
        raise _failure("invalid_arguments")
    return oid


def _entry(anchor, name):
    try:
        return os.stat(name, dir_fd=anchor.fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError:
        raise _failure("unsafe_path") from None


class _Folders:
    def __init__(self, stack):
        self.stack = stack
        self.held = {}

    def check(self):
        try:
            for anchor in self.held.values():
                anchor.check()
        except storage_confined.ConfinedFileError:
            raise _failure("changed") from None

    def hold(self, path, *, optional=False, ancestor=False):
        observed = []

        def inspect(fd):
            info = os.stat(".", dir_fd=fd, follow_symlinks=False)
            observed.append(info)
            return info

        try:
            opened = storage_confined.open_directory(None, path, retain_ancestors=True, stat_fd=inspect)
            if path in self.held:
                with opened:
                    self.validate(observed, ancestor)
                return self.held[path]
            anchor = self.stack.enter_context(opened)
        except storage_confined.ConfinedFileError as error:
            if error.reason == "missing" and optional:
                self.hold(path.parent, ancestor=True)
                return None
            raise _failure({"missing": "invalid_path", "unsupported": "unsupported_platform",
                            "invalid_path": "invalid_path"}.get(error.reason, "unsafe_path")) from None
        self.held[path] = anchor
        self.validate(observed, ancestor)
        return anchor

    def validate(self, observed, ancestor):
        user, system = os.geteuid(), observed[0].st_uid
        for i, info in enumerate(observed):
            owner, mode = info.st_uid, info.st_mode
            if owner not in (user, system):
                raise _failure("unsafe_path")
            if owner == system and mode & stat.S_ISVTX and (ancestor or i < len(observed) - 1):
                continue
            if mode & stat.S_IWOTH:
                raise _failure("unsafe_path")
            if mode & stat.S_IWGRP:
                try:
                    team_lease_custody.check_executable_directory_write(info, owner_uid=user)
                except AegisValidationError:
                    raise _failure("unsafe_path") from None


@contextmanager
def _holding():
    stack = ExitStack()
    try:
        yield _Folders(stack)
    finally:
        try:
            stack.close()
        except storage_confined.ConfinedFileError:
            raise _failure("changed") from None


def _program(root):
    try:
        program = gitsafe.custody_program(root, environ={"PATH": os.environ.get("PATH", os.defpath)})
    except gitsafe.GitError as error:
        reason = "unsupported_platform" if error.code == "unsupported_effect_platform" else "inventory_unknown"
        raise _failure(reason, cause=error.code) from None
    if program is None:
        raise _failure("inventory_unknown", cause="git_missing")
    return LaneGit(program, root)


def _survey(folders, root, directory, prefix, lane, limits, git=None):
    folders.check()
    dot = _entry(folders.hold(root), ".git")
    if dot is None:
        raise _failure("invalid_path")
    if stat.S_ISLNK(dot.st_mode):
        raise _failure("unsafe_path")
    if not (stat.S_ISDIR(dot.st_mode) or stat.S_ISREG(dot.st_mode)):
        raise _failure("repository_changed")
    git = git or _program(root)
    with git.reading("repository_changed", team.MAX_LEASE_BYTES):
        lines = gitsafe.run_checked(["rev-parse", "--path-format=absolute", "--show-toplevel",
                                     "--git-dir", "--git-common-dir"], root).stdout.split(b"\n")
        if len(lines) != 4 or lines.pop():
            raise _failure("repository_changed")
        top, admin, common = (_absolute(os.fsdecode(line), "repository_changed") for line in lines)
        if top != root:
            raise _failure("repository_changed")
    with git.reading("inventory_unknown", limits.listing_bytes):
        data = gitsafe.run_checked(["worktree", "list", "--porcelain", "-z"], root, timeout=limits.seconds).stdout
        records = worktree_records(data, limit=limits.listing_bytes)
    paths = {r.path for r in records}
    if (records[0].bare or len(paths) != len(records) or any(not p.startswith(b"/") or p.startswith(b"//")
            or os.path.normpath(p) != p for p in paths)
            or len({len(r.head) for r in records if r.head}) != 1):
        raise _failure("inventory_unknown")
    main = _absolute(os.fsdecode(records[0].path), "inventory_unknown")
    if common != main / ".git" or os.fsencode(root) not in paths or (root == main) != (admin == common):
        raise _failure("repository_changed")
    directory = directory or main.parent / (main.name + "-lanes")
    dest = os.fsencode(directory)
    if directory in main.parents or any(dest == p or dest.startswith(p.rstrip(b"/") + b"/") for p in paths):
        raise _failure("invalid_path")
    if not gitsafe_policy.outside_roots(git.program, [str(directory), str(common), *map(os.fsdecode, paths)]):
        raise _failure("unsafe_path")
    for path in dict.fromkeys((main, common, admin)):
        folders.hold(path)
    anchor = folders.hold(directory, optional=True)
    with git.reading("observation_unknown", team.MAX_LEASE_BYTES):
        check = gitsafe.run(["check-ref-format", "refs/heads/" + prefix + lane], root)
        if check.returncode == 1:
            raise _failure("invalid_branch")
        if check.returncode or check.stdout:
            raise _failure("observation_unknown", cause="git_failed")
    folders.check()
    return LaneInventory(main, common, directory, prefix, records, git), anchor


def inventory(root, *, lanes_root=None, branch_prefix=LANE_PREFIX, limits=LaneLimits()) -> LaneInventory:
    """Return the complete registration list, including missing checkouts."""
    root, directory = _arguments(root, lanes_root, branch_prefix, "x", limits)
    with _holding() as folders:
        return _survey(folders, root, directory, branch_prefix, "x", limits)[0]


def _symbolic(root, ref):
    result = gitsafe.run(["symbolic-ref", "--quiet", "--no-recurse", ref], root)
    if (result.returncode not in (0, 1) or bool(result.stdout) != (result.returncode == 0)
            or result.stderr or result.stdout and result.stdout.split(b"\n")[1:] != [b""]):
        raise _failure("observation_unknown", cause="git_failed")
    return result.returncode == 0


def _blocking_branch(root, branch):
    parts = branch.split("/")
    names = ["/".join(parts[:n]) for n in range(1, len(parts)+1)]
    refs = [b"refs/heads/" + name.encode() for name in names]
    result = gitsafe.run_checked(["for-each-ref", "--format=%(refname)", "refs/heads"], root)
    if result.stderr or result.stdout and not result.stdout.endswith(b"\n"):
        raise _failure("observation_unknown")
    for ref in result.stdout.splitlines():
        if not ref.startswith(b"refs/heads/") or len(ref) == 11 or b"\0" in ref:
            raise _failure("observation_unknown")
        if ref in refs or ref.startswith(refs[-1] + b"/"):
            return os.fsdecode(ref[11:])
    return next((name for name in names if _symbolic(root, "refs/heads/" + name)), None)


def _unlisted_branch(common, branch):
    """Git lists no symbolic ref without a target, yet one below this name still stops the branch."""
    names = [branch]
    for name in names:  # grows while it runs; Git itself removes empty folders that are in its way
        try:
            with storage_confined.open_directory(None, common / "refs/heads" / name) as folder:
                with os.scandir(folder.fd) as entries:
                    for entry in entries:
                        below = name + "/" + entry.name
                        if not entry.is_dir(follow_symlinks=False):
                            return below
                        if len(names) == _EMPTY_FOLDERS:
                            raise _failure("observation_unknown")
                        names.append(below)
        except storage_confined.ConfinedFileError as error:
            if error.reason != "missing":
                raise _failure("observation_unknown") from None
        except OSError:
            raise _failure("observation_unknown") from None
    return None


def _vacancy(folders, item, anchor, lane, expected, limits):
    root, ref = item.git.root, team.lane_ref(lane)
    with item.git.reading("observation_unknown", limits.listing_bytes):
        oid = "" if _symbolic(root, ref) else gitsafe.read_ref(root, ref)
        if oid and not gitsafe_policy.OID.fullmatch(oid):
            raise _failure("observation_unknown")
    try:
        lease = _decide(item, anchor, lane, expected, limits, oid)
        folders.check()
        return lease
    except LaneError as error:  # from here on every refusal names the lease that was read
        raise LaneError(error.reason, error.next_action, code=error.code,
                        details={**error.details, "lease_oid": oid}) from None


def _decide(item, anchor, lane, expected, limits, oid):
    root, branch, path = item.git.root, item.prefix + lane, item.directory / lane
    place = os.fsencode(path)
    if anchor is not None and _entry(anchor, lane) is not None:
        raise _failure("residual", path=path)
    for record in item.registrations:
        if record.path == place or record.path.startswith(place + b"/"):
            raise _failure("registered", path=Path(os.fsdecode(record.path)))
    for record in item.registrations:
        if record.branch == b"refs/heads/" + branch.encode():
            raise _failure("checked_out", path=Path(os.fsdecode(record.path)))
    with item.git.reading("observation_unknown", limits.listing_bytes):
        conflict = _blocking_branch(root, branch) or _unlisted_branch(item.common, branch)
    if conflict:
        raise _failure("branch_exists", branch=conflict)
    if expected != oid:
        raise _failure("taken" if expected is None else "stale")
    if oid is None:
        return None
    with item.git.reading("unreadable", team.MAX_LEASE_BYTES):
        data = gitsafe.run_checked(["cat-file", "blob", oid], root).stdout
    if gitsafe.blob_id(data, len(oid)) != oid:
        raise _failure("unreadable")
    try:
        lease = team.parse_lease(data, lane, oid)
    except team.LeaseFormatError:
        raise _failure("unreadable") from None
    if lease.path_set.legacy:
        raise _failure("legacy_paths")
    try:
        named = team.normalize_branch(lease.branch)  # a claim keeps refs/heads/NAME as it was given
    except team.TeamUsageError:
        named = None
    if named != branch:
        raise _failure("branch_mismatch")
    return lease


@contextmanager
def observe_vacant(root, lane, *, expected_lease_oid=None, lanes_root=None,
                   branch_prefix=LANE_PREFIX, limits=LaneLimits()):
    """Hold the inspected directories and recheck on demand and on normal exit."""
    expected = _expect(expected_lease_oid)
    root, directory = _arguments(root, lanes_root, branch_prefix, lane, limits)
    with _holding() as folders:
        item, anchor = _survey(folders, root, directory, branch_prefix, lane, limits)
        lease = _vacancy(folders, item, anchor, lane, expected, limits)

        def check(*, lease_oid=None):
            nonlocal expected
            wanted = expected if lease_oid is None else _expect(lease_oid)
            fresh, held = _survey(folders, root, directory, branch_prefix, lane, limits, item.git)
            if fresh.main != item.main:
                raise _failure("changed")
            _vacancy(folders, fresh, held, lane, wanted, limits)
            expected = wanted

        yield VacantLane(item.main, item.common, item.directory, item.directory / lane,
                         branch_prefix + lane, lease, check)
        check()
