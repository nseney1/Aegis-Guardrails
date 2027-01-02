"""The git-native agent team: lane leases and ``.aegis/team.json`` (v4.1 spec §1, ADR 0005 AD-7).

**Leases.** ``refs/aegis/lanes/<lane>`` holds one JSON blob::

    {"v":1,"lane":"docs","role":"implementer","owner":"nick@host","claim_id":"9f2c...",
     "gen":1,"branch":"lane/docs","paths":["docs/**"],"ts":1760000000,"ttl_s":3600}

A lease records cooperative scope and display labels. Independent Git ref claims
can race across lanes. Transfers share workspace and common Git locks with queue claims
and preserve the lease's branch, scope and expiry.

**Events.** The events log's kinds are fixed: every lease change writes a
``lease_claimed`` row whose ``result`` names it (claimed, taken_over, renewed,
transferred, released, collected; a release or collection records the caller's label),
and an ordinary refused claim writes ``lease_denied`` for overlap or taken. Queue
receipts reuse ``lease_claimed`` with ``detail.queue`` true and are excluded from
lease metrics. An event that cannot be written is a warning on the change, never a failure.

**team.json** (committed, optional): ``{"v":1,"shared":[globs],"lanes":{"<lane>":[globs]}}``.
``shared`` globs may be changed by any lane; ``lanes`` are committed per-lane path sets.
Globs mean what ``aegis_core.match`` says, so ``"CHANGELOG.md"`` also admits
``docs/CHANGELOG.md``. Parsing is strict and never quotes the file's own text.

**Metrics.** ``event_counts`` counts claims and denials from the events log;
``merge_metrics`` counts, per first-parent merge since a base, whether both sides changed
a common path and whether ``git merge-tree`` reports a conflict.
"""
from __future__ import annotations

from dataclasses import InitVar, dataclass, field
import getpass
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import time
import types
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from aegis_core import events, gitsafe, team_lease_cas, team_lease_liveness, team_lease_lock, team_paths
from aegis_core.config import MAX_CONFIG_BYTES, ConfigError, read_capped
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.errors import AegisError, AegisValidationError
from aegis_core.match import normalize_path, require_rule_glob
from aegis_core.primitives import DuplicateKeyError, is_within, strict_loads, utc_stamp
from aegis_core.team_label_ingress import OPAQUE_LABEL, admitted_default_label, is_opaque_label
from aegis_core.team_lease_cas import LeaseAttempt, compare_and_swap as _cas
from aegis_core.team_metrics import TeamUsageError, event_counts, merge_metrics, repository_root
from aegis_core.team_paths import glob_problem
from aegis_core.workspace.layout import AEGIS_DIRNAME

__all__ = [
    "glob_problem", "CLOCK_SKEW_S", "DEFAULT_ROLE", "DEFAULT_TTL_S", "LABEL_MAX", "LANES_REF",
    "LANE_GRAMMAR", "LEASE_NOTE", "MAX_LEASE_BYTES", "MAX_TTL_S", "TEAM_FILE", "GcResult", "Lease",
    "LeaseChange", "LeaseFormatError", "LeaseRefused", "LeaseSet", "TeamFileError", "TeamPolicy",
    "TeamUsageError", "Unreadable", "branch_tip", "claim", "default_owner", "describe", "event_counts",
    "gc", "lane_ref", "lease_branch_evidence", "lease_custody", "verify_lease_repository",
    "lease_next_action", "lease_view", "live_lease", "load_team", "load_team_at", "merge_metrics",
    "normalize_branch", "parse_lease", "parse_team", "read_leases", "release", "renew",
    "renewal_admission", "transfer", "valid_lane",
]

TEAM_FILE = f"{AEGIS_DIRNAME}/team.json"  # repo-relative POSIX, as git names it
TEAM_VERSION = 1
LEASE_VERSION = 1
LANES_REF = "refs/aegis/lanes"
LANE_GRAMMAR = "[a-z0-9][a-z0-9._-]{0,62}"
MAX_TTL_S = 86400
DEFAULT_TTL_S = 3600
DEFAULT_ROLE = "implementer"
CLOCK_SKEW_S = 300
LABEL_MAX = 200
MAX_LEASE_BYTES = MAX_CONFIG_BYTES
LEASE_NOTE = (
    "A lease is conflict input, not liveness proof: it records which paths a lane declared "
    "and until when, not that its agent is still working. The backstops are the post-lane "
    "gate (aegis check --lane) and aegis team metrics."
)

_LANE = re.compile(LANE_GRAMMAR)
_LANE_DIAGNOSTIC = re.compile(r"[A-Za-z0-9._/-]+")
_LOCAL_BRANCH_PREFIX = "refs/heads/"
_OID = re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_CLAIM_ID = re.compile(r"\A[0-9a-f]{16}\Z")
# C0, DEL and C1: a terminal acts on them, and labels and globs are printed.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_TEAM_KEYS = frozenset({"v", "shared", "lanes"})
_LEASE_KEYS = ("v", "lane", "role", "owner", "claim_id", "gen", "branch", "paths", "ts", "ttl_s")
# The last second datetime can print (9999-12-31T23:59:59Z), less the longest lease.
_MAX_TS = 253402300799 - MAX_TTL_S
_CLAIM_ATTEMPTS = 3
_TRANSFER_LOCK_TIMEOUT_S = 5.0


# ── Errors ───────────────────────────────────────────────────────────────────

class TeamFileError(ConfigError):
    """``.aegis/team.json`` cannot be used. The message is ``team.json: <reason>`` and never
    quotes the file's text: its keys and globs are repository-chosen."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"team.json: {reason}")
        self.reason = reason

    def __reduce__(self):  # rebuilt from the reason, not from the prefixed message
        return (type(self), (self.reason,))


class LeaseFormatError(AegisValidationError):
    """A lease blob that is not a v1 lease of the lane its ref names."""


class LeaseRefused(AegisError):
    """A refused lease operation. An unresolved request may have taken effect.

    Reasons include ``overlap``, ``taken``, ``stale``, ``absent``, ``expired``, ``unreadable``,
    ``legacy_paths``, ``foreign``, ``unresolved``, ``branch_changed`` and ``lease_unavailable``. Evidence can include
    the current ref OID, its readable lease, overlapping lanes and audit warnings.
    """

    def __init__(self, message: str, reason: str, lane: str, current: Optional[str] = None,
                 lease: Optional["Lease"] = None, lanes: Sequence[str] = (),
                 warnings: Sequence[str] = (), next_action: str = "") -> None:
        if lease is not None:
            recovery = team_paths.legacy_recovery(lease.path_set, lease.lane, lease.oid)
            if recovery and not message.endswith(recovery):
                message += recovery
        super().__init__(message, code="LEASE_REFUSED", reason=reason, lane=lane, current=current,
                         lease=lease, lanes=tuple(lanes), warnings=tuple(warnings), next_action=next_action)

    def __reduce__(self):  # every field, so a refusal crosses a process boundary intact
        return (type(self), (self.message, self.reason, self.lane, self.current, self.lease, self.lanes,
                             self.warnings, self.next_action))


# ── team.json ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class TeamPolicy:
    """The usable content of ``.aegis/team.json``: ``shared`` globs any lane may change, and
    ``lanes`` (None when the file has none) mapping a lane to its committed globs. Globs
    are workspace-relative POSIX, each once."""

    shared: Tuple[str, ...] = ()
    lanes: Optional[Mapping[str, Tuple[str, ...]]] = None


def _policy_globs(value: object, where: str) -> Tuple[str, ...]:
    if not isinstance(value, list):
        raise TeamFileError(f"{where} must be a list of globs")
    out: List[str] = []
    for ordinal, glob in enumerate(value, 1):
        require_rule_glob(glob)
        clean = normalize_path(glob) if isinstance(glob, str) else ""
        if not clean:
            raise TeamFileError(f"{where} glob {ordinal} must be a non-empty glob")
        if _CONTROL.search(clean):
            raise TeamFileError(f"{where} glob {ordinal} has a control character")
        if clean not in out:
            out.append(clean)
    return tuple(out)


def parse_team(data: bytes, *, historical: bool = False) -> TeamPolicy:
    """The policy in ``data`` (the bytes of a team.json). Raises TeamFileError for invalid
    UTF-8 or JSON (a duplicated key, NaN), a non-object, more than
    ``config.MAX_CONFIG_BYTES``, an unknown key, ``v`` other than the integer 1, a
    ``shared`` or lane entry that is not a list of non-empty globs, or a lane name
    outside the grammar. A UTF-8 byte order mark is accepted, as in config.json.
    Historical readers retain the original grammar for already recorded policy."""
    if len(data) > MAX_CONFIG_BYTES:
        raise TeamFileError(f"larger than {MAX_CONFIG_BYTES // 1024} KiB")
    try:
        text = bytes(data).decode("utf-8-sig")
    except UnicodeDecodeError:
        raise TeamFileError("not valid UTF-8") from None
    try:
        value = strict_loads(text)
    except DuplicateKeyError:  # before ValueError, which it is
        raise TeamFileError("duplicate key") from None
    except (ValueError, RecursionError):
        raise TeamFileError("not valid JSON") from None
    if not isinstance(value, dict):
        raise TeamFileError("must hold a JSON object")
    unknown = [key for key in value if key not in _TEAM_KEYS]
    if unknown:
        raise TeamFileError(f"{len(unknown)} unknown key(s)")
    version = value.get("v")
    if type(version) is not int or version != TEAM_VERSION:  # True == 1, but is no version
        raise TeamFileError(f"v must be {TEAM_VERSION}")
    shared = _policy_globs(value.get("shared", []), "shared")
    if "lanes" not in value:
        return TeamPolicy(shared=shared)
    lanes = value["lanes"]
    if not isinstance(lanes, dict):
        raise TeamFileError("lanes must be an object")
    parsed: Dict[str, Tuple[str, ...]] = {}
    for ordinal, (name, globs) in enumerate(lanes.items(), 1):
        if not valid_lane(name):
            raise TeamFileError(f"lanes entry {ordinal} has a name outside {LANE_GRAMMAR}")
        if not historical and is_opaque_label(name):
            raise TeamFileError(OPAQUE_LABEL)
        parsed[name] = _policy_globs(globs, f"lanes entry {ordinal}")
    return TeamPolicy(shared=shared, lanes=types.MappingProxyType(parsed))


def load_team(workspace: Any) -> TeamPolicy:
    """The working tree's ``.aegis/team.json`` (the default policy when there is none),
    read with config.json's file checks: a regular file (a FIFO is never waited on), at
    most ``MAX_CONFIG_BYTES``. Raises TeamFileError for a symlink, a file that resolves
    outside the workspace, an unreadable file or invalid content."""
    root = Path(os.fspath(workspace))
    path = root / TEAM_FILE
    if os.path.islink(path):
        raise TeamFileError("is a symlink")
    if os.path.lexists(path) and not is_within(path, root, unresolvable=False):
        raise TeamFileError("resolves outside the workspace")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except (FileNotFoundError, NotADirectoryError):
        return TeamPolicy()
    except OSError:
        raise TeamFileError("cannot be read") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise TeamFileError("not a regular file")
        data = read_capped(fd, MAX_CONFIG_BYTES)
    except OSError:
        raise TeamFileError("cannot be read") from None
    finally:
        os.close(fd)
    return parse_team(data)


def _tree_file(root: Any, commit: str, path: str) -> Optional[Tuple[str, str, str, int]]:
    """(mode, type, object id, size; -1 when git gives none) of ``path`` at ``commit``,
    or None when the commit has no such entry."""
    res = gitsafe.run(["ls-tree", "-z", "-l", "--full-tree", commit, "--", path], root)
    if res.returncode != 0:
        raise gitsafe.GitError(f"git ls-tree failed for {path} at {commit}")
    record = res.stdout.partition(b"\0")[0]
    if not record:
        return None
    meta, _, name = record.partition(b"\t")
    parts = meta.decode("ascii", "replace").split()
    if len(parts) != 4 or os.fsdecode(name) != path:
        raise gitsafe.GitError(f"git ls-tree gave an unreadable entry for {path} at {commit}")
    mode, kind, oid, size = parts
    return mode, kind, oid, int(size) if size.isdigit() else -1


def load_team_at(root: Any, ref: str) -> TeamPolicy:
    """The ``.aegis/team.json`` committed at ``ref`` (the default policy when that commit
    has none), never the working tree's. Raises TeamFileError for a symlink or non-file
    entry, a blob over ``MAX_CONFIG_BYTES`` (refused before it is read) or invalid
    content, and GitError when ``ref`` names no commit or git fails."""
    commit = gitsafe.resolve_commit(root, ref) if isinstance(ref, str) else None
    if not commit:
        raise gitsafe.GitError(f"cannot resolve {ref!r} to a commit")
    entry = _tree_file(root, commit, TEAM_FILE)
    if entry is None:
        return TeamPolicy()
    mode, kind, oid, size = entry
    if mode == "120000":
        raise TeamFileError(f"is a symlink at {ref}")
    if kind != "blob":
        raise TeamFileError(f"is not a file at {ref}")
    if size > MAX_CONFIG_BYTES:
        raise TeamFileError(f"larger than {MAX_CONFIG_BYTES // 1024} KiB at {ref}")
    return parse_team(gitsafe.read_object(root, oid, MAX_CONFIG_BYTES))


# ── Names, labels, globs ─────────────────────────────────────────────────────

def valid_lane(name: object) -> bool:
    """Whether ``name`` is a lane name: ``[a-z0-9][a-z0-9._-]{0,62}``, and one git accepts
    as a ref component (no ``..``, not ending in ``.`` or ``.lock``)."""
    return (
        isinstance(name, str)
        and _LANE.fullmatch(name) is not None
        and ".." not in name
        and not name.endswith((".", ".lock"))
    )


def lane_ref(lane: object) -> str:
    """``refs/aegis/lanes/<lane>``; TeamUsageError for an invalid lane name."""
    if not valid_lane(lane):
        shown = repr(lane)
        raise TeamUsageError(
            f"invalid lane name: {shown[:80]} (use {LANE_GRAMMAR}, without '..', not ending in '.' or '.lock')"
        )
    return f"{LANES_REF}/{lane}"


def _label_ok(value: object, spaces: bool = True) -> bool:
    # Length is capped before encode so a hostile label cannot allocate an
    # unbounded UTF-8 copy. Lone surrogates (POSIX argv surrogateescape) pass
    # the control and space checks but are not UTF-8; the same probe as
    # team_queue._text refuses them before any lease or queue state is written.
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= LABEL_MAX
        or _CONTROL.search(value) is not None
        or (not spaces and any(ch.isspace() for ch in value))
    ):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _check_label(value: object, what: str) -> str:
    if not _label_ok(value):
        raise TeamUsageError(f"{what} must be 1 to {LABEL_MAX} characters with no control characters")
    return value  # type: ignore[return-value]


def _check_branch(value: object) -> Optional[str]:
    if value is not None and not _label_ok(value, spaces=False):
        raise TeamUsageError(f"branch must be 1 to {LABEL_MAX} characters with no spaces or control characters")
    return value  # type: ignore[return-value]


def _require_admitted_labels(*values: Optional[str]) -> None:
    if any(is_opaque_label(value) for value in values):
        raise TeamUsageError(OPAQUE_LABEL, code=OPAQUE_LABEL)


def _write_lane_ref(lane: str, *, redact: bool = False) -> str:
    if type(lane) is not str or not 1 <= len(lane) <= 63:
        raise TeamUsageError("invalid lane name", code="invalid_lane_name")
    _require_admitted_labels(lane)
    if not valid_lane(lane) and (redact or _LANE_DIAGNOSTIC.fullmatch(lane) is None
                                 or receipt_value(lane, limit=63, identifier=True) != lane):
        raise TeamUsageError("invalid lane name", code="invalid_lane_name")
    return lane_ref(lane)


def _is_local_branch_name(name: str) -> bool:
    return bool(name) and name != "HEAD" and not name.startswith("refs/")


def normalize_branch(value: object) -> Optional[str]:
    """Return an optional short local branch or raise TeamUsageError; no I/O."""
    value = _check_branch(value)
    name = value.removeprefix(_LOCAL_BRANCH_PREFIX) if value is not None else None
    if name is not None and not _is_local_branch_name(name):
        raise TeamUsageError("branch must name a local branch")
    return name


def _admit_lease_branch(owner: str, branch: Optional[str]) -> None:
    """Screen the owner and the bounded branch payload for lease admission."""
    if branch is not None:
        for prefix in (_LOCAL_BRANCH_PREFIX, "refs/remotes/", "refs/tags/"):
            if branch.startswith(prefix):
                name = branch[len(prefix):]
                if prefix == _LOCAL_BRANCH_PREFIX and not _is_local_branch_name(name):
                    break
                _require_admitted_labels(owner, name)
                return
    _require_admitted_labels(owner, branch)


def default_owner() -> str:
    """``<user>@<hostname>``; a part the label check would refuse is shortened or replaced."""
    try:
        user = getpass.getuser()
    except (KeyError, OSError, ImportError):  # no login name in the environment or passwd
        user = ""
    try:
        host = socket.gethostname()
    except OSError:
        host = ""
    user = _CONTROL.sub("", user or "unknown")
    host = _CONTROL.sub("", host or "localhost")
    return admitted_default_label(user, host, LABEL_MAX)


def _claim_paths(paths: object) -> team_paths.PathSet:
    try:
        return team_paths.claim_paths(paths)
    except team_paths.LeasePathError as exc:
        raise TeamUsageError(str(exc)) from None


def _ttl(value: object) -> int:
    if type(value) is not int or not 1 <= value <= MAX_TTL_S:  # type: ignore[operator]
        raise TeamUsageError(f"ttl must be a whole number of seconds from 1 to {MAX_TTL_S}")
    return value  # type: ignore[return-value]


def _expect(value: object) -> str:
    if not isinstance(value, str) or not _OID.match(value):
        raise TeamUsageError(
            "--expect must be a full object id (40 or 64 lowercase hex characters), "
            "as claim, renew, transfer and list print it"
        )
    return value


def _now(now: Optional[int]) -> int:
    return int(time.time()) if now is None else int(now)


# ── Leases ───────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Lease:
    """One parsed lease and the blob ``oid`` it was read from (or written as)."""

    lane: str
    role: str
    owner: str
    claim_id: str
    gen: int
    branch: Optional[str]
    paths: Tuple[str, ...]
    ts: int
    ttl_s: int
    oid: str
    parsed: InitVar[Optional[team_paths.PathSet]] = None
    path_set: team_paths.PathSet = field(init=False, compare=False, repr=False)

    def __post_init__(self, parsed: Optional[team_paths.PathSet]) -> None:
        paths = parsed if parsed is not None else team_paths.stored_paths(self.paths)
        object.__setattr__(self, "path_set", paths)
        object.__setattr__(self, "paths", paths.raw)

    @property
    def expires_at(self) -> int:
        return self.ts + self.ttl_s

    def expired(self, now: int) -> bool:
        return now >= self.expires_at

    def clock_skew(self, now: int) -> bool:
        """The writer's clock was more than CLOCK_SKEW_S ahead of ``now``."""
        return self.ts > now + CLOCK_SKEW_S


def _whole(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high  # type: ignore[operator]


def parse_lease(data: bytes, lane: str, oid: str) -> Lease:
    """The v1 lease in ``data`` for ``lane``. Raises LeaseFormatError for anything else:
    not a UTF-8 JSON object, other keys, another version or lane, a label with control
    characters, a ``claim_id`` that is not 16 lowercase hex characters, ``gen`` below 1,
    no or invalid ``paths``, a ``ts`` or ``ttl_s`` out of range."""
    if len(data) > MAX_LEASE_BYTES:
        raise LeaseFormatError(f"larger than the {MAX_LEASE_BYTES // 1024} KiB cap")
    try:
        value = strict_loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise LeaseFormatError("not a JSON lease") from None
    if not isinstance(value, dict):
        raise LeaseFormatError("not a JSON object")
    if sorted(value) != sorted(_LEASE_KEYS):
        raise LeaseFormatError("its keys are not the v1 lease keys")
    if type(value["v"]) is not int or value["v"] != LEASE_VERSION:
        raise LeaseFormatError(f"v is not {LEASE_VERSION}")
    if value["lane"] != lane:
        raise LeaseFormatError("the blob names a different lane")
    if not _label_ok(value["role"]) or not _label_ok(value["owner"]):
        raise LeaseFormatError("role and owner must be labels without control characters")
    if not isinstance(value["claim_id"], str) or not _CLAIM_ID.match(value["claim_id"]):
        raise LeaseFormatError("claim_id is not 16 lowercase hex characters")
    if not _whole(value["gen"], 1, 2 ** 53):
        raise LeaseFormatError("gen is not a whole number from 1")
    if value["branch"] is not None and not _label_ok(value["branch"], spaces=False):
        raise LeaseFormatError("branch is not a label")
    try:
        paths = team_paths.stored_paths(value["paths"])
    except team_paths.LeasePathError as exc:
        raise LeaseFormatError(str(exc)) from None
    if not _whole(value["ts"], 0, _MAX_TS):
        raise LeaseFormatError("ts is not a whole number of epoch seconds")
    if not _whole(value["ttl_s"], 1, MAX_TTL_S):
        raise LeaseFormatError(f"ttl_s is not from 1 to {MAX_TTL_S}")
    return Lease(lane=lane, role=value["role"], owner=value["owner"], claim_id=value["claim_id"],
                 gen=value["gen"], branch=value["branch"], paths=paths.raw, ts=value["ts"],
                 ttl_s=value["ttl_s"], oid=oid, parsed=paths)


@dataclass(frozen=True)
class Unreadable:
    """A ref under ``refs/aegis/lanes`` that holds no readable lease, and why."""

    lane: str
    ref: str
    oid: str
    error: str


@dataclass(frozen=True)
class LeaseSet:
    """Every ref under ``refs/aegis/lanes`` at one read, by lane name."""

    leases: Tuple[Lease, ...] = ()
    unreadable: Tuple[Unreadable, ...] = ()

    def get(self, lane: str) -> Optional[Lease]:
        return next((lease for lease in self.leases if lease.lane == lane), None)

    def unreadable_lane(self, lane: str) -> Optional[Unreadable]:
        return next((bad for bad in self.unreadable if bad.lane == lane), None)


def _read_one(root: Any, lane: str, oid: str, *, reader=None) -> Lease:
    read = gitsafe.read_object if reader is None else reader
    return parse_lease(read(root, oid, MAX_LEASE_BYTES), lane, oid)


def read_leases(root: Any, *, observe=None) -> LeaseSet:
    """Classify refs in listing order. Listing GitError propagates. For valid pairs,
    only None from ``observe`` requests an object read. Invalid outcomes are unreadable."""
    leases: List[Lease] = []
    unreadable: List[Unreadable] = []
    for ref, oid in gitsafe.list_refs(root, LANES_REF):
        lane = ref[len(LANES_REF) + 1:] if type(ref) is str else ""
        try:
            if not valid_lane(lane) or ref != lane_ref(lane):
                raise ValueError("not a lane name")
            if type(oid) is not str or not _OID.fullmatch(oid):
                raise ValueError("invalid object id")
            outcome = observe(root, lane, oid) if observe is not None else None
            if outcome is None:
                outcome = _read_one(root, lane, oid)
            if not team_lease_liveness.matches_observation(outcome, lane, ref, oid, Lease, Unreadable):
                raise ValueError("observation mismatch")
        except (gitsafe.GitError, LeaseFormatError, ValueError) as exc:
            outcome = Unreadable(lane, ref, oid, str(exc))
        (unreadable if isinstance(outcome, Unreadable) else leases).append(outcome)
    return LeaseSet(tuple(leases), tuple(unreadable))


def live_lease(root: Any, lane: str, now: Optional[int] = None) -> Optional[Lease]:
    """``lane``'s lease when it is readable and not expired at ``now``, else None."""
    lane_ref(lane)
    lease = read_leases(root).get(lane)
    return lease if lease is not None and not lease.expired(_now(now)) else None


def _lease_at(root: Any, lane: str, oid: Optional[str]) -> Optional[Lease]:
    if oid is None:
        return None
    try:
        return _read_one(root, lane, oid)
    except (gitsafe.GitError, LeaseFormatError, ValueError):
        return None


def _overlapping(found: LeaseSet, lane: str, paths: team_paths.PathSet, now: int) -> Tuple[str, ...]:
    """The other lanes a claim of ``paths`` may collide with: live leases whose paths may
    overlap, and every unreadable lease of a valid lane name (unsure means conflict)."""
    hits: Set[str] = {
        other.lane for other in found.leases
        if other.lane != lane and not other.expired(now) and team_paths.overlap(other.path_set, paths)
    }
    hits.update(bad.lane for bad in found.unreadable if bad.lane != lane and valid_lane(bad.lane))
    return tuple(sorted(hits))


def lease_view(lease: Lease, now: int, overlaps: Iterable[str]) -> Dict[str, Any]:
    """A lease as ``aegis team list --json`` reports it."""
    return {
        "lane": lease.lane,
        "role": lease.role,
        "owner": lease.owner,
        "claim_id": lease.claim_id,
        "gen": lease.gen,
        "oid": lease.oid,
        "branch": lease.branch,
        "paths": list(lease.paths),
        "expires_at": utc_stamp(lease.expires_at),
        "clock_basis": {"clock": "writer_utc", "ts": lease.ts, "ttl_s": lease.ttl_s},
        "expired": lease.expired(now),
        "clock_skew": lease.clock_skew(now),
        "overlaps": list(overlaps),
    }


def describe(root: Any, now: Optional[int] = None) -> Dict[str, Any]:
    """Every lease's view (``overlaps``: the live lanes whose paths may intersect it) and
    every unreadable lane ref. Side-effect free."""
    repo = repository_root(root)
    moment = _now(now)
    found = read_leases(repo)
    live = [lease for lease in found.leases if not lease.expired(moment)]
    views = [
        lease_view(lease, moment, sorted(
            other.lane for other in live if other.lane != lease.lane and team_paths.overlap(other.path_set, lease.path_set)
        ))
        for lease in found.leases
    ]
    unreadable = [{"lane": bad.lane, "ref": bad.ref, "oid": bad.oid, "error": bad.error} for bad in found.unreadable]
    return {"leases": views, "unreadable": unreadable}


# ── Writing leases ───────────────────────────────────────────────────────────

@dataclass(frozen=True)
class LeaseChange:
    """One lease write. ``action``: claimed, taken_over, renewed, transferred, released or
    collected. ``oid`` is the lane's new blob (None after a release or collection),
    ``previous`` the one it replaced, ``lease`` the new lease, ``caller`` the label a
    release or collection recorded, ``warnings`` events that could not be recorded."""

    action: str
    lane: str
    oid: Optional[str]
    previous: Optional[str]
    lease: Optional[Lease] = None
    caller: Optional[str] = None
    warnings: Tuple[str, ...] = ()


def _record(root: Path, kind: str, result: str, detail: Dict[str, Any]) -> Tuple[str, ...]:
    exc = events.try_append(root, kind, result, detail)
    if exc is not None:
        return (f"event not recorded: {exc}",)
    return ()


def _write(root: Path, lane: str, role: str, owner: str, claim_id: str, gen: int, branch: Optional[str],
           paths: team_paths.PathSet, ts: int, ttl_s: int, old: Optional[str], *,
           attempt: Optional[LeaseAttempt] = None, binding=None, recheck=None) -> Tuple[bool, Optional[str], Lease]:
    """Store the lease blob (its object id is known before the ref is touched), then CAS
    the lane's ref from ``old`` to it."""
    data = team_lease_cas.lease_bytes(LEASE_VERSION, lane, role, owner, claim_id, gen, branch, paths.raw,
                                     ts, ttl_s, MAX_LEASE_BYTES, TeamUsageError)
    oid = (gitsafe.write_blob(root, data) if attempt is None else
           team_lease_cas.store(attempt, lane, lane_ref(lane), data, old, binding, recheck))
    lease = Lease(lane=lane, role=role, owner=owner, claim_id=claim_id, gen=gen, branch=branch,
                  paths=paths.raw, ts=ts, ttl_s=ttl_s, oid=oid, parsed=paths)
    landed, holder = _cas(root, lane_ref(lane), oid, old) if attempt is None else (True, oid)
    return landed, holder, lease


def _detail(lease: Lease, previous: Optional[str], **extra: Any) -> Dict[str, Any]:
    return {"lane": lease.lane, "oid": lease.oid, "previous": previous, "gen": lease.gen,
            "claim_id": lease.claim_id, "owner": lease.owner, "role": lease.role, **extra}


def _refuse_overlap(root: Path, found: LeaseSet, lane: str, paths: team_paths.PathSet, now: int,
                    claiming: bool = False) -> None:
    lanes = _overlapping(found, lane, paths, now)
    if lanes:
        warnings = _record(root, "lease_denied", "refused", {"reason": "overlap", "lane": lane, "lanes": list(lanes)})
        recovery = "".join(team_paths.legacy_recovery(other.path_set, other.lane, other.oid)
                           for other in found.leases if other.lane == lane or other.lane in lanes)
        raise LeaseRefused(f"overlap: lane {lane} may overlap live lease(s) of {', '.join(lanes)}{recovery}",
                           "overlap", lane, lanes=lanes, warnings=warnings,
                           next_action=team_paths.anchor_next_action(root, paths, found, lane, now) if claiming else "")


def _taken(root: Path, lane: str, current: str, lease: Optional[Lease]) -> LeaseRefused:
    warnings = _record(root, "lease_denied", "refused", {"reason": "taken", "lane": lane, "current": current})
    return LeaseRefused(f"taken: lane {lane} is leased (oid {current})", "taken", lane, current=current,
                        lease=lease, warnings=warnings)


def _stale(root: Path, lane: str, current: Optional[str], expect: str) -> LeaseRefused:
    if current is None:
        return LeaseRefused(f"absent: lane {lane} has no lease", "absent", lane)
    return LeaseRefused(f"stale: lane {lane} holds {current}, not {expect}", "stale", lane, current=current,
                        lease=_lease_at(root, lane, current))


def _expected(root: Path, found: LeaseSet, lane: str, expect: str) -> Lease:
    """``lane``'s lease when its ref holds ``expect``; LeaseRefused otherwise."""
    current, bad = found.get(lane), found.unreadable_lane(lane)
    holder = current.oid if current is not None else (bad.oid if bad is not None else None)
    if holder != expect:
        raise _stale(root, lane, holder, expect)
    if current is None:
        raise LeaseRefused(
            f"unreadable: lane {lane} holds {holder}, which is no readable lease; release it with --expect {holder}",
            "unreadable", lane, current=holder,
        )
    if current.path_set.legacy:
        raise LeaseRefused(f"legacy_paths: lane {lane} has legacy whitespace paths", "legacy_paths", lane,
                           current=holder, lease=current)
    return current


def _bound(root, lane, ref, attempt, now, ttl, *, expect=None, owner=None, branch=None, role=None, paths=None):
    renewing = expect is not None
    if now is not None and not _whole(now, 0, _MAX_TS):
        raise TeamUsageError("invalid lease timestamp")
    try:
        with team_lease_cas.bound(attempt, root, "lease_renew" if renewing else "lease_claim", expect) as binding:
            repo = attempt.root

            def check():
                found = read_leases(repo)
                current = team_lease_cas.inspect_lease(attempt, lane, ref, found, owner, branch, _now(now),
                                                       normalize_branch, _admit_lease_branch)
                hits = _overlapping(found, lane, current.path_set if renewing else paths, _now(now))
                if renewing and current.expired(_now(now)):
                    raise team_lease_cas.Refused("expired", current.oid)
                if hits:
                    raise team_lease_cas.Refused("overlap", attempt.expected_old, lanes=hits)
                return current

            current = check()
            old = attempt.expected_old
            if renewing:
                owner, branch, role, paths = current.owner, current.branch, current.role, current.path_set
                ttl = current.ttl_s if ttl is None else ttl
            identifier = current.claim_id if renewing else secrets.token_hex(8)
            gen = current.gen + 1 if current else 1
            _, _, lease = _write(repo, lane, role, owner, identifier, gen, branch, paths, _now(now), ttl, old,
                                 attempt=attempt, binding=binding, recheck=check)
    except team_lease_cas.InvalidAttempt:
        raise TeamUsageError("invalid lease attempt") from None
    except team_lease_cas.Refused as exc:
        raise LeaseRefused(exc.message, exc.reason, lane, exc.current, lanes=exc.lanes, next_action=exc.action) from None
    action = "renewed" if renewing else "taken_over" if old else "claimed"
    detail = _detail(lease, old, **({"was_expired": False} if renewing else {}))
    failure = events.try_append(repo, "lease_claimed", action, detail)
    warnings = ("event not recorded: event unavailable",) if failure is not None else ()
    return LeaseChange(action, lane, lease.oid, old, lease, warnings=warnings + tuple(binding.warnings))


def claim(root: Any, lane: str, paths: Sequence[str], role: Optional[str] = None, owner: Optional[str] = None,
          ttl_s: int = DEFAULT_TTL_S, branch: Optional[str] = None, now: Optional[int] = None, *,
          attempt: Optional[LeaseAttempt] = None) -> LeaseChange:
    """Claim ``lane`` for ``paths``. An attempt requires exact absence or explicit expired reclaim.
    Ordinary calls raise TeamUsageError (nothing written), LeaseRefused (``overlap`` or ``taken``)
    or GitError. Receipt-bound calls can also refuse an unresolved request."""
    ref = _write_lane_ref(lane, redact=attempt is not None)
    globs = _claim_paths(paths)
    ttl = _ttl(ttl_s)
    label = _check_label(default_owner() if owner is None else owner, "owner")
    role = _check_label(DEFAULT_ROLE if role is None else role, "role")
    branch = _check_branch(branch) if attempt is None else normalize_branch(branch)
    _admit_lease_branch(label, branch)
    if attempt is not None:
        return _bound(root, lane, ref, attempt, now, ttl, owner=label, branch=branch, role=role, paths=globs)
    repo = repository_root(root)
    moment = _now(now)
    for _ in range(_CLAIM_ATTEMPTS):
        found = read_leases(repo)
        _refuse_overlap(repo, found, lane, globs, moment, claiming=True)
        current, bad = found.get(lane), found.unreadable_lane(lane)
        if bad is not None:
            raise _taken(repo, lane, bad.oid, None)
        if current is not None and not current.expired(moment):
            raise _taken(repo, lane, current.oid, current)
        old = current.oid if current is not None else None
        gen = current.gen + 1 if current is not None else 1
        landed, holder, lease = _write(repo, lane, role, label, secrets.token_hex(8), gen, branch, globs,
                                       moment, ttl, old)
        if landed:
            action = "claimed" if old is None else "taken_over"
            warnings = _record(repo, "lease_claimed", action, _detail(lease, old))
            return LeaseChange(action, lane, lease.oid, old, lease, warnings=warnings)
        if holder is None:
            continue  # released or collected after it was read: claim it afresh
        raise _taken(repo, lane, holder, _lease_at(repo, lane, holder))
    raise gitsafe.GitError(f"{ref} kept changing while it was being claimed; try again")


def renew(root: Any, lane: str, expect: str, ttl_s: Optional[int] = None, now: Optional[int] = None, *,
          attempt: Optional[LeaseAttempt] = None) -> LeaseChange:
    """Renew ``lane``'s lease, which must be ``expect``: a live lease keeps its claim (gen
    + 1, ``ts`` now, ``ttl_s`` kept unless given); an expired one is re-claimed through
    the claim path (overlap check, new ``claim_id``). With an attempt, expiry always refuses.
    Raises TeamUsageError, LeaseRefused (``absent``, ``stale``, ``unreadable``, ``legacy_paths``,
    ``overlap``, or the additional receipt-bound reasons) or GitError."""
    ref = _write_lane_ref(lane, redact=attempt is not None)
    expect = _expect(expect)
    ttl = None if ttl_s is None else _ttl(ttl_s)
    if attempt is not None:
        return _bound(root, lane, ref, attempt, now, ttl, expect=expect)
    repo = repository_root(root)
    moment = _now(now)
    found = read_leases(repo)
    current = _expected(repo, found, lane, expect)
    _admit_lease_branch(current.owner, current.branch)
    was_expired = current.expired(moment)
    claim_id = current.claim_id
    if was_expired:
        _refuse_overlap(repo, found, lane, current.path_set, moment)
        claim_id = secrets.token_hex(8)
    landed, holder, lease = _write(repo, lane, current.role, current.owner, claim_id, current.gen + 1,
                                   current.branch, current.path_set, moment,
                                   current.ttl_s if ttl is None else ttl, expect)
    if not landed:
        raise _stale(repo, lane, holder, expect)
    warnings = _record(repo, "lease_claimed", "renewed", _detail(lease, expect, was_expired=was_expired))
    return LeaseChange("renewed", lane, lease.oid, expect, lease, warnings=warnings)


def transfer(root: Any, lane: str, expect: str, owner: str, role: Optional[str] = None,
             now: Optional[int] = None) -> LeaseChange:
    """CAS-transfer ownership of a live lease, preserving claim, branch, paths and expiry."""
    ref = _write_lane_ref(lane)
    display_lane = receipt_value(lane, limit=63, identifier=True)
    expect = _expect(expect)
    owner = _check_label(owner, "owner")
    _require_admitted_labels(owner)
    role = _check_label(role, "role") if role is not None else None
    repo = repository_root(root)
    # The expected blob is immutable. Screen its preserved branch and audit
    # owner before acquiring the locks, which can create files.
    expected = _lease_at(repo, lane, expect)
    if expected is None:
        expected = _expected(repo, read_leases(repo), lane, expect)
    _admit_lease_branch(expected.owner, expected.branch)
    try:
        with team_lease_lock.transfer_exclusion(repo, timeout=_TRANSFER_LOCK_TIMEOUT_S) as (repo, cleanup):
            current = _expected(repo, read_leases(repo), lane, expect)
            def require_live():
                if current.expired(_now(now)):
                    message = f"expired: lane {lane}'s lease expired at {utc_stamp(current.expires_at)}; claim or renew it instead"
                    raise LeaseRefused(message, "expired", lane, current=current.oid, lease=current) from None
            def read_live_tip() -> Optional[str]:
                try:
                    return branch_tip(repo, current.branch)
                finally:
                    require_live()

            require_live()
            tip = read_live_tip()
            branch_changed = LeaseRefused("branch_changed", "branch_changed", display_lane,
                                          next_action="Reconcile the recorded branch before retrying the transfer.")
            if read_live_tip() != tip:
                raise branch_changed
            require_live()
            landed, holder, lease = _write(repo, lane, role or current.role, owner, current.claim_id,
                                           current.gen + 1, current.branch, current.path_set, current.ts,
                                           current.ttl_s, expect)
            if not landed:
                raise _stale(repo, lane, holder, expect)
            verified = False
            try:
                verified = branch_tip(repo, current.branch) == tip
            finally:
                if not verified:
                    try:
                        restored, observed = _cas(repo, ref, expect, lease.oid)
                    except gitsafe.GitError:
                        raise gitsafe.GitError("lease rollback unavailable", code="git_failed") from None
                    if not restored:
                        raise _stale(repo, lane, observed, expect)
            if not verified:
                raise branch_changed
            warnings = _record(repo, "lease_claimed", "transferred", _detail(lease, expect, from_owner=current.owner))
    except team_lease_lock.LeaseLockUnavailable:
        raise LeaseRefused("lease_unavailable", "lease_unavailable", display_lane,
                           next_action="Check workspace and claim lock availability, then list leases.") from None
    return LeaseChange("transferred", lane, lease.oid, expect, lease, warnings=warnings + tuple(cleanup))


def _removed(root: Path, action: str, lane: str, previous: str, caller: str, owner: Optional[str]) -> LeaseChange:
    warnings = _record(root, "lease_claimed", action, {
        "lane": lane, "oid": None, "previous": previous, "caller": caller, "owner": owner})
    return LeaseChange(action, lane, None, previous, None, caller, warnings)


def release(root: Any, lane: str, expect: str, caller: Optional[str] = None) -> LeaseChange:
    """Delete ``lane``'s lease, which must be ``expect`` (readable or not). No owner proof:
    anyone may release, and the event records ``caller`` (default ``<user>@<hostname>``,
    shortened when a part would be refused).
    Raises TeamUsageError, LeaseRefused (``absent``, ``stale``) or GitError."""
    ref = lane_ref(lane)
    expect = _expect(expect)
    label = _check_label(default_owner() if caller is None else caller, "caller")
    repo = repository_root(root)
    current = gitsafe.read_ref(repo, ref)
    if current != expect:
        raise _stale(repo, lane, current, expect)
    lease = _lease_at(repo, lane, current)
    landed, holder = _cas(repo, ref, None, expect)
    if not landed:
        raise _stale(repo, lane, holder, expect)
    return _removed(repo, "released", lane, expect, label, lease.owner if lease is not None else None)


@dataclass(frozen=True)
class GcResult:
    """What ``gc`` deleted, and the lanes it left with why (``unreadable``, or ``changed
    after it was read`` when another writer renewed or replaced it meanwhile)."""

    collected: Tuple[LeaseChange, ...] = ()
    kept: Tuple[Tuple[str, str], ...] = ()


def gc(root: Any, now: Optional[int] = None, caller: Optional[str] = None) -> GcResult:
    """CAS-delete every expired lease; unreadable ones are left (their expiry is unknown;
    ``release`` takes them by oid). Each deletion records ``caller``."""
    label = _check_label(default_owner() if caller is None else caller, "caller")
    repo = repository_root(root)
    moment = _now(now)
    found = read_leases(repo)
    collected: List[LeaseChange] = []
    kept: List[Tuple[str, str]] = [(bad.lane, "unreadable") for bad in found.unreadable]
    for lease in found.leases:
        if not lease.expired(moment):
            continue
        landed, _holder = _cas(repo, lane_ref(lease.lane), None, lease.oid)
        if landed:
            collected.append(_removed(repo, "collected", lease.lane, lease.oid, label, lease.owner))
        else:
            kept.append((lease.lane, "changed after it was read"))
    return GcResult(tuple(collected), tuple(sorted(kept)))


def lease_custody(root: Any, limit: int = 2 * MAX_LEASE_BYTES, *, before_scratch=None):
    from aegis_core.team_lease_custody import custody
    return custody(root, limit=limit, before_scratch=before_scratch)


def renewal_admission(lane: str, expect: str, ttl_s: Optional[int] = None):
    """Validate renewal input and return the check for its bound expected blob."""
    _write_lane_ref(lane)
    expect = _expect(expect)
    if ttl_s is not None:
        _ttl(ttl_s)

    def check(root, reader):
        lease = team_lease_liveness.read_lease(
            root, lane, expect, lambda repo, name, oid: _read_one(repo, name, oid, reader=reader))
        if lease is not None:
            _admit_lease_branch(lease.owner, lease.branch)

    return check


def verify_lease_repository(root: Any) -> None:
    from aegis_core.team_lease_custody import verify
    verify(root)


def lease_next_action(reason: str) -> str:
    from aegis_core.team_lease_custody import next_action
    return next_action(reason)


def _worktree_listing(root: Path) -> bytes:
    """Run the allowlisted read-only worktree command under the narrower capture cap."""
    with lease_custody(root, limit=MAX_LEASE_BYTES):
        return gitsafe.run_checked(["worktree", "list", "--porcelain", "-z"], root).stdout


def branch_tip(root: Any, branch: Optional[str]) -> Optional[str]:
    """Read the bounded exact ref of a recorded branch. Legacy labels have no tip."""
    return team_lease_liveness.branch_tip(root, _check_branch(branch), limit=MAX_LEASE_BYTES)


def lease_branch_evidence(root: Any, lane: Optional[str] = None, expect: Optional[str] = None,
                          now: Optional[int] = None, *, worktrees: bool = False,
                          ttl_s: Optional[int] = None) -> Dict[str, bool]:
    """Read-only CLI evidence keyed by exact lease OID, not actor-liveness proof.

    Default: whether the expected lane's recorded branch exists (an unrecorded
    branch contributes no evidence). ``worktrees``: whether each expired lease's
    branch appears in Git's worktree registrations. Paths are never followed.
    Output is bounded during capture, before parsing, with headroom for blob
    protocol headers around a maximum-sized lease. Git failure stays unknown.
    The shared ``renew`` and ``gc`` services deliberately never call this observer.
    """
    repo = Path(os.fspath(root)).absolute()
    admission = None if worktrees else renewal_admission(lane, expect, ttl_s)
    with lease_custody(repo, before_scratch=admission):
        branches: List[Tuple[str, str]] = []
        if worktrees:
            moment = _now(now)
            for ref, oid in gitsafe.list_refs(repo, LANES_REF):
                name = ref[len(LANES_REF) + 1:]
                if not valid_lane(name):
                    continue
                lease = team_lease_liveness.read_lease(repo, name, oid, _read_one)
                # Unreadable expiry remains the shared gc service's decision.
                if lease is not None and lease.expired(moment) and lease.branch is not None:
                    branches.append((lease.oid, lease.branch))
        else:
            oid = gitsafe.read_ref(repo, lane_ref(lane))
            if oid != expect:
                raise _stale(repo, lane, oid, expect)
            current = team_lease_liveness.read_lease(repo, lane, oid, _read_one)
            if current is None:
                raise LeaseRefused(
                    f"unreadable: lane {lane} holds {oid}, which is no readable lease; release it with --expect {oid}",
                    "unreadable", lane, current=oid) from None
            current = _expected(repo, LeaseSet((current,)), lane, expect)
            _admit_lease_branch(current.owner, current.branch)
            if current.branch is not None:
                branches.append((current.oid, current.branch))
        return team_lease_liveness.branch_evidence(repo, branches, limit=MAX_LEASE_BYTES,
                                                   worktree_listing=_worktree_listing if worktrees else None)
