"""Lane observations, writer briefs and durable writer admission.

Queue, policy and lease data are untrusted. Queue bytes and refs stay intact.
"""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
from itertools import chain
import json
import os
from pathlib import Path
import re
import stat
import time

from aegis_core import gitsafe, kernel_identity, pathlookup_fence, primitives, storage, team, team_hosts, team_lane_brief, team_paths, team_profile, team_queue
from aegis_core.redaction import redact_command_secrets
from aegis_core.storage_confined import ConfinedFile, open_directory
from aegis_core.workspace.layout import UserLayout, WorkspaceLayout

if os.name == "posix":
    import fcntl
    import pwd

__all__ = [
    "MAX_LANES",
    "MAX_TEXT",
    "brief",
    "descriptor_supported",
    "display_field",
    "list_lanes",
    "status",
    "writer",
]

MAX_TEXT = 80
MAX_FIELD = 4096
MAX_LANES = 256
_MAX_CLOCK = 4102444800
_LINE_BREAKS = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
_OID = re.compile(r"[0-9a-f]{40}\Z|[0-9a-f]{64}\Z")
_ORDINARY_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .,!_/@()-]*")
_CREDENTIAL_CONTEXT = re.compile(
    r"(?:basic|bearer|digest|negotiate|ntlm|dpop|oauth2|gnap|hoba|aws4-hmac-sha256|"
    r"scram-sha-(?:1|256|512)|password|passwd|pwd|passphrase|secret|token|credential|"
    r"authorization|auth|(?:api|access|private|client|shared|signing|session|master)"
    r"[ _-]*key(?:lite)?)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
# Search for fixed provider prefixes anywhere, including when the tail is empty.
_PARTIAL_CREDENTIAL = re.compile(
    r"eyJ|AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|ABIA|ghp_|gho_|ghu_|ghs_|ghr_|"
    r"github_pat_|glpat-|gldt-|glrt-|glsoat-|gloas-|"
    r"sk_live_|sk_test_|rk_live_|rk_test_|pk_live_|pk_test_|whsec_|sk-|"
    r"AIza|xoxa-|xoxb-|xoxc-|xoxd-|xoxe-|xoxp-|xoxr-|xoxs-|xapp-|npm_|pypi-|"
    r"shpat_|shpca_|shppa_|shpss_|dop_v1_|doo_v1_|dor_v1_|-----BEGIN",
)
_DOTTED_CREDENTIAL = re.compile(r"SG\.|hv[sbr]\.")
_POLICY_PARTS = tuple(team.TEAM_FILE.split("/"))
_LANE_REF_PARTS = tuple(team.LANES_REF.split("/"))
_REF_FORMAT = "--format=%(refname)%00%(objectname)%00%(symref)"
_MAX_REF_BYTES = 2 * MAX_FIELD + 256
_MAX_GIT_PATH_BYTES = 4 * 32768 + 1
_MAX_LOOSE_REF_ENTRIES = 4 * MAX_LANES
_QUEUE_REASONS = frozenset((
    "invalid_queue_state",
    "queue_size_limit",
    "queue_lock_timeout",
    "queue_io_unavailable",
    "unsupported_platform",
    "unclaim_recovery_required",
))
_NEXT = {
    "invalid_arguments": "Use an absolute workspace, a single-line lane name, and a whole-second clock.",
    "unsupported_platform": "Use a platform supporting descriptor-relative no-follow file operations.",
    "queue_io_unavailable": "Check the trusted workspace and queue paths, then list lanes before retrying.",
    "invalid_queue_state": "Ask the coordinator to repair the queue state from trusted evidence.",
    "queue_size_limit": "Ask the coordinator to repair the queue from trusted evidence before listing lanes.",
    "queue_lock_timeout": "Wait for the workspace writer to finish, then list lanes again.",
    "lease_io_unavailable": "Check that the workspace is a readable git repository, then list lanes again.",
    "lane_absent": "List lanes and select a configured or observed lane.",
    "observation_limit": "Reduce configured lanes, leases, or claims below the observation cap, then list again.",
    "workspace_mismatch": "Select the physical Git worktree root and retry.",
    "evidence_changed": "Retry after the lane assignment stops changing.",
    "unclaim_recovery_required": "Run aegis team queue list for unclaim recovery instructions before retrying.",
    "claim_mismatch": "Read the current admitted claim and confirm its revision and lane.",
    "profile_unavailable": "Check the current team profile and its writer gates.",
    "invalid_writer_round": "Supply a complete authorized writer round record.",
    "round_mismatch": "Use the round authorized for the current claim and its identified prior round.",
    "pending_disposition": "Record the current finding disposition before preparing the writer brief.",
    "brief_scope_mismatch": "Reconcile the round's exact writes with the admitted claim and reserved paths.",
    "invalid_brief_selector": "Use distinct workspace-relative test selectors with valid file and node names.",
    "brief_selector_unavailable": "Restore the declared test path in the workspace before rendering.",
    "brief_artifact_unavailable": "Check the artifact's declared base, confinement and size before retrying.",
    "invalid_brief_body": "Supply safe text with unambiguous fences and the admitted write declaration.",
    "writer_held": "Resolve the current queue hold before admitting a writer.",
    "writer_unproven": "Name the host kind in policy.write_boundary.unproven_writers or choose another writer.",
    "capacity_full": "Wait for writer capacity or reconcile outstanding writer attempts.",
    "brief_mismatch": "Use the digest of the brief rendered for this claimed round.",
    "runtime_unavailable": "Check the owner’s external writer state and the private artifact root.",
    "writer_busy": "Wait for the current writer transition to finish and check the attempt.",
    "writer_pending": "Recover this attempt and reconcile the writer outcome before another launch.",
    "writer_red": "Recover the handoff and ask the coordinator to reconcile the failed attempt.",
    "attempt_mismatch": "Use the original attempt and its admitted round inputs.",
    "writer_round_consumed": "Use a new authorized round or recover the existing handoff.",
    "handoff_unavailable": "Restore the matching handoff in the runtime directory and retry recovery.",
    "writer_proof_unavailable": "Ask the coordinator for terminal evidence for this exact attempt.",
}
_WRITER_STATE = ".lane-writers.json"
_WRITER_CONTROL = ".lane-writer-control.json"
_WRITER_BYTES = 2 * 1024 * 1024
_REFTABLE_NEXT = "Use aegis team lane status <lane> to inspect a known lane."
_REF_STORAGE_NEXT = "Inspect the repository's Git metadata for extensions.refStorage, then retry."
_sanitize = primitives.sanitize_display
_read_assignments = team_queue.read_assignments
_read_lease_object = gitsafe.read_object


class LaneRefusal(ValueError):
    """Fixed reason code. The message is the code, never caller input."""

    def __init__(self, reason, *, next_action=None):
        if type(reason) is not str or reason not in _NEXT:
            reason = "invalid_arguments"
        self.reason = reason
        self.next_action = next_action
        super().__init__(reason)


def descriptor_supported():
    """Whether this process can open no-follow descriptors. No I/O."""
    return team_queue.descriptor_supported() and os.scandir in os.supports_fd


def display_field(value, limit=MAX_TEXT):
    """Canonicalize, redact, then truncate one field. Multi-line text is omitted."""
    if type(value) is not str or len(value) > MAX_FIELD or _broken(value):
        return None
    if type(limit) is not int or not 4 <= limit <= MAX_TEXT:
        limit = MAX_TEXT
    clean = _sanitize(value, max_len=None)
    if type(clean) is not str or len(clean) > MAX_FIELD or _broken(clean):
        return None
    try:
        clean.encode("utf-8")
    except UnicodeError:
        return None
    approved = _ordinary_label(value) and (value == clean or _ordinary_label(clean))
    redacted = clean if approved else "[REDACTED]"
    return redacted if len(redacted) <= limit else redacted[:limit - 3] + "..."


def _ordinary_label(value):
    """Allow simple labels. Assignment, URL, quoted and escaped syntax stays private."""
    return not value or (_ORDINARY_LABEL.fullmatch(value) is not None
                         and _CREDENTIAL_CONTEXT.search(value) is None
                         and _PARTIAL_CREDENTIAL.search(value) is None
                         and _DOTTED_CREDENTIAL.search(value) is None
                         and redact_command_secrets(value) == value)


def list_lanes(root, now=None):
    """Join every stable lane to its current item and observed lease."""
    return _run("list", root, None, now)


def status(root, lane, now=None):
    """Join one stable lane to its current item and observed lease."""
    return _run("status", root, lane, now)


def _broken(value):
    return _LINE_BREAKS.search(value) is not None


def _stable_lane(name):
    return team_queue.valid_lane(name) and display_field(name) == name


def _clock(now):
    now = int(time.time()) if now is None else now
    _require(type(now) is int and 0 <= now <= _MAX_CLOCK, "invalid_arguments")
    return now


def _workspace(root, *, artifact=False):
    spelling = str(root) if isinstance(root, Path) else root
    _require(team_queue.valid_workspace_spelling(spelling), "invalid_arguments")
    path = Path(spelling)
    _require(not artifact or (path.anchor == "/" and not spelling.startswith("//")), "invalid_writer_round")
    _require(path.is_absolute(), "invalid_arguments")
    return path


def _inputs(verb, root, lane):
    _require(verb != "status" or _stable_lane(lane), "invalid_arguments")
    path = _workspace(root)
    _require(descriptor_supported(), "unsupported_platform")
    return path, lane


def _lane_envelope(verb, moment):
    return primitives.envelope("aegis team lane " + verb, {}, schema="aegis.team.lane." + verb + "/v1", now=moment)


def _refused(verb, moment, reason, *, next_action=None):
    if type(reason) is not str or reason not in _NEXT:
        reason = "invalid_arguments"
    payload = _lane_envelope(verb, moment)
    payload.update(
        refused=True, status="refused", reason=reason,
        next_action=_NEXT[reason] if next_action is None else next_action,
        exit_code=2 if reason == "invalid_arguments" else 1)
    return payload


def _run(verb, root, lane, now):
    moment = 0
    try:
        moment = _clock(now)
        path, lane_name = _inputs(verb, root, lane)
        policy_state, withheld_count, rows = _observe(path, moment, lane_name)
    except LaneRefusal as refusal:
        return _refused(verb, moment, refusal.reason, next_action=refusal.next_action)
    if verb == "status" and not rows:
        return _refused(verb, moment, "lane_absent")
    result = {"lanes": rows} if verb == "list" else {"lane": rows[0]}
    return {**_lane_envelope(verb, moment), "refused": False, "status": "done", "exit_code": 0,
            "policy_state": policy_state, "withheld_lane_count": withheld_count, **result}


def _queue_items(path, moment, lane):
    try:
        items = _read_assignments(path, now=moment, lane=lane)
    except team_queue.QueueRefusal as refusal:
        reason = refusal.reason
        if type(reason) is not str or reason not in _QUEUE_REASONS:
            reason = "queue_io_unavailable"
        raise LaneRefusal(reason) from None
    except (OSError, ValueError, RuntimeError, gitsafe.GitError):
        raise LaneRefusal("queue_io_unavailable") from None
    _require(type(items) is dict, "invalid_queue_state")
    _require(len(items) <= team_queue.MAX_ITEMS, "queue_size_limit")
    return items


def _lease_set(path, lane):
    try:
        return _read_leases(path, lane=lane)
    except LaneRefusal:
        raise
    except gitsafe.GitError as error:
        code = "observation_limit" if lane is None and error.code == "git_output_limit" else "lease_io_unavailable"
        raise LaneRefusal(code) from None
    except (team.TeamUsageError, OSError, ValueError, RuntimeError):
        raise LaneRefusal("lease_io_unavailable") from None


def _bounded_git(path, arguments, limit, *, require_quiet=False):
    # Discovery and ref queries have no stdin, so custody never opens scratch.
    with gitsafe.custody(scratch=Path(path.anchor), stdout_limit=limit, stderr_limit=4096):
        result = gitsafe.run_checked(arguments, path)
    if require_quiet and result.stderr:
        raise gitsafe.GitError("git observation emitted diagnostics", code="git_failed")
    return result.stdout


def _read_leases(path, *, lane):
    if lane is None:
        _require_files_ref_storage(path)
    prefix = team.LANES_REF if lane is None else team.lane_ref(lane)
    count = MAX_LANES + 1 if lane is None else 1
    # Refname ordering puts an exact match before any descendant of the ref.
    raw = _bounded_git(path, ["for-each-ref", "--sort=refname", f"--count={count}", _REF_FORMAT, prefix],
                       count * _MAX_REF_BYTES)
    record_count = raw.count(b"\n")
    if lane is None and record_count > MAX_LANES:
        raise LaneRefusal("observation_limit")
    if lane is not None and record_count > 1:
        raise LaneRefusal("lease_io_unavailable")
    _require(not raw or raw.endswith(b"\n"), "lease_io_unavailable")
    refs = []
    for record in raw.splitlines():
        ref, oid, symbolic = _lease_record(record)
        if lane is not None and ref != prefix:
            continue
        _require(not symbolic, "queue_io_unavailable")
        _require(ref.startswith(team.LANES_REF + "/"), "lease_io_unavailable")
        refs.append((ref, oid))
    if lane is None:
        _reject_loose_symbolic_refs(path)
        _require_files_ref_storage(path)
    else:
        _reject_exact_symbolic_ref(path, prefix)
    leases, unreadable = [], []
    for ref, oid in refs:
        name = ref[len(team.LANES_REF) + 1:]
        lease = _lease_blob(path, name, oid)
        if lease is None:
            unreadable.append(team.Unreadable(name, ref, oid, "unreadable lease"))
        else:
            leases.append(lease)
    return team.LeaseSet(tuple(leases), tuple(unreadable))


def _require_files_ref_storage(path):
    # Repository format comes from the common Git config without includes.
    # Check on both sides of the census and scan in case the backend changes.
    # Git can print the default alongside a config read warning.
    try:
        raw = _bounded_git(
            path, ["config", "--local", "--no-includes", "--null", "--default", "files",
                   "--get", "extensions.refStorage"], 64, require_quiet=True)
    except (gitsafe.GitError, OSError, ValueError, RuntimeError):
        raise LaneRefusal("queue_io_unavailable", next_action=_REF_STORAGE_NEXT) from None
    if raw == b"files\x00":
        return
    next_action = _REFTABLE_NEXT if raw == b"reftable\x00" else _REF_STORAGE_NEXT
    raise LaneRefusal("queue_io_unavailable", next_action=next_action)


def _reject_exact_symbolic_ref(path, ref):
    # With no recursion this reports a declaration even when its target is absent.
    with gitsafe.custody(scratch=Path(path.anchor), stdout_limit=_MAX_REF_BYTES, stderr_limit=4096):
        result = gitsafe.run(["symbolic-ref", "--quiet", "--no-recurse", ref], path)
    _require(result.returncode != 0, "queue_io_unavailable")
    _require(result.returncode == 1, "lease_io_unavailable")


def _reject_loose_symbolic_refs(path):
    # The files backend omits dangling refs from its census. Git identifies the
    # common directory so linked worktrees inspect the same lease namespace.
    raw = _bounded_git(path, ["rev-parse", "--git-common-dir"], _MAX_GIT_PATH_BYTES)
    spelling = os.fsdecode(raw.removesuffix(b"\n"))
    _require(raw.endswith(b"\n") and not _broken(spelling) and team_queue.valid_workspace_spelling(spelling),
             "lease_io_unavailable")
    common = path / spelling
    probe = (*_LANE_REF_PARTS, "unused")
    try:
        with storage.confined_file(common, probe) as directory:
            before = _ref_directory_stamp(directory.parent_stat())
            _scan_loose_refs(common, _LANE_REF_PARTS, directory, iter(range(_MAX_LOOSE_REF_ENTRIES)))
            _verify_ref_directory(common, probe, before)
    except storage.ConfinedFileError as error:
        if error.reason != "missing":
            raise


def _verify_ref_directory(common, probe, before):
    # A held descriptor remains readable even if a higher ancestor moves.
    try:
        with storage.confined_file(common, probe) as current:
            if _ref_directory_stamp(current.parent_stat()) == before:
                return
    except storage.ConfinedFileError as error:
        if error.reason not in ("missing", "unsafe"):
            raise
    raise LaneRefusal("evidence_changed")


def _ref_directory_stamp(info):
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns


def _scan_loose_refs(common, parts, directory, budget):
    before = _ref_directory_stamp(directory.parent_stat())
    try:
        with os.scandir(directory.parent_fd) as entries:
            for entry in entries:
                _require(next(budget, None) is not None, "observation_limit")
                name = entry.name
                if name.startswith(".") or name.endswith(".lock"):
                    continue
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    _require(len(parts) < 127, "observation_limit")
                    child_parts = (*parts, name)
                    with storage.confined_file(common, (*child_parts, "unused")) as child:
                        _require(_ref_directory_stamp(child.parent_stat()) == _ref_directory_stamp(info),
                                 "evidence_changed")
                        _scan_loose_refs(common, child_parts, child, budget)
                elif stat.S_ISLNK(info.st_mode):
                    # Git can recognize legacy symbolic refs stored as links.
                    raise LaneRefusal("queue_io_unavailable")
                elif stat.S_ISREG(info.st_mode):
                    record, _ = ConfinedFile(directory.parent_fd, name).read_checked(_MAX_REF_BYTES)
                    _require(not record.startswith(b"ref:"), "queue_io_unavailable")
    except FileNotFoundError:
        raise LaneRefusal("evidence_changed") from None
    except storage.ConfinedFileError as error:
        if error.reason in ("missing", "changed"):
            raise LaneRefusal("evidence_changed") from None
        raise
    _require(before == _ref_directory_stamp(directory.parent_stat()), "evidence_changed")


def _lease_record(record):
    _require(len(record) <= _MAX_REF_BYTES, "lease_io_unavailable")
    parts = record.split(b"\x00", 2)
    _require(len(parts) == 3 and len(parts[0]) <= MAX_FIELD, "lease_io_unavailable")
    return os.fsdecode(parts[0]), os.fsdecode(parts[1]), bool(parts[2])


def _lease_blob(path, lane, oid):
    if not team.valid_lane(lane) or _stable_oid(oid) is None:
        return None
    try:
        return team.parse_lease(_read_lease_object(path, oid, team.MAX_LEASE_BYTES), lane, oid)
    except (gitsafe.GitError, team.LeaseFormatError, ValueError):
        return None


def _policy(path):
    try:
        with storage.confined_file(path, _POLICY_PARTS) as handle:
            raw = handle.read_bytes(team.MAX_CONFIG_BYTES)
        lanes = team.parse_team(raw, historical=True).lanes
    except storage.ConfinedFileError as error:
        return (), "absent" if error.reason == "missing" else "unreadable"
    except (team.TeamFileError, ValueError):
        return (), "unreadable"
    return ((), "absent") if lanes is None else (lanes, "present")


def _groups(items):
    groups = {}
    for row in items.values():
        _require(type(row) is dict, "invalid_queue_state")
        state, expired = row.get("state"), row.get("lease_expired")
        if state == "claimed" and expired is False:
            kind = "live"
        elif state == "queued" and expired is True:
            kind = "expired"
        else:
            continue
        lane = row.get("lane")
        _require(team_queue.valid_lane(lane), "invalid_queue_state")
        chosen = groups.setdefault(lane, {"live": [], "expired": []})[kind]
        if len(chosen) < 2:
            chosen.append(row)
    return groups


def _take(name, names, withheld):
    if type(name) is not str or not name:
        return
    _require(len(name) <= MAX_FIELD, "observation_limit")
    target = names if _stable_lane(name) else withheld
    if name not in target:
        _require(len(names) + len(withheld) < MAX_LANES, "observation_limit")
        target.add(name)


def _collect(policy_names, found, groups):
    names, held = set(), set()
    for name in chain(policy_names, (lease.lane for lease in chain(found.leases, found.unreadable)), groups):
        _take(name, names, held)
    return names, held


def _shown_label(value):
    return display_field(value) or None


def _identity(row):
    raw = row.get("id")
    item_id = raw if team_queue.valid_key(raw) and display_field(raw) == raw else None
    return {"item_id": item_id, "title": _shown_label(row.get("title"))}


def _item_fields(bucket):
    live = [] if bucket is None else bucket["live"]
    expired = [] if bucket is None else bucket["expired"]
    chosen = live or expired
    if len(chosen) == 1:
        return {**_identity(chosen[0]), "item_state": "live" if live else "expired"}
    return {"item_id": None, "title": None, "item_state": "ambiguous" if chosen else "absent"}


def _stable_oid(value):
    return value if type(value) is str and len(value) in (40, 64) and _OID.fullmatch(value) else None


def _blank_lease(state):
    return dict(lease_state=state, lease_oid=None, lease_expired=None, lease_owner=None, lease_branch=None)


def _lease_fields(lease, bad, moment):
    if bad is not None:
        fields = _blank_lease("unreadable")
        fields["lease_oid"] = _stable_oid(bad.oid)
        return fields
    if lease is None:
        return _blank_lease("absent")
    expired = True if lease.expired(moment) else False
    branch = None if lease.branch is None else _shown_label(lease.branch)
    return {
        "lease_state": "expired" if expired else "live",
        "lease_oid": _stable_oid(lease.oid),
        "lease_expired": expired,
        "lease_owner": _shown_label(lease.owner),
        "lease_branch": branch,
    }


def _one(name, configured, bucket, lease, bad, moment):
    row = {"lane": name, "configured": configured, **_item_fields(bucket), **_lease_fields(lease, bad, moment)}
    row["correspondence"] = _correspondence(row, bucket, lease)
    return row


def _correspondence(row, bucket, lease):
    if row["item_state"] != "live" or row["lease_state"] != "live":
        return "unknown"
    try:
        expected = team.normalize_branch(bucket["live"][0]["branch"])
        observed = team.normalize_branch(lease.branch)
    except team.TeamUsageError:
        return "unknown"
    if expected is None or observed is None:
        return "unknown"
    return "consistent" if expected == observed else "mismatch"


def _rows(names, configured, groups, found, moment):
    leases = {lease.lane: lease for lease in found.leases if lease.lane in names}
    unread = {bad.lane: bad for bad in found.unreadable if bad.lane in names}
    return [_one(name, name in configured, groups.get(name), leases.get(name), unread.get(name), moment)
            for name in sorted(names)]


def _root_identity(handle):
    info = handle.parent_stat()
    return info.st_dev, info.st_ino


def _workspace_identity(path, root):
    root_identity = _root_identity(root)
    try:
        with storage.confined_file(path, (".git", "HEAD")) as directory:
            return root_identity, _root_identity(directory), None
    except storage.ConfinedFileError as error:
        if error.reason != "unsafe":
            raise
    content, info = root.read_checked(32768)
    _require(content.startswith(b"gitdir: "), "workspace_mismatch")
    return root_identity, (info.st_dev, info.st_ino), content


def _verify_root(path, identity):
    try:
        with storage.confined_file(path, (".git",)) as current:
            if _workspace_identity(path, current) == identity:
                return
    except (storage.ConfinedFileError, LaneRefusal):
        pass
    raise LaneRefusal("evidence_changed")


def _verify_worktree(path):
    try:
        raw = _bounded_git(path, ["rev-parse", "--show-toplevel"], _MAX_GIT_PATH_BYTES)
    except (gitsafe.GitError, OSError, ValueError, RuntimeError):
        raise LaneRefusal("workspace_mismatch") from None
    _require(raw == os.fsencode(path) + b"\n", "workspace_mismatch")


@gitsafe.scrubbed()
def _observe(path, moment, lane):
    try:
        with storage.confined_file(path, (".git",)) as root:
            identity = _workspace_identity(path, root)
            _verify_worktree(path)
            _verify_root(path, identity)
            items = _queue_items(path, moment, lane)
            configured, policy_state = _policy(path)
            _verify_root(path, identity)
            found = _lease_set(path, lane)
            _verify_root(path, identity)
            if items != _queue_items(path, moment, lane):
                raise LaneRefusal("evidence_changed")
            _verify_root(path, identity)
    except storage.ConfinedFileError:
        raise LaneRefusal("workspace_mismatch") from None
    groups = _groups(items)
    if lane is not None:
        lease, bad = found.get(lane), found.unreadable_lane(lane)
        rows = [_one(lane, lane in configured, groups.get(lane), lease, bad, moment)] if (
            lane in configured or lane in groups or lease is not None or bad is not None) else []
        return policy_state, 0, rows
    names, held = _collect(configured, found, groups)
    return policy_state, len(held), _rows(names, configured, groups, found, moment)


def _claimed_round(root, lane, revision, moment):
    observed = team_queue.list(root, now=moment)
    if observed["refused"]:
        reason = observed["reason"]
        raise LaneRefusal(reason if reason in _QUEUE_REASONS else "queue_io_unavailable")
    matches = [row for row in observed["items"] if row["lane"] == lane and row["state"] == "claimed"]
    _require(len(matches) == 1 and matches[0]["revision"] == revision, "claim_mismatch")
    return matches[0], observed["items"]


def _live_brief_claim(root, lane, revision, moment):
    claim, _ = _claimed_round(root, lane, revision, moment)
    _require(claim["conditions_met"], "claim_mismatch")
    return claim


def _brief_policy(root):
    try:
        return team_profile.load(root)["profile"]["policy"]
    except team_profile.ProfileError:
        raise LaneRefusal("profile_unavailable") from None


def _verify_brief_directory(path, parts, observed):
    try:
        _verify_ref_directory(path, parts, _ref_directory_stamp(observed))
    except LaneRefusal as error:
        raise team_lane_brief.BriefRefusal(error.reason) from None


@gitsafe.scrubbed()
def _compose_brief(root, lane, revision, number, base, round_path, round_sha256, moment):
    with storage.confined_file(root, (".git",)) as directory:
        identity = _workspace_identity(root, directory)
        _verify_worktree(root)
        _verify_root(root, identity)
        claim = _live_brief_claim(root, lane, revision, moment)
        policy = _brief_policy(root)
        fields = team_lane_brief.compose(root, claim, policy, workspace_identity=identity[0],
                                        number=number, base=base, round_path=round_path,
                                        round_sha256=round_sha256, verify_directory=_verify_brief_directory)
        _require(claim == _live_brief_claim(root, lane, revision, moment) and policy == _brief_policy(root),
                 "evidence_changed")
        _verify_root(root, identity)
    return fields


def brief(root, lane, *, claim_revision, writer_round, artifact_root, round_path, round_sha256, now=None):
    """Render the coordinator-selected round without publishing files or running a host.

    The caller supplies single-root workspace and artifact paths and the current
    authorization (round number and digest). The digest covers the closed JSON
    round record, including its claim identity, exact writes, selectors, citations,
    disposition and handoff. Body and optional prior references carry their own
    digests and are confined to the workspace or artifact root they name.
    """
    moment = 0
    try:
        moment = _clock(now)
        path, lane_name = _inputs("status", root, lane)
        base = _workspace(artifact_root, artifact=True)
        if not (team_queue.valid_revision(claim_revision) and team_queue.valid_revision(round_sha256)
                and type(writer_round) is int and 1 <= writer_round <= 1000000):
            raise LaneRefusal("invalid_arguments")
        root_text = root if type(root) is str else str(root)
        _require(path.anchor == "/" and not root_text.startswith("//"), "invalid_writer_round")
        fields = _compose_brief(path, lane_name, claim_revision, writer_round, base, round_path, round_sha256, moment)
    except team_lane_brief.ArtifactRefusal as error:
        return {**_refused("brief", moment, error.reason), "artifact_base": error.base}
    except (LaneRefusal, team_lane_brief.BriefRefusal) as error:
        return _refused("brief", moment, error.reason)
    except (storage.ConfinedFileError, OSError, gitsafe.GitError):
        return _refused("brief", moment, "workspace_mismatch")
    payload = _lane_envelope("brief", moment)
    return {**payload, "refused": False, "status": "done", "exit_code": 0, **fields}


def _require(condition, reason):
    if not condition:
        raise LaneRefusal(reason)


def _writer_json(raw):
    return primitives.strict_loads(primitives.json_preflight(
        raw, max_bytes=_WRITER_BYTES, max_depth=5, max_nodes=MAX_LANES * (40 + 2 * team_queue.MAX_FIELDS),
        max_items=MAX_LANES, max_string=MAX_FIELD, max_atom=24))


def _read_writer_file(handle, *, missing):
    try:
        return handle.read_checked(_WRITER_BYTES, owner_uid=os.geteuid())[0]
    except storage.ConfinedFileError as error:
        if error.reason != "missing":
            raise
        return missing


def _writer_rows(raw):
    rows = _writer_json(raw)
    _require(type(rows) is dict and all(_writer_record(key, row) for key, row in rows.items()), "runtime_unavailable")
    return rows


def _writer_record(key, row):
    return (team_queue.valid_revision(key) and type(row) is dict and
            row.keys() == {"lane", "item", "claim", "round", "handoff", "site", "writes", "result", "digest", "proof"} and
            _stable_lane(row["lane"]) and team_queue.valid_key(row["item"]) and team_queue.valid_revision(row["claim"]) and
            type(row["round"]) is int and 1 <= row["round"] <= 1000000 and
            type(row["site"]) is list and len(row["site"]) == 6 and
            all(type(value) is int and 0 <= value < 2 ** 64 for value in row["site"]) and
            type(row["writes"]) is list and 0 < len(row["writes"]) <= team_queue.MAX_FIELDS and
            all(_writer_path(name) for name in row["writes"]) and _writer_path(row["handoff"], locator=True) and
            row["result"] in ("pending", "red", "done", "resolved") and
            (team_queue.valid_revision(row["digest"]) if row["result"] == "done" else row["digest"] is None) and
            (team_queue.valid_revision(row["proof"]) if row["result"] == "resolved" else row["proof"] is None))


def _writer_path(value, *, locator=False):
    if (type(value) is not str or not 0 < len(value) <= MAX_FIELD or
            re.fullmatch(r"[A-Za-z0-9_. /-]+", value) is None or _sanitize(value, max_len=None) != value or
            redact_command_secrets(value) != value or locator and any(pattern.search(value) for pattern in
            (_PARTIAL_CREDENTIAL, _CREDENTIAL_CONTEXT, _DOTTED_CREDENTIAL))):
        return ()
    parts = value.split("/")
    return tuple(parts) if len(parts) < team_queue.MAX_FIELDS and all(
        0 < len(part) <= 255 and part.strip() == part and part not in (".", "..") and
        not part.startswith("-") and not part.endswith(".") for part in parts) else ()


def _open_writer_directory(name, _flags, *, dir_fd):
    return pathlookup_fence.open_directory(dir_fd, name)


def _writer_handoff(base, root, fenced, runtime, spelling, *, absent=False):
    parts = _writer_path(spelling, locator=True)
    _require(parts and not base.joinpath(*parts).is_relative_to(root), "handoff_unavailable")
    try:
        with open_directory(_open_writer_directory, base.joinpath(*parts[:-1]), retain_ancestors=True) as parent:
            chain = [entry[:2] for entry in parent.observations]
            _require(not any(identity in chain for identity in fenced) and
                            chain[len(base.parts) - 1] == runtime.identity,
                            "handoff_unavailable")
            if absent:
                try:
                    os.stat(parts[-1], dir_fd=parent.fd, follow_symlinks=False)
                except FileNotFoundError:
                    digest = None
                else:
                    raise LaneRefusal("handoff_unavailable")
            else:
                raw, info = ConfinedFile(parent.fd, parts[-1]).read_checked(team_profile.MAX_BYTES)
                _require(raw and info.st_nlink == 1, "handoff_unavailable")
                digest = sha256(raw).hexdigest()
            parent.check()
            return [*runtime.identity, *parent.identity], digest
    except (storage.ConfinedFileError, OSError):
        raise LaneRefusal("handoff_unavailable") from None


def _writer_evidence(context, lane, request, active, now):
    root, identity, _, owner, _, _ = context
    revision, _, _, _, _, attempt, host = request
    moment = _clock(now)
    claim, items = _claimed_round(root, lane, revision, moment)
    lanes, _ = _policy(root)
    _require(claim["conditions_met"] and lane in lanes, "writer_held")
    route = claim.get("routes", {}).get(attempt)
    _require(route is None or (route["role"] == "writer" and route["decision"] == "route" and
                                      route["proposal"]["host"] == host), "writer_held")
    try:
        profile = team_profile.load(root)["profile"]
        team_profile.plan(profile, "writer", start_host=host)
        _require(team_hosts.writer_refusal(profile, host) is None, "writer_unproven")
    except team_profile.ProfileError:
        raise LaneRefusal("profile_unavailable") from None
    leases = _lease_set(root, None)
    occupied = {item["lane"] for item in items if item["state"] == "claimed"}
    occupied.update(lease.lane for lease in leases.leases if not lease.expired(moment))
    occupied.update(row["lane"] for row in active)
    _require(not leases.unreadable and len(occupied) <= profile["run_config"]["limits"]["writers_max"], "capacity_full")
    _verify_root(root, identity)
    owner.check()
    return claim, profile, leases, lanes, moment


def _writer_control(journal):
    handle = ConfinedFile(journal.parent_fd, _WRITER_CONTROL)
    control = _writer_json(_read_writer_file(handle, missing=b'{"rounds":{},"stops":{}}'))
    _require(type(control) is dict and control.keys() == {"rounds", "stops"} and
                    all(type(value) is dict for value in control.values()), "runtime_unavailable")
    return control


def _writer_conflict(row, lane, item, writes):
    if row["lane"] == lane or row["item"] == item:
        return True
    paths = (path.casefold() + "/" for path in row["writes"])
    return any(old.startswith(new) or new.startswith(old) for old in paths for new in writes)


def _admit_writer(context, lane, request, key, records, original, now):
    root, identity, base, owner, journal, runtime = context
    revision, number, path, digest, brief_digest, _, _ = request
    active = [row for row in records.values() if row["result"] in ("pending", "red")]
    for row in active:
        if row["lane"] == lane:
            raise LaneRefusal("writer_" + row["result"])
    _require(key not in records and not any(row["claim"] == revision and row["round"] >= number
                    and row["result"] == "done" for row in records.values()), "writer_round_consumed")
    before = _writer_evidence(context, lane, request, active, now)
    claim, profile, leases, _, moment = before
    fields = team_lane_brief.compose(root, claim, profile["policy"], workspace_identity=identity[0],
                                    number=number, base=base, round_path=path, round_sha256=digest,
                                    verify_directory=_verify_brief_directory)
    _require(sha256(fields["brief"].encode()).hexdigest() == brief_digest, "brief_mismatch")
    _require(_writer_control(journal)["rounds"].get(lane) == key, "round_mismatch")
    writes = fields["writes"]
    for row in active:
        if _writer_conflict(row, lane, claim["id"], [name.casefold() + "/" for name in writes]):
            raise LaneRefusal("writer_" + row["result"])
    _require(not any(lease.lane != lane and (lease.branch is not None or not lease.expired(moment)) and
                            any(team_paths.first_match(lease.path_set, name) is not None for name in writes)
                            for lease in leases.leases), "writer_held")
    handoff = Path(fields["handoff"]).relative_to(base).as_posix()
    fence = (identity[0], owner.identity)
    site, _ = _writer_handoff(base, root, fence, runtime, handoff, absent=True)
    _require(not any(entry[:2] == runtime.identity for entry in owner.observations), "runtime_unavailable")
    _require(not any(row["site"][2:4] == site[2:] and Path(row["handoff"]).name.casefold() ==
                            Path(handoff).name.casefold() for row in records.values()), "handoff_unavailable")
    row = dict(lane=lane, item=claim["id"], claim=revision, round=number, writes=writes, handoff=handoff,
               site=[*site, *identity[0]], result="pending", digest=None, proof=None)
    _publish_writer(owner, journal, {**records, key: row})
    try:
        after = _writer_evidence(context, lane, request, active, now)
        _require(before[:-1] == after[:-1] and _writer_control(journal)["rounds"].get(lane) == key and
                        _writer_handoff(base, root, fence, runtime, handoff, absent=True)[0] == site,
                        "evidence_changed")
    except (OSError, ValueError, RuntimeError, gitsafe.GitError):
        owner.check()
        if original is None:
            journal.remove()
        else:
            _writer_rows(original)
            journal.publish_bytes(original, replace=True)
        raise LaneRefusal("evidence_changed") from None
    return {"launch": True}


def _publish_writer(owner, journal, records):
    _require(len(records) <= MAX_LANES, "runtime_unavailable")
    data = json.dumps(records, separators=(",", ":")).encode("ascii")
    _writer_rows(data)
    owner.check()
    journal.publish_bytes(data, replace=True)
    owner.check()


def _writer_proof(journal, key):
    evidence = _writer_control(journal)["stops"].get(key)
    if evidence != {"status": "never_started"}:
        _require(type(evidence) is dict and evidence.keys() == {"status", "pid", "start_ticks", "scope"}
                        and evidence["status"] == "stopped" and type(evidence["start_ticks"]) is int
                        and 0 < evidence["start_ticks"] < 2 ** 64, "writer_proof_unavailable")
        try:
            _require(kernel_identity.scope() == evidence["scope"], "writer_proof_unavailable")
            live = kernel_identity.process_identity(evidence["pid"])
        except kernel_identity.IdentityError:
            raise LaneRefusal("writer_proof_unavailable") from None
        _require(live is None or live["start_ticks"] != evidence["start_ticks"], "writer_proof_unavailable")
    return sha256(json.dumps(evidence, sort_keys=True).encode("ascii")).hexdigest()


def _writer_result(root, base, owner, journal, records, key, transition):
    row = records.get(key)
    _require(row is not None, "attempt_mismatch")
    result = row["result"]
    if transition == "reconcile":
        if result != "resolved":
            _require(result in ("pending", "red"), "writer_round_consumed")
            proof = _writer_proof(journal, key)
            _publish_writer(owner, journal, {**records, key: {**row, "result": "resolved", "proof": proof}})
        return {"outcome": "resolved"}
    _require(result != "resolved", "writer_round_consumed")
    fence = (tuple(row["site"][4:]), owner.identity)
    # Observe the checkout from its parent even when the checkout cannot be listed.
    try:
        with open_directory(_open_writer_directory, root.parent, retain_ancestors=True) as parent:
            info = os.stat(root.name, dir_fd=parent.fd, follow_symlinks=False)
            parent.check()
            _require(stat.S_ISDIR(info.st_mode), "runtime_unavailable")
            fence = ((info.st_dev, info.st_ino), *fence)
    except (FileNotFoundError, storage.ConfinedFileError) as error:
        _require(isinstance(error, FileNotFoundError) or
                 (error.directory_stage == "open" and error.reason == "missing"), "runtime_unavailable")
    with _writer_base(base, fence, "handoff_unavailable") as runtime:
        _require(row["site"][:2] == list(runtime.identity), "handoff_unavailable")
        if transition == "red":
            _require(result in ("pending", "red"), "writer_round_consumed")
            if result == "pending":
                _publish_writer(owner, journal, {**records, key: {**row, "result": "red"}})
            return {"outcome": "red"}
        _require(transition != "success" or result != "red", "writer_red")
        site, digest = _writer_handoff(base, root, fence, runtime, row["handoff"])
        _require(site == row["site"][:4] and (result != "done" or digest == row["digest"]), "handoff_unavailable")
    if transition == "success" and result == "pending":
        _publish_writer(owner, journal, {**records, key: {**row, "result": "done", "digest": digest}})
        result = "done"
    return {"outcome": result, "handoff": row["handoff"], "handoff_sha256": digest}


@contextmanager
def _writer_base(base, fence, reason):
    try:
        runtime = open_directory(_open_writer_directory, base, retain_ancestors=True)
    except storage.ConfinedFileError:
        raise LaneRefusal(reason) from None
    with runtime:
        _, _, uid, mode = runtime.observations[-1]
        _require(uid == os.geteuid() and not mode & 0o077 and
                 not any(entry[:2] in fence for entry in runtime.observations), reason)
        yield runtime


def _writer_grant(root, lane, base, owner, journal, request, key, records, original, now):
    with storage.confined_file(root, (".git",)) as directory:
        identity = _workspace_identity(root, directory)
    _verify_worktree(root)
    _require(not any(entry[:2] == identity[0] for entry in owner.observations), "runtime_unavailable")
    lock_path = WorkspaceLayout(root).lock_file
    with storage.confined_file(root, lock_path.relative_to(root).parts) as lock:
        fd = pathlookup_fence.open_leaf(lock.parent_fd, lock_path.name)
        try:
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "queue_io_unavailable")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _verify_root(root, identity)
            with _writer_base(base, (identity[0], owner.identity), "runtime_unavailable") as runtime:
                context = root, identity, base, owner, journal, runtime
                return _admit_writer(context, lane, request, key, records, original, now)
        except BlockingIOError:
            raise LaneRefusal("writer_busy") from None
        finally:
            os.close(fd)


def _writer_home():
    try:
        return _workspace(pwd.getpwuid(os.geteuid()).pw_dir)
    except KeyError:
        raise LaneRefusal("runtime_unavailable") from None


@gitsafe.scrubbed()
def _writer(root, lane, base, request, transition, now):
    home = _writer_home()
    store = UserLayout(home).aegis_dir / "lane-writers" / sha256(os.fsencode(root)).hexdigest()
    _require(not store.is_relative_to(root), "runtime_unavailable")
    with open_directory(_open_writer_directory, store, retain_ancestors=True) as owner, \
            storage.confined_file(store, (_WRITER_STATE,)) as journal:
        _, _, uid, mode = owner.observations[-1]
        _require(uid == os.geteuid() and not mode & 0o077 and _root_identity(journal) == owner.identity and
                 all(entry[2] == uid and not entry[3] & 0o022 for entry in owner.observations[len(home.parts) - 1:]),
                        "runtime_unavailable")
        try:
            fcntl.flock(journal.parent_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LaneRefusal("writer_busy") from None
        original = _read_writer_file(journal, missing=None)
        owner.check()
        records = _writer_rows(original) if original is not None else {}
        key = sha256(json.dumps((str(base), lane, *request), separators=(",", ":")).encode("ascii")).hexdigest()
        if transition == "admit":
            return _writer_grant(root, lane, base, owner, journal, request, key, records, original, now)
        return _writer_result(root, base, owner, journal, records, key, transition)


def writer(root, lane, *, claim_revision, writer_round, artifact_root, round_path, round_sha256,
           brief_sha256, attempt, host, transition="admit", now=None):
    """Reserve a launch or recover it under the external workspace journal lock.

    The user plane's lane-writers directory is keyed by the physical workspace path digest.
    Attempt keys hash the artifact root, lane and seven request fields as compact ASCII JSON.
    """
    moment = 0
    try:
        moment = _clock(now)
        path, lane = _inputs("status", root, lane)
        base = _workspace(artifact_root)
        _require(base.anchor == path.anchor == "/" and base != Path("/") and
                        all(team_queue.valid_revision(value) for value in (claim_revision, round_sha256, brief_sha256)) and
                        type(writer_round) is int and 1 <= writer_round <= 1000000 and
                        type(round_path) is str and 0 < len(round_path) <= MAX_FIELD and not _broken(round_path) and
                        all(team_queue.valid_key(value) and display_field(value) == value for value in (attempt, host)) and
                        type(transition) is str and len(transition) <= 9 and
                        transition in ("admit", "recover", "success", "red", "reconcile"), "invalid_arguments")
        request = claim_revision, writer_round, round_path, round_sha256, brief_sha256, attempt, host
        fields = _writer(path, lane, base, request, transition, now)
    except (LaneRefusal, team_lane_brief.BriefRefusal) as error:
        return _refused("writer", moment, error.reason)
    except (OSError, ValueError, RuntimeError, gitsafe.GitError):
        return _refused("writer", moment, "runtime_unavailable")
    outcome = fields.get("outcome")
    if outcome in ("pending", "red"):
        return {**_refused("writer", moment, "writer_" + outcome), **fields, "status": "hold"}
    return {**_lane_envelope("writer", moment), "refused": False, "status": "done", "exit_code": 0, **fields}
