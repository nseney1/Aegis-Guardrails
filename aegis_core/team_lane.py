"""Read-only lane observations and writer briefs bound to admitted claims.

Values from the queue, policy file, and lease records are untrusted. A refusal
or a successful read leaves queue bytes and lease refs unchanged. Displayed
text is canonicalized, then redacted, then truncated. Multi-line text is
omitted, never joined into one line.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import time

from aegis_core import gitsafe, primitives, storage, team, team_lane_brief, team_profile, team_queue
from aegis_core.redaction import redact_command_secrets
from aegis_core.storage_confined import ConfinedFile

__all__ = [
    "MAX_LANES",
    "MAX_TEXT",
    "brief",
    "descriptor_supported",
    "display_field",
    "list_lanes",
    "status",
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
}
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


def _cap(count):
    if count >= MAX_LANES:
        raise LaneRefusal("observation_limit")


def _clock(now):
    if now is None:
        now = int(time.time())
    if type(now) is not int or now < 0 or now > _MAX_CLOCK:
        raise LaneRefusal("invalid_arguments")
    return now


def _lane_name(lane):
    if type(lane) is not str or len(lane) > 64 or _broken(lane) or not _stable_lane(lane):
        raise LaneRefusal("invalid_arguments")
    return lane


def _non_root_artifact(artifact_root):
    """A well-formed artifact root whose anchor is not one slash."""
    if isinstance(artifact_root, Path):
        spelling = str(artifact_root)
    elif type(artifact_root) is str:
        spelling = artifact_root
    else:
        return False
    if not team_queue.valid_workspace_spelling(spelling):
        return False
    return Path(spelling).anchor != "/" or spelling.startswith("//")


def _workspace(root):
    if isinstance(root, Path):
        spelling = str(root)
    elif type(root) is str:
        spelling = root
    else:
        raise LaneRefusal("invalid_arguments")
    if not team_queue.valid_workspace_spelling(spelling):
        raise LaneRefusal("invalid_arguments")
    path = Path(spelling)
    if not path.is_absolute():
        raise LaneRefusal("invalid_arguments")
    return path


def _inputs(verb, root, lane):
    lane_name = _lane_name(lane) if verb == "status" else None
    path = _workspace(root)
    if not descriptor_supported():
        raise LaneRefusal("unsupported_platform")
    return path, lane_name


def _lane_envelope(verb, moment):
    payload = primitives.envelope(
        "aegis team lane " + verb, {},
        schema="aegis.team.lane." + verb + "/v1", now=moment)
    return payload


def _refused(verb, moment, reason, *, next_action=None):
    if type(reason) is not str or reason not in _NEXT:
        reason = "invalid_arguments"
    payload = _lane_envelope(verb, moment)
    payload.update(
        refused=True, status="refused", reason=reason,
        next_action=_NEXT[reason] if next_action is None else next_action,
        exit_code=2 if reason == "invalid_arguments" else 1)
    return payload


def _accepted(verb, moment, policy_state, withheld_count, rows):
    payload = _lane_envelope(verb, moment)
    payload.update(refused=False, status="done", exit_code=0,
                   policy_state=policy_state, withheld_lane_count=withheld_count)
    if verb == "list":
        payload["lanes"] = rows
    else:
        payload["lane"] = rows[0]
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
    return _accepted(verb, moment, policy_state, withheld_count, rows)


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
    if type(items) is not dict:
        raise LaneRefusal("invalid_queue_state")
    if len(items) > team_queue.MAX_ITEMS:
        raise LaneRefusal("queue_size_limit")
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
    if raw and not raw.endswith(b"\n"):
        raise LaneRefusal("lease_io_unavailable")
    refs = []
    for record in raw.splitlines():
        ref, oid, symbolic = _lease_record(record)
        if lane is not None and ref != prefix:
            continue
        if symbolic:
            raise LaneRefusal("queue_io_unavailable")
        if not ref.startswith(team.LANES_REF + "/"):
            raise LaneRefusal("lease_io_unavailable")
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
    if result.returncode == 0:
        raise LaneRefusal("queue_io_unavailable")
    if result.returncode != 1:
        raise LaneRefusal("lease_io_unavailable")


def _reject_loose_symbolic_refs(path):
    # The files backend omits dangling refs from its census. Git identifies the
    # common directory so linked worktrees inspect the same lease namespace.
    raw = _bounded_git(path, ["rev-parse", "--git-common-dir"], _MAX_GIT_PATH_BYTES)
    spelling = os.fsdecode(raw.removesuffix(b"\n"))
    if not raw.endswith(b"\n") or _broken(spelling) or not team_queue.valid_workspace_spelling(spelling):
        raise LaneRefusal("lease_io_unavailable")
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
                if next(budget, None) is None:
                    raise LaneRefusal("observation_limit")
                name = entry.name
                if name.startswith(".") or name.endswith(".lock"):
                    continue
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if len(parts) >= 127:
                        raise LaneRefusal("observation_limit")
                    child_parts = (*parts, name)
                    with storage.confined_file(common, (*child_parts, "unused")) as child:
                        if _ref_directory_stamp(child.parent_stat()) != _ref_directory_stamp(info):
                            raise LaneRefusal("evidence_changed")
                        _scan_loose_refs(common, child_parts, child, budget)
                elif stat.S_ISLNK(info.st_mode):
                    # Git can recognize legacy symbolic refs stored as links.
                    raise LaneRefusal("queue_io_unavailable")
                elif stat.S_ISREG(info.st_mode):
                    record, _ = ConfinedFile(directory.parent_fd, name).read_checked(_MAX_REF_BYTES)
                    if record.startswith(b"ref:"):
                        raise LaneRefusal("queue_io_unavailable")
    except FileNotFoundError:
        raise LaneRefusal("evidence_changed") from None
    except storage.ConfinedFileError as error:
        if error.reason in ("missing", "changed"):
            raise LaneRefusal("evidence_changed") from None
        raise
    if before != _ref_directory_stamp(directory.parent_stat()):
        raise LaneRefusal("evidence_changed")


def _lease_record(record):
    if len(record) > _MAX_REF_BYTES:
        raise LaneRefusal("lease_io_unavailable")
    parts = record.split(b"\x00", 2)
    if len(parts) != 3 or len(parts[0]) > MAX_FIELD:
        raise LaneRefusal("lease_io_unavailable")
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
    except storage.ConfinedFileError as error:
        return (), "absent" if error.reason == "missing" else "unreadable"
    try:
        lanes = team.parse_team(raw, historical=True).lanes
    except (team.TeamFileError, ValueError):
        return (), "unreadable"
    if lanes is None:
        return (), "absent"
    return lanes, "present"


def _assignment_kind(row):
    state = row.get("state")
    expired = row.get("lease_expired")
    if state == "claimed" and expired is False:
        return "live"
    if state == "queued" and expired is True:
        return "expired"
    return None


def _groups(items):
    groups = {}
    for row in items.values():
        if type(row) is not dict:
            raise LaneRefusal("invalid_queue_state")
        kind = _assignment_kind(row)
        if kind is None:
            continue
        lane = row.get("lane")
        if not team_queue.valid_lane(lane):
            raise LaneRefusal("invalid_queue_state")
        bucket = groups.get(lane)
        if bucket is None:
            bucket = {"live": [], "expired": []}
            groups[lane] = bucket
        chosen = bucket[kind]
        if len(chosen) < 2:
            chosen.append(row)
    return groups


def _take(name, names, withheld):
    if type(name) is not str or not name:
        return
    if len(name) > MAX_FIELD:
        raise LaneRefusal("observation_limit")
    target = names if _stable_lane(name) else withheld
    if name not in target:
        _cap(len(names) + len(withheld))
        target.add(name)


def _collect(policy_names, found, groups):
    names = set()
    held = set()
    for name in policy_names:
        _take(name, names, held)
    for lease in found.leases:
        _take(lease.lane, names, held)
    for bad in found.unreadable:
        _take(bad.lane, names, held)
    for name in groups:
        _take(name, names, held)
    return names, held


def _shown_label(value):
    shown = display_field(value)
    if type(shown) is not str or shown == "":
        return None
    return shown


def _identity(row):
    raw = row.get("id")
    item_id = raw if team_queue.valid_key(raw) and display_field(raw) == raw else None
    return {"item_id": item_id, "title": _shown_label(row.get("title"))}


def _item_fields(bucket):
    live = [] if bucket is None else bucket["live"]
    expired = [] if bucket is None else bucket["expired"]
    if len(live) > 1 or (not live and len(expired) > 1):
        return {"item_id": None, "title": None, "item_state": "ambiguous"}
    if len(live) == 1:
        fields = _identity(live[0])
        fields["item_state"] = "live"
        return fields
    if len(expired) == 1:
        fields = _identity(expired[0])
        fields["item_state"] = "expired"
        return fields
    return {"item_id": None, "title": None, "item_state": "absent"}


def _stable_oid(value):
    if type(value) is str and len(value) in (40, 64) and _OID.fullmatch(value) is not None:
        return value
    return None


def _blank_lease(state):
    return {
        "lease_state": state,
        "lease_oid": None,
        "lease_expired": None,
        "lease_owner": None,
        "lease_branch": None,
    }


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
    row = {"lane": name, "configured": configured}
    row.update(_item_fields(bucket))
    row.update(_lease_fields(lease, bad, moment))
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
    rows = []
    for name in sorted(names):
        rows.append(_one(
            name, name in configured, groups.get(name),
            leases.get(name), unread.get(name), moment))
    return rows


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
    if not content.startswith(b"gitdir: "):
        raise LaneRefusal("workspace_mismatch")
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
    if raw != os.fsencode(path) + b"\n":
        raise LaneRefusal("workspace_mismatch")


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


def _live_brief_claim(root, lane, revision, moment):
    observed = team_queue.list(root, now=moment)
    if observed["refused"]:
        reason = observed["reason"]
        raise LaneRefusal(reason if reason in _QUEUE_REASONS else "queue_io_unavailable")
    matches = [row for row in observed["items"] if row["lane"] == lane and row["state"] == "claimed"]
    if len(matches) != 1 or matches[0]["revision"] != revision or not matches[0]["conditions_met"]:
        raise LaneRefusal("claim_mismatch")
    return matches[0]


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
        if claim != _live_brief_claim(root, lane, revision, moment) or policy != _brief_policy(root):
            raise LaneRefusal("evidence_changed")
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
        if _non_root_artifact(artifact_root):
            raise LaneRefusal("invalid_writer_round")
        base = _workspace(artifact_root)
        if not (team_queue.valid_revision(claim_revision) and team_queue.valid_revision(round_sha256)
                and type(writer_round) is int and 1 <= writer_round <= 1000000):
            raise LaneRefusal("invalid_arguments")
        root_text = root if type(root) is str else str(root)
        base_text = artifact_root if type(artifact_root) is str else str(artifact_root)
        if path.anchor != "/" or base.anchor != "/" or root_text.startswith("//") or base_text.startswith("//"):
            raise LaneRefusal("invalid_writer_round")
        fields = _compose_brief(path, lane_name, claim_revision, writer_round, base, round_path, round_sha256, moment)
    except team_lane_brief.ArtifactRefusal as error:
        return {**_refused("brief", moment, error.reason), "artifact_base": error.base}
    except (LaneRefusal, team_lane_brief.BriefRefusal) as error:
        return _refused("brief", moment, error.reason)
    except (storage.ConfinedFileError, OSError, gitsafe.GitError):
        return _refused("brief", moment, "workspace_mismatch")
    payload = _lane_envelope("brief", moment)
    return {**payload, "refused": False, "status": "done", "exit_code": 0, **fields}
