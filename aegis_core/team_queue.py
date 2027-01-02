"""Bounded work queue; cooperative team labels, CAS revisions and expiring claims.

Model inputs and editable files are hostile. Owner-UID rewriting of owner state
is outside the v5.0 threat model. Claims convey scheduling, never OS authority.
Untrusted item paths are globs, never files to open. Reads use confined storage;
fixed owner-managed state uses the reviewed workspace lock and atomic publisher.
Reads neither create directories nor acquire a creating lock.
"""
from __future__ import annotations

from builtins import list as array
from contextlib import ExitStack, nullcontext
from functools import lru_cache
import json
from pathlib import Path
import re
import secrets
import time

from aegis_core import events, gitsafe, primitives, storage, team, team_claims, team_hosts, team_paths, team_profile, team_writer_binding
from aegis_core import team_install_receipts as receipts
from aegis_core import team_item_companies, team_queue_companies
from aegis_core.team_queue_json import serialized_size
from aegis_core.atomicio import atomic_write_bytes
from aegis_core.redaction import redact_command_secrets
from aegis_core.storage import locked
from aegis_core.team_claims import valid_revision
from aegis_core.team_queue_holds import (
    ReleaseTarget, block as _block, blockers as _blockers, capacity as _capacity,
    claim_constraints as _claim_constraints, claim_index as _claim_index, foreign_lease as _foreign_lease,
    claimable as _claimable, compare_migration, live as _live, release_condition, validate_holds,
)
from aegis_core.team_queue_next import CLAIM_BRANCH_ACTIONS, CLAIM_DRIFT_ACTIONS, NEXT_ACTIONS as _NEXT
from aegis_core.team_queue_references import (
    ITEM_FIELDS as _REFERENCE_FIELDS, absorption_targets, audit_references, retain_reference_source, validate_references, validate_strings,
)
from aegis_core.workspace.layout import AEGIS_DIRNAME

__all__ = [
    "MAX_BYTES", "MAX_ITEMS", "MAX_FIELDS", "MAX_TEXT", "MAX_COMPLETED", "QueueRefusal",
    "descriptor_supported", "valid_workspace_spelling", "valid_key", "valid_lane", "valid_revision",
    "check_capabilities", "normalize_branch", "parse_item", "list_argument_refusal", "refusal", "add", "list", "claim", "claim_next",
    "release", "unclaim", "done", "audit", "compact", "route", "read_companies", "record_companies",
    "read_assignments", "install_recorder", "preview_migration",
]

MAX_BYTES = 1048576
MAX_ITEMS = 256
MAX_FIELDS = 128
MAX_TEXT = team_claims.RECOVERY_TEXT_LIMIT
MAX_COMPLETED = 8192
MAX_JSON_DEPTH = 16
MAX_JSON_NODES = 65536
MAX_JSON_ITEMS = 65536
# An astral codepoint is two six-byte escapes; the closing quote also counts.
MAX_JSON_STRING = 12 * MAX_TEXT + 1
MAX_JSON_ATOM = 64
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z", re.ASCII)
_EVENT_WARNING = "Ask the coordinator to check the events log; list before retrying this completed mutation."


class QueueRefusal(ValueError):
    """Fixed reason only; no input or OS diagnostic crosses the service boundary."""

    def __init__(self, reason, *, blockers=None, wait_until=None, next_action=None):
        super().__init__(reason)
        self.reason, self.blockers = reason, blockers
        self.wait_until, self.next_action = wait_until, next_action


class _QueueLabel:
    """Keep display markup separate from its independently untrusted fields."""

    def __init__(self, identifier, title, lane):
        self.identifier, self.title, self.lane = identifier, title, lane


def descriptor_supported():
    return storage.confined_descriptor_supported()


def _shown(value, memo=None):
    if type(value) is str:
        if memo is not None and value in memo:
            return memo[value]
        clean = primitives.sanitize_display(value, max_len=None)
        shown = primitives.sanitize_display(redact_command_secrets(clean), max_len=MAX_TEXT)
        if memo is not None and len(memo) < MAX_JSON_NODES:
            memo[value] = shown
        return shown
    if type(value) is _QueueLabel:
        # Screen fields before adding punctuation that could look like credentials.
        label = f"{_shown(value.identifier, memo)}: {_shown(value.title, memo)}"
        lane = _shown(value.lane, memo)
        return primitives.sanitize_display(f"{lane} [{label}]" if lane is not None else label, max_len=MAX_TEXT)
    if type(value) is dict:
        return {_shown(key, memo): _shown(item, memo) for key, item in value.items()}
    return [_shown(item, memo) for item in value] if type(value) in (array, tuple) else value


def _require(condition, reason="invalid_item", *, next_action=None):
    if not condition:
        raise QueueRefusal(reason, next_action=next_action)


def valid_key(value):
    """Whether value is one bounded single-line queue identifier. Performs no I/O."""
    return (type(value) is str and len(value) <= 64 and _KEY.fullmatch(value) is not None
            and primitives.sanitize_display(value, max_len=None) == value
            and redact_command_secrets(value) == value)


def valid_lane(value):
    """Whether value is a queue lane the team grammar also accepts. Performs no I/O."""
    return valid_key(value) and team.valid_lane(value)


_key = valid_key
_lane = valid_lane


def _text(value, limit=MAX_TEXT, empty=False):
    _require(type(value) is str and (empty or bool(value)) and len(value) <= limit)
    _require(not any(ord(char) < 32 or 127 <= ord(char) <= 159 or char in "\u2028\u2029" for char in value))
    _require(primitives.sanitize_display(value, max_len=None) == value)
    _require(redact_command_secrets(value) == value, "credential_like_text")
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise QueueRefusal("invalid_item") from None
    return value


def _strings(value, *, paths=False):
    return validate_strings(value, require=_require, check_key=_key, check_text=_text,
                            limit=MAX_FIELDS, paths=paths)


def check_capabilities(value):
    """Validate one capability list. QueueRefusal carries a fixed code and performs no I/O."""
    return _strings(value)


def _item(value):
    _require(type(value) is dict and len(value) <= 10 + len(_REFERENCE_FIELDS))
    required = {"id", "title", "paths", "capabilities"}
    allowed = required | {"after", "hold", "hold_until", "invariants", "brief_paths"} | _REFERENCE_FIELDS
    _require(required <= value.keys() and value.keys() <= allowed)
    _require(valid_key(value["id"]))
    _text(value["title"], 256)
    _strings(value["paths"], paths=True)
    _require(bool(value["paths"]))
    _strings(value.get("brief_paths", []), paths=True)
    scope = team_paths.claim_paths(value["paths"])
    for path in value.get("brief_paths", []):
        _require(not path.startswith("/") and not any(char in path for char in "*?[]"))
        _require(team_paths.first_match(scope, path) is not None, "brief_outside_scope")
    check_capabilities(value["capabilities"])
    _strings(value.get("after", []))
    _require(value["id"] not in value.get("after", []))
    _text(value.get("hold", ""), empty=True)
    validate_holds(value.get("hold_until", []), scope, identifier=value["id"], require=_require, strings=_strings,
                   check_text=_text, valid_key=_key, limit=MAX_FIELDS)
    values = value.get("invariants", [])
    _require(type(values) is array and len(values) <= MAX_FIELDS)
    for text in values:
        _text(text)
    validate_references(value, require=_require, check_text=_text, limit=MAX_FIELDS)
    return value


def _json(raw, reason):
    """Preflight byte, nesting, node, string and container limits before parsing."""
    try:
        text = primitives.json_preflight(
            raw, max_bytes=MAX_BYTES, max_depth=MAX_JSON_DEPTH, max_nodes=MAX_JSON_NODES,
            max_items=MAX_JSON_ITEMS, max_string=MAX_JSON_STRING,
            string_units="source", max_atom=MAX_JSON_ATOM)
        return primitives.strict_loads(text)
    except (UnicodeError, ValueError, RecursionError):
        raise QueueRefusal(reason) from None


def parse_item(text):
    """Bound and validate the CLI's inline JSON; no attacker-selected file is opened."""
    try:
        return {"refused": False, "item": _item(_json(text, "invalid_item"))}
    except QueueRefusal as error:
        return {"refused": True, "reason": error.reason, "next_action": _NEXT[error.reason]}


def refusal(reason, *, verb="usage"):
    """Fixed, non-echoing envelope for failures before a service operation runs."""
    if type(reason) is not str or reason not in _NEXT:
        reason = "invalid_arguments"
    if type(verb) is not str or verb not in ("add", "list", "claim", "release", "unclaim", "done", "audit", "compact", "usage"):
        verb = "usage"
    payload = primitives.envelope("aegis team queue " + verb, {}, schema="aegis.team.queue." + verb + "/v1")
    payload.update(refused=True, status="refused", reason=reason, next_action=_NEXT[reason],
                   exit_code=2 if reason in ("invalid_arguments", "invalid_item", "credential_like_text", "brief_outside_scope") else 1)
    return _shown(payload)


def list_argument_refusal(arguments):
    """Validate the closed public list input before any workspace binding or IO."""
    try:
        _require(type(arguments) is dict and len(arguments) <= 2)
        _require(arguments.keys() <= {"capabilities", "include_done"})
        _require(type(arguments.get("include_done", False)) is bool)
        if "capabilities" in arguments:
            check_capabilities(arguments["capabilities"])
    except QueueRefusal:
        return refusal("invalid_arguments", verb="list")
    return None


def valid_workspace_spelling(raw):
    """Check both path flavours without filesystem access or normalization."""
    if (type(raw) is not str or not raw or len(raw) > 32768 or
            raw.count("/") + raw.count("\\") > 256 or "\x00" in raw):
        return False
    return ".." not in re.split(r"[\\/:]", raw)


def _root(root):
    """Bound the owner-selected workspace before constructing its path."""
    spelling = str(root) if isinstance(root, Path) else root
    _require(valid_workspace_spelling(spelling), "invalid_arguments")
    path = Path(spelling)
    _require(path.is_absolute(), "invalid_arguments")
    _require(descriptor_supported(), "unsupported_platform")
    try:
        # Entering the confined context checks the workspace's Aegis directory
        # without requiring a lane configuration or creating any state.
        with storage.confined_file(path, (AEGIS_DIRNAME, "team.json")) as handle:
            handle.parent_stat()
    except storage.ConfinedFileError:
        raise QueueRefusal("queue_io_unavailable") from None
    return path


def _read(root, parts, limit=MAX_BYTES):
    try:
        with storage.confined_file(root, parts) as handle:
            return handle.read_bytes(limit)
    except storage.ConfinedFileError as error:
        if error.reason == "missing":
            return None
        raise QueueRefusal("queue_size_limit" if error.reason == "too_large" else "queue_io_unavailable") from None


def _queue_bytes(root):
    return _read(root, (AEGIS_DIRNAME, "state", "team-queue.json"))


def _state(root, *, with_bytes=False):
    raw = _queue_bytes(root)
    state = ({"version": 1, "items": {}, "milestones": [], "completed": {}}
             if raw is None else _decode_state(raw))
    return (state, raw) if with_bytes else state


def install_recorder(root, *, source):
    """Bind the owner installer to the queue decoder and live workspace checks."""
    return receipts.InstallRecorder(root, source, _root, _state, valid_key)


def _decode_state(raw):
    try:
        value = _json(raw, "invalid_queue_state")
        required = {"version", "items", "milestones"}
        _require(type(value) is dict and required <= value.keys() <= required | {"completed", "unclaim"})
        _require(type(value["version"]) is int and value["version"] == 1)
        _strings(value["milestones"])
        _require(type(value["items"]) is dict)
        completed = value.setdefault("completed", {})
        _require(type(completed) is dict and len(completed) <= MAX_COMPLETED)
        for key, marker in completed.items():
            _require(_key(key) and marker is True and key not in value["items"])
        unfinished = 0
        for key, row in value["items"].items():
            required = {"item", "state", "revision", "lane", "expires_at"}
            _require(type(row) is dict and required <= row.keys() <= required | {"branch", "routes"})
            _item(row["item"])
            _require(key == row["item"]["id"])
            _require(valid_revision(row["revision"]))
            _require(type(row["state"]) is str and row["state"] in ("queued", "claimed", "done"))
            _require(row["lane"] is None or valid_lane(row["lane"]))
            # _json already bounds stored metadata. Preserve branch evidence
            # under older claim rules; an unsupported value is an item finding,
            # never a reason to disable the queue or its recovery commands.
            _require(row["expires_at"] is None or (type(row["expires_at"]) is int and 0 <= row["expires_at"] <= 4102531200))
            unfinished += row["state"] != "done"
            _require(unfinished <= MAX_ITEMS)
            if row["state"] == "claimed":
                _require(row["lane"] is not None and row["expires_at"] is not None)
            elif row["state"] == "queued":
                _require(row["lane"] is None and row["expires_at"] is None)
            if "routes" in row:
                _require(row["state"] == "claimed" and team_hosts.valid_queued_routes(row["routes"], MAX_FIELDS))
        _require(team_claims.validate_pending(value, _key, _text))
        return value
    except QueueRefusal:
        raise QueueRefusal("invalid_queue_state") from None


def _publish(root, state, *, raw=None, before_publish=None):
    if raw is None:
        for row in (entry for entry in state["items"].values() if entry["state"] != "claimed"):
            row.pop("routes", None)
        serialized_size(state, MAX_BYTES, _require)
        raw = json.dumps(state, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    _require(len(raw) <= MAX_BYTES, "queue_size_limit")
    try:
        _decode_state(raw)
    except QueueRefusal:
        raise QueueRefusal("queue_size_limit") from None
    # Only this fixed owner-managed record is published. No item field supplies
    # a pathname. Concurrent owner-UID rewriting of run controls is out of scope.
    if before_publish is not None:
        before_publish()
    atomic_write_bytes(storage.state_dir(root) / "team-queue.json", raw, mode=0o600, follow_links=False)
    return raw


def _item_state(row, now):
    """Project effective scheduling state and its expiry evidence for every view."""
    expired = row["state"] == "claimed" and not _live(row, now)
    return {"state": "queued" if expired else row["state"], "lease_expired": expired,
            "expires_at": row["expires_at"]}


def _view(row, now, blockers=()):
    item = row["item"]
    result = {**item, **{key: value for key, value in row.items() if key != "item"},
            **_item_state(row, now),
            "label": _QueueLabel(item["id"], item["title"], row["lane"]),
            "blockers": array(blockers), "conditions_met": not blockers}
    if not _branch_evidence(row.get("branch"))[0]:
        result["branch_supported"] = False
    return result


def normalize_branch(value):
    """Return one optional local branch, or QueueRefusal('invalid_arguments'). Performs no I/O."""
    try:
        return team.normalize_branch(value)
    except team.TeamUsageError:
        raise QueueRefusal("invalid_arguments") from None


_branch_name = normalize_branch


def _branch_evidence(value):
    """Classify stored evidence without rewriting it or refusing its queue."""
    try:
        return True, _branch_name(value)
    except QueueRefusal:
        return False, None


def _change(state, verb, now, row, *, item=None, lane=None, ttl_s=3600, branch=None):
    if verb == "add":
        _require(item["id"] not in state["items"] and item["id"] not in state["completed"], "item_exists")
        _require(sum(row["state"] != "done" for row in state["items"].values()) < MAX_ITEMS, "queue_live_limit")
        row = {"item": item, "state": "queued", "revision": secrets.token_hex(32), "lane": None, "expires_at": None}
        state["items"][item["id"]] = row
        return row
    if verb == "claim":
        row.update(state="claimed", lane=lane, expires_at=now + ttl_s, branch=branch)
    else:
        _require(row["state"] == "claimed", "not_claimed")
        if _live(row, now):
            _require(lane is not None, "lane_required")
            _require(lane == row["lane"], "lane_mismatch")
        if verb == "done":
            _require(_live(row, now), "lease_expired")
            row["state"] = "done"
            if not _branch_evidence(row.get("branch"))[0]:
                row.pop("branch", None)
        else:
            row.update(state="queued", lane=None, expires_at=None)
            row.pop("branch", None)
    row.pop("routes", None)
    row["revision"] = secrets.token_hex(32)
    return row


def _claim_policy(root, *, release=False):
    try:
        profile = team_profile.load(root)["profile"]
    except team_profile.ProfileError:
        return {"valid": False}
    policy = {"valid": True, "writers_max": profile["run_config"]["limits"]["writers_max"]}
    landing = profile["policy"]["landing"]
    registries = landing["registries"]
    if registries:
        policy["registries"] = registries
    if release:
        policy["target_branch"] = landing["target_branch"]
    return policy


def _registry_paths(policy):
    return tuple(row["path"] for row in policy.get("registries", ()))


def _claim_observation(root, branch, has_release):
    tip = branch_error = None
    try:
        tip = team.branch_tip(root, branch)
    except gitsafe.GitError as error:
        branch_error = error
    policy = _claim_policy(root, release=has_release)
    return tip, branch_error, policy, ReleaseTarget(root, policy.get("target_branch"))


def _check_claim(root, state, row, lanes, found, now, queue_paths, comparisons, installs, *, lane, capabilities, branch, observe=None, index=None):
    """Validate a candidate before changing the queue or touching its receipt."""
    _require(row["state"] != "done", "item_done")
    _require(not _live(row, now), "already_claimed")
    if index is None:
        index = _claim_index(state, found, now)
    _require(lane not in index["busy"], "lane_busy")
    _require(set(row["item"]["capabilities"]) <= set(capabilities), "capability_mismatch")
    release = release_condition(row["item"])
    tip, branch_error, policy, target = (observe() if observe is not None else
                                        _claim_observation(root, branch, release is not None))
    constraints = _claim_constraints(row, state, lanes, found, now, queue_paths, index, comparisons.overlap, installs=installs)
    blockers = constraints["blockers"]
    if release is not None and policy["valid"]:
        blockers.extend(target.blockers(row["item"], release))
    overlaps = _foreign_lease(constraints["covering"], lane if release is None else None, found, now)
    overlaps.extend(
        _block("scope_overlap", "Release the overlapping queue claim before retrying.",
               item_id=other["item"]["id"], lane=other["lane"], holder=other["lane"], expires_at=other["expires_at"])
        for other in constraints["overlaps"]
    )
    if lanes and lane not in lanes:
        blockers.append(_block("coordinator", "Ask the coordinator to configure the requested lane in .aegis/team.json."))
    if overlaps:
        if not blockers and all(block.get("expires_at", now) > now for block in overlaps):
            raise QueueRefusal("lease_overlap_wait", blockers=overlaps,
                               wait_until=min(block["expires_at"] for block in overlaps))
        raise QueueRefusal("lease_overlap_hold", blockers=blockers + overlaps)
    if blockers:
        raise QueueRefusal("blocked", blockers=blockers)
    _require(policy["valid"], "profile_unavailable")
    _require(not comparisons.matches_any(queue_paths[row["item"]["id"]], _registry_paths(policy)), "registry_conflict")
    _require(not found.unreadable and _capacity(index, lane, policy), "capacity_full")
    if branch_error is not None:
        raise branch_error
    # Only the selected item's installed conditions constrain publication.
    evidence = installs if any(c["kind"] == "installed" for c in row["item"].get("hold_until", ())) else None
    return tip, policy, target if release is not None else None, evidence


def _pick_claim(root, state, lanes, found, now, queue_paths, comparisons, installs, *, lane, capabilities, branch):
    index = _claim_index(state, found, now)

    @lru_cache(maxsize=1)
    def observe():
        return _claim_observation(root, branch, True)

    skipped = []
    for identifier, row in sorted(state["items"].items()):
        if row["state"] == "done" or _live(row, now):
            continue
        try:
            checked = _check_claim(root, state, row, lanes, found, now, queue_paths, comparisons, installs,
                                   lane=lane, capabilities=capabilities, branch=branch, observe=observe, index=index)
        except QueueRefusal as error:
            reasons = error.blockers or [_block(error.reason, error.next_action or _NEXT[error.reason])]
            skipped.extend({**reason, "candidate_id": identifier} for reason in reasons[:MAX_FIELDS - len(skipped)])
        else:
            return row, checked, skipped
    raise QueueRefusal("no_matching_item", blockers=skipped,
                       next_action="Resolve the listed scheduling blockers or add eligible work, then retry.")


def _lanes(root):
    """A policy refusal gates claims; it cannot invalidate queue storage."""
    try:
        raw = _read(root, (AEGIS_DIRNAME, "team.json"), team.MAX_CONFIG_BYTES)
        if raw is None:
            return None
        lanes = team.parse_team(raw).lanes
        return lanes if lanes and all(_lane(name) for name in lanes) else None
    except (QueueRefusal, team.TeamFileError):
        return None


def _compact(root, state, caller):
    # Keep referenced bodies and durable completion markers for removed bodies.
    needed = {name for row in state["items"].values() if row["state"] != "done"
              for name in row["item"].get("after", [])}
    needed.update(absorption_targets(state["items"]))
    removed = [key for key, row in state["items"].items() if row["state"] == "done" and key not in needed
               and not retain_reference_source(row["item"], state["items"], state["completed"])]
    _require(len(state["completed"]) + len(removed) <= MAX_COMPLETED, "queue_history_limit")
    for key in removed:
        state["completed"][key] = True
        del state["items"][key]
    result = {"removed_count": len(removed), "removed_ids": sorted(removed),
              "retained_done_count": sum(row["state"] == "done" for row in state["items"].values())}
    if removed:
        _publish(root, state)
        if events.try_append(root, "lease_claimed", "queue_compact",
                             _shown({"queue": True, "action": "compact", "caller": caller, **result})) is not None:
            result["warnings"] = [_block("event_not_recorded", "Check the events log; list before retrying this completed compaction.")]
    return result


def _publish_claim(root, state, original, previous, lanes, found, policy, branch, tip, target, evidence):
    """Publish the queue before retiring its receipt, and roll back only an uncommitted write."""
    leases = {(team.lane_ref(lease.lane), lease.oid) for lease in found.leases}
    write_started = False

    def verify(expected):
        _require(_queue_bytes(root) == expected, "claim_inputs_changed", next_action=CLAIM_DRIFT_ACTIONS["queue"])
        _require(_lanes(root) == lanes, "claim_inputs_changed", next_action=CLAIM_DRIFT_ACTIONS["lanes"])
        _require(_claim_policy(root, release="target_branch" in policy) == policy, "claim_inputs_changed", next_action=CLAIM_DRIFT_ACTIONS["policy"])
        with gitsafe.custody(scratch=Path(root.anchor), stdout_limit=MAX_BYTES):
            _require(set(gitsafe.list_refs(root, team.LANES_REF)) == leases, "claim_inputs_changed", next_action=CLAIM_DRIFT_ACTIONS["leases"])
        _require(team.branch_tip(root, branch) == tip, "claim_inputs_changed", next_action=CLAIM_DRIFT_ACTIONS["branch"])
        if evidence is not None:
            _require(evidence.recheck(), "claim_inputs_changed",
                     next_action="Recheck the current installation receipts before claiming.")
        if target is not None:
            _require(target.current_tip() == target.snapshot[0], "claim_inputs_changed",
                     next_action="The landing target changed. Recheck the release evidence and retry.")

    try:
        with ExitStack() as receipt:
            def before_publish():
                nonlocal write_started
                verify(original)
                receipt.enter_context(team_claims.reconcile_completed(root, previous, _json))
                verify(original)
                write_started = True

            published = _publish(root, state, before_publish=before_publish)
            verify(published)
            write_started = "committed"
    except (OSError, ValueError, RuntimeError, gitsafe.GitError):
        if write_started == "committed":
            return _block("queue_io_unavailable", "The claim was committed. Ask the coordinator to check private unclaim receipt storage.")
        if write_started:
            try:
                # The publisher can fail before or after replacement. The
                # original image was validated under the queue lock, so byte
                # equality also confirms its revision.
                if _queue_bytes(root) != original:
                    _publish(root, state, raw=original)
                    _require(_queue_bytes(root) == original, "claim_restore_unconfirmed")
            except (OSError, ValueError, RuntimeError, gitsafe.GitError):
                raise QueueRefusal("claim_restore_unconfirmed") from None
        raise
    return None


def _mutate(root, state, verb, moment, caller, lanes, found, queue_paths, original, comparisons, installs, *, row, identifier=None, expect=None, capabilities=None, checked=None, **arguments):
    previous = dict(row) if row is not None else None
    if verb == "claim" and checked is None:
        checked = _check_claim(root, state, row, lanes, found, moment, queue_paths, comparisons, installs,
                               lane=arguments["lane"], capabilities=capabilities, branch=arguments["branch"])
    tracked = arguments.pop("track_companies", False)
    row = _change(state, verb, moment, row, **arguments)
    warnings = []
    if verb == "claim":
        tip, policy, target, evidence = checked
        warning = _publish_claim(root, state, original, previous, lanes, found, policy, arguments["branch"], tip, target, evidence)
        if warning is not None:
            warnings.append(warning)
    else:
        enroll = (lambda: _companies(root).enroll(row["item"]["id"], tracked)) if verb == "add" else None
        _publish(root, state, before_publish=enroll)
    holder = row["lane"] or (previous["lane"] if previous else None)
    detail = {"queue": True, "action": verb, "caller": caller,
              "item_id": row["item"]["id"], "lane": holder,
              "label": _QueueLabel(row["item"]["id"], row["item"]["title"], holder),
              "from_revision": previous["revision"] if previous else None, "to_revision": row["revision"],
              "from_holder": previous["lane"] if previous else None,
              "to_holder": row["lane"] if row["state"] == "claimed" else None,
              "from_state": previous["state"] if previous else None, "to_state": row["state"],
              "from_expires_at": previous["expires_at"] if previous else None,
              "expires_at": row["expires_at"] if row["state"] == "claimed" else None}
    blockers = ([] if row["state"] == "done" else
        _blockers(row["item"], state, lanes, found, moment, queue_paths, overlap=comparisons.overlap,
                  installs=installs, config_checked=verb == "claim", leases_checked=verb == "claim", release_checked=verb == "claim"))
    result = {"item": _view(row, moment, blockers)}
    # Reuse the existing kind; queue/action distinguish these from lane receipts.
    if events.try_append(root, "lease_claimed", "queue_" + verb, _shown(detail)) is not None:
        warnings.append(_block("event_not_recorded", _EVENT_WARNING))
    if warnings:
        result["warnings"] = warnings
    return result


def _lease_findings(state, found, moment):
    findings = []
    unreadable = {lease.lane for lease in found.unreadable}
    for identifier, row in state["items"].items():
        fields = {"item_id": identifier, "lane": row["lane"]}
        supported, expected = _branch_evidence(row.get("branch"))
        if not supported:
            findings.append({**fields, "code": "CLAIM-BRANCH-UNSUPPORTED", **_block("claim_branch_unsupported", CLAIM_BRANCH_ACTIONS[row["state"]])})
            expected = None
        if not _live(row, moment):
            continue
        if supported and expected is None:
            findings.append({**fields, "code": "CLAIM-BRANCH-UNKNOWN", **_block("claim_branch_unknown",
                "Release and re-claim this queue item with an explicit --branch for the lane; never infer it from workspace HEAD.")})
        lease = found.get(row["lane"])
        if row["lane"] in unreadable:
            code, reason = "LEASE-UNREADABLE", "lease_unreadable"
            action = "Run aegis team list --json; inspect the unreadable lease, then use aegis team release with its current --expect OID before claiming again."
        elif lease is None or lease.expired(moment):
            code, reason = "LANE-NO-LEASE", "lane_no_lease"
            action = "Ask the coordinator to establish a live repository lease for this claimed lane and branch."
        else:
            try:
                actual = _branch_name(lease.branch)
            except QueueRefusal:
                actual = None
            if actual is None:
                code, reason = "LEASE-BRANCH-UNKNOWN", "lease_branch_unknown"
                action = "Ask the lane holder to release and recreate its repository lease with an explicit valid --branch."
            elif expected is not None and actual != expected:
                code, reason = "LEASE-BRANCH-MISMATCH", "lease_branch_mismatch"
                action = "Ask the coordinator to reconcile the repository lease branch with the branch recorded by the queue claim."
            else:
                continue
        findings.append({**fields, "code": code, **_block(reason, action)})
    return findings


def _observe(root, state, verb, moment, lanes, found, queue_paths, capabilities, include_done, leases_checked, view, comparisons, installs):
    rows, findings, item_blockers = [], [], {}
    policy = _claim_policy(root) if verb == "list" else {}
    registries = _registry_paths(policy)
    for identifier, row in sorted(state["items"].items()):
        blockers = (_blockers(row["item"], state, lanes, found, moment, queue_paths, overlap=comparisons.overlap,
                             leases_checked=leases_checked, installs=installs) if row["state"] != "done" else [])
        if registries and row["state"] != "done" and comparisons.matches_any(queue_paths[identifier], registries):
            blockers.append(_block("registry_conflict", _NEXT["registry_conflict"]))
        item_blockers[identifier] = blockers
        if row["state"] == "done" and not include_done:
            continue
        if capabilities is not None and not set(row["item"]["capabilities"]) <= set(capabilities):
            continue
        if view == "full":
            rows.append(_view(row, moment, blockers))
        if verb != "audit" or row["state"] == "done" or _live(row, moment):
            continue
        if blockers and all(block["reason"] == "coordinator" for block in blockers):
            findings.append({"item_id": identifier, "code": "WAITING_ONLY_COORDINATOR", **_block("coordinator", "Ask the coordinator to resolve the listed conditions.")})
        typed = row["item"].get("hold_until", [])
        if typed and blockers and all(block["reason"] == "judgment_hold" for block in blockers):
            findings.append({"item_id": identifier, "code": "CONDITIONS_MET_STILL_HELD", **_block("held_conditions_met", "Review and remove the judgment hold when ready; retain typed conditions for claim-time checks.")})
    result = {"items": rows} if view == "full" else {"view": view}
    if include_done and view == "full":
        result["completed_ids"] = sorted(state["completed"])
    if verb == "audit":
        references, issues = audit_references(state, queue_paths, valid_key=_key, full=view == "full")
        result["findings"] = findings + _lease_findings(state, found, moment) + issues
        if references:
            result.update(reference_schema=1, references=references)
        if view == "findings":
            identifiers = sorted({finding["item_id"] for finding in result["findings"]})
            result.update(
                affected_items=[{"id": identifier, **{key: state["items"][identifier][key]
                                for key in ("revision", "lane")},
                                **_item_state(state["items"][identifier], moment)} for identifier in identifiers],
                counts={"items": len(state["items"]), "findings": len(result["findings"]),
                        "affected_items": len(identifiers)}, omitted=["items"],
                next_action="Run aegis team queue list --include-done --view full --json and read full constraints before changing holds or work.")
    if verb == "list":
        claimable = _claimable(state, lanes, found, moment, queue_paths, policy, leases_checked,
                               item_blockers, comparisons, check_capacity=_capacity)
        if installs.fingerprint is not None:
            policy = {**policy, "installed": installs.fingerprint}
        result["claimable_fingerprint"] = team_claims.fingerprint(
            state, found, moment, claimable, dict(lanes) if lanes is not None else None, policy, leases_checked)
        if view == "fingerprint":
            result.update(omitted=["items", "completed_ids"],
                          next_action="After a fingerprint change, run aegis team queue list --view full --json; the fingerprint never authorizes a claim.")
    return result


def _unclaim(root, state, original, moment, caller, arguments, covering, warn_metrics):
    def restore():
        _publish(root, state, raw=original)
    try:
        result = team_claims.transition(root, state, now=moment, caller=caller,
                                       publish=_publish, restore=restore, shown=_shown, decode=_json,
                                       covering=covering, warn_metrics=warn_metrics, **arguments)
    except team_claims.ClaimRefusal as error:
        raise QueueRefusal(error.reason, blockers=error.blockers) from None
    row = result.pop("row")
    final = result.pop("state")
    queue_paths = {key: team_paths.claim_paths(value["item"]["paths"]) for key, value in final["items"].items()}
    blockers = _blockers(row["item"], final, None, team.LeaseSet((), ()), moment, queue_paths, overlap=team_paths.overlap,
                         config_checked=False, leases_checked=False, installs=receipts.observe(root, valid_key))
    return {**result, "item": _view(row, moment, blockers)}


def _unclaim_inputs(caller, arguments):
    """Retain the original acknowledgement, reason, caller refusal order."""
    _require(arguments["writer_stopped"], "writer_not_stopped")
    arguments["reason"] = _text(arguments.get("reason", ""), empty=True)
    try:
        return _text(team.default_owner() if caller is None else caller, 200)
    except QueueRefusal:
        raise QueueRefusal("invalid_arguments") from None


def _run_unclaim(root, moment, caller, arguments, payload):
    """Defer a bounded input refusal until a serialized live-writer check.

    Without binding evidence the original input refusal wins, including when
    workspace discovery, lock acquisition, or state observation also fails.
    """
    def warn_metrics():
        payload["warnings"] = [_block("event_not_recorded", _EVENT_WARNING)]

    input_error = None
    try:
        caller = _unclaim_inputs(caller, arguments)
    except QueueRefusal as error:
        input_error = error
    with ExitStack() as stack:
        try:
            root = _root(root)
            stack.enter_context(locked(root, timeout=5.0))
            stack.enter_context(team_writer_binding.claim_exclusion(root, validated_workspace=True))
            state, original = _state(root, with_bytes=True)
            covering = team_claims.check_writer(root, state, arguments["identifier"],
                                                arguments["lane"], arguments["writer_stopped"])
        except team_claims.ClaimRefusal:
            raise
        except (QueueRefusal, storage.LockTimeoutError, OSError, ValueError, RuntimeError, gitsafe.GitError):
            if input_error is not None:
                raise input_error from None
            raise
        if input_error is not None:
            raise input_error
        return _unclaim(root, state, original, moment, caller, arguments, covering, warn_metrics)


def _arguments(verb, valid_clock, caller, arguments):
    """Validate structural inputs; _run_unclaim orders its remaining refusals."""
    _require(valid_clock, "invalid_arguments")
    include_done = arguments.pop("include_done", False)
    _require(type(include_done) is bool, "invalid_arguments")
    view = arguments.pop("view", "full")
    _require(type(view) is str and len(view) <= 11 and view in ("full", {"list": "fingerprint", "audit": "findings"}.get(verb)),
             "invalid_arguments")
    if verb in ("companies", "record-companies"):
        team_queue_companies.validate_arguments(arguments, valid_key, _require)
        return include_done, None, verb == "record-companies", caller, view
    _require(type(arguments.get("track_companies", False)) is bool, "invalid_arguments")
    if verb == "add":
        arguments["item"] = _item(arguments["item"])
    if verb in ("claim", "preview", "release", "unclaim", "done", "route"):
        _require(valid_key(arguments.get("identifier")) and valid_revision(arguments.get("expect")), "invalid_arguments")
    if verb == "route":
        _require(team_hosts.valid_queued_route(arguments["attempt"], arguments["decision"]), "invalid_arguments")
    capabilities = arguments.get("capabilities")
    candidate = verb in ("claim", "claim-next", "preview")
    _require(not candidate or capabilities is not None, "invalid_arguments")
    if capabilities is not None:
        try:
            check_capabilities(capabilities)
        except QueueRefusal:
            raise QueueRefusal("invalid_arguments") from None
    if candidate or verb in ("release", "unclaim", "done"):
        lane = arguments.get("lane")
        _require((lane is None and verb in ("release", "done")) or valid_lane(lane), "invalid_arguments")
    if verb == "unclaim":
        _require(type(arguments.get("writer_stopped")) is bool, "invalid_arguments")
    if verb in ("claim", "claim-next"):
        ttl = arguments.get("ttl_s")
        _require(type(ttl) is int and 1 <= ttl <= team.MAX_TTL_S, "invalid_arguments")
    if candidate:
        arguments["branch"] = normalize_branch(arguments.get("branch"))
    write = verb not in ("list", "audit", "preview") and (verb != "route" or arguments["decision"] is not None)
    if write and verb not in ("unclaim", "route"):
        try:
            caller = _text(team.default_owner() if caller is None else caller, 256)
        except QueueRefusal:
            raise QueueRefusal("invalid_arguments") from None
    return include_done, capabilities, write, caller, view


def _project(payload, error=None):
    """Render the fixed envelope after an operation or its documented refusal."""
    if isinstance(error, (QueueRefusal, team_claims.ClaimRefusal)):
        payload.update(refused=True, status="refused", reason=error.reason,
                       next_action=getattr(error, "next_action", None) or _NEXT[error.reason],
                       exit_code=2 if error.reason in ("invalid_item", "invalid_arguments", "credential_like_text", "brief_outside_scope") else 1)
        if error.blockers is not None:
            payload["blockers"] = error.blockers
        if isinstance(error, QueueRefusal) and error.wait_until is not None:
            payload.update(status="wait", wait_until=error.wait_until)
        elif error.reason == "lease_overlap_hold":
            payload["status"] = "hold"
    elif isinstance(error, storage.LockTimeoutError) or (
            isinstance(error, team_writer_binding.BindingLockRefused) and error.code == "state_locked"):
        payload.update(refused=True, status="refused", reason="queue_lock_timeout", next_action=_NEXT["queue_lock_timeout"], exit_code=1)
    elif error is not None:
        payload.update(refused=True, status="refused", reason="queue_io_unavailable", next_action=_NEXT["queue_io_unavailable"], exit_code=1)
    return _shown(payload, {})


def _run(root, verb, now=None, caller=None, **arguments):
    moment = int(time.time()) if now is None else now
    # Invalid clocks never reach utc_stamp or acquire a descriptor.
    valid_clock = type(moment) is int and 0 <= moment <= 4102444800
    payload = primitives.envelope("aegis team queue " + verb, {}, schema="aegis.team.queue." + verb + "/v1",
                                  now=moment if valid_clock else 0)
    payload.update(refused=False, status="done", exit_code=0)
    restoration_error = None
    try:
        include_done, capabilities, write, caller, view = _arguments(verb, valid_clock, caller, arguments)
        if verb == "unclaim":
            payload.update(_run_unclaim(root, moment, caller, arguments, payload))
            return _project(payload)
        root = _root(root)
        claiming = verb in ("claim", "claim-next")
        with locked(root, timeout=5.0) if write else nullcontext(), (
                team_writer_binding.claim_exclusion(root, validated_workspace=True) if claiming else nullcontext()):
            state, original = _state(root, with_bytes=True) if claiming else (_state(root), None)
            if "unclaim" in state:
                raise team_claims.recovery_refusal(state["unclaim"], root=root)
            if verb in ("companies", "record-companies"):
                return _project({**payload, **_companies(root).operate(state, write, **arguments)})
            if verb == "compact":
                return _project({**payload, **_compact(root, state, caller)})
            # Keep the claim preflight inputs in their existing observation order.
            queue_paths = {key: team_paths.claim_paths(row["item"]["paths"])
                           for key, row in state["items"].items()} if verb != "route" else {}
            comparisons = team_paths.ScopeComparisons()
            installs = receipts.observe(root, valid_key)
            leases_checked = claiming or verb in ("audit", "preview")
            lanes = _lanes(root) if leases_checked or verb == "list" else None
            found = team.read_leases(root) if leases_checked else team.LeaseSet((), ())
            if verb == "list":
                found, leases_checked = team_claims.observe_leases(root)
            if verb == "claim-next":
                row, checked, skipped = _pick_claim(root, state, lanes, found, moment, queue_paths, comparisons, installs,
                                                    lane=arguments["lane"], capabilities=capabilities, branch=arguments["branch"])
                arguments["checked"] = checked
                arguments["identifier"] = row["item"]["id"]
                payload["skipped_blockers"] = skipped
                verb = "claim"
            row = state["items"].get(arguments.get("identifier"))
            if "expect" in arguments:
                _require(arguments["identifier"] not in state["completed"], "item_done")
                _require(row is not None, "item_missing")
                _require(row["revision"] == arguments["expect"], "stale_revision")
            if verb == "preview":
                _require(row["state"] != "done", "item_done")
                compare_migration(payload, root, state, row, lanes, found, moment, queue_paths, comparisons, installs,
                                  lane=arguments["lane"], capabilities=capabilities, branch=arguments["branch"],
                                  validate=_item, limit=MAX_FIELDS, check=_check_claim,
                                  observation=_claim_observation, refusal=QueueRefusal)
                return _project(payload)
            if verb == "route":
                _require(row["state"] == "claimed", "not_claimed")
                routes = row.setdefault("routes", {})
                attempt, decision = arguments["attempt"], arguments["decision"]
                if decision is not None and attempt not in routes:
                    _require(_live(row, moment), "lease_expired")
                    _require(len(routes) < MAX_FIELDS, "queue_size_limit")
                    _companies(root).check_route(arguments["identifier"], decision, arguments["track_companies"])
                    routes[attempt] = decision
                    _publish(root, state)
                _require(decision is None or routes[attempt] == decision, "route_decision_conflict",
                         next_action="Read the route already recorded for this claim revision and attempt.")
                return _project({**payload, "route": routes.get(attempt)})
            if write:
                try:
                    payload.update(_mutate(root, state, verb, moment, caller, lanes, found, queue_paths, original, comparisons, installs, row=row, **arguments))
                except QueueRefusal as error:
                    if error.reason == "claim_restore_unconfirmed":
                        # Keep the determined outcome through both lock exits.
                        restoration_error = error
                    raise
            else:
                payload.update(_observe(root, state, verb, moment, lanes, found, queue_paths, capabilities, include_done, leases_checked, view, comparisons, installs))
    except (QueueRefusal, team_claims.ClaimRefusal, storage.LockTimeoutError,
            OSError, ValueError, RuntimeError, gitsafe.GitError) as error:
        return _project(payload, restoration_error or error)
    return _project(payload, restoration_error)


def _companies(root):
    return team_queue_companies.History(root, MAX_BYTES, _json, _text, _shown, QueueRefusal, _require)


def read_companies(root, identifier, *, expect, now=None):
    return _run(root, "companies", now, identifier=identifier, expect=expect)


def record_companies(root, identifier, *, expect, event, person=False, seed=None, limits=team_item_companies.Limits(), now=None):
    return _run(root, "record-companies", now, identifier=identifier, expect=expect,
                event=event, person=person, seed=seed, limits=limits)


def add(root, item, *, now=None, caller=None, track_companies=False):
    return _run(root, "add", now, caller=caller, item=item, track_companies=track_companies)


def route(root, identifier, *, expect, attempt, decision=None, now=None, track_companies=False):
    """Read a revision's attempt decision or publish the first immutable decision."""
    return _run(root, "route", now, identifier=identifier, expect=expect, attempt=attempt, decision=decision,
                track_companies=track_companies)


def list(root, *, capabilities=None, include_done=False, view="full", now=None):
    arguments = {"include_done": include_done}
    if capabilities is not None:
        arguments["capabilities"] = capabilities
    invalid = list_argument_refusal(arguments)
    if invalid is not None:
        return invalid
    return _run(root, "list", now, capabilities=capabilities, include_done=include_done, view=view)


def read_assignments(root, *, now, lane=None):
    """Return bounded raw claim evidence for a trusted caller's read-only join.

    Apply the queue decoder and expiry rules without scheduling or rendering.
    The caller owns repository identity checks and must screen displayed fields.
    """
    _require(type(now) is int and 0 <= now <= 4102444800, "invalid_arguments")
    _require(lane is None or valid_lane(lane), "invalid_arguments")
    state = _state(_root(root))
    if "unclaim" in state:
        raise QueueRefusal("unclaim_recovery_required")
    assignments = {}
    for identifier, row in state["items"].items():
        if row["state"] == "claimed" and (lane is None or row["lane"] == lane):
            assignments[identifier] = {
                "id": identifier, "title": row["item"]["title"], "revision": row["revision"],
                "lane": row["lane"], "branch": row.get("branch"), **_item_state(row, now),
            }
    return assignments


def compact(root, *, now=None, caller=None):
    return _run(root, "compact", now, caller=caller)


def audit(root, *, view="full", now=None):
    return _run(root, "audit", now, view=view)


def claim(root, identifier, *, expect, lane, capabilities=(), ttl_s=3600, branch=None, now=None, caller=None):
    return _run(root, "claim", now, caller=caller, identifier=identifier, expect=expect, lane=lane,
                capabilities=[] if capabilities == () else capabilities, ttl_s=ttl_s, branch=branch)


def preview_migration(root, identifier, *, expect, lane, capabilities=(), branch=None, now=None):
    """Compare claim eligibility without publishing a conversion or granting release."""
    return _run(root, "preview", now, identifier=identifier, expect=expect, lane=lane,
                capabilities=[] if capabilities == () else capabilities, branch=branch)


def claim_next(root, *, lane, capabilities=(), ttl_s=3600, branch=None, now=None, caller=None):
    """Consider each unfinished candidate once and publish at most one claim."""
    return _run(root, "claim-next", now, caller=caller, lane=lane, branch=branch,
                capabilities=[] if capabilities == () else capabilities, ttl_s=ttl_s)


def release(root, identifier, *, expect, lane=None, now=None, caller=None):
    return _run(root, "release", now, caller=caller, identifier=identifier, expect=expect, lane=lane)


def unclaim(root, identifier, *, expect, lane, reason="", writer_stopped=False, now=None, caller=None):
    return _run(root, "unclaim", now, caller=caller, identifier=identifier, expect=expect, lane=lane,
                reason=reason, writer_stopped=writer_stopped)


def done(root, identifier, *, expect, lane=None, now=None, caller=None):
    return _run(root, "done", now, caller=caller, identifier=identifier, expect=expect, lane=lane)
