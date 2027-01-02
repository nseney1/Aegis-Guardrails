"""Merge queue records, validation and pure state transitions.

Records retain their defining module for existing checkpoints. Transitions
consume the validated records and observations supplied by the queue service.
"""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import re
from types import MappingProxyType

from aegis_core import human_gate, team_qualify
from aegis_core.merge_queue_types import (
    Completion, HostedResult, IssuedRecord, Landing, QueueEntry, QueueState, QueueStorage, Review,
)
from aegis_core.primitives import sanitize_display
from aegis_core.redaction import redact_command_secrets

__all__ = [
    "Completion", "HostedResult", "IssuedRecord", "Landing", "QueueEntry", "QueueState",
    "QueueStorage", "Review", "QueueRefused", "REFUSALS", "MAX_ENTRIES",
    "MAX_RESULTS", "MAX_STATE_BYTES", "MAX_REPLAY_RESULTS", "MAX_REVIEWS", "MAX_PARENTS",
    "CLEANUP_RESOLUTIONS", "cleanup_handler",
    "valid_oid", "valid_lane", "ready_landing", "required_tests", "validate_configuration", "validate_entry",
    "validate_proof_attempts",
    "check_acyclic", "valid_result", "merge_result", "retained_result", "check_result_capacity",
    "validate_completion", "pin_ref", "validate_state", "apply_result", "apply_observed_health",
]

MAX_ENTRIES = 1024
MAX_RESULTS = 32
MAX_STATE_BYTES = 32 * 1024 * 1024
MAX_REPLAY_RESULTS = MAX_STATE_BYTES // 64
MAX_REVIEWS = 32
MAX_PARENTS = 32
# Durable cleanup labels and their recovery actions, in checkpoint compatibility order.
_CLEANUP_ACTIONS = MappingProxyType({
    "issuing": "abort",
    "aborted": "abort",
    "done": "acknowledge",
    "not_applied": "settle",
    "released": "release",
})
CLEANUP_RESOLUTIONS = tuple(_CLEANUP_ACTIONS)
_MAX_CLEANUP_RESOLUTION_LENGTH = max(map(len, CLEANUP_RESOLUTIONS))
REFUSALS = {
    "state_unavailable": "durable queue state is unavailable; reload before any effect",
    "state_capacity": "bounded queue state capacity reached; reconcile retained observations",
    "state_conflict": "authenticated queue observations conflict; reconcile without publishing",
    "issued_unresolved": "an issued publication needs settled reconciliation before any new effect",
    "target_red": "target is RED; only a qualified repair may publish",
    "policy_refused": "effective target policy refuses ordinary publication",
    "deadline_passed": "issued lane deadline passed; reconcile without publication",
    "invalid_request": "merge queue request is malformed or oversized",
    "required_tests_invalid": "policy.landing.required_legs must list 1 to 32 different test names of letters, digits, _, . and -; set it in the repository profile",
    "required_tests_changed": "policy.landing.required_legs differs from the list this queue recorded; restore the recorded names and their order",
    "unsupported_platform": "merge queue requires descriptor-relative custody support",
    "store_mismatch": "merge queue belongs to a different trusted repository",
    "not_reviewed": "lane requires two independent helpers-off ACCEPTs on its exact commit and tree",
    "not_qualified": "lane head tree lacks its required entry PASS",
    "request_conflict": "lane already has a different immutable queue entry",
    "queue_full": "merge queue capacity reached",
    "parent_cycle": "stack parents form a dependency cycle",
    "observation_failed": "trusted target or policy observation is unavailable or invalid",
    "git_failed": "merge queue Git operation failed",
    "tip_moved": "target moved during planning; rebuild and requalify the landing tree",
    "requalify_exhausted": "target moved after the last permitted requalification; inspect the retained proof",
    "proof_mismatch": "landing proof differs from the authenticated queue inputs or rendered result",
    "wrong_parent": "landing commit does not have the required ordered parents",
    "extra_commit": "delivery HEAD is a successor of the proved commit",
    "head_moved": "delivery HEAD moved while its proof was being checked",
    "unrecorded_diff": "landing tree contains a difference absent from the original review and recorded rows",
    "unresolved_conflict": "landing tree has an unresolved conflict; retain the previous proof",
    "disputed_registry_key": "landing rows disagree on registry ownership",
    "object_missing": "landing commit object is missing; resume planning for the retained attempt",
    "stale_candidate": "candidate no longer matches the serial queue head and target",
    "landing_unconfirmed": "exact candidate landing is unconfirmed; observe without retrying the effect",
    "already_integrated": "lane head is already an ancestor of the target; use a fresh pick lane to re-land reverted work",
    "archived_completion": "archived completion already records this commit; withdraw the pending entry with its expected head",
}
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_LANE = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}\Z")
# Same operand grammar as the owner landing receipt operation ID.
_PROOF_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./@+-]{0,127}\Z")


def _pending_withdrawal(entry):
    """True only for a fully validated pending record.

    Lane and expected head are exact compare-and-swap tokens. An invalid
    record contributes no custodian fields and is not echoed.
    """
    if type(entry) is not QueueEntry:
        return False
    try:
        validate_entry(entry)
    except QueueRefused:
        return False
    return True


class QueueRefused(ValueError):
    """Fixed input-free diagnostic; no transport or hostile text is echoed.

    archived_completion also carries the selected pending lane and expected
    head on next_action. Those tokens stay out of the fixed recovery text.
    """

    # Keep the qualified name used by callers of the original queue module.
    __module__ = "aegis_core.merge_queue"

    def __init__(self, code, withdrawal=None, *, restore_cycle=False):
        message = REFUSALS[code]
        if code == "archived_completion":
            if not _pending_withdrawal(withdrawal):
                raise QueueRefused("state_unavailable")
        elif withdrawal is not None:
            raise QueueRefused("invalid_request")
        super().__init__(message)
        self.code = code
        self.restore_cycle = code == "state_unavailable" and restore_cycle is True
        command = "reconcile durable queue dependencies before restarting" if self.restore_cycle else message
        action = {"actor": "custodian", "command": command}
        if code == "archived_completion":
            action["lane"] = withdrawal.lane
            action["expected_head"] = withdrawal.head
        self.next_action = action

    @classmethod
    def requalify_exhausted(cls, lane, target_oid, proof_id):
        if not valid_lane(lane) or not valid_oid(target_oid) or not _text(proof_id, _PROOF_ID, 128):
            raise cls("invalid_request")
        refusal = cls("requalify_exhausted")
        refusal.latest_target_oid = target_oid
        refusal.retained_proof_id = proof_id
        refusal.resume_argv = ("aegis", "team", "land", "status", "--lane", lane, "--proof", proof_id)
        return refusal


def cleanup_handler(resolution):
    """Return the action for an exact durable cleanup label."""
    if type(resolution) is not str or len(resolution) > _MAX_CLEANUP_RESOLUTION_LENGTH:
        raise QueueRefused("state_unavailable")
    handler = _CLEANUP_ACTIONS.get(resolution)
    if handler is None:
        raise QueueRefused("state_unavailable")
    return handler


def valid_oid(value):
    return type(value) is str and len(value) in (40, 64) and _OID.fullmatch(value) is not None


def _text(value, pattern, limit):
    if type(value) is not str or not 1 <= len(value) <= limit or not pattern.fullmatch(value):
        return False
    canonical = sanitize_display(value, max_len=None)
    return canonical == value and redact_command_secrets(canonical) == canonical


def valid_lane(value):
    return _text(value, _LANE, 63)


def validate_proof_attempts(proof_id, recorded_attempts, repeat_limit):
    if (type(repeat_limit) is not int or not 1 <= repeat_limit <= 8
            or type(recorded_attempts) is not tuple or not 1 <= len(recorded_attempts) <= repeat_limit + 1
            or not _text(proof_id, _PROOF_ID, 128)
            or any(not _text(attempt, _PROOF_ID, 128) for attempt in recorded_attempts)
            or len(set(recorded_attempts)) != len(recorded_attempts)):
        raise QueueRefused("invalid_request")
    if proof_id != recorded_attempts[-1]:
        raise QueueRefused("proof_mismatch")


def ready_landing(value):
    return (type(value) is Landing and type(value.status) is str and value.status == "ready"
            and valid_lane(value.lane)
            and valid_oid(value.tip) and valid_oid(value.commit) and valid_oid(value.tree)
            and len(value.tip) == len(value.commit) == len(value.tree)
            and type(value.issuance) is int and 0 <= value.issuance < 2**63
            and type(value.missing_legs) is tuple and len(value.missing_legs) == 0)


def _accepted_names(values):
    """True for a tuple of 1..MAX_LEGS distinct test names. Length is checked first."""
    if type(values) is not tuple or not 1 <= len(values) <= team_qualify.MAX_LEGS:
        return False
    for leg in values:
        if type(leg) is not str or not 1 <= len(leg) <= 128:
            return False
        try:
            team_qualify.qualification_ref("0" * 40, leg)
        except team_qualify.QualificationError:
            return False
    return len(set(values)) == len(values)


def required_tests(landing):
    """Return (required, entry) from resolved policy.landing.

    entry is the first name only. The landing policy is the only source.
    """
    if type(landing) is not dict or len(landing) > 32:
        raise QueueRefused("invalid_request")
    if "required_legs" not in landing:
        raise QueueRefused("required_tests_invalid")
    values = landing["required_legs"]
    if type(values) not in (list, tuple) or not 1 <= len(values) <= team_qualify.MAX_LEGS:
        raise QueueRefused("required_tests_invalid")
    required = tuple(values)
    if not _accepted_names(required):
        raise QueueRefused("required_tests_invalid")
    return required, required[:1]


def validate_configuration(target, landing, capacity, max_entries, storage):
    if (type(target) is not str or not 1 <= len(target) <= 255
            or not human_gate.is_branch_name(target)
            or redact_command_secrets(sanitize_display(target, max_len=None)) != target
            or type(capacity) is not int or not 1 <= capacity <= max_entries):
        raise QueueRefused("invalid_request")
    required, entry = required_tests(landing)
    if storage is not None and (type(storage) is not QueueStorage or
            any(not callable(f) for f in (storage.load, storage.save, storage.lane,
                                         storage.commit, storage.begin, storage.health))):
        raise QueueRefused("state_unavailable")
    return required, entry


def validate_entry(item):
    if (type(item) is not QueueEntry or not valid_lane(item.lane)
            or not _text(item.author, _LABEL, 128) or not valid_oid(item.head)
            or type(item.repair) is not bool or type(item.parents) is not tuple
            or len(item.parents) > MAX_PARENTS
            or any(not valid_lane(parent) or parent == item.lane for parent in item.parents)
            or len(set(item.parents)) != len(item.parents)
            or (item.deadline is not None and (type(item.deadline) is not int
                or not 0 <= item.deadline <= 2**63 - 1))):
        raise QueueRefused("invalid_request")
    if type(item.reviews) is not tuple or not 2 <= len(item.reviews) <= MAX_REVIEWS:
        raise QueueRefused("not_reviewed")
    for review in item.reviews:
        if (type(review) is not Review or not _text(review.session, _LABEL, 128)
                or review.session == item.author or review.helpers_off is not True
                or type(review.verdict) is not str or review.verdict != "ACCEPT"
                or not valid_oid(review.commit) or not valid_oid(review.tree)):
            raise QueueRefused("not_reviewed")
    if len({review.session for review in item.reviews}) != len(item.reviews):
        raise QueueRefused("not_reviewed")


def check_acyclic(item, entries):
    """One iterative cycle check from an enqueue root, or across every pending lane.

    ``item is None`` walks every component and refuses state_unavailable. An
    enqueue root refuses parent_cycle. A parent lane absent from the pending
    map is external and stays valid.
    """
    if type(entries) is not dict or len(entries) > MAX_ENTRIES:
        raise QueueRefused("state_unavailable" if item is None else "invalid_request")
    if item is not None and (type(item) is not QueueEntry or type(item.parents) is not tuple
                             or len(item.parents) > MAX_PARENTS):
        raise QueueRefused("invalid_request")
    # The candidate is already gray when a parent points back to it. It
    # need not be inserted into the caller's map to detect a closing edge.
    starts = entries.values() if item is None else (item,)
    # 0 unseen, 1 on the stack, 2 finished. A gray parent is a cycle.
    color = {}
    for start in starts:
        if color.get(start.lane) == 2:
            continue
        color[start.lane] = 1
        stack = [(start.lane, iter(start.parents))]
        while stack:
            lane, parents = stack[-1]
            for parent in parents:
                seen = color.get(parent, 0)
                if seen == 1:
                    if item is not None:
                        raise QueueRefused("parent_cycle")
                    raise QueueRefused("state_unavailable", restore_cycle=True)
                if seen == 0 and parent in entries:
                    color[parent] = 1
                    stack.append((parent, iter(entries[parent].parents)))
                    break
            else:
                color[lane] = 2
                stack.pop()


def valid_result(value):
    return (type(value) is HostedResult and valid_oid(value.commit) and type(value.passed) is bool
            and type(value.attempt) is int and 0 <= value.attempt < 2**63)


def merge_result(old, new):
    if old is None or new.attempt > old.attempt:
        return new
    if old.attempt > new.attempt or old.passed is False:
        return old
    return new


def retained_result(state, commit, result, observation, done):
    if result is not None and (not valid_result(result) or result.commit != commit):
        raise QueueRefused("state_unavailable")
    sources = [observation, done.result if done is not None else None]
    if state.health_commit == commit:
        sources.append(state.health_result)
    if state.issued is not None and state.issued.landing.commit == commit:
        sources.append(state.issued.result)
    if state.cleanup is not None and state.cleanup.landing.commit == commit:
        sources.append(state.cleanup.result)
    sources.extend(row for row in state.results if row.commit == commit)
    for source in sources:
        if source is not None:
            result = merge_result(result, source)
    return result


def check_result_capacity(state, commit):
    if (len(state.results) >= MAX_RESULTS and commit != state.health_commit
            and (state.issued is None or commit != state.issued.landing.commit)
            and (state.cleanup is None or commit != state.cleanup.landing.commit)
            and not any(row.commit == commit for row in state.results)):
        raise QueueRefused("state_capacity")


def validate_completion(value, target):
    if value is None:
        return None
    if (type(value) is not Completion or type(value.target) is not str or value.target != target
            or not ready_landing(value.landing) or value.landing.issuance == 0
            or type(value.entry) is not QueueEntry or value.entry.lane != value.landing.lane
            or (value.result is not None and
                (not valid_result(value.result) or value.result.commit != value.landing.commit))):
        raise QueueRefused("state_unavailable")
    try:
        validate_entry(value.entry)
    except ValueError:
        raise QueueRefused("state_unavailable") from None
    return value


def pin_ref(target, candidate):
    target = sha256(target.encode("utf-8")).hexdigest()
    return "refs/aegis/merge-queue/%s/%d-%s" % (target, candidate.issuance, candidate.commit)


def _record(value, target):
    if (type(value) is not IssuedRecord or type(value.ref) is not str or len(value.ref) > 240
            or not valid_oid(value.expected)):
        raise QueueRefused("state_unavailable")
    row = validate_completion(Completion(target, value.entry, value.landing, value.result), target)
    if value.ref != pin_ref(target, row.landing) or value.expected != row.landing.commit:
        raise QueueRefused("state_unavailable")
    return row


def validate_state(state, target, required, capacity):
    if (type(state) is not QueueState or type(state.target) is not str or state.target != target
            or type(state.entries) is not tuple or len(state.entries) > min(capacity, MAX_ENTRIES)
            or type(state.results) is not tuple
            or type(state.red) is not bool or type(state.reconciliation_required) is not bool):
        raise QueueRefused("state_unavailable")
    recorded = state.required_legs if _accepted_names(state.required_legs) else None
    if recorded is None or state.entry_legs != recorded[:1]:
        raise QueueRefused("state_unavailable")
    if recorded != required:
        raise QueueRefused("required_tests_changed")
    # Hard recovery bounds precede validation sets/dicts; nominal admission
    # capacity must never make authenticated recovery checkpoints unloadable.
    if len(state.results) > MAX_REPLAY_RESULTS:
        raise QueueRefused("state_capacity")
    numbers = (state.health_order, state.red_order, state.green_order, state.serial, state.generation)
    if any(type(n) is not int or not 0 <= n < 2**63 for n in numbers):
        raise QueueRefused("state_unavailable")
    if max(numbers[:3]) > state.serial:
        raise QueueRefused("state_unavailable")
    if state.red_order > state.green_order and not state.red:
        raise QueueRefused("state_unavailable")
    pending = {}
    try:
        for item in state.entries:
            validate_entry(item)
            pending[item.lane] = item
    except ValueError:
        raise QueueRefused("state_unavailable") from None
    if len(pending) != len(state.entries):
        raise QueueRefused("state_unavailable")
    check_acyclic(None, pending)
    if (any(not valid_result(item) for item in state.results)
            or len({item.commit for item in state.results}) != len(state.results)):
        raise QueueRefused("state_unavailable")
    if state.health_commit is not None and not valid_oid(state.health_commit):
        raise QueueRefused("state_unavailable")
    if state.health_result is not None and (
            not valid_result(state.health_result) or state.health_result.commit != state.health_commit):
        raise QueueRefused("state_unavailable")
    if (state.health_commit is not None and state.health_order == 0
            or state.health_result is not None and not state.health_result.passed
            and state.health_order >= state.green_order and not state.red):
        raise QueueRefused("state_unavailable")
    for record, cleanup in ((state.issued, False), (state.cleanup, True)):
        if record is None:
            continue
        row = _record(record, target)
        if row.landing.issuance > state.serial:
            raise QueueRefused("state_unavailable")
        if cleanup:
            if state.issued is not None:
                raise QueueRefused("state_unavailable")
            cleanup_handler(record.resolution)
        elif record.resolution is not None or row.entry not in state.entries:
            raise QueueRefused("state_unavailable")
    return replace(state, reconciliation_required=True) if len(state.results) > MAX_RESULTS else state


def apply_result(state, result, order):
    red, bad, good = state.red, state.red_order, state.green_order
    health = state.health_result
    if state.health_commit == result.commit:
        health = merge_result(health, result)
        result = health
    if result.passed and state.health_commit == result.commit:
        good = max(good, order)
        red, bad = False, min(bad, good)
    elif not result.passed and order >= good:
        bad, red = max(bad, order), True
    if health is not None and not health.passed:
        red = True
    return replace(state, red=red, red_order=bad, green_order=good, health_result=health)


def apply_observed_health(state, tip, result):
    if state.health_commit != tip:
        state = replace(state, health_commit=tip, health_order=state.serial + 1,
                        serial=state.serial + 1)
    state = replace(state, health_result=result,
                    reconciliation_required=len(state.results) > MAX_RESULTS)
    return apply_result(state, result, state.health_order) if result is not None else state
