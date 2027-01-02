"""Attempt-bound recovery effects for the landing receipt kernel.

The owner supplies the run reader, current target reader and slot observer.
The slot observer must use reservation history for the named attempt and
honor the supplied wait bound. A free slot alone is insufficient evidence.
The landing receipt is the admission of a replacement. A scheduler consumes
its stable attempt ID once, including when recovering after a lost reply.
"""

from contextlib import ExitStack, nullcontext
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
from typing import NamedTuple, Optional, Tuple

from aegis_core import (
    gitsafe_policy, merge_queue, merge_queue_model, primitives, storage, team_git, team_landing, team_queue,
    team_profile, team_qualify, team_review_runs,
)
from aegis_core.errors import AegisError
from aegis_core.redaction import redact_command_secrets
from aegis_core.team_mailbox_primitives import digest
from aegis_core.workspace.layout import WorkspaceLayout

__all__ = ["Binding", "Observation", "RunAttempt", "SlotObservation", "Watch", "descriptor_supported",
           "observe_run", "prefix_binding", "recover", "run_order"]

_UNSET = object()
_STACK_LIMIT = 8  # Stacked renderer format bound, independent of the queue's predecessor limit.
_LOSSES = ("timeout", "crash", "lost", "partial")
_EVENT_KINDS = ("queued", "running", "pass", "red", "withdrawn") + _LOSSES

_RANK = {"landing": 0, "post_review": 1, "lane": 2}
_STATES = ("queued", "running", "stopped", "merged")
_REVISION = re.compile(r"[0-9a-f]{64}")
_BREAK = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
_MARKER_LIMIT = 1024
_WITHDRAWAL_DIR = "landing-withdrawals"
_OWNER_STATE_NAMES = frozenset({
    ".gitignore", "lock", "ledger.jsonl", "activity.jsonl", "derived.json", "lifecycle.jsonl",
    "arbiter_predictions.jsonl", "gate_events.jsonl", "events.jsonl", "events.lock", "messages", "team-queue.json",
    "unclaim-receipts", "landing.json", "landing-archive", "supervisor-state.json", _WITHDRAWAL_DIR,
})
_MAX_LOSSES = 256
_DISPLAY_LIMIT = 80
_ARGUMENT_REASONS = ("invalid_arguments", "multiline_value", "credential_like_text")


@dataclass(frozen=True)
class RunAttempt:
    attempt_id: str
    kind: str
    job_id: str
    owner: str
    tree: str
    head: str
    target_oid: str
    state: str
    run_class: str
    position: int
    slot: str
    losses: tuple = ()
    requeue: bool = False

    @property
    def loss_count(self):
        return len(self.losses)


Step = Tuple[str, str, str, str, str, str]


class Binding(NamedTuple):
    plan_id: str
    index: int
    run_id: str
    run: RunAttempt
    legs: Tuple[str, ...]
    policy: str
    entries: Tuple[Step, ...]
    generation: str
    target_ref: str


class Watch(NamedTuple):
    binding: Binding
    start: int
    now: int
    prior: Optional[str] = None


class Observation(NamedTuple):
    current: Optional[Binding]
    predecessor_red: bool
    record: Binding
    kind: str
    target_oid: str
    loss: Optional[str] = None


@dataclass(frozen=True)
class SlotObservation:
    """Slot history scoped to one attempt, with attempt IDs as owners.

    States used by recovery are released, never_assigned, held, and unknown.
    The previous owner must be the requested attempt for a release.
    """

    state: str
    slot: str
    attempt_id: str
    previous_owner: str = None
    owner: str = None


@dataclass(frozen=True)
class _Issued:
    queue: merge_queue.MergeQueue
    landing: merge_queue.Landing
    store: object
    read_outcome: object


class _Refusal(ValueError):
    pass


def descriptor_supported():
    return team_landing.descriptor_supported()


def _require(condition, reason="state_unavailable"):
    if not condition:
        raise _Refusal(reason)


def _result(status, *, reason=None, committed=(), resume=None, **fields):
    code = 0 if reason is None else 1 + (reason in _ARGUMENT_REASONS)
    result = {"refused": reason is not None, "reason": reason, "status": status, "exit_code": code,
              "committed": {"kind": "landing", "ids": list(committed), "unchanged": not committed},
              **fields}
    if reason is not None:
        result["next_action"] = "aegis team land status"
        if resume is not None:
            result.update(resume_argv=resume, next_action=" ".join(_display(arg) for arg in resume))
    return result


def _display(value):
    canonical = primitives.sanitize_display(value, max_len=None)
    return redact_command_secrets(canonical)[:_DISPLAY_LIMIT]


def _argument_key(value):
    _require(type(value) is str and 0 < len(value) <= 64, "invalid_arguments")
    _require(not _BREAK.search(value), "multiline_value")
    canonical = primitives.sanitize_display(value, max_len=None)
    _require(redact_command_secrets(canonical) == canonical, "credential_like_text")
    _require(team_queue.valid_key(value), "invalid_arguments")


def _position(run):
    _require(type(run) is RunAttempt and type(run.run_class) is str and len(run.run_class) <= 11
             and run.run_class in _RANK and type(run.position) is int and 0 <= run.position < (1 << 63))
    return _RANK[run.run_class], run.position


def run_order(run):
    """Return the class rank and original position for an admitted run."""
    return _position(run)


def _validate_run(run):
    _position(run)
    _require(all(team_queue.valid_key(value) for value in
                 (run.attempt_id, run.kind, run.job_id, run.owner, run.slot)))
    _require(all(gitsafe_policy.full_oid(value) for value in (run.tree, run.head, run.target_oid)))
    _require(type(run.state) is str and len(run.state) <= 7 and run.state in _STATES)
    _require(type(run.requeue) is bool)
    _require(type(run.losses) is tuple and len(run.losses) <= _MAX_LOSSES
             and all(team_queue.valid_key(loss) for loss in run.losses)
             and len(set(run.losses)) == len(run.losses))


def _policy(landing, run):
    _require(type(landing) is dict and len(landing) <= 16)
    jobs = landing.get("jobs")
    _require(type(jobs) is dict and len(jobs) <= 64)
    job = jobs.get(run.kind)
    _require(type(job) is dict and len(job) == 3 and job.keys() == {"marker_dir", "slot", "encoding"},
             "unknown_job_kind" if job is None else "state_unavailable")
    encoding = job["encoding"]
    _require(type(encoding) is str and encoding == "json_line" and team_queue.valid_key(job["slot"]))
    reliable = landing.get("reliable_slot", job["slot"])
    _require(team_queue.valid_key(reliable) and run.slot in (job["slot"], reliable))
    return job, reliable


def _marker_parts(path, attempt_id):
    _require(type(path) is str and 0 < len(path) <= 4096 and path.count("/") < 127
             and ".." not in path and not any(char in path for char in ("\\", "\x00", "\r", "\n"))
             and not (len(path) > 1 and path[0].isalpha() and path[1] == ":"))
    parts = path.split("/")
    _require(all(0 < len(part) <= 255 and part != "." and len(part.encode("utf-8")) <= 255
                 and len(os.fsencode(part)) <= 255 for part in parts))
    namespace = parts[0].casefold()
    _require(namespace not in _OWNER_STATE_NAMES and
             not namespace.startswith(("migrate-backup-", ".confined-", ".state-ignore-")))
    return (*parts, attempt_id)


def _active_run(run):
    _validate_run(run)
    _require(run.state in ("queued", "running") and not run.requeue)
    _require(len(run.target_oid) == len(run.head) == len(run.tree))


def _watch_policy(landing, run):
    _active_run(run)
    _, reliable = _policy(landing, run)
    try:
        legs, _ = merge_queue_model.required_tests(landing)
    except merge_queue_model.QueueRefused as error:
        raise _Refusal("state_unavailable" if error.code == "invalid_request" else error.code) from None
    batch, wait = landing.get("batch_max"), landing.get("speculative_wait_s")
    _require(type(batch) is int and 1 <= batch <= 1_000_000 and type(wait) is int and 0 <= wait <= 3600)
    branch = landing.get("target_branch")
    _require(type(branch) is str and 1 <= len(branch) <= 229)
    target = "refs/heads/" + branch
    _require(gitsafe_policy.ref_name(target))
    try:
        policy = digest(landing)
    except ValueError:
        raise _Refusal("state_unavailable") from None
    return legs, target, policy, batch, wait, reliable


def _manifest(entries, index, run, limit):
    _require(type(entries) is tuple and 1 <= len(entries) <= min(limit, _STACK_LIMIT))
    _require(type(index) is int and 1 <= index <= len(entries))
    lanes, attempts = set(), set()
    for step in entries:
        _require(type(step) is tuple and len(step) == 6)
        lane, head, attempt, tree, registry, selection = step
        _require(merge_queue_model.valid_lane(lane) and team_queue.valid_lane(lane) and lane not in lanes)
        _require(team_queue.valid_key(attempt) and attempt not in attempts)
        _require(gitsafe_policy.full_oid(head) and gitsafe_policy.full_oid(tree)
                 and len(head) == len(tree) == len(run.target_oid))
        _require(team_queue.valid_revision(registry) and team_queue.valid_revision(selection))
        lanes.add(lane)
        attempts.add(attempt)
    _require(entries[index - 1][1:4] == (run.head, run.attempt_id, run.tree))


def _identity(entries, target, run, legs, generation, index):
    plan_id = digest(["stack/v1", entries, target, run.target_oid, legs, generation])
    run_id = digest(["prefix/v1", plan_id, index, run.attempt_id, run.kind, run.job_id, run.owner, run.tree])
    return plan_id, run_id


def prefix_binding(resolved, run, *, entries, index) -> dict:
    """Bind a one-based execution to the owner's complete, ordered manifest."""
    try:
        generation = team_review_runs.profile_digest(resolved)
        team_profile.validate_resolved(resolved)
    except (team_review_runs.RunRefusal, team_profile.ProfileError):
        return _result("refused", reason="profile_unavailable")
    try:
        landing = resolved["profile"]["policy"]["landing"]
        legs, target, policy, batch, _, _ = _watch_policy(landing, run)
        _manifest(entries, index, run, batch)
        plan_id, run_id = _identity(entries, target, run, legs, generation, index)
        binding = Binding(plan_id, index, run_id, run, legs, policy, entries, generation, target)
        return _result("bound", binding=binding)
    except _Refusal as error:
        return _result("refused", reason=str(error))


def _check_binding(binding, reason="state_unavailable"):
    # The current owner may have a different policy. Check self-consistency
    # before comparing identities, without imposing the old admission limits.
    try:
        _require(type(binding) is Binding)
        _active_run(binding.run)
        _manifest(binding.entries, binding.index, binding.run, _STACK_LIMIT)
        _require(team_queue.valid_revision(binding.policy) and team_queue.valid_revision(binding.generation))
        _require(gitsafe_policy.ref_name(binding.target_ref) and binding.target_ref.startswith("refs/heads/"))
        legs = binding.legs
        _require(type(legs) is tuple and 1 <= len(legs) <= team_qualify.MAX_LEGS)
        for leg in legs:
            team_qualify.qualification_ref(binding.run.tree, leg)
        _require(len(set(legs)) == len(legs))
    except (_Refusal, team_qualify.QualificationError):
        raise _Refusal(reason) from None
    _require(team_queue.valid_revision(binding.plan_id) and team_queue.valid_revision(binding.run_id)
             and (binding.plan_id, binding.run_id) == _identity(
                 binding.entries, binding.target_ref, binding.run, legs, binding.generation, binding.index),
             "request_conflict")


def _read_event(read, binding):
    try:
        event = read(binding)
    except Exception:
        raise _Refusal("observation_failed") from None
    _require(type(event) is Observation and type(event.predecessor_red) is bool
             and gitsafe_policy.full_oid(event.target_oid)
             and len(event.target_oid) == len(binding.run.target_oid), "observation_failed")
    if event.predecessor_red or event.target_oid != binding.run.target_oid:
        return None

    current = event.current
    _check_binding(current, "observation_failed")
    if (current.plan_id, current.index, current.run_id) != (binding.plan_id, binding.index, binding.run_id):
        return None
    expected = binding
    if binding.run.state == "queued" and current.run.state == "running":
        expected = binding._replace(run=replace(binding.run, state="running"))
    _require(current == expected, "request_conflict")

    kind = event.kind
    _require(type(kind) is str and len(kind) <= 9 and kind in _EVENT_KINDS, "observation_failed")
    _require(team_queue.valid_key(event.loss) if kind in _LOSSES else event.loss is None, "observation_failed")
    _check_binding(event.record, "observation_failed")
    _require(event.record == binding, "request_conflict")
    if kind in ("queued", "running"):
        _require(kind == current.run.state, "request_conflict")
    return event


def _project_loss(run, loss_id, reliable):
    _require(run.state != "merged", "request_conflict")
    if loss_id in run.losses:
        return _result("replayed", run=run)
    _require(len(run.losses) < _MAX_LOSSES, "landing_history_limit")
    slot = reliable if not run.losses and run.run_class in ("landing", "post_review") else run.slot
    queued = replace(run, state="queued", slot=slot, losses=(*run.losses, loss_id))
    return _result("requeued", run=queued)


def observe_run(landing, run, *, loss_id=_UNSET, watch=None, read=None, store=None) -> dict:
    """Project a confirmed loss or classify a prefix from one owner snapshot.

    The owner authenticates admission and prior ownership, preserves the start
    clock across restarts and holds the plan and refs stable through the read.
    An owned ID proposes a replacement. Only the owner can settle it.
    """
    try:
        if loss_id is not _UNSET:
            _require(watch is None and read is None and store is None, "invalid_arguments")
            _argument_key(loss_id)
            _validate_run(run)
            _, reliable = _policy(landing, run)
            return _project_loss(run, loss_id, reliable)

        _require(type(watch) is Watch and callable(read) and type(watch.start) is int
                 and type(watch.now) is int and 0 <= watch.start <= watch.now < (1 << 63), "invalid_arguments")
        binding = watch.binding
        _check_binding(binding)
        legs, target, policy, batch, wait, reliable = _watch_policy(landing, run)
        _require(len(binding.entries) <= batch)
        _require((run, legs, target, policy) == (binding.run, binding.legs, binding.target_ref, binding.policy),
                 "request_conflict")
        owned = digest(["owned/v1", binding.run_id])
        if watch.prior is not None:
            _require(team_queue.valid_revision(watch.prior) and watch.prior == owned, "request_conflict")

        event = _read_event(read, binding)
        if event is None:
            return _result("invalidated", binding=binding)
        if event.kind == "pass":
            _require(team_qualify.qualified(store, run.tree, binding.legs, expected_run=binding.run_id),
                     "not_qualified")
            if watch.prior is not None:
                return _result("late_duplicate", binding=binding)
            return _result("pass", passed=binding)
        if watch.prior is not None:
            return _result("already_owned", binding=binding)

        status = event.kind
        if status in ("queued", "running"):
            if watch.now - watch.start < wait:
                return _result("live", binding=binding)
            status = "deadline"
        elif status in _LOSSES:
            run = _project_loss(run, event.loss, reliable)["run"]
            status = "timeout" if status == "timeout" else "lost"
        return _result(status, binding=binding, owned=owned, run=run)
    except _Refusal as error:
        return _result("refused", reason=str(error))


def _request(run, target, parts, reliable, wait_s, issued):
    # The receipt kernel admits bounded scalar operands. Commit the complete
    # recovery context to the old operand so changed profile or run evidence
    # cannot use another reservation, even when the same marker path exists.
    issuance = None if issued is None else (issued.lane, issued.issuance, issued.commit)
    bindings = (run.kind, run.job_id, run.owner, run.tree, run.head, target, run.target_oid,
                run.state == "queued", run.run_class, run.position, run.slot, run.losses,
                parts, reliable, wait_s, issuance)
    old = hashlib.sha256(json.dumps(bindings, separators=(",", ":")).encode("ascii")).hexdigest()
    operation = "recover-" + run.attempt_id
    successor = hashlib.sha256(operation.encode("ascii")).hexdigest() if run.requeue else "withdrawn"
    return {"operation_id": operation, "subject": "job-" + run.job_id,
            "expected_old": old, "expected_new": successor}


def _marker_bytes(run):
    marker = {"attempt_id": run.attempt_id, "kind": run.kind, "job_id": run.job_id, "owner": run.owner,
              "state": "withdraw_requested", "tree": run.tree}
    return (json.dumps(marker, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")


def _read_marker(handle, expected):
    try:
        raw, _ = handle.read_checked(_MARKER_LIMIT, owner_uid=os.geteuid())
    except storage.ConfinedFileError as error:
        if error.reason == "missing":
            return False
        raise
    _require(raw == expected)
    return True


def _publish_marker(handle, expected, committed, attempt_id):
    try:
        handle.publish_bytes(expected, mode=0o600)
    except storage.ConfinedFileError as error:
        if error.reason == "durability" and _read_marker(handle, expected):
            committed.append(attempt_id)
        raise
    committed.append(attempt_id)


def _confirm_marker(state_dir, parts, handle, expected):
    held = handle.parent_stat()
    with storage.confined_file(state_dir, parts) as named:
        current = named.parent_stat()
        _require((held.st_dev, held.st_ino) == (current.st_dev, current.st_ino))
        if expected is not None:
            _require(_read_marker(named, expected), "release_unknown")
            os.fsync(named.parent_fd)


def _read_release(observe_slot, run, wait_s):
    try:
        row = observe_slot(run, wait_s)
    except Exception:
        # A failed host observation carries no information about release.
        return None, "release_unknown", None
    if (type(row) is not SlotObservation or type(row.state) is not str or len(row.state) > 14
            or type(row.slot) is not str or row.slot != run.slot
            or type(row.attempt_id) is not str or row.attempt_id != run.attempt_id):
        return None, "release_unknown", None
    owner = row.owner
    if owner is not None:
        if type(owner) is not str or not 0 < len(owner) <= 4096:
            return None, "release_unknown", None
        reason = "slot_held" if owner == run.attempt_id else "slot_reassigned"
        return None, reason, _display(owner)
    if row.state == "never_assigned" and run.state == "queued" and row.previous_owner is None:
        return "never_assigned", None, None
    if row.state == "released" and type(row.previous_owner) is str and row.previous_owner == run.attempt_id:
        return "released", None, None
    return None, "release_unknown", None


def _receipt(run, request, kernel, read_attempt):
    row = kernel["receipt"]
    revision = row["after_revision"]
    release = "released" if row["outcome"] == "done" else "never_assigned"
    committed = kernel["committed"]["ids"]
    replacement = None
    status = "withdrawn"
    attempt = request["expected_new"]
    if release == "released" and attempt != "withdrawn":
        replacement = replace(run, attempt_id=attempt, state="queued", losses=(), requeue=False)
        status = "requeued"
        successor = _read_attempt(read_attempt, run.job_id, attempt) if kernel["status"] == "replayed" else None
        if successor is not None:
            _validate_run(successor)
            _require((successor.job_id, successor.attempt_id, successor.kind, successor.head, successor.tree)
                     == (run.job_id, attempt, run.kind, run.head, run.tree), "request_conflict")
            if successor.state == "merged":
                status, replacement = "merged", successor
    receipt = dict(row, release=release, state="withdrawn" if replacement is None else "queued",
                   position=run.position, replacement_attempt_id=None if replacement is None else attempt)
    return _result(status, committed=committed, receipt=receipt, release=release,
                   revision=revision, replacement=replacement, replayed=kernel["status"] == "replayed")


def _target_matches(read_target, target, oid, *, issued=None):
    try:
        observed = read_target(target)
    except Exception:
        raise _Refusal("observation_failed") from None
    _require(gitsafe_policy.full_oid(observed), "observation_failed")
    _require(observed == oid, "stale_target" if issued is None else "landing_unconfirmed")
    return observed


def _withdrawal_parts(intent):
    return _WITHDRAWAL_DIR, intent["reservation_revision"]


def _withdrawal_bytes(intent):
    # expected_old binds the exact issuance, candidate, target and head.
    row = dict(intent, disposition="not_applied", release="released")
    return (json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")


def _withdrawal_record(directory, intent, *, record=False):
    parts, expected = _withdrawal_parts(intent), _withdrawal_bytes(intent)
    try:
        with storage.confined_file(directory, parts, create_parents=record) as handle:
            parent = handle.parent_stat()
            _require(parent.st_uid == os.geteuid() and parent.st_mode & 0o077 == 0)
            if not _read_marker(handle, expected):
                if not record:
                    return False
                try:
                    handle.publish_bytes(expected, mode=0o600)
                except storage.ConfinedFileError as error:
                    if error.reason != "exists":
                        raise
            _confirm_marker(directory, parts, handle, expected)
            return True
    except storage.ConfinedFileError as error:
        if error.reason == "missing" and not record:
            return False
        raise


def _withdraw(issued, *, run, target, read_target, directory, intent, recorded):
    current_issuance = issued.queue.issued
    _require(current_issuance == issued.landing or (recorded and current_issuance is None),
             "landing_unconfirmed")

    def current(branch):
        _require(target == "refs/heads/" + branch, "request_conflict")
        return _target_matches(read_target, target, run.target_oid, issued=issued)

    def outcome(landing):
        return "not_applied" if landing == issued.landing else "unknown"

    if not recorded:
        tip = current(issued.queue.target)
        _require(_publication_outcome(issued) == "not_applied", "landing_unconfirmed")
        _require(not issued.store.landing_git().contains(tip, issued.landing.commit), "landing_unconfirmed")
        _withdrawal_record(directory, intent, record=True)

    # A live issuance still invokes the queue's target and ancestry checks.
    # Released cleanup and the already-absent lane need no candidate object.
    result = issued.queue.withdraw(issued.landing.lane, expected_head=run.head, store=issued.store,
                                   read_target=current, read_outcome=outcome)
    _require(result == "released" or (recorded and result == "already"), "landing_unconfirmed")


def _publication_outcome(issued):
    try:
        value = issued.read_outcome(issued.landing)
    except Exception:
        raise _Refusal("observation_failed") from None
    return value if type(value) is str and value == "not_applied" else "unknown"


def _finish(root, intent, run, release, *, marker, committed):
    ids = {"before_oid": run.target_oid, "after_oid": run.target_oid}
    if marker:
        ids["marker_attempt_id"] = run.attempt_id
    result = team_landing.finalize(root, reservation=intent, observation={
        "outcome": "done" if release == "released" else "not_applied", "effect_ids": ids,
        "resume_argv": ["aegis", "team", "land", "status"],
    })
    result["committed"]["ids"] = list(dict.fromkeys([*committed, *result["committed"]["ids"]]))
    result["committed"]["unchanged"] = not result["committed"]["ids"]
    return result


def _resume_argv(run, intent):
    return ["aegis", "team", "land", "recover", "--subject", "job", "--id", run.job_id,
            "--attempt", run.attempt_id, "--expect", intent["before_revision"]]


def _read_attempt(read_attempt, job_id, attempt_id):
    try:
        return read_attempt(job_id, attempt_id)
    except Exception:
        raise _Refusal("observation_failed") from None


def _check_attempt(read_attempt, run):
    current = _read_attempt(read_attempt, run.job_id, run.attempt_id)
    _validate_run(current)
    if run.state == "running" and current.state == "stopped":
        current = replace(current, state="running")
    _require(current == run, "request_conflict")


def _recover_reserved(root, request, intent, fresh, run, ports, setup, committed):
    handle, directory, parts, expected = setup
    read_attempt, read_target, observe_slot, target, wait_s, issued = ports
    resume = _resume_argv(run, intent)
    try:
        _check_attempt(read_attempt, run)
        recorded = issued is not None and _withdrawal_record(directory, intent)
        if not recorded:
            _target_matches(read_target, target, run.target_oid, issued=issued)
        present = False
        if handle is not None:
            present = _read_marker(handle, expected)
            if not present and fresh:
                _confirm_marker(directory, parts, handle, None)
                _publish_marker(handle, expected, committed, run.attempt_id)
                present = True
            elif present:
                committed.append(run.attempt_id)
            _confirm_marker(directory, parts, handle, expected if present else None)
        release, reason, owner = _read_release(observe_slot, run, wait_s)
        if reason is not None:
            details = {} if owner is None else {"slot_owner": owner}
            return _result("hold", reason=reason, committed=committed, resume=resume, **details)
        withdrawn = intent["expected_new"] == "withdrawn"
        if release == "never_assigned":
            _require(withdrawn and not recorded, "release_unknown")
        elif run.requeue:
            _require(not withdrawn, "release_unknown")
        _check_attempt(read_attempt, run)
        if not recorded:
            _target_matches(read_target, target, run.target_oid, issued=issued)
        if handle is not None:
            _confirm_marker(directory, parts, handle, expected if present else None)
        if issued is not None and release == "released":
            _withdraw(issued, run=run, target=target, read_target=read_target, directory=directory,
                      intent=intent, recorded=recorded)
        final = _finish(root, intent, run, release, marker=present, committed=committed)
        if final["refused"]:
            return _result("hold", reason=final["reason"], resume=resume, committed=final["committed"]["ids"])
        committed[:] = final["committed"]["ids"]
        return _receipt(run, request, final, read_attempt)
    except _Refusal as error:
        return _result("hold", reason=str(error), committed=committed, resume=resume)
    except merge_queue.QueueRefused as error:
        return _result("hold", reason=error.code, committed=committed, resume=resume)
    except (AegisError, OSError, ValueError, RuntimeError):
        return _result("hold", reason="state_unavailable", committed=committed, resume=resume)


def _replay_request(root, requests):
    result = None
    for request in requests:
        # A revision outside the serial range allows lookup without admission.
        observed = team_landing.reserve(root, expect="f" * 64, request=request)
        if observed["status"] == "replayed":
            return request, observed
        if observed["reason"] not in ("request_conflict", "stale_revision"):
            return request, observed
        if result is None or observed["reason"] == "request_conflict":
            result = observed
    return requests[0], result


def _recover(root, expect, run, request, ports, marker, committed):
    read_attempt, read_target, observe_slot, target, wait_s, issued = ports
    directory, parts, expected = marker
    # Resolve replay before checking the mutable target or touching a marker.
    snapshot = team_landing.status(root)
    if snapshot["refused"]:
        return snapshot
    requests = (request,)
    if run.state == "queued" and run.requeue:
        requests += (dict(request, expected_new="withdrawn"),)
    intent = snapshot["intent"]
    if intent is not None and expect == intent["before_revision"]:
        for candidate in requests:
            if all(intent.get(key) == value for key, value in candidate.items()):
                return _resume(root, candidate, intent, run, ports, marker, committed)
    if (any(row["operation_id"] == request["operation_id"] for row in snapshot["receipts"])
            or snapshot["checkpoint"] is not None):
        candidate, replay = _replay_request(root, requests)
        if replay["status"] == "replayed":
            return _receipt(run, candidate, replay, read_attempt)
        if replay["reason"] != "stale_revision":
            return replay
    _target_matches(read_target, target, run.target_oid, issued=issued)
    release = None
    needs_observation = run.requeue or (issued is not None and issued.queue.issued != issued.landing)
    if run.state == "queued" and needs_observation and expect == snapshot["revision"]:
        release, _, _ = _read_release(observe_slot, run, wait_s)
        if release == "never_assigned":
            request = requests[-1]
    if issued is not None and release != "never_assigned":
        _require(issued.queue.issued == issued.landing, "landing_unconfirmed")
    with ExitStack() as stack:
        handle = _preflight_marker(stack, run, marker)
        reserved = team_landing.reserve(root, expect=expect, request=request)
        if reserved["status"] == "replayed":
            return _receipt(run, request, reserved, read_attempt)
        if reserved["status"] != "reserved":
            return reserved
        committed.extend(reserved["committed"]["ids"])
        intent = reserved["intent"]
        if handle is None and run.state != "queued":
            try:
                handle = stack.enter_context(storage.confined_file(directory, parts, create_parents=True))
            except storage.ConfinedFileError:
                return _result("hold", reason="state_unavailable", committed=committed,
                               resume=_resume_argv(run, intent))
        return _recover_reserved(root, request, intent, True, run, ports, (handle, *marker), committed)


def _resume(root, request, intent, run, ports, marker, committed):
    committed.append(intent["reservation_revision"])
    try:
        with ExitStack() as stack:
            handle = _preflight_marker(stack, run, marker)
            return _recover_reserved(root, request, intent, False, run, ports, (handle, *marker), committed)
    except storage.ConfinedFileError:
        return _result("hold", reason="state_unavailable", committed=committed, resume=_resume_argv(run, intent))


def _marker_handle(run, directory, parts):
    return nullcontext() if run.state == "queued" else storage.confined_file(directory, parts)


def _preflight_marker(stack, run, marker):
    directory, parts, expected = marker
    try:
        handle = stack.enter_context(_marker_handle(run, directory, parts))
    except storage.ConfinedFileError as error:
        if error.reason == "missing":
            return None
        raise
    if handle is not None:
        _read_marker(handle, expected)
    return handle


def _operands(root, job_id, attempt_id, expect, read_attempt, observe_slot):
    _argument_key(job_id)
    _argument_key(attempt_id)
    _require(type(expect) is str and 0 < len(expect) <= 64, "invalid_arguments")
    _require(not _BREAK.search(expect), "multiline_value")
    _require(_REVISION.fullmatch(expect) is not None and callable(read_attempt) and callable(observe_slot),
             "invalid_arguments")
    spelling = str(root) if isinstance(root, Path) else root
    _require(team_queue.valid_workspace_spelling(spelling), "invalid_arguments")
    path = Path(spelling)
    _require(path.is_absolute(), "invalid_arguments")
    return WorkspaceLayout(path)


def recover(root, *, landing, job_id, attempt_id, expect, read_attempt, observe_slot, read_target,
            queue=None, issued_landing=None, store=None, read_outcome=None):
    """Service for the job subject of land recover, with owner-provided evidence ports.

    For issued queue work supply the queue, exact issued landing, Git store,
    target reader and authenticated publication-outcome reader. The owner
    serializes other queue mutations with recovery, including retiring or
    replacing the issued lane. Run records remain available across replay.
    """
    committed = []
    try:
        layout = _operands(root, job_id, attempt_id, expect, read_attempt, observe_slot)
        _require(descriptor_supported(), "unsupported_platform")
        issued = None
        if any(value is not None for value in (queue, issued_landing, store, read_outcome)):
            _require(isinstance(queue, merge_queue.MergeQueue) and merge_queue_model.ready_landing(issued_landing)
                     and issued_landing.issuance > 0 and type(store) is team_git.GitStore and callable(read_outcome)
                     and callable(read_target), "issued_unresolved")
            issued = _Issued(queue, issued_landing, store, read_outcome)
        _require(callable(read_target), "invalid_arguments")
        run = _read_attempt(read_attempt, job_id, attempt_id)
        _require(run is not None, "attempt_missing")
        _validate_run(run)
        _require((run.job_id, run.attempt_id) == (job_id, attempt_id), "request_conflict")
        job, reliable = _policy(landing, run)
        branch = landing.get("target_branch")
        _require(type(branch) is str and 0 < len(branch) <= 229 and not _BREAK.search(branch))
        target = "refs/heads/" + branch
        _require(gitsafe_policy.ref_name(target))
        if issued is not None:
            _require(queue.target == branch and (issued_landing.tree, issued_landing.tip)
                     == (run.tree, run.target_oid), "request_conflict")
        wait_s = landing.get("speculative_wait_s", 0)
        _require(type(wait_s) is int and 0 <= wait_s <= 3600)
        if run.state == "merged":
            return _result("merged", replacement=run)
        parts = _marker_parts(job["marker_dir"], attempt_id)
        request = _request(run, target, parts, reliable, wait_s, issued_landing)
        ports = read_attempt, read_target, observe_slot, target, wait_s, issued
        marker = layout.state_dir, parts, _marker_bytes(run)
        return _recover(layout.root, expect, run, request, ports, marker, committed)
    except _Refusal as error:
        return _result("refused", reason=str(error), committed=committed)
    except (AegisError, OSError, ValueError, RuntimeError):
        return _result("refused", reason="state_unavailable", committed=committed)
