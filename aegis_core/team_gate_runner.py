"""Run a declared local gate through the caller's owner-controlled jobs boundary.

The caller resolves the profile and supplies the reviewed admission record made
when it published the job request. The request digest and the recipe-file
digest cross the jobs boundary together. Job claims, slots, and receipts stay
in the original jobs store.
"""
from dataclasses import dataclass, field
from pathlib import Path
import json
import re

from aegis_core import team_gate, team_profile, team_workspace_capacity
from aegis_core.team_jobs_recipes import MAX_TIMEOUT_SECONDS, SLUG

__all__ = ["LocalGateRunner", "RunRefusal", "descriptor_supported"]

_DIGEST = re.compile(r"[0-9a-f]{64}")
_TREE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_JOB = re.compile(SLUG.pattern + "/" + SLUG.pattern)
_RECEIPT = re.compile(r"[a-z0-9][a-z0-9_-]{0,255}")
_BREAKS = frozenset("\x00\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
_ADMISSION_KEYS = {"job", "attempt", "tree", "gate", "selection", "recipe", "recipes_sha256",
                   "command", "timeout", "slots"}
_JOB_REFUSALS = frozenset((
    "job_already_claimed", "job_attempt_mismatch", "job_control_unsupported", "job_finished",
    "job_mailbox_unavailable", "job_not_found", "job_status_changed", "job_status_unavailable",
    "withdrawal_attempt_mismatch", "withdrawal_claim_unverified", "withdrawal_conflict",
))
_WAIT_REASONS = frozenset((
    "admission_busy", "all_blocked", "capacity_full", "earlier_reservation",
    "job_limit", "job_waiting", "job_withdrawal_requested", "low_disk", "queue_empty", "store_busy",
))
_TERMINAL = frozenset(("completed", "failed", "refused"))
_WITHDRAW_REASONS = frozenset(("obsolete", "diagnostic", "review_blocked"))


def descriptor_supported():
    """Whether this host supports the jobs store's descriptor boundary."""
    return team_gate.descriptor_supported()


class RunRefusal(ValueError):
    """A fixed code for an invalid gate request, without request text."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class _Attempt:
    job: str
    attempt: str
    tree: str
    gate: str = field(repr=False)
    selection: tuple = field(repr=False)
    recipe: str = field(repr=False)
    recipes_sha256: str
    command: tuple = field(repr=False)
    timeout: int
    slots: int
    slot_kind: str


@dataclass(frozen=True)
class _Admission:
    scope: tuple = field(repr=False)
    primary: _Attempt
    review_policy: str = field(repr=False)
    writer_families: tuple
    security_family: object
    diagnostic: object = None


def _require(condition, code):
    if not condition:
        raise RunRefusal(code)


def _matches(value, pattern, limit):
    return type(value) is str and len(value) <= limit and pattern.fullmatch(value) is not None


def _selection(value):
    code = "invalid_selection"
    _require(type(value) in (list, tuple) and len(value) <= team_gate.MAX_ITEMS, code)
    for selector in value:
        _require(type(selector) is str and 0 < len(selector) <= team_gate.MAX_STRING, code)
        _require(not any(char in _BREAKS for char in selector), code)
        path, _, node = selector.partition("::")
        _require(path and not path.startswith("/") and "\\" not in path and ":" not in path
                 and ".." not in path.split("/")
                 and not (not node and selector.endswith("::")), code)
    _require(len(set(value)) == len(value), code)
    return tuple(value)


def _paths(store, recipes):
    # These roots are owner-selected driver inputs. The gate does not open them.
    for value in (store, recipes):
        _require(type(value) is str and 0 < len(value) <= 32768 and not any(c in _BREAKS for c in value),
                 "invalid_jobs_scope")
        path = Path(value)
        _require(path.is_absolute() and ".." not in path.parts, "invalid_jobs_scope")
    return store, recipes


def _view(attempt, state, action, *, reason=None, receipt=None, exit_code=None, **extra):
    return {"job": attempt.job, "attempt": attempt.attempt, "state": state,
            "reason": reason, "receipt": receipt, "exit_code": exit_code, "next_action": action, **extra}


def _checked_reply(body, attempt):
    _require(type(body) is dict and len(body) <= 10, "invalid_job_reply")
    _require(_matches(body.get("job"), _JOB, 161) and body["job"] == attempt.job
             and _matches(body.get("attempt"), _DIGEST, 64) and body["attempt"] == attempt.attempt,
             "invalid_job_reply")
    if "measurement" in body:
        _require(body.get("reason") == "capacity_full" and body.get("state") in ("waiting", "failed")
                 and team_workspace_capacity.decision_view(body["measurement"]) is not None, "invalid_job_reply")
    receipt = body.get("receipt")
    _require(receipt is None or _matches(receipt, _RECEIPT, 256), "invalid_job_reply")
    exit_code = body.get("exit_code")
    _require(exit_code is None or (type(exit_code) is int and -(2 ** 31) <= exit_code < 2 ** 31),
             "invalid_job_reply")
    return receipt, exit_code


def _refusal_code(error):
    detail = error.args[0] if len(error.args) == 1 else None
    return detail if type(detail) is str and len(detail) <= 64 and detail in _JOB_REFUSALS else "job_control_unavailable"


def _review_constraints(profile):
    settings = profile["model_settings"]
    roles, hosts = settings["roles"], settings["hosts"]

    def family(host):
        return team_profile.PRESET_DATA["hosts"][hosts[host]["kind"]]["family"]

    writers = ()
    if profile["policy"]["review"]["require_cross_family"]:
        admitted = team_profile.plan(profile, "writer")["admitted"]
        routes = (team_profile.plan(profile, "writer", start_host=host) for host in admitted)
        writers = tuple(sorted({family(host) for host in team_profile.writer_destinations(routes, admitted)}))
    security = roles.get("reviewer.security", {})
    pin = family(security["hosts"][0]) if security.get("pinned_family") else None
    return writers, pin


class LocalGateRunner:
    """Compose the public jobs operations supplied by a trusted host adapter."""

    def __init__(self, jobs, store, recipes, *, wait=0):
        _require(descriptor_supported(), "job_control_unsupported")
        _require(type(wait) in (int, float) and 0 <= wait <= 60, "invalid_lock_wait")
        _require(all(callable(getattr(jobs, name, None))
                     for name in ("run_open", "attempt_status", "withdraw", "load_recipes")), "invalid_jobs_boundary")
        refusal = getattr(jobs, "JobControlRefused", None)
        _require(isinstance(refusal, type) and issubclass(refusal, ValueError), "invalid_jobs_boundary")
        self._scope = _paths(store, recipes)
        self._jobs = jobs
        self._job_refusal = refusal
        self._wait = wait

    def admit(self, resolved, *, gate, selection, record, diagnostic=None):
        """Bind one owner-reviewed job record and at most one diagnostic."""
        try:
            team_profile.validate_resolved(resolved)
        except team_profile.ProfileError:
            raise RunRefusal("invalid_resolved_profile") from None
        profile = resolved["profile"]
        _require(type(gate) is str and 0 < len(gate) <= team_gate.MAX_STRING, "unknown_gate")
        definitions = [item for item in profile["policy"]["gates"] if item["name"] == gate]
        _require(len(definitions) == 1, "unknown_gate")
        review = profile["policy"]["review"]
        try:
            spec = team_gate.validate_gate_config(definitions[0])
            writers, pin = _review_constraints(profile)
            team_gate.validate_review_policy(review, writer_families=writers, security_family=pin)
        except team_gate.GateRefusal as error:
            raise RunRefusal(error.code) from None
        except team_profile.ProfileError:
            raise RunRefusal("invalid_resolved_profile") from None
        local = profile["run_config"]["runners"].get(spec["runner"])
        _require(type(local) is dict and not {"image", "provider", "pool"} & local.keys(), "invalid_local_runner")
        capacity = local.get("cpus")
        _require(type(capacity) is int and capacity > 0, "capacity_full")
        selected = _selection(selection)
        if spec["selector"] != "impacted" or spec["tests"]:
            _require(selected == tuple(spec["tests"]), "unknown_selection")
        try:
            recipes = self._jobs.load_recipes(self._scope[1])
        except (ValueError, OSError, RecursionError):
            raise RunRefusal("recipe_unavailable") from None
        primary = self._admit_attempt(record, gate, selected, recipes, capacity)
        policy = json.dumps(review, sort_keys=True)
        if diagnostic is None:
            return _Admission(self._scope, primary, policy, writers, pin)
        _require(profile["policy"]["landing"]["flake_rerun_count"] == 1, "diagnostic_not_declared")
        alternate = self._admit_attempt(diagnostic, gate, selected, recipes, capacity)
        _require(alternate.job != primary.job and alternate.attempt != primary.attempt
                 and (alternate.tree, alternate.recipe) == (primary.tree, primary.recipe), "diagnostic_mismatch")
        return _Admission(self._scope, primary, policy, writers, pin, alternate)

    @staticmethod
    def _admit_attempt(record, gate, selection, recipes, capacity):
        code = "invalid_admission"
        _require(type(record) is dict and record.keys() == _ADMISSION_KEYS, code)
        _require(_matches(record["job"], _JOB, 161) and _matches(record["attempt"], _DIGEST, 64)
                 and _matches(record["tree"], _TREE, 64) and _matches(record["recipe"], SLUG, 80)
                 and _matches(record["recipes_sha256"], _DIGEST, 64), code)
        _require(type(record["gate"]) is str and len(record["gate"]) <= team_gate.MAX_STRING and record["gate"] == gate
                 and _selection(record["selection"]) == selection, "unknown_selection")
        timeout, slots = record["timeout"], record["slots"]
        _require(type(timeout) is int and 1 <= timeout <= MAX_TIMEOUT_SECONDS, "invalid_timeout")
        _require(type(slots) is int and 1 <= slots <= capacity and slots == 1, "capacity_full")
        recipe = recipes["recipes"].get(record["recipe"])
        _require(record["recipes_sha256"] == recipes["recipes_sha256"] and recipe is not None, "recipe_mismatch")
        _require(recipe["kind"] == "command" and recipe["heavy"] and recipe["timeout_seconds"] == timeout,
                 "recipe_mismatch")
        try:
            command = team_gate.validate_command(record["command"])
            declared = team_gate.validate_command(recipe["steps"])
        except team_gate.GateRefusal as error:
            raise RunRefusal(error.code) from None
        _require(command == declared, "recipe_mismatch")
        kind = "heavy-tests" if recipe.get("heavy_tests", False) else "heavy"
        return _Attempt(record["job"], record["attempt"], record["tree"], gate, selection,
                        record["recipe"], record["recipes_sha256"], command, timeout, slots, kind)

    def _attempt(self, admission, diagnostic=False, *, missing="diagnostic_not_declared"):
        _require(type(admission) is _Admission and admission.scope == self._scope, "invalid_admission")
        _require(type(diagnostic) is bool, "invalid_disposition")
        attempt = admission.diagnostic if diagnostic else admission.primary
        _require(attempt is not None, missing)
        return attempt

    def run(self, admission):
        """Start the exact reviewed attempt, or account for an earlier launch."""
        return self._launch(self._attempt(admission))

    def _launch(self, attempt):
        try:
            code, body = self._jobs.run_open(
                *self._scope, [], 1, None, self._wait, attempt.recipes_sha256,
                job=attempt.job, expected_attempt=attempt.attempt)
        except self._job_refusal as error:
            reason = _refusal_code(error)
            if reason not in ("job_already_claimed", "job_control_unavailable", "job_mailbox_unavailable"):
                return _view(attempt, "refused", "inspect_admission", reason=reason)
            return self._reconcile_launch(attempt, reason)
        except (OSError, ValueError, RecursionError):
            return self._reconcile_launch(attempt, "job_control_unavailable")
        rows = body.get("rows") if type(body) is dict and len(body) == 1 else None
        if type(rows) is not list or len(rows) != 1:
            return self._reconcile_launch(attempt, "invalid_job_reply")
        row = rows[0]
        try:
            receipt, exit_code = _checked_reply(row, attempt)
        except RunRefusal:
            return self._reconcile_launch(attempt, "invalid_job_reply")
        state = row.get("state")
        reason = row.get("reason")
        extra = {}
        if "measurement" in row:
            extra["measurement"] = team_workspace_capacity.decision_view(row["measurement"])
        if code == 3 and state == "waiting":
            waiting = reason if type(reason) is str and len(reason) <= 64 and reason in _WAIT_REASONS else "job_waiting"
            return _view(attempt, "waiting", "wait_for_slot", reason=waiting, **extra)
        if code == 0 and type(state) is str and state in _TERMINAL and receipt is not None:
            return _view(attempt, state, "inspect_receipt", receipt=receipt, exit_code=exit_code, **extra)
        return self._reconcile_launch(attempt, "job_launch_unconfirmed")

    def _reconcile_launch(self, attempt, reason):
        observed = self._observe(attempt)
        if observed["state"] == "not_started" and not observed["holds_slot"] and observed["receipt"] is None:
            return _view(attempt, "refused", "inspect_admission", reason=reason)
        return observed if observed["next_action"] == "inspect_receipt" else {**observed, "reason": reason}

    def resume(self, admission, *, diagnostic=False):
        """Recover by reading the original attempt. This operation never launches."""
        observed = self._observe(self._attempt(admission, diagnostic))
        if observed["state"] == "not_started" and not observed["holds_slot"] and observed["receipt"] is None:
            observed["next_action"] = "run_same_attempt"
        return observed

    def _observe(self, attempt):
        try:
            code, body = self._jobs.attempt_status(self._scope[0], attempt.job, attempt.attempt, self._wait)
            receipt, exit_code = _checked_reply(body, attempt)
            state, held = body.get("state"), body.get("holds_slot")
            _require(code == 0 and type(held) is bool and state in ("not_started", "started", "finished", "withdrawn"),
                     "invalid_job_reply")
        except self._job_refusal as error:
            return _view(attempt, "unknown", "reconcile_attempt", reason=_refusal_code(error))
        except (OSError, ValueError):
            return _view(attempt, "unknown", "reconcile_attempt", reason="job_status_unavailable")
        if state in ("finished", "withdrawn") and not held and receipt is not None:
            return _view(attempt, state, "inspect_receipt", receipt=receipt, exit_code=exit_code, holds_slot=held)
        return _view(attempt, state, "reconcile_attempt", receipt=receipt, exit_code=exit_code, holds_slot=held)

    def retry(self, admission, *, failure):
        """Run the one predeclared diagnostic after an owner-classified worker failure.

        The failure record is supplied by the owner of the original receipt.
        Process exit codes alone cannot identify an eligible worker failure.
        """
        first = self._attempt(admission)
        original = self._observe(first)
        _require(admission.diagnostic is not None, "diagnostic_not_declared")
        _require(original["state"] == "finished" and original["next_action"] == "inspect_receipt"
                 and original["exit_code"] not in (None, 0), "original_attempt_unsettled")
        expected = {"job": first.job, "attempt": first.attempt, "receipt": original["receipt"], "kind": "worker_failure"}
        _require(type(failure) is dict and failure.keys() == expected.keys()
                 and all(type(failure[key]) is str and failure[key] == value for key, value in expected.items()),
                 "diagnostic_not_eligible")
        result = self._launch(admission.diagnostic)
        return {**result, "original_receipt": original["receipt"]}

    def withdraw(self, admission, *, reason="review_blocked", reviews=None, review_evidence=None, diagnostic=False):
        """Record one authorized disposition for the original job attempt."""
        _require(type(reason) is str and len(reason) <= 32 and reason in _WITHDRAW_REASONS
                 and (reason != "diagnostic" or diagnostic is True), "invalid_disposition")
        attempt = self._attempt(admission, diagnostic, missing="invalid_disposition")
        if reason == "review_blocked":
            try:
                review = team_gate.withdrawal_review(attempt.tree, json.loads(admission.review_policy),
                                                     reviews, review_evidence, writer_families=admission.writer_families,
                                                     security_family=admission.security_family)
            except team_gate.GateRefusal as error:
                raise RunRefusal(error.code) from None
            if review != "review_blocked":
                action = "retry_review" if review == "review_unavailable" else "continue_gate"
                return _view(attempt, "review_pending", action, reason=review)
        disposition = team_gate.evidence_digest({"job": attempt.job, "attempt": attempt.attempt,
                                                 "tree": attempt.tree, "reason": reason})
        try:
            code, body = self._jobs.withdraw(self._scope[0], attempt.job, attempt.attempt, disposition, self._wait)
            receipt, _ = _checked_reply(body, attempt)
            state, slot = body.get("state"), body.get("slot")
            _require(code == 0 and body.get("disposition") == disposition and state in ("pending", "settled")
                     and (state == "settled") == (receipt is not None)
                     and slot in ("retained", "queued", "released", "withdrawn", "none"), "invalid_job_reply")
        except self._job_refusal as error:
            return _view(attempt, "refused", "reconcile_attempt", reason=_refusal_code(error))
        except (OSError, ValueError):
            return _view(attempt, "unknown", "reconcile_attempt", reason="job_status_unavailable")
        action = "inspect_receipt" if state == "settled" and slot in ("released", "withdrawn", "none") else "reconcile_attempt"
        return _view(attempt, state, action, reason=reason, receipt=receipt, slot=slot, disposition=disposition)
