"""Lifecycle port parity, fixed refusals, retries and confined publication."""
import ast
import copy
import errno
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import importlib
import inspect
import itertools
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import sys
from types import SimpleNamespace
from threading import Barrier, Event

import pytest

from conftest import symlink_or_skip
from aegis_core import team_lifecycle as core_module
from aegis_core import team_lifecycle_schema as schema_module
from aegis_core import team_lifecycle_writers as writers_module
from aegis_core import team_mailbox_store as store_module
from aegis_core.team_mailbox_primitives import BusyError, MailboxRefusal
from tests.unit.core.test_team_mailbox import make_store, mailbox, owner_plane
from tools import hierarchy_host_authority as host_module
from tools import hierarchy_lifecycle as legacy


NOW = "2026-11-17T15:00:00.000000Z"
SOURCE = {"commit": "a" * 40, "tree": "b" * 40, "dirty_sha256": "c" * 64}


def policy():
    actors = {}
    for role in ("root", "router", "coordinator", "operator", "reviewer"):
        actors[role + "-1"] = {"role": role, "generation": 1, "cap_seconds": 3600,
            "profile": {"model": "fixture-model", "effort": "medium" if role == "router" else "max",
                        "tier": "ultrafast", "filesystem": "read-only" if role == "root" else "workspace-write",
                        "tools": ["read", "decide"] if role == "root" else ["read", "write"]}}
    return {"schema": legacy.POLICY, "source": SOURCE,
            "authority": [{"path": (Path(__file__).resolve().parents[3] / "lifecycle-fixture" / "evidence").as_posix(), "sha256": "d" * 64}], "actors": actors,
            "current": {role: role + "-1" for role in legacy.ROLES - legacy.OPTIONAL_ROLES}, "successors": {}}


def request():
    return {"schema": legacy.REQUEST, "id": "work", "version": 1, "team": "alpha", "owner": "coordinator",
            "next_decision": "review", "phase": "validation", "operation": "targeted-tests", "source": SOURCE,
            "paths": [(Path(__file__).resolve().parents[3] / "lifecycle-fixture" / "tests").as_posix()], "prerequisites": [], "authority": "work",
            "continuation": {"members": [], "max_starts": 1, "expires_at": "2099-01-01T00:00:00Z"}}


def raw(value):
    body = json.dumps(value, sort_keys=True) + "\n"
    return {"raw": body, "sha256": hashlib.sha256(body.encode()).hexdigest()}


def event(kind, actor="coordinator-1", identifier=None, **payload):
    return {"id": identifier or kind, "actor": actor, "generation": 1,
            "custody": {"cid": "root-1", "generation": 1}, "event": {"type": kind, **payload}}


def target():
    return {"request_id": "work", "request_sha256": raw(request())["sha256"]}


@pytest.fixture
def core():
    return importlib.import_module("aegis_core.team_lifecycle")


def test_measure_legacy_refusal_set(tmp_path):
    """Initial cases were measured before porting; later cases extend the census."""
    p = policy()
    cases = [(legacy.validate_policy, ({},), ValueError),
             (legacy.validate_request, ({"raw": "{", "sha256": hashlib.sha256(b"{").hexdigest()},), ValueError),
             (legacy.validate_request, ({"raw": None, "sha256": "d" * 64},), ValueError),
             (legacy.reduce_event, (p, legacy.initial_state(p), event("unknown"), NOW), ValueError),
             (legacy.unknown_effect, ({},), KeyError),
             (legacy.validate_policy, ({**p, "current": {"root": []}},), ValueError)]
    for function, args, expected in cases:
        with pytest.raises(expected):
            function(*args)
    assert legacy.validate_policy(p) == p
    assert legacy.inspect_request(raw(request()))["classification"] == "full_planning_required"
    invalid = copy.deepcopy(p)
    invalid["actors"]["root-1"]["role"] = []
    with pytest.raises(TypeError):
        legacy.validate_policy(invalid)
    with pytest.raises(UnicodeEncodeError):
        legacy.raw_value({"raw": "\ud800", "sha256": "a" * 64})
    with pytest.raises(FileNotFoundError):
        legacy.load_json((tmp_path / "absent").as_posix())
    assert isinstance(legacy.CanonicalGenesisError("ROOT_ALREADY_EXISTS"), PermissionError)


def test_successful_reducer_parity_and_retry(core):
    p = policy()
    left, right = legacy.initial_state(p), core.initial_state(p)
    events = [event("publish", request=raw(request())),
              event("read", "router-1", **target()),
              event("decision", "root-1", decision="approve", reason="approved", **target()),
              event("admit", "operator-1", source=SOURCE,
                    gates={gate: p["authority"] for gate in legacy.GATES}, **target()),
              event("intent", "operator-1", intent_id="attempt-1", **target()),
              event("start", "operator-1", intent_id="attempt-1", **target()),
              event("terminal", "operator-1", result=raw({**target(), "intent_id": "attempt-1",
                    "outcome": "passed", "exit_code": 0, "source": SOURCE, "evidence": p["authority"]}), **target())]
    # Terminal result has its own closed schema, with no request_id.
    terminal = json.loads(events[-1]["event"]["result"]["raw"])
    terminal.pop("request_id")
    events[-1]["event"]["result"] = raw(terminal)
    for envelope in events:
        assert legacy.reduce_event(p, left, envelope, NOW) == core.reduce_event(p, right, envelope, NOW)
        assert left == right
        assert legacy.checkpoint(p, left) == core.checkpoint(p, right)
    assert core.unknown_effect(right["requests"]["work"]) is False


@pytest.mark.parametrize("field", ["schema", "source", "authority", "actors", "current", "successors"])
def test_policy_refusals_name_only_fixed_field(core, field):
    p = policy()
    p[field] = "secret-token\nnot-a-policy"
    with pytest.raises(core.LifecycleRefusal) as caught:
        core.validate_policy(p)
    result = caught.value.as_dict()
    assert result["code"] == "invalid_policy"
    assert result["field"] == field
    assert result["reason"] and result["next_action"]
    assert "secret-token" not in str(result)
    assert core.validate_policy(policy()) == policy()


def test_continuation_refusals_serialize_closed_causes_and_fixed_advice(core):
    exercise_authority_advice(core)
    exercise_plan_advice(core)
    exercise_succession_advice(core)

    participant_advice = "Bind the plan to the current participants and their generations."
    cases = {
        "a delegation authorizes the Decider, not work": "Publish a fresh, correctly scoped work request for approval.",
        "actor cumulative active cap reached": "Use authorized actor succession or escalate the cap to the owner.",
        "bounded authority exhausted": "Publish a fresh, correctly scoped request with starts available for approval.",
        "bounded authority expired": "Publish a fresh, correctly scoped request with a current expiry for approval.",
        "canonical request is denied": "Publish a fresh, correctly scoped request and register its small-change plan for approval.",
        "invalid small-change participant generation": participant_advice,
        "no approved bounded authority": (
            "Obtain approval if the eligible authority request awaits its first decision. "
            "If authority is missing or denied, publish a fresh, correctly scoped request for approval."
        ),
        "prerequisite lacks accepted delivery": "After acceptance and delivery, record each prerequisite's canonical completion.",
        "prerequisite has been superseded": (
            "Publish a fresh dependent request with corrected prerequisites and register a fresh plan where applicable, "
            "then obtain approval. If corrected prerequisites need an owner decision, record a hold and escalate to the owner."
        ),
        "request is outside approved continuation": "Publish a fresh request with scope covering this work for approval.",
        "small-change participant generation mismatch": participant_advice,
        "small-change participant is no longer current": (
            "Before dispatch, publish a fresh request and register a plan with current participants. "
            "For already-started work, record the canonical disposition."
        ),
        "small-change participant role mismatch": participant_advice,
        "small-change plan lacks admission": "Record admission for the approved small-change plan.",
        "small-change plan lacks approval": (
            "Obtain approval if the eligible plan awaits its first decision. "
            "If denied, publish a fresh, correctly scoped request and register its plan for approval."
        ),
        "small-change reviewer must be independent": "Bind an independent reviewer to the small-change plan.",
    }
    reason = "lifecycle refused: invalid_record"
    generic = {"state": "refused", "code": "invalid_record", "reason": reason, "field": None,
               "next_action": "Reconcile the lifecycle input and canonical history before retrying."}

    @core.boundary
    def check(condition, message):
        core.require(condition, message)

    def attempt(message):
        with pytest.raises(core.LifecycleRefusal) as caught:
            check(False, message)
        return caught.value.as_dict(), str(caught.value)

    unknown = ("", "untrusted-input", "bounded authority expired\nuntrusted-input", "x" * 4096, [])
    messages = [*cases, *unknown]
    expected = [({**generic, "continuation_reason": cause, "next_action": advice}, reason)
                for cause, advice in cases.items()] + [(generic, reason)] * len(unknown)
    assert core.LifecycleRefusal().as_dict() == generic
    assert attempt(messages[0]) == expected[0]
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(attempt, message) for message in messages]
        results = [future.result(timeout=10) for future in futures]
    assert results == expected
    assert check(True, messages[0]) is None
    assert attempt(messages[0]) == expected[0]

    p = policy()
    blockers = (
        ("no approved bounded authority", False, NOW, 0, []),
        ("bounded authority expired", True, "2099-01-02T00:00:00Z", 0, []),
        ("bounded authority exhausted", True, NOW, 1, []),
        ("prerequisite lacks accepted delivery", True, NOW, 0, ["prior-work"]),
    )
    for cause, approved, at, starts, prerequisites in blockers:
        state = core.initial_state(p)
        value = {**request(), "prerequisites": prerequisites}
        core.reduce_event(p, state, event("publish", request=raw(value)), NOW)
        if approved:
            core.reduce_event(p, state, event("decision", "root-1", decision="approve", reason="approved",
                                             request_id="work", request_sha256=raw(value)["sha256"]), NOW)
        state["consumed"]["work"] = starts
        if cause == "bounded authority expired":
            assert core.approved_authority(state, state["requests"]["work"], NOW) == "work"
        before = copy.deepcopy(state)
        with pytest.raises(core.LifecycleRefusal) as caught:
            core.approved_authority(state, state["requests"]["work"], at)
        assert caught.value.as_dict() == {**generic, "continuation_reason": cause, "next_action": cases[cause]}
        assert str(caught.value) == reason
        assert state == before


def continuation_reducer(core, p):
    state = core.initial_state(p)

    def record(kind, actor="coordinator-1", *, value=None, at=NOW, **payload):
        if value is not None:
            payload.update(request_id=value["id"], request_sha256=raw(value)["sha256"])
        envelope = event(kind, actor, **payload)
        envelope["generation"] = p["actors"][actor]["generation"]
        return core.reduce_event(p, state, envelope, at)

    def refuse(kind, actor="coordinator-1", *, cause=None, **kwargs):
        before = copy.deepcopy(state)
        with pytest.raises(core.LifecycleRefusal) as caught:
            record(kind, actor, **kwargs)
        refusal = caught.value.as_dict()
        assert refusal["code"] == "invalid_record"
        assert refusal.get("continuation_reason") == cause
        assert state == before
        return refusal

    return state, record, refuse


def continuation_request(identifier, **changes):
    return {**request(), "id": identifier, "authority": identifier, **changes}


def record_authority_decision(record, value, decision="approve", **timing):
    record("decision", "root-1", value=value, decision=decision, reason=decision, **timing)


def admit_continuation(record, p, value, actor="operator-1", **timing):
    record("admit", actor, value=value, source=SOURCE,
           gates={gate: p["authority"] for gate in legacy.GATES}, **timing)


def exercise_authority_advice(core):
    p = policy()
    after_expiry = "2099-01-02T00:00:00Z"
    no_approval = "no approved bounded authority"
    cases = (
        ("pending", no_approval),
        ("missing", no_approval),
        ("denied", no_approval),
        ("expired", "bounded authority expired"),
        ("exhausted", "bounded authority exhausted"),
        ("delegation", "a delegation authorizes the Decider, not work"),
        ("excluded", "request is outside approved continuation"),
    )
    for scenario, cause in cases:
        state, record, refuse = continuation_reducer(core, p)
        at = after_expiry if scenario == "expired" else NOW
        needs_grant = scenario in {"missing", "exhausted", "delegation", "excluded"}
        value = continuation_request("work", authority="grant" if needs_grant else "work")
        grant = value
        if needs_grant:
            grant = continuation_request("grant")
            if scenario == "delegation":
                grant["operation"] = "delegate-merge"
            if scenario == "exhausted":
                member = {"id": value["id"], "sha256": raw(value)["sha256"],
                          "phase": value["phase"], "operation": value["operation"]}
                grant["continuation"]["members"] = [member]
            if scenario != "missing":
                record("publish", request=raw(grant))
        record("publish", request=raw(value))
        if scenario not in {"pending", "missing"}:
            record_authority_decision(record, grant, "deny" if scenario == "denied" else "approve")
        if scenario == "exhausted":
            admit_continuation(record, p, grant)
            record("intent", "operator-1", value=grant, intent_id="used-start")
        gates = {gate: p["authority"] for gate in legacy.GATES}
        refuse("admit", "operator-1", value=value, at=at, source=SOURCE, gates=gates, cause=cause)
        if scenario == "pending":
            record_authority_decision(record, value)
            admit_continuation(record, p, value)
            assert state["requests"]["work"]["admission"] is not None
            continue
        if scenario != "missing":
            refuse("decision", "root-1", value=grant, at=at, decision="approve", reason="approve")
        fresh = continuation_request("fresh-work")
        fresh["continuation"]["expires_at"] = "2099-02-01T00:00:00Z"
        record("publish", request=raw(fresh), at=at)
        record_authority_decision(record, fresh, at=at)
        admit_continuation(record, p, fresh, at=at)
        assert state["requests"]["fresh-work"]["admission"]["at"] == at
        refuse("admit", "operator-1", value=value, at=at, source=SOURCE, gates=gates, cause=cause)


def record_passed_continuation(record, p, value):
    result = raw({"request_sha256": raw(value)["sha256"], "intent_id": "attempt",
                  "outcome": "passed", "exit_code": 0, "source": SOURCE, "evidence": p["authority"]})
    record("terminal", "operator-1", value=value, result=result)
    return result["sha256"]


def test_prerequisite_requires_accepted_delivery_and_completion(core):
    p = policy()
    state, record, refuse = continuation_reducer(core, p)
    prior = continuation_request("prior-work")
    dependent = continuation_request("dependent", prerequisites=["prior-work"])
    for value in (prior, dependent):
        record("publish", request=raw(value))
        record_authority_decision(record, value)
    admit_continuation(record, p, prior)
    record("intent", "operator-1", value=prior, intent_id="attempt")
    record("start", "operator-1", value=prior, intent_id="attempt")
    result_sha = record_passed_continuation(record, p, prior)
    record("review", "reviewer-1", value=prior, source=SOURCE, result_sha256=result_sha,
           verdict="accept", evidence=p["authority"])
    record("delivery", value=prior, evidence=p["authority"])
    refuse("admit", "operator-1", value=dependent, source=SOURCE,
           gates={gate: p["authority"] for gate in legacy.GATES}, cause="prerequisite lacks accepted delivery")
    record("disposition", value=prior, status="FINAL", resolution={"kind": "complete", "evidence": p["authority"]})
    admit_continuation(record, p, dependent)
    assert state["requests"]["dependent"]["admission"] is not None


def continuation_plan(record, p, value, writer="operator-1", reviewer="reviewer-1"):
    request_raw = raw(value)
    proposal = raw({"schema": legacy.SMALL_CHANGE_PLAN, "request": request_raw, "plan": {
        "request_sha256": request_raw["sha256"], "projects": ["alpha"],
        "writing_lanes": [{"lane": "work", "writer": writer}], "path_scopes": [value["paths"]],
        "checks": ["unit"], "reviewer": reviewer, "shared_interface_change": False,
        "migration": False, "governance_change": False, "budget_expansion": False, "scope_certain": True}})
    participants = {role: {"cid": cid, "generation": p["actors"][cid]["generation"]}
                    for role, cid in (("writer", writer), ("reviewer", reviewer))}
    record("small_change_plan", value=value, proposal=proposal, participants=participants)
    return {
        "plan_sha256": proposal["sha256"], "source": SOURCE, "participants": participants,
        "checks": [{"check": "unit", "recipe": "unit", "recipes_sha256": "f" * 64, "evidence": p["authority"]}],
        "gates": {gate: p["authority"] for gate in legacy.GATES | {"reviewer"}},
    }


def record_plan_decision(record, value, plan, decision="approve"):
    record("small_change_decision", "root-1", value=value, plan_sha256=plan["plan_sha256"],
           decision=decision, reason=decision)


def admit_continuation_plan(core, record, state, value, plan):
    decision = state["requests"][value["id"]]["small_change"]["decisions"][-1]
    record("small_change_admit", plan["participants"]["writer"]["cid"], value=value,
           decision_sha256=core.digest(decision), **plan)


def prepare_prerequisite_dependent(core, p, state, record, value, small_change):
    record("publish", request=raw(value))
    if small_change:
        plan = continuation_plan(record, p, value)
        record_plan_decision(record, value, plan)
        decided = state["requests"][value["id"]]["small_change"]["decisions"][-1]
        return "small_change_admit", {**plan, "decision_sha256": core.digest(decided)}
    record_authority_decision(record, value)
    return "admit", {"source": SOURCE, "gates": {gate: p["authority"] for gate in legacy.GATES}}


@pytest.mark.parametrize("small_change", [False, True], ids=["ordinary", "small-change"])
def test_superseded_prerequisite_requires_a_corrected_request(core, small_change):
    p = policy()
    evidence = p["authority"]
    missing = "prerequisite lacks accepted delivery"
    superseded = "prerequisite has been superseded"
    completion_advice = "After acceptance and delivery, record each prerequisite's canonical completion."
    recovery_advice = (
        "Publish a fresh dependent request with corrected prerequisites and register a fresh plan where applicable, "
        "then obtain approval. If corrected prerequisites need an owner decision, record a hold and escalate to the owner."
    )
    state, record, refuse = continuation_reducer(core, p)
    prior = continuation_request("prior-work")
    successor = continuation_request("successor-work")
    record("publish", request=raw(prior))
    record("disposition", value=prior, status="FINAL",
           resolution={"kind": "next", "request": raw(successor), "evidence": evidence})
    refuse("disposition", value=prior, status="FINAL", resolution={"kind": "complete", "evidence": evidence})

    dependent = continuation_request("dependent", prerequisites=["prior-work"])
    kind, arguments = prepare_prerequisite_dependent(core, p, state, record, dependent, small_change)
    answer = refuse(kind, "operator-1", value=dependent, cause=superseded, **arguments)
    assert answer["next_action"] == recovery_advice
    replacement = continuation_request("fresh-dependent", prerequisites=["successor-work"])
    fresh_kind, fresh_arguments = prepare_prerequisite_dependent(core, p, state, record, replacement, small_change)
    answer = refuse(fresh_kind, "operator-1", value=replacement, cause=missing, **fresh_arguments)
    assert answer["next_action"] == completion_advice

    record_authority_decision(record, successor)
    admit_continuation(record, p, successor)
    record("intent", "operator-1", value=successor, intent_id="attempt")
    record("start", "operator-1", value=successor, intent_id="attempt")
    result_sha = record_passed_continuation(record, p, successor)
    record("review", "reviewer-1", value=successor, source=SOURCE, result_sha256=result_sha,
           verdict="accept", evidence=evidence)
    record("delivery", value=successor, evidence=evidence)
    record("disposition", value=successor, status="FINAL", resolution={"kind": "complete", "evidence": evidence})

    refuse("publish", request=raw({**dependent, "prerequisites": ["successor-work"]}))
    answer = refuse(kind, "operator-1", value=dependent, cause=superseded, **arguments)
    assert answer["next_action"] == recovery_advice
    record(fresh_kind, "operator-1", value=replacement, **fresh_arguments)
    fresh = state["requests"]["fresh-dependent"]
    admission = fresh["small_change"]["admission"] if small_change else fresh["admission"]
    assert admission["actor"] == "operator-1"
    assert state["requests"]["dependent"]["request"]["prerequisites"] == ["prior-work"]

    held = continuation_request("held-dependent", prerequisites=["unrecorded-work", "prior-work"])
    hold_kind, hold_arguments = prepare_prerequisite_dependent(core, p, state, record, held, small_change)
    answer = refuse(hold_kind, "operator-1", value=held, cause=superseded, **hold_arguments)
    assert answer["next_action"] == recovery_advice
    resolution = {"kind": "blocked", "owner": held["owner"], "next_decision": held["next_decision"],
                  "condition": "owner decision on corrected prerequisites required", "evidence": evidence}
    record("disposition", value=held, status="HOLD", resolution=resolution)
    assert state["requests"]["held-dependent"]["resolution"] == resolution
    refuse("intent", "operator-1", value=held, intent_id="held-attempt")


def exercise_uncompletable_prerequisite(core, small_change, failed, *, before_admission=None):
    p = policy()
    evidence = p["authority"]
    state, record, refuse = continuation_reducer(core, p)
    prior = continuation_request("prior-work")
    record("publish", request=raw(prior))
    record_authority_decision(record, prior)
    result = {"request_sha256": raw(prior)["sha256"], "intent_id": "prior-attempt", "outcome": "failed",
              "exit_code": 1, "source": SOURCE, "evidence": evidence}
    block = {"kind": "blocked", "owner": prior["owner"], "next_decision": prior["next_decision"],
             "condition": "owner decision required", "evidence": evidence}
    completion = {"kind": "complete", "evidence": evidence}
    if failed:
        admit_continuation(record, p, prior)
        record("intent", "operator-1", value=prior, intent_id="prior-attempt")
        record("start", "operator-1", value=prior, intent_id="prior-attempt")
        record("terminal", "operator-1", value=prior, result=raw(result))
        refuse("terminal", "operator-1", value=prior, result=raw({**result, "outcome": "passed", "exit_code": 0}))
        record("review", "reviewer-1", value=prior, source=SOURCE, result_sha256=raw(result)["sha256"],
               verdict="accept", evidence=evidence)
        record("delivery", value=prior, evidence=evidence)
        refuse("disposition", value=prior, status="FINAL", resolution=completion)
    else:
        record("disposition", value=prior, status="HOLD", resolution=block)
        refuse("intent", "operator-1", value=prior, intent_id="prior-attempt")
        refuse("terminal", "operator-1", value=prior, result=raw(result))
        refuse("resolve", value=prior, blocker_sha256=core.digest(block), resolution=completion)

    dependent = continuation_request("dependent", prerequisites=["missing-work", "prior-work"])
    kind, arguments = prepare_prerequisite_dependent(core, p, state, record, dependent, small_change)
    if before_admission is not None:
        before_admission()
    answer = refuse(kind, "operator-1", value=dependent, cause="prerequisite cannot complete", **arguments)
    assert answer["next_action"] == (
        "If canonical succession is available, record a successor for each prerequisite that cannot complete, "
        "publish a fresh dependent request with corrected prerequisites, register a fresh plan where applicable, "
        "and obtain approval. Otherwise, record a hold and escalate to the owner."
    )

    successor = continuation_request("successor-work")
    resolution = {"kind": "next", "request": raw(successor), "evidence": evidence}
    if failed:
        record("disposition", value=prior, status="FINAL", resolution=resolution)
        assert state["requests"][prior["id"]]["terminal"]["raw"] == raw(result)
    else:
        record("resolve", value=prior, blocker_sha256=core.digest(block), resolution=resolution)
        assert state["requests"][prior["id"]]["dispositions"][0]["resolution"] == block
    refuse(kind, "operator-1", value=dependent, cause="prerequisite has been superseded", **arguments)

    replacement = continuation_request("fresh-dependent", prerequisites=[successor["id"]])
    refuse("publish", request=raw({**dependent, "prerequisites": replacement["prerequisites"]}))
    fresh_kind, fresh_arguments = prepare_prerequisite_dependent(core, p, state, record, replacement, small_change)
    refuse(fresh_kind, "operator-1", value=replacement, cause="prerequisite lacks accepted delivery", **fresh_arguments)
    record_authority_decision(record, successor)
    admit_continuation(record, p, successor)
    record("intent", "operator-1", value=successor, intent_id="attempt")
    record("start", "operator-1", value=successor, intent_id="attempt")
    result_sha = record_passed_continuation(record, p, successor)
    record("disposition", value=successor, status="HOLD", resolution=block)
    refuse(fresh_kind, "operator-1", value=replacement, cause="prerequisite lacks accepted delivery", **fresh_arguments)
    record("review", "reviewer-1", value=successor, source=SOURCE, result_sha256=result_sha,
           verdict="accept", evidence=evidence)
    record("delivery", value=successor, evidence=evidence)
    record("resolve", value=successor, blocker_sha256=core.digest(block), resolution=completion)
    record(fresh_kind, "operator-1", value=replacement, **fresh_arguments)
    fresh = state["requests"][replacement["id"]]
    admission = fresh["small_change"]["admission"] if small_change else fresh["admission"]
    assert admission["actor"] == "operator-1"


@pytest.mark.parametrize("small_change", [False, True], ids=["ordinary", "small-change"])
@pytest.mark.parametrize("failed", [True, False], ids=["failed", "blocked"])
def test_uncompletable_prerequisite_advice_and_corrected_retry(core, small_change, failed):
    exercise_uncompletable_prerequisite(core, small_change, failed)


@pytest.mark.parametrize("failed", [True, False], ids=["failed", "blocked"])
def test_uncompletable_prerequisite_admissions_overlap(core, failed):
    both_admissions = Barrier(2, timeout=10)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(exercise_uncompletable_prerequisite, core, small_change, failed,
                               before_admission=both_admissions.wait) for small_change in (False, True)]
        for future in futures:
            future.result(timeout=20)


def exercise_plan_advice(core):
    p = policy()
    for denial in (None, "canonical", "plan"):
        state, record, refuse = continuation_reducer(core, p)
        value = continuation_request("work")
        record("publish", request=raw(value))
        plan = continuation_plan(record, p, value)
        if denial == "canonical":
            record_authority_decision(record, value, "deny")
        elif denial == "plan":
            record_plan_decision(record, value, plan, "deny")
        cause = "canonical request is denied" if denial == "canonical" else "small-change plan lacks approval"
        refuse("small_change_admit", "operator-1", value=value, decision_sha256="a" * 64, cause=cause, **plan)
        if denial:
            refused_cause = cause if denial == "canonical" else None
            refuse("small_change_decision", "root-1", value=value, plan_sha256=plan["plan_sha256"],
                   decision="approve", reason="approve", cause=refused_cause)
            value = continuation_request("fresh-work")
            record("publish", request=raw(value))
            plan = continuation_plan(record, p, value)
        record_plan_decision(record, value, plan)
        admit_continuation_plan(core, record, state, value, plan)
        record("intent", "operator-1", value=value, intent_id="attempt")
        assert state["requests"][value["id"]]["intent"]["id"] == "attempt"


def exercise_succession_advice(core):
    p = policy()
    for role in ("operator", "reviewer"):
        predecessor, successor = role + "-1", role + "-2"
        p["actors"][successor] = {**p["actors"][predecessor], "generation": 2}
        p["successors"][predecessor] = successor
    core.validate_policy(p)
    cause = "small-change participant is no longer current"
    for started in (False, True):
        state, record, refuse = continuation_reducer(core, p)
        value = continuation_request("work")
        record("publish", request=raw(value))
        plan = continuation_plan(record, p, value)
        record_plan_decision(record, value, plan)
        admit_continuation_plan(core, record, state, value, plan)
        role = "reviewer" if started else "operator"
        if started:
            record("intent", "operator-1", value=value, intent_id="attempt")
            record("start", "operator-1", value=value, intent_id="attempt")
            result_sha = record_passed_continuation(record, p, value)
        record("succeed", role + "-2", predecessor=role + "-1", checkpoint_sha256=core.checkpoint(p, state)["sha256"])
        if started:
            refuse("review", "reviewer-2", value=value, source=SOURCE, result_sha256=result_sha,
                   verdict="accept", evidence=p["authority"], cause=cause)
            resolution = {"kind": "blocked", "owner": "coordinator", "next_decision": "review",
                          "condition": "original reviewer rotated", "evidence": p["authority"]}
            record("disposition", value=value, status="HOLD", resolution=resolution)
            assert state["requests"]["work"]["resolution"] == resolution
            assert state["requests"]["work"]["start"]["intent_id"] == "attempt"
            refuse("intent", "operator-1", value=value, intent_id="replacement")
        else:
            refuse("intent", "operator-2", value=value, intent_id="attempt", cause=cause)
            fresh = continuation_request("fresh-work")
            record("publish", request=raw(fresh))
            fresh_plan = continuation_plan(record, p, fresh, writer="operator-2")
            record_plan_decision(record, fresh, fresh_plan)
            admit_continuation_plan(core, record, state, fresh, fresh_plan)
            record("intent", "operator-2", value=fresh, intent_id="attempt")
            assert state["requests"]["fresh-work"]["intent"]["actor"] == "operator-2"
            refuse("intent", "operator-2", value=value, intent_id="old-attempt", cause=cause)

    state, record, refuse = continuation_reducer(core, p)
    value = continuation_request("work")
    record("publish", request=raw(value))
    record_authority_decision(record, value)
    cap = p["actors"]["operator-1"]["cap_seconds"]
    record("meter", "operator-1", subject="operator-1", active_seconds=cap, open_since=None)
    gates = {gate: p["authority"] for gate in legacy.GATES}
    refuse("admit", "operator-1", value=value, source=SOURCE, gates=gates, cause="actor cumulative active cap reached")
    record("meter", "operator-1", subject="operator-1", active_seconds=cap, open_since=None)
    refuse("admit", "operator-1", value=value, source=SOURCE, gates=gates, cause="actor cumulative active cap reached")
    record("succeed", "operator-2", predecessor="operator-1", checkpoint_sha256=core.checkpoint(p, state)["sha256"])
    admit_continuation(record, p, value, "operator-2")
    assert state["requests"]["work"]["admission"]["actor"] == "operator-2"
    assert state["meters"]["operator-1"]["active_seconds"] == cap


def test_unknown_event_is_atomic_and_retry_succeeds(core):
    p = policy()
    state = core.initial_state(p)
    before = copy.deepcopy(state)
    with pytest.raises(core.LifecycleRefusal) as caught:
        core.reduce_event(p, state, event("unknown"), NOW)
    assert caught.value.code == "invalid_record"
    assert state == before
    core.reduce_event(p, state, event("publish", request=raw(request())), NOW)
    before = copy.deepcopy(state)
    bad = event("disposition", status="FINAL", resolution={"kind": "next", "request": raw(request()),
                                                          "evidence": p["authority"]}, **target())
    with pytest.raises(core.LifecycleRefusal):
        core.reduce_event(p, state, bad, NOW)
    assert state == before
    assert core.add_request(state, raw(request()), "coordinator-1") == state["requests"]["work"]


def test_boundary_checks_call_shape_without_inference_from_parameter_names(core):
    @core.boundary
    def accept(raw, root_fd, at, write):
        return raw, root_fd, at, write

    assert accept(b"payload", None, 0, "preview") == (b"payload", None, 0, "preview")
    for args, kwargs in [((b"payload",), {}), ((b"payload", None, 0, True), {"raw": b"extra"})]:
        with pytest.raises(core.LifecycleRefusal) as caught:
            accept(*args, **kwargs)
        assert caught.value.as_dict() == core.LifecycleRefusal().as_dict()


def test_boundary_refuses_variadic_registration_and_allows_fixed_retry(core):
    def variadic_positional(first, *extra):
        pytest.fail("variadic target ran")

    def variadic_keyword(first, **extra):
        pytest.fail("variadic target ran")

    def fixed(first, /, second=2, *, third, fourth=4):
        return first, second, third, fourth

    checked = []
    checks = {name: checked.append for name in ("first", "second", "third", "fourth")}
    decorate = core.boundary(checks={"first": checks["first"]})
    concurrent = Barrier(2)

    def refuse(target):
        concurrent.wait(timeout=10)
        for register in (core.boundary, decorate):
            with pytest.raises(core.LifecycleRefusal) as caught:
                register(target)
            assert caught.value.as_dict() == core.LifecycleRefusal("invalid_record").as_dict()

    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(refuse, target) for target in (variadic_positional, variadic_keyword)]
        for attempt in attempts:
            attempt.result(timeout=10)

    assert checked == []
    assert decorate(fixed)(1, third=3) == (1, 2, 3, 4)
    assert checked == [1]

    checked.clear()
    wrapped = core.boundary(fixed, checks=checks)
    assert inspect.signature(wrapped) == inspect.signature(fixed)
    assert wrapped(1, fourth=4, third=3, second=2) == (1, 2, 3, 4)
    assert checked == [1, 4, 3, 2]


@pytest.mark.parametrize("use_factory", [False, True], ids=["direct", "factory"])
def test_boundary_refuses_unknown_checker_at_registration_and_allows_retry(core, use_factory):
    def accept(value):
        local = value
        return local

    checked = []
    checks = {"value": checked.append, "local": checked.append}
    if use_factory:
        decorate = core.boundary(checks=checks)
    with pytest.raises(core.LifecycleRefusal) as caught:
        if use_factory:
            decorate(accept)
        else:
            core.boundary(accept, checks=checks)
    assert caught.value.as_dict() == core.LifecycleRefusal().as_dict()
    assert checked == []

    del checks["local"]
    assert core.boundary(accept, checks=checks)(42) == 42
    assert checked == [42]


@pytest.mark.parametrize("mutation", ["add", "remove"])
def test_boundary_factory_freezes_checks_before_decoration(core, mutation):
    def integer(value):
        if type(value) is not int:
            raise core.LifecycleRefusal()

    def accept(first, second):
        return first, second

    checks = {"first": integer, "second": integer}
    decorate = core.boundary(checks=checks)

    def mutate():
        if mutation == "add":
            checks["unknown"] = integer
        else:
            del checks["second"]

    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(mutate).result(timeout=10)

    wrapped = decorate(accept)
    with pytest.raises(core.LifecycleRefusal) as caught:
        wrapped(1, "invalid")
    assert caught.value.as_dict() == core.LifecycleRefusal().as_dict()
    assert wrapped(1, 2) == (1, 2)


def test_boundary_factory_refuses_keyword_override_and_allows_retry(core):
    checked = []

    def accept(value):
        return value

    decorate = core.boundary(checks={"value": checked.append})
    with pytest.raises(TypeError, match="unexpected keyword argument 'checks'"):
        decorate(accept, checks=None)
    assert checked == []
    assert decorate(accept)(42) == 42
    assert checked == [42]


def test_boundary_preserves_signature_defaults_supplied_order_and_refusals(core):
    checked = []

    def accept(first, second=2, *, third, fourth=4):
        return first, second, third, fourth

    checks = {name: checked.append for name in ("first", "second", "third", "fourth")}
    wrapped = core.boundary(checks=checks)(accept)
    assert inspect.signature(wrapped) == inspect.signature(accept)
    assert wrapped("first", fourth="fourth", third="third", second="second") == (
        "first", "second", "third", "fourth")
    assert checked == ["first", "fourth", "third", "second"]

    checked.clear()
    for args, kwargs in [((1, 2, 3), {}), ((1,), {}), ((1,), {"third": 3, "extra": 5}),
                         ((1,), {"first": 5, "third": 3}), ((), {"third": 3})]:
        with pytest.raises(core.LifecycleRefusal) as caught:
            wrapped(*args, **kwargs)
        assert caught.value.as_dict() == core.LifecycleRefusal().as_dict()
    assert checked == []

    assert wrapped(1, third=3) == (1, 2, 3, 4)
    assert checked == [1, 3]


def test_boundary_keeps_registered_checks_during_mutation_and_retry(core):
    entered, release = Event(), Event()

    def pause(value):
        if value == "pause":
            entered.set()
            assert release.wait(timeout=10)

    def integer(value):
        if type(value) is not int:
            raise core.LifecycleRefusal()

    def accept(first, second):
        return first, second

    checks = {"first": pause, "second": integer}
    wrapped = core.boundary(accept, checks=checks)

    with ThreadPoolExecutor(max_workers=2) as pool:
        in_flight = pool.submit(wrapped, "pause", "invalid")
        try:
            assert entered.wait(timeout=10)
            checks.clear()
            checks["first"] = integer
            concurrent = pool.submit(wrapped, "concurrent", 2)
            assert concurrent.result(timeout=10) == ("concurrent", 2)
        finally:
            release.set()
        with pytest.raises(core.LifecycleRefusal) as caught:
            in_flight.result(timeout=10)
        assert caught.value.as_dict() == core.LifecycleRefusal().as_dict()

    assert wrapped("retry", 2) == ("retry", 2)


def test_boundary_refuses_keyword_for_positional_only_parameter(core):
    @core.boundary
    def accept(value, /):
        return value

    with pytest.raises(core.LifecycleRefusal) as caught:
        accept(value=7)
    assert caught.value.as_dict() == core.LifecycleRefusal().as_dict()
    assert accept(7) == 7


def test_public_reduction_shapes_each_input_once_on_publish_and_retry(core):
    p = policy()
    state = core.initial_state(p)
    publish = event("publish", request=raw(request()))

    def count_shapes(frame, action, arg):
        if action == "call" and frame.f_code is schema_module.shape.__code__:
            shapes.append(id(frame.f_locals["value"]))

    for _ in range(2):
        shapes = []
        previous = sys.getprofile()
        try:
            sys.setprofile(count_shapes)
            assert core.reduce_event(p, state, publish, NOW) is None
        finally:
            sys.setprofile(previous)
        assert shapes == [id(p), id(state), id(publish)]

    assert state["requests"]["work"]["raw"] == publish["event"]["request"]


def test_concurrent_reductions_keep_fixed_refusals_and_allow_retry(core):
    p = policy()
    publish = event("publish", request=raw(request()))
    bad_inputs = (
        ({**p, "actors": []}, publish, NOW, "invalid_record"),
        (p, {**publish, "event": "private-input\nsecond-line"}, NOW, "invalid_record"),
        (p, {**publish, "extra": "x" * core.MAX_BYTES}, NOW, "too_large"),
        (p, publish, 0, "invalid_record"),
    )

    def attempt(bad):
        state = core.initial_state(p)
        before = copy.deepcopy(state)
        bad_policy, bad_event, bad_at, code = bad
        with pytest.raises(core.LifecycleRefusal) as caught:
            core.reduce_event(bad_policy, state, bad_event, bad_at)
        assert caught.value.as_dict() == core.LifecycleRefusal(code).as_dict()
        assert state == before
        core.reduce_event(p, state, publish, NOW)
        return state

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(attempt, bad) for bad in bad_inputs]
        states = [future.result(timeout=10) for future in futures]
    assert states == [states[0]] * len(bad_inputs)


@pytest.fixture
def journal(tmp_path, core, owner_plane):
    root = make_store(tmp_path)
    with mailbox(root) as box:
        path = root.parent / "lifecycle"
        writers = importlib.import_module("aegis_core.team_lifecycle_writers")
        writers.initialize(path, policy(), mailbox=box)
        yield writers.Lifecycle(path, mailbox=box, clock=lambda: NOW), box


def test_journal_parity_idempotency_and_checkpoint(journal, core, monkeypatch):
    reader, box = journal
    monkeypatch.setattr(legacy, "timestamp", lambda: NOW)
    legacy_path = reader.root.parent / "legacy"
    legacy.initialize(legacy_path, policy())
    old = legacy.Lifecycle(legacy_path)
    envelope = event("publish", request=raw(request()))
    assert reader.record(envelope) == old.record(envelope)
    assert reader.record(envelope) == old.record(envelope)
    assert reader.load() == old.load()
    assert reader.status() == old.status()
    assert core.checkpoint(*reader.load()) == legacy.checkpoint(*old.load())


def test_refusal_has_no_persistent_change_and_valid_retry(journal, core):
    reader, box = journal
    before = reader.load()
    with pytest.raises(core.LifecycleRefusal):
        reader.record(event("unknown"))
    assert reader.load() == before
    reader.record(event("publish", request=raw(request())))
    assert reader.load()[1]["sequence"] == 1


def test_no_host_port_is_unqualified_without_io(core, tmp_path):
    writers = importlib.import_module("aegis_core.team_lifecycle_writers")
    root = tmp_path / "absent"
    with pytest.raises(core.LifecycleRefusal) as caught:
        writers.ProtectedCanonicalEnrollmentWriter(root.as_posix(), None).initialize_reserved_genesis(None, (), None)
    assert caught.value.code == "unqualified"
    assert writers.ProtectedCanonicalBootstrapWriter(root.as_posix()).commit_initial_creation(None, None)["code"] == "unqualified"
    command = {"event_id": "decision", **target(), "decision": "approve", "reason": "approved"}
    assert writers.ProtectedCanonicalDecisionWriter(root.as_posix(), None).commit_decision(None, command)["code"] == "unqualified"
    assert not root.exists()


def test_symlink_policy_refused_then_retry(journal, core):
    reader, box = journal
    original = reader.root / "policy.json"
    saved = reader.root / "saved.json"
    original.rename(saved)
    symlink_or_skip(saved, original)
    with pytest.raises(core.LifecycleRefusal) as caught:
        reader.load()
    assert caught.value.code == "unsafe_path"
    original.unlink()
    saved.rename(original)
    assert reader.load()[1]["sequence"] == 0


def test_oversized_policy_refused_before_parse(journal, core, monkeypatch):
    reader, box = journal
    (reader.root / "policy.json").write_bytes(b"x" * (core.MAX_BYTES + 1))
    def forbidden(*args):
        pytest.fail("oversized input reached parser")
    monkeypatch.setattr(core_module, "strict_json", forbidden)
    with pytest.raises(core.LifecycleRefusal) as caught:
        reader.load()
    assert caught.value.code == "too_large"


def test_pins_are_identical_to_claim():
    # Snapshot-safe: fixed hashes, no git history dependency.
    path = Path(__file__).resolve().parents[3] / "tools" / "hierarchy_lifecycle.py"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == "c941520a185de54a2e8e3419689220cd627aab5d80ea97ea36fb09f965d28ebf"


@pytest.fixture
def decision(journal):
    """Mock only the owner-injected host boundary; this grants no native authority."""
    reader, box = journal
    writers = importlib.import_module("aegis_core.team_lifecycle_writers")
    HostError = host_module.HostAuthorityError
    class Invocation:
        event_id, actor_cid, decision_recovery_event_id = "approval", "root-1", None
    class Authority:
        canonical_root = reader.root
        current_hooks = []
        @contextmanager
        def effect_fence(self, invocation, operation):
            yield
        def require_current(self, invocation, policy, state, row):
            if row is not None and state["requests"].get(row["request"]["id"]) is not row:
                raise HostError("CANONICAL_CORRELATION_MISMATCH", "fixture canonical row mismatch")
            for hook in self.current_hooks:
                hook(invocation, policy, state, row)
        def require_decision_command(self, *args):
            for hook in hooks:
                hook(*args)
    hooks = []
    authority = Authority()
    port = SimpleNamespace(HostAuthority=Authority, HostInvocation=Invocation, HostAuthorityError=HostError)
    writer = writers.ProtectedCanonicalDecisionWriter(reader.root, authority, mailbox=box,
                                                      host_authority=port, clock=lambda: NOW)
    reader.record(event("publish", request=raw(request())))
    command = {"event_id": "approval", **target(), "decision": "approve", "reason": "approved"}
    return reader, writer, Invocation(), command, hooks


def test_protected_decision_parity_and_recovery(decision, monkeypatch):
    reader, writer, invocation, command, hooks = decision
    first = writer.commit_decision(invocation, command)
    assert first["state"] == "recorded"
    assert (first["code"], first["reason"]) == (None, "canonical decision recorded")
    recovered = writer.commit_decision(invocation, command)
    assert recovered["state"] == "recovered"
    assert recovered == legacy._decision_result(command, "recovered", receipt=first["receipt"])
    before = reader.load()
    result = writer.commit_decision(invocation, {**command, "reason": "changed"})
    assert result["code"] == "REPLAY_CONFLICT"
    assert result["reason"] and result["next_action"]
    assert reader.load() == before
    assert writer.commit_decision(invocation, command) == recovered


def test_protected_decision_envelopes_match_public_contract(decision):
    reader, writer, invocation, command, hooks = decision
    before = lifecycle_bytes(reader.root)
    base = {"schema": "aegis.protected-decision-commit/v1", "native_qualified": False,
            "event_id": "approval", "request_id": command["request_id"],
            "request_sha256": command["request_sha256"]}
    negative = dict(base, receipt=None, next_action="Reconcile original canonical evidence before retrying.")
    malformed = dict(command, request_id="not a valid id")
    assert writer.commit_decision(invocation, malformed) == dict(
        negative, request_id=None, state="refused", effect="none",
        code="INVALID_DECISION_INPUT", reason="invalid decision command",
    )

    def unknown(*args):
        raise host_module.HostAuthorityError("PROVIDER_OUTCOME_UNKNOWN", "private host detail")

    hooks.append(unknown)
    assert writer.commit_decision(invocation, command) == dict(
        negative, state="unknown", effect="possible", code="PUBLICATION_UNKNOWN",
        reason="canonical decision publication is unresolved",
    )
    hooks.clear()
    assert lifecycle_bytes(reader.root) == before

    recorded = writer.commit_decision(invocation, command)
    receipt = reader.load()[1]["receipts"]["approval"]
    success = dict(base, code=None, receipt={
        "event_id": "approval", "sequence": 2,
        "event_sha256": receipt["event_sha256"], "execution_enabled": False,
    })
    assert recorded == dict(success, state="recorded", effect="canonical_decision",
                            reason="canonical decision recorded")
    after = lifecycle_bytes(reader.root)
    assert writer.commit_decision(invocation, command) == dict(
        success, state="recovered", effect="none", reason="original canonical receipt recovered",
    )
    assert lifecycle_bytes(reader.root) == after


def test_protected_target_changed_preserves_records_and_retry(decision, core, monkeypatch):
    reader, writer, invocation, command, hooks = decision
    original = reader.root / "events"
    saved = reader.root / "saved-events"
    before = {p.name: p.read_bytes() for p in original.iterdir()}
    original_publish = writers_module.Lifecycle.publish
    def changed(self, record, root_fd, events_fd):
        original.rename(saved)
        original.mkdir(mode=0o700)
        try:
            return original_publish(self, record, root_fd, events_fd)
        finally:
            original.rmdir()
            saved.rename(original)
    monkeypatch.setattr(writers_module.Lifecycle, "publish", changed)
    result = writer.commit_decision(invocation, command)
    assert result["state"] == "refused"
    assert result["code"] == "target_changed"
    assert result["reason"] == "canonical target changed before publication"
    assert {p.name: p.read_bytes() for p in original.iterdir()} == before
    monkeypatch.setattr(writers_module.Lifecycle, "publish", original_publish)
    assert writer.commit_decision(invocation, command)["state"] == "recorded"


def test_policy_change_during_guard_refuses_publication(decision, monkeypatch):
    reader, writer, invocation, command, hooks = decision
    original = reader.root / "policy.json"
    saved = original.read_bytes()
    def changed(*args):
        original.write_text("{}")
    hooks.append(changed)
    result = writer.commit_decision(invocation, command)
    assert result["state"] == "refused"
    assert result["code"] == "target_changed"
    assert result["reason"] == "canonical target changed before publication"
    assert len(list((reader.root / "events").iterdir())) == 1
    original.write_bytes(saved)
    hooks.clear()
    assert writer.commit_decision(invocation, command)["state"] == "recorded"


def test_new_publication_exclusive_and_retry(journal, core, monkeypatch):
    reader, box = journal
    destination = reader.root / "events" / "000001.json"
    publish = store_module.Store.publish
    def occupied(self, path, raw, **options):
        if path == destination:
            destination.write_bytes(b"retained")
        return publish(self, path, raw, **options)
    monkeypatch.setattr(store_module.Store, "publish", occupied)
    with pytest.raises(core.LifecycleRefusal) as caught:
        reader.record(event("publish", request=raw(request())))
    assert caught.value.code == "exists"
    assert destination.read_bytes() == b"retained"
    destination.unlink()
    monkeypatch.setattr(store_module.Store, "publish", publish)
    assert reader.record(event("publish", request=raw(request())))["sequence"] == 1


def test_unsupported_platform_path(core, tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "descriptor_supported", lambda: False)
    with pytest.raises(MailboxRefusal) as caught:
        mailbox(tmp_path / "absent")
    assert type(caught.value) is MailboxRefusal
    assert caught.value.reason == "unsupported_platform"


@pytest.mark.parametrize("body", ["{", "{\"x\":1,\"x\":2}", "NaN", "1e999", "\"\\ud800\""])
def test_malformed_json_never_escapes_raw_exception(core, body):
    with pytest.raises(core.LifecycleRefusal) as caught:
        core.strict_json(body)
    assert caught.value.code == "invalid_record"
    assert caught.value.as_dict() == core.LifecycleRefusal().as_dict()


def test_state_encoding_has_named_64_mib_ceiling(core):
    assert core.MAX_STATE_BYTES == 64 * 1024 * 1024
    assert inspect.signature(core.encoded).parameters["limit"].default == core.MAX_STATE_BYTES
    expected = legacy.encoded({"state": "ready"})
    assert core.encoded({"state": "ready"}, limit=core.MAX_STATE_BYTES) == expected
    with pytest.raises(core.LifecycleRefusal) as caught:
        core.encoded({"state": "ready"}, limit=core.MAX_STATE_BYTES + 1)
    assert caught.value.code == "invalid_record"
    assert core.encoded({"state": "ready"}) == expected


def test_unknown_request_effect_refuses_and_retries(core):
    state = core.initial_state(policy())
    before = copy.deepcopy(state)
    with pytest.raises(core.LifecycleRefusal):
        core.add_request(state, raw({**request(), "effect": "execute-arbitrary"}), "coordinator-1")
    assert state == before
    core.add_request(state, raw(request()), "coordinator-1")
    assert len(state["requests"]) == 1


def test_concurrent_writer_refuses_then_recovers_original(journal, core, monkeypatch):
    reader, box = journal
    entered, release = Event(), Event()
    publish = store_module.Store.publish
    def paused(self, path, body, **options):
        if path.parent == reader.root / "events":
            entered.set()
            assert release.wait(timeout=5), "writer release was not signalled"
        return publish(self, path, body, **options)
    monkeypatch.setattr(store_module.Store, "publish", paused)
    envelope = event("publish", request=raw(request()))
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(reader.record, envelope)
        try:
            assert entered.wait(timeout=5), "writer did not reach publication"
            with pytest.raises(core.LifecycleRefusal) as caught:
                reader.record(envelope)
            assert caught.value.code == "busy"
        finally:
            release.set()
        receipt = first.result(timeout=5)
    assert reader.record(envelope) == receipt
    assert reader.load()[1]["sequence"] == 1


def test_invalid_policy_creates_no_root_or_checkpoint(journal, core):
    reader, box = journal
    writers = importlib.import_module("aegis_core.team_lifecycle_writers")
    for field, value in policy().items():
        malformed = {**policy(), field: [] if type(value) is dict else {}}
        with pytest.raises(core.LifecycleRefusal) as expected:
            core.validate_policy(malformed)
        path = reader.root.parent / ("invalid-policy-" + field)
        with pytest.raises(core.LifecycleRefusal) as caught:
            writers.initialize(path, malformed, mailbox=box)
        assert caught.value.as_dict() == expected.value.as_dict()
        assert not path.exists()
        writers.initialize(path, policy(), mailbox=box)
        assert writers.Lifecycle(path, mailbox=box).load()[1]["sequence"] == 0


def test_failure_after_partial_reduction_is_atomic(core):
    p = policy()
    state = core.initial_state(p)
    core.reduce_event(p, state, event("publish", request=raw(request())), NOW)
    # A successor request is added before the legacy final disposition append.
    # Corrupt only that append target to exercise rollback after candidate work.
    state["requests"]["work"]["dispositions"] = None
    following = {**request(), "id": "following", "authority": "following"}
    before = copy.deepcopy(state)
    with pytest.raises(core.LifecycleRefusal):
        core.reduce_event(p, state, event("disposition", status="FINAL", resolution={"kind": "next",
            "request": raw(following), "evidence": p["authority"]}, **target()), NOW)
    assert state == before


@pytest.fixture
def bootstrap(journal, core):
    reader, box = journal
    p = policy()
    process = {"boot_id": "00000000-0000-0000-0000-000000000001", "pid_namespace": 1, "pid": 2, "start_ticks": 3}
    channel = {"schema": "aegis.host-channel-witness/v1", "runtime_instance": process,
               "appserver_instance": process, "control_peer_instance": process, "read_pipe_inode": 1,
               "write_pipe_inode": 2, "epoch": 1, "deployment_sha256": "a" * 64,
               "runtime_executable_sha256": "b" * 64, "host_source_closure_sha256": "c" * 64,
               "role_ceiling_sha256": "d" * 64}
    runtime = SimpleNamespace(canonical_root=reader.root.parent / "protected", approved_plan_ref=p["authority"][0],
                              accepted_plan={key: p[key] for key in ("source", "actors", "current", "successors")},
                              channel_witness=channel)
    HostError = host_module.HostAuthorityError
    class Reservation:
        def __init__(self, cid, sequence):
            self.actor_cid, self.owned_runtime = cid, runtime
            actor = p["actors"][cid]
            self.witness = {"schema": "aegis.host-reservation-witness/v1", "actor_cid": cid,
                "role": actor["role"], "generation": actor["generation"], "cap_seconds": actor["cap_seconds"],
                "profile_sha256": core.digest(actor["profile"]), "channel_instance_sha256": core.digest(channel),
                "approved_plan_sha256": runtime.approved_plan_ref["sha256"], "reservation_sequence": sequence,
                "expires_monotonic_ns": 1000000000}
    class GenesisGuard:
        def __init__(self, reservations):
            self.rows = [copy.deepcopy(reservation.witness) for reservation in reservations]

        def require_reserved_genesis_current(self):
            pass

        def reserved_genesis_rows(self):
            return copy.deepcopy(self.rows)

    class Guard:
        def require_initial_identity_current(self, *args):
            pass
        def require_initial_creation_current(self, *args):
            pass
        def require_initial_creation_new(self, *args):
            pass
    class Authority:
        owned_runtime = runtime
        @contextmanager
        def bootstrap_fence(self, owned_runtime, approved_plan_ref, reservations):
            yield GenesisGuard(reservations)
    port = SimpleNamespace(HostAuthority=Authority, ReservedEnrollment=Reservation,
                           InitialCreationGuard=Guard, HostAuthorityError=HostError)
    reservations = tuple(Reservation(cid, i) for i, cid in enumerate(sorted(p["actors"]), 1))
    writers = importlib.import_module("aegis_core.team_lifecycle_writers")
    enrollment = writers.ProtectedCanonicalEnrollmentWriter(runtime.canonical_root, Authority(), mailbox=box,
                                                            host_authority=port, clock=lambda: NOW)
    return runtime, reservations, Guard(), port, enrollment, box


@pytest.mark.parametrize(("code", "reason"), [
    pytest.param("HOST_AUTHORITY_REFUSED", "current protected host authority is required", id="host-authority"),
    pytest.param("PLAN_MISMATCH", "protected bootstrap plan does not match", id="plan-mismatch"),
])
def test_enrollment_refuses_mismatched_authority_or_plan(bootstrap, code, reason):
    runtime, reservations, _, _, enrollment, box = bootstrap
    supplied_runtime, supplied_plan = runtime, runtime.approved_plan_ref
    if code == "HOST_AUTHORITY_REFUSED":
        supplied_runtime = copy.copy(runtime)
    else:
        supplied_plan = {**supplied_plan, "sha256": "e" * 64}

    with pytest.raises(writers_module.CanonicalGenesisError) as caught:
        enrollment.initialize_reserved_genesis(supplied_runtime, reservations, supplied_plan)
    refusal = caught.value.as_dict()
    assert (refusal["code"], refusal["reason"]) == (code, reason)
    assert not runtime.canonical_root.exists()

    enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    assert writers_module.Lifecycle(runtime.canonical_root, mailbox=box).load()[1]["sequence"] == 1


def test_protected_genesis_and_initial_recovery_parity(bootstrap, core, monkeypatch):
    runtime, reservations, guard, port, enrollment, box = bootstrap
    writers = importlib.import_module("aegis_core.team_lifecycle_writers")
    original_root = runtime.canonical_root
    actual = enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    snapshot = legacy.Lifecycle(original_root).initial_bootstrap()
    assert actual["policy_sha256"] == snapshot["policy_sha256"]
    assert actual["checkpoint_sha256"] == snapshot["genesis_checkpoint"]["sha256"]
    reader = writers.Lifecycle(original_root, mailbox=box)
    assert reader.initial_bootstrap() == snapshot
    with pytest.raises(writers.CanonicalGenesisError) as caught:
        enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    assert caught.value.code == "ROOT_ALREADY_EXISTS"
    assert caught.value.as_dict()["effect"] == "none"
    refusal = caught.value.as_dict()
    assert (refusal["code"], refusal["reason"]) == (
        "ROOT_ALREADY_EXISTS", "protected canonical root already exists",
    )
    writer = writers.ProtectedCanonicalBootstrapWriter(original_root, mailbox=box, host_authority=port, clock=lambda: NOW)
    first = writer.commit_initial_creation(guard, reservations[0])
    assert first["state"] == "recorded"
    recovered = writer.commit_initial_creation(guard, reservations[0])
    assert recovered["state"] == "recovered"
    assert recovered == legacy._initial_result("recovered", cid=first["actor_cid"],
                                               event_id=first["event_id"], receipt=first["receipt"])


def test_bootstrap_missing_genesis_refuses_without_mutation(journal):
    reader, box = journal
    writers = importlib.import_module("aegis_core.team_lifecycle_writers")
    with pytest.raises(writers.InitialBootstrapMissing) as caught:
        reader.initial_bootstrap()
    assert caught.value.code == "initial_genesis_required"
    assert reader.load()[1]["sequence"] == 0


@pytest.fixture(params=["initial", "decision"])
def protected_refusal_case(request, pytest_request):
    if request.param == "decision":
        reader, writer, invocation, command, hooks = pytest_request.getfixturevalue("decision")
        old = legacy.ProtectedCanonicalDecisionWriter(reader.root, writer.authority)
        return SimpleNamespace(reader=reader, writer=writer, kind="decision", hooks=hooks,
                               after_hooks=writer.authority.current_hooks,
                               call=lambda: writer.commit_decision(invocation, command),
                               legacy_call=lambda: old.commit_decision(invocation, command),
                               busy="CANONICAL_WRITER_BUSY", unknown="PUBLICATION_UNKNOWN")
    runtime, reservations, guard, port, enrollment, box = pytest_request.getfixturevalue("bootstrap")
    enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    hooks = []
    after_hooks = []

    class Guard(port.InitialCreationGuard):
        def require_initial_creation_current(self, *args):
            for hook in hooks:
                hook(*args)
        def require_initial_identity_current(self, *args):
            for hook in after_hooks:
                hook(*args)

    port = SimpleNamespace(**{**vars(port), "InitialCreationGuard": Guard})
    guard = Guard()
    writer = writers_module.ProtectedCanonicalBootstrapWriter(runtime.canonical_root, mailbox=box,
                                                               host_authority=port, clock=lambda: NOW)
    old = legacy.ProtectedCanonicalBootstrapWriter(runtime.canonical_root)
    return SimpleNamespace(reader=writers_module.Lifecycle(runtime.canonical_root, mailbox=box),
                           writer=writer, kind="initial", hooks=hooks, after_hooks=after_hooks,
                           call=lambda: writer.commit_initial_creation(guard, reservations[0]),
                           legacy_call=lambda: old.commit_initial_creation(guard, reservations[0]),
                           busy="CANONICAL_BUSY", unknown="INITIAL_CREATION_PUBLICATION_UNKNOWN")


def lifecycle_bytes(root):
    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob("*") if path.is_file()}


def test_protected_busy_refusal_has_no_effect_and_retries(protected_refusal_case, monkeypatch):
    case = protected_refusal_case
    before = lifecycle_bytes(case.reader.root)
    entered, release = Event(), Event()

    def hold():
        # This holder does not acquire the owner evidence lock.
        with legacy.writer_lock(case.reader.root):
            entered.set()
            assert release.wait(timeout=10), "contender release was not signalled"

    canonical_attempts = []
    original = store_module.Store.lock

    @contextmanager
    def observed(self, directory, *args, **options):
        canonical_attempts.append(directory)
        with original(self, directory, *args, **options):
            yield

    # The calling thread already owns the evidence transaction, so each call
    # must reach the independently held canonical exclusion.
    with case.reader.store.evidence_transaction():
        monkeypatch.setattr(store_module.Store, "lock", observed)
        with ThreadPoolExecutor(max_workers=1) as pool:
            holder = pool.submit(hold)
            try:
                assert entered.wait(timeout=10), "contender did not acquire canonical lock"
                assert (case.reader.root / ".write.lock").is_file()
                for _ in range(2):
                    answer = case.call()
                    assert (answer["state"], answer["code"], answer["effect"]) == ("refused", case.busy, "none")
                    assert answer["reason"] == legacy_refusal_reason(case.kind, case.busy)
                assert canonical_attempts == [case.reader.root, case.reader.root]
            finally:
                release.set()
            holder.result(timeout=10)
        monkeypatch.setattr(store_module.Store, "lock", original)
    assert lifecycle_bytes(case.reader.root) == before
    assert case.call()["state"] == "recorded"
    assert case.call()["state"] == "recovered"


@pytest.mark.parametrize("failure", ["busy", "too_large", "invalid_record", "io"])
def test_protected_generator_body_refusals(protected_refusal_case, monkeypatch, failure):
    case = protected_refusal_case
    before = lifecycle_bytes(case.reader.root)
    original = store_module.Store.read

    def failed(self, path, **options):
        if path == case.reader.root / "policy.json":
            if failure == "busy":
                raise BusyError(path) from None
            if failure == "io":
                raise OSError(errno.EIO, "untrusted\ninput")
            raise MailboxRefusal(failure) from None
        return original(self, path, **options)

    monkeypatch.setattr(store_module.Store, "read", failed)
    answer = case.call()
    monkeypatch.setattr(store_module.Store, "read", original)
    expected = case.busy if failure == "busy" else (
        "too_large" if case.kind == "decision" and failure == "too_large" else
        case.unknown if case.kind == "decision" else "CANONICAL_INVALID")
    assert answer["code"] == expected
    assert answer["state"] == ("unknown" if expected == case.unknown else "refused")
    if expected == "too_large":
        assert answer["reason"] == "canonical lifecycle capacity exceeded"
    assert "untrusted" not in json.dumps(answer)
    assert lifecycle_bytes(case.reader.root) == before
    assert case.call()["state"] == "recorded"


@pytest.mark.parametrize("failure", ["busy", "too_large", "io"])
def test_initial_failure_after_publication_is_unknown(bootstrap, monkeypatch, failure):
    runtime, reservations, guard, port, enrollment, box = bootstrap
    enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    writer = writers_module.ProtectedCanonicalBootstrapWriter(runtime.canonical_root, mailbox=box,
                                                               host_authority=port, clock=lambda: NOW)
    original = store_module.Store.lock
    depth = [0]

    @contextmanager
    def published_then_failed(self, path, *args, **options):
        depth[0] += 1
        try:
            with original(self, path, *args, **options):
                yield
        finally:
            depth[0] -= 1
        if depth[0]:
            return
        if failure == "busy":
            raise BusyError(path) from None
        if failure == "io":
            raise OSError(errno.EIO, "untrusted\ninput")
        raise core_module.LifecycleRefusal("too_large") from None

    monkeypatch.setattr(store_module.Store, "lock", published_then_failed)
    answer = writer.commit_initial_creation(guard, reservations[0])
    monkeypatch.setattr(store_module.Store, "lock", original)
    assert (answer["state"], answer["code"], answer["effect"]) == (
        "unknown", "INITIAL_CREATION_PUBLICATION_UNKNOWN", "possible")
    assert "untrusted" not in json.dumps(answer)
    assert writers_module.Lifecycle(runtime.canonical_root, mailbox=box).load()[1]["sequence"] == 2
    assert writer.commit_initial_creation(guard, reservations[0])["state"] == "recovered"


def test_genesis_policy_reason_matches_legacy():
    assert writers_module.CanonicalGenesisError("POLICY_INVALID").reason == legacy.CanonicalGenesisError("POLICY_INVALID").reason
    assert writers_module.CanonicalGenesisError("POLICY_INVALID").reason == "protected bootstrap evidence is invalid"


@pytest.mark.parametrize("table", ["_GENESIS_REASONS", "_INITIAL_REASONS", "_DECISION_ERRORS"])
def test_protected_writer_reason_tables_keep_every_legacy_message(table):
    old, current = getattr(legacy, table), getattr(writers_module, table)
    assert {code: current[code] for code in old} == old
    if table == "_GENESIS_REASONS":
        for code, reason in old.items():
            assert writers_module.CanonicalGenesisError(
                code, possible=(code == "GENESIS_PUBLICATION_UNKNOWN")
            ).as_dict()["reason"] == reason


def legacy_refusal_reason(kind, code):
    table = "_INITIAL_REASONS" if kind == "initial" else "_DECISION_ERRORS"
    return getattr(legacy, table)[code]


@pytest.mark.parametrize("code", [
    "HOST_AUTHORITY_REFUSED", "INITIAL_GENESIS_REQUIRED", "INITIAL_CREATION_FORBIDDEN",
    "INITIAL_CORRELATION_MISMATCH", "INITIAL_EVENT_CONFLICT", "CANONICAL_INVALID",
])
def test_initial_creation_returns_exact_legacy_refusal(bootstrap, code):
    runtime, reservations, guard, port, enrollment, box = bootstrap
    original = reservations[0]
    reservation = original
    writer = writers_module.ProtectedCanonicalBootstrapWriter(
        runtime.canonical_root, mailbox=box, host_authority=port, clock=lambda: NOW,
    )
    if code == "INITIAL_CREATION_FORBIDDEN":
        successor = original.actor_cid + "-successor"
        actor = runtime.accepted_plan["actors"][original.actor_cid]
        runtime.accepted_plan["actors"][successor] = {**actor, "generation": actor["generation"] + 1}
        runtime.accepted_plan["successors"][original.actor_cid] = successor
        reservation = port.ReservedEnrollment(successor, len(reservations) + 1)
        reservations = tuple(sorted((*reservations, reservation), key=lambda row: row.actor_cid))
    if code != "INITIAL_GENESIS_REQUIRED":
        enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)

    policy_path = runtime.canonical_root / "policy.json"
    saved_policy = None
    if code == "INITIAL_EVENT_CONFLICT":
        assert writer.commit_initial_creation(guard, original)["state"] == "recorded"
        original.witness["reservation_sequence"] += 1
    elif code == "CANONICAL_INVALID":
        saved_policy = policy_path.read_bytes()
        policy_path.write_bytes(b"{")

    supplied_guard = object() if code == "HOST_AUTHORITY_REFUSED" else guard
    supplied_writer = writer
    if code == "INITIAL_CORRELATION_MISMATCH":
        supplied_writer = writers_module.ProtectedCanonicalBootstrapWriter(
            runtime.canonical_root.with_name("other-root"), mailbox=box, host_authority=port,
        )
    before = lifecycle_bytes(runtime.canonical_root)
    answer = supplied_writer.commit_initial_creation(supplied_guard, reservation)
    assert (answer["state"], answer["code"], answer["reason"]) == (
        "refused", code, legacy_refusal_reason("initial", code),
    )
    assert lifecycle_bytes(runtime.canonical_root) == before

    if code == "INITIAL_EVENT_CONFLICT":
        original.witness["reservation_sequence"] -= 1
    if saved_policy is not None:
        policy_path.write_bytes(saved_policy)
    if code == "INITIAL_GENESIS_REQUIRED":
        enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    expected = "recovered" if code == "INITIAL_EVENT_CONFLICT" else "recorded"
    assert writer.commit_initial_creation(guard, original)["state"] == expected


@pytest.mark.parametrize("code", [
    "INVALID_DECISION_INPUT", "HOST_AUTHORITY_UNAVAILABLE", "UNAUTHORIZED_ROLE", "STALE_INVOCATION",
    "SOURCE_MISMATCH", "REQUEST_HASH_MISMATCH", "UNKNOWN_REQUEST", "BOUNDED_AUTHORITY_EXPIRED",
    "REPLAY_CONFLICT", "DECISION_CONFLICT", "CAP_REACHED",
])
def test_decision_returns_exact_legacy_refusal(decision, code):
    reader, writer, invocation, command, _ = decision
    supplied_writer, supplied_invocation, supplied_command = writer, invocation, command
    if code == "INVALID_DECISION_INPUT":
        supplied_command = {}
    elif code == "HOST_AUTHORITY_UNAVAILABLE":
        supplied_writer = writers_module.ProtectedCanonicalDecisionWriter(
            reader.root, mailbox=writer.mailbox, host_authority=writer.host,
        )
    elif code == "UNAUTHORIZED_ROLE":
        supplied_invocation = object()
    elif code == "STALE_INVOCATION":
        supplied_command = {**command, "event_id": "other-event"}
    elif code == "SOURCE_MISMATCH":
        supplied_writer = writers_module.ProtectedCanonicalDecisionWriter(
            reader.root.with_name("other-root"), writer.authority, mailbox=writer.mailbox, host_authority=writer.host,
        )
    elif code == "REQUEST_HASH_MISMATCH":
        supplied_command = {**command, "request_sha256": "0" * 64}
    elif code == "UNKNOWN_REQUEST":
        supplied_command = {**command, "request_id": "absent"}
    elif code == "BOUNDED_AUTHORITY_EXPIRED":
        supplied_writer = writers_module.ProtectedCanonicalDecisionWriter(
            reader.root, writer.authority, mailbox=writer.mailbox, host_authority=writer.host,
            clock=lambda: "2099-01-01T00:00:00.000000Z",
        )
    elif code == "CAP_REACHED":
        cap = reader.load()[0]["actors"][invocation.actor_cid]["cap_seconds"]
        reader.record(event("meter", "operator-1", subject=invocation.actor_cid, active_seconds=cap, open_since=None))
    elif code in {"REPLAY_CONFLICT", "DECISION_CONFLICT"}:
        assert writer.commit_decision(invocation, command)["state"] == "recorded"
        if code == "REPLAY_CONFLICT":
            supplied_command = {**command, "reason": "changed"}
        else:
            supplied_invocation = type(invocation)()
            supplied_invocation.event_id = "second-approval"
            supplied_command = {**command, "event_id": supplied_invocation.event_id}

    before = lifecycle_bytes(reader.root)
    answer = supplied_writer.commit_decision(supplied_invocation, supplied_command)
    assert (answer["state"], answer["code"], answer["reason"]) == (
        "refused", code, legacy_refusal_reason("decision", code),
    )
    assert lifecycle_bytes(reader.root) == before
    if code in {"REPLAY_CONFLICT", "DECISION_CONFLICT"}:
        assert writer.commit_decision(invocation, command)["state"] == "recovered"
    elif code != "CAP_REACHED":
        assert writer.commit_decision(invocation, command)["state"] == "recorded"


@pytest.mark.parametrize("entry", ["load", "initial_bootstrap", "record", "view", "transaction"])
@pytest.mark.parametrize("failure", ["busy", "too_large", "invalid_record", "io"])
def test_lifecycle_context_callers_translate_body_failures(bootstrap, core, monkeypatch, entry, failure):
    runtime, reservations, guard, port, enrollment, box = bootstrap
    enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    reader = writers_module.Lifecycle(runtime.canonical_root, mailbox=box, clock=lambda: NOW)
    writer = writers_module.ProtectedCanonicalBootstrapWriter(reader.root, mailbox=box)
    original = store_module.Store.read
    before = lifecycle_bytes(reader.root)

    def failed(self, path, **options):
        if path == reader.root / "policy.json":
            if failure == "busy":
                raise BusyError(path) from None
            if failure == "io":
                if entry == "view":
                    # The real Store normalizes OS errors at its own boundary.
                    raise MailboxRefusal("io") from None
                raise OSError(errno.EIO, "untrusted\ninput")
            raise MailboxRefusal(failure) from None
        return original(self, path, **options)

    def call():
        if entry == "view":
            with reader.view(write=True) as (root_fd, events_fd):
                return reader.store.read(reader.root / "policy.json", parent=root_fd)
        if entry == "transaction":
            with writer.transaction() as active:
                return active.load()
        if entry == "record":
            return reader.record(event("publish", request=raw(request())))
        if entry == "load":
            return reader.load()
        return reader.initial_bootstrap()

    monkeypatch.setattr(store_module.Store, "read", failed)
    with pytest.raises(core.LifecycleRefusal) as caught:
        call()
    monkeypatch.setattr(store_module.Store, "read", original)
    assert caught.value.code == failure
    assert "untrusted" not in json.dumps(caught.value.as_dict())
    assert lifecycle_bytes(reader.root) == before
    assert call() is not None


@pytest.mark.parametrize("failure", ["busy", "too_large", "invalid_record", "io"])
def test_enrollment_transaction_failure_preserves_unknown_root(bootstrap, monkeypatch, failure):
    runtime, reservations, guard, port, enrollment, box = bootstrap
    original = store_module.Store.read

    def failed(self, path, **options):
        if path == runtime.canonical_root / "policy.json":
            if failure == "busy":
                raise BusyError(path) from None
            if failure == "io":
                raise OSError(errno.EIO, "untrusted\ninput")
            raise MailboxRefusal(failure) from None
        return original(self, path, **options)

    monkeypatch.setattr(store_module.Store, "read", failed)
    with pytest.raises(writers_module.CanonicalGenesisError) as caught:
        enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    monkeypatch.setattr(store_module.Store, "read", original)
    assert (caught.value.code, caught.value.state, caught.value.effect) == (
        "GENESIS_PUBLICATION_UNKNOWN", "unknown", "possible")
    refusal = caught.value.as_dict()
    assert (refusal["code"], refusal["reason"]) == (
        "GENESIS_PUBLICATION_UNKNOWN",
        "canonical genesis may have been published; retain the original root and reservations",
    )
    assert "untrusted" not in json.dumps(caught.value.as_dict())
    before = lifecycle_bytes(runtime.canonical_root)
    assert writers_module.Lifecycle(runtime.canonical_root, mailbox=box).load()[1]["sequence"] == 0
    with pytest.raises(writers_module.CanonicalGenesisError) as retry:
        enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    assert retry.value.code == "ROOT_ALREADY_EXISTS"
    assert lifecycle_bytes(runtime.canonical_root) == before


@pytest.mark.parametrize("failure", ["busy", "too_large", "invalid_record", "io"])
def test_protected_mid_publication_failure_is_unknown(protected_refusal_case, monkeypatch, failure):
    case = protected_refusal_case
    before = lifecycle_bytes(case.reader.root)
    original = store_module.Store.publish

    def failed(self, path, body, **options):
        if failure == "busy":
            raise BusyError(path) from None
        if failure == "io":
            raise OSError(errno.EIO, "untrusted\ninput")
        raise MailboxRefusal(failure) from None

    monkeypatch.setattr(store_module.Store, "publish", failed)
    answer = case.call()
    monkeypatch.setattr(store_module.Store, "publish", original)
    # A store-level exception has no proof of where publication stopped.
    code = case.unknown
    assert answer["code"] == code
    assert answer["state"] == ("refused" if code == "too_large" else "unknown")
    assert lifecycle_bytes(case.reader.root) == before
    assert "untrusted" not in json.dumps(answer)
    assert case.call()["state"] == "recorded"


@pytest.mark.parametrize("failure", ["host", "unrelated_cause"])
def test_protected_host_failures_keep_identity(protected_refusal_case, monkeypatch, failure):
    case = protected_refusal_case
    before = lifecycle_bytes(case.reader.root)

    def failed(*args):
        if failure == "host":
            raise case.writer.host.HostAuthorityError("STALE_INVOCATION", "untrusted\ninput")
        raise ValueError("untrusted\ninput") from FileExistsError("untrusted")

    monkeypatch.setattr(host_module, "HostAuthority", case.writer.host.HostAuthority)
    if case.kind == "decision":
        monkeypatch.setattr(host_module, "HostInvocation", case.writer.host.HostInvocation)
    else:
        monkeypatch.setattr(host_module, "InitialCreationGuard", case.writer.host.InitialCreationGuard)
        monkeypatch.setattr(host_module, "ReservedEnrollment", case.writer.host.ReservedEnrollment)
    case.hooks.append(failed)
    old = case.legacy_call()
    answer = case.call()
    case.hooks.clear()
    expected = ("STALE_INVOCATION" if failure == "host" else case.unknown) if case.kind == "decision" else (
        "HOST_AUTHORITY_REFUSED" if failure == "host" else "CANONICAL_INVALID")
    assert answer["code"] == expected
    if failure == "host":
        assert {key: answer[key] for key in old} == old
    assert lifecycle_bytes(case.reader.root) == before
    assert "untrusted" not in json.dumps(answer)
    assert case.call()["state"] == "recorded"


@pytest.mark.parametrize("failure", ["busy", "too_large", "io"])
def test_protected_exit_failure_after_retained_publication(protected_refusal_case, monkeypatch, failure):
    case = protected_refusal_case
    before = case.reader.load()[1]["sequence"]
    original = store_module.Store.lock
    depth = [0]

    @contextmanager
    def published_then_failed(self, path, *args, **options):
        depth[0] += 1
        try:
            with original(self, path, *args, **options):
                yield
        finally:
            depth[0] -= 1
        if depth[0]:
            return
        assert case.reader.load()[1]["sequence"] == before + 1
        if failure == "busy":
            raise BusyError(path) from None
        raise MailboxRefusal(failure) from None

    monkeypatch.setattr(store_module.Store, "lock", published_then_failed)
    answer = case.call()
    monkeypatch.setattr(store_module.Store, "lock", original)
    assert (answer["state"], answer["code"], answer["effect"]) == ("unknown", case.unknown, "possible")
    assert answer["reason"] == legacy_refusal_reason(case.kind, case.unknown)
    assert case.reader.load()[1]["sequence"] == before + 1
    assert case.call()["state"] == "recovered"


@pytest.mark.parametrize("entry", ["read_view", "write_view", "transaction"])
def test_host_error_crosses_storage_contexts_unchanged(journal, entry):
    reader, box = journal
    before = lifecycle_bytes(reader.root)
    error = host_module.HostAuthorityError("STALE_INVOCATION", "untrusted\ninput")
    writer = writers_module.ProtectedCanonicalDecisionWriter(reader.root, mailbox=box)
    context = writer.transaction() if entry == "transaction" else reader.view(write=entry == "write_view")
    with pytest.raises(host_module.HostAuthorityError) as caught:
        with context:
            raise error
    assert caught.value is error
    assert lifecycle_bytes(reader.root) == before
    assert reader.record(event("publish", request=raw(request())))["sequence"] == 1


def test_decision_preflight_size_refusal_has_no_effect(decision, monkeypatch):
    reader, writer, invocation, command, hooks = decision
    before = lifecycle_bytes(reader.root)
    original = writers_module.Lifecycle.publish
    limit = core_module.MAX_BYTES
    entered = []

    def limited(self, record, root_fd, events_fd):
        entered.append(record["sequence"])
        monkeypatch.setattr(core_module, "MAX_BYTES", 1)
        try:
            return original(self, record, root_fd, events_fd)
        finally:
            monkeypatch.setattr(core_module, "MAX_BYTES", limit)

    monkeypatch.setattr(writers_module.Lifecycle, "publish", limited)
    answer = writer.commit_decision(invocation, command)
    monkeypatch.setattr(writers_module.Lifecycle, "publish", original)
    assert entered == [2]
    assert (answer["state"], answer["code"], answer["effect"]) == ("refused", "too_large", "none")
    assert answer["reason"] == "canonical lifecycle capacity exceeded"
    assert lifecycle_bytes(reader.root) == before
    assert writer.commit_decision(invocation, command)["state"] == "recorded"


def test_protected_host_error_after_publication_matches_legacy(protected_refusal_case, monkeypatch):
    case = protected_refusal_case
    before = case.reader.load()[1]["sequence"]
    error = case.writer.host.HostAuthorityError("STALE_INVOCATION", "untrusted\ninput")

    def after_publication(*args):
        if case.reader.load()[1]["sequence"] == before + 1:
            raise error

    monkeypatch.setattr(host_module, "HostAuthority", case.writer.host.HostAuthority)
    if case.kind == "decision":
        monkeypatch.setattr(host_module, "HostInvocation", case.writer.host.HostInvocation)
    else:
        monkeypatch.setattr(host_module, "InitialCreationGuard", case.writer.host.InitialCreationGuard)
        monkeypatch.setattr(host_module, "ReservedEnrollment", case.writer.host.ReservedEnrollment)
    case.after_hooks.append(after_publication)
    old = case.legacy_call()
    assert (old["state"], old["code"], old["effect"]) == ("unknown", case.unknown, "possible")
    assert case.reader.load()[1]["sequence"] == before + 1
    # Restore this fixture's appended leaf so both implementations see the
    # same original canonical input. No tracked file or history is involved.
    (case.reader.root / "events" / ("%06d.json" % (before + 1))).unlink()
    answer = case.call()
    case.after_hooks.clear()
    assert {key: answer[key] for key in old} == old
    assert "untrusted" not in json.dumps(answer)
    assert case.reader.load()[1]["sequence"] == before + 1
    assert case.call()["state"] == "recovered"


def test_measure_legacy_policy_limit_delta(core):
    """MEASURE gate: source accepts this policy; bounded core refuses it."""
    value = policy()
    value["actors"]["operator-1"]["profile"]["tools"] = ["read"] * 10001
    assert legacy.validate_policy(value) == value
    assert len(legacy.encoded(value)) < legacy.MAX_BYTES
    with pytest.raises(core.LifecycleRefusal) as caught:
        core.validate_policy(value)
    assert caught.value.code == "invalid_policy"
    assert caught.value.field == "schema"


def test_initialize_directory_sync_failure_rolls_back_and_retries(journal, core, monkeypatch):
    reader, box = journal
    path = reader.root.parent / "durable-initialization"
    parent = path.parent.stat()
    def failed(fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == (parent.st_dev, parent.st_ino):
            raise OSError(errno.EIO, "fixture directory sync failure")
        return os.fsync(fd)
    monkeypatch.setattr(writers_module, "os", SimpleNamespace(fstat=os.fstat, fsync=failed))
    with pytest.raises(core.LifecycleRefusal) as caught:
        writers_module.initialize(path, policy(), mailbox=box)
    assert caught.value.code == "io"
    assert not path.exists()
    monkeypatch.setattr(writers_module, "os", os)
    writers_module.initialize(path, policy(), mailbox=box)
    assert writers_module.Lifecycle(path, mailbox=box).load()[1]["sequence"] == 0


def test_small_change_approval_start_review_parity(core):
    p = policy()
    left, right = legacy.initial_state(p), core.initial_state(p)
    plan = {"schema": legacy.SMALL_CHANGE_PLAN, "request": raw(request()), "plan": {
        "request_sha256": raw(request())["sha256"], "projects": ["alpha"],
        "writing_lanes": [{"lane": "work", "writer": "operator-1"}], "path_scopes": [request()["paths"]],
        "checks": ["unit"], "reviewer": "reviewer-1", "shared_interface_change": False,
        "migration": False, "governance_change": False, "budget_expansion": False, "scope_certain": True}}
    proposal = raw(plan)
    participants = {"writer": {"cid": "operator-1", "generation": 1}, "reviewer": {"cid": "reviewer-1", "generation": 1}}
    def apply(envelope):
        assert legacy.reduce_event(p, left, envelope, NOW) == core.reduce_event(p, right, envelope, NOW)
        assert left == right
        assert legacy.checkpoint(p, left) == core.checkpoint(p, right)
    apply(event("publish", request=raw(request())))
    apply(event("small_change_plan", proposal=proposal, participants=participants, **target()))
    apply(event("small_change_decision", "root-1", plan_sha256=proposal["sha256"], decision="approve", reason="approved", **target()))
    decision_sha = legacy.digest(left["requests"]["work"]["small_change"]["decisions"][-1])
    apply(event("small_change_admit", "operator-1", plan_sha256=proposal["sha256"], decision_sha256=decision_sha,
        source=SOURCE, participants=participants, checks=[{"check": "unit", "recipe": "unit", "recipes_sha256": "f" * 64,
        "evidence": p["authority"]}], gates={name: p["authority"] for name in legacy.GATES | {"reviewer"}}, **target()))
    assert core.small_change_approval(right, right["requests"]["work"]) == legacy.small_change_approval(left, left["requests"]["work"])
    apply(event("intent", "operator-1", intent_id="attempt-1", **target()))
    apply(event("start", "operator-1", intent_id="attempt-1", **target()))
    apply(event("terminal", "operator-1", result=raw({"request_sha256": target()["request_sha256"], "intent_id": "attempt-1",
        "outcome": "passed", "exit_code": 0, "source": SOURCE, "evidence": p["authority"]}), **target()))
    assert core.small_change_review(p, right, right["requests"]["work"], "reviewer-1") is None
    result_sha = left["requests"]["work"]["terminal"]["sha256"]
    apply(event("review", "reviewer-1", result_sha256=result_sha, source=SOURCE, verdict="accept", evidence=p["authority"], **target()))
    apply(event("delivery", evidence=p["authority"], **target()))
    apply(event("disposition", status="FINAL", resolution={"kind": "complete", "evidence": p["authority"]}, **target()))


def test_loaded_transaction_requires_exclusion_and_preserves_state_on_failure(journal, core):
    reader, box = journal
    p, state = reader.load()
    before = copy.deepcopy(state)
    envelope = event("publish", request=raw(request()))
    with pytest.raises(core.LifecycleRefusal):
        reader.record_under_lock(envelope, p, state)
    assert state == before
    with reader.view(write=True) as fds:
        p, state, _ = reader.replay(*fds)
        before = copy.deepcopy(state)
        with pytest.raises(core.LifecycleRefusal):
            reader.record_under_lock(event("unknown"), p, state)
        assert state == before
        receipt = reader.record_under_lock(envelope, p, state)
        assert state["sequence"] == receipt["sequence"] == 1
    assert reader.record(envelope) == receipt


def public_entries():
    """Discover definitions and inherited product methods, never a named example list."""
    for module in (core_module, writers_module):
        origins = {module.__name__}
        if module is core_module:
            origins.add(schema_module.__name__)
        for name, value in inspect.getmembers(module):
            if name.startswith("_") or getattr(value, "__module__", None) not in origins:
                continue
            if inspect.isfunction(value):
                yield module, None, name, value
            elif inspect.isclass(value):
                yield module, value, name, value
                for method, function in inspect.getmembers(value, inspect.isfunction):
                    if not method.startswith("_") and function.__module__ in origins:
                        yield module, value, method, function


def test_public_exports_resolve_and_cover_definitions():
    for module in (core_module, writers_module):
        exported = module.__all__
        assert len(set(exported)) == len(exported)
        assert all(not name.startswith("_") and hasattr(module, name) for name in exported)
        definitions = {name for owner, cls, name, function in public_entries()
                       if owner is module and (cls is None or function is cls)}
        assert definitions <= set(exported)


def test_moved_lifecycle_schema_names_keep_original_objects(core):
    assert core.LifecycleRefusal is schema_module.LifecycleRefusal
    assert core.require is schema_module.require
    assert core.policy_field is schema_module.policy_field
    assert core._CONTINUATION_REASONS is schema_module.CONTINUATION_REASONS
    assert core._actor_for is schema_module.actor_for
    assert core._initial_channel is schema_module.initial_channel
    assert core._initial_process is schema_module.initial_process
    assert core._shape is schema_module.shape
    assert core._ID_MAPS is schema_module.ID_MAPS
    assert core._LIST_FIELDS is schema_module.LIST_FIELDS
    assert core._MAP_FIELDS is schema_module.MAP_FIELDS
    assert core._NULL_MAPS is schema_module.NULL_MAPS
    assert core._STRING_FIELDS is schema_module.STRING_FIELDS
    assert core.GATES is schema_module.GATES
    assert core.INITIAL_ENVELOPE is schema_module.INITIAL_ENVELOPE
    assert core.JOURNAL is schema_module.JOURNAL
    assert core.MAX_BYTES is schema_module.MAX_BYTES
    assert core.MAX_EVENTS is schema_module.MAX_EVENTS
    assert core.MAX_REQUESTS is schema_module.MAX_REQUESTS
    assert core.MAX_STATE_BYTES is schema_module.MAX_STATE_BYTES
    assert core.OPTIONAL_ROLES is schema_module.OPTIONAL_ROLES
    assert core.PERMISSIONS is schema_module.PERMISSIONS
    assert core.POLICY is schema_module.POLICY
    assert core.PROVIDER_STATES is schema_module.PROVIDER_STATES
    assert core.REQUEST is schema_module.REQUEST
    assert core.REQUEST_INSPECTION is schema_module.REQUEST_INSPECTION
    assert core.ROLES is schema_module.ROLES
    assert core.SMALL_CHANGE_PLAN is schema_module.SMALL_CHANGE_PLAN
    assert core.UINT64 is schema_module.UINT64
    assert core.ZERO is schema_module.ZERO


def test_shared_lifecycle_permissions_are_immutable(core):
    permissions = core.PERMISSIONS
    assert permissions is schema_module.PERMISSIONS
    assert permissions == legacy.PERMISSIONS
    assert permissions["succeed"] is core.ROLES is schema_module.ROLES
    assert core.OPTIONAL_ROLES is schema_module.OPTIONAL_ROLES
    assert core.ROLES == legacy.ROLES
    assert core.OPTIONAL_ROLES == legacy.OPTIONAL_ROLES

    start = Barrier(2, timeout=5)

    def check_admission():
        p = policy()
        state = core.initial_state(p)
        expected = legacy.initial_state(p)
        denied = event("publish", "operator-1", request=raw(request()))
        allowed = event("publish", request=raw(request()))
        start.wait()
        for _ in range(2):
            with pytest.raises(core.LifecycleRefusal, match="^lifecycle refused: invalid_record$") as caught:
                core.reduce_event(p, state, denied, NOW)
            assert caught.value.code == "invalid_record"
            assert state == expected
        assert core.reduce_event(p, state, allowed, NOW) == legacy.reduce_event(p, expected, allowed, NOW)
        assert state == expected

    with ThreadPoolExecutor(max_workers=1) as pool:
        admission = pool.submit(check_admission)
        start.wait()
        original = permissions["publish"]
        try:
            with pytest.raises(TypeError):
                permissions["publish"] = {"operator"}
        finally:
            if permissions["publish"] is not original:
                permissions["publish"] = original

        for roles in (*schema_module.PERMISSIONS.values(), schema_module.OPTIONAL_ROLES):
            assert "temporary-role" not in roles
            try:
                with pytest.raises(AttributeError, match="has no attribute 'add'"):
                    roles.add("temporary-role")
            finally:
                if "temporary-role" in roles:
                    roles.remove("temporary-role")
        admission.result(timeout=5)

    assert permissions == legacy.PERMISSIONS
    assert core.OPTIONAL_ROLES == legacy.OPTIONAL_ROLES


def test_schema_labels_remain_valid_actor_and_request_identifiers(core):
    """Identifier-map keys are data, even when they spell schema field names."""
    labels = set(policy()) | set(request()) | set(policy()["actors"]["root-1"]) | set(legacy.initial_state(policy()))
    for label in sorted(labels):
        if legacy.SLUG.fullmatch(label) is None:
            continue
        p = policy()
        p["actors"][label] = p["actors"].pop("root-1")
        p["current"]["root"] = label
        left, right = legacy.initial_state(p), core.initial_state(p)
        assert left == right
        value = {**request(), "id": label, "authority": label}
        envelope = event("publish", request=raw(value))
        envelope["custody"]["cid"] = label
        assert legacy.reduce_event(p, left, envelope, NOW) == core.reduce_event(p, right, envelope, NOW)
        assert core.checkpoint(p, right) == legacy.checkpoint(p, left)


def test_finish_refusal_preserves_state_and_allows_retry(core):
    state = core.initial_state(policy())
    before = copy.deepcopy(state)
    with pytest.raises(core.LifecycleRefusal):
        writers_module.Lifecycle.finish(state, {"sequence": 1})
    assert state == before
    envelope = event("publish", request=raw(request()))
    record = {"sequence": 1, "envelope": envelope, "event_sha256": core.digest(envelope)}
    receipt = writers_module.Lifecycle.finish(state, record)
    assert state["sequence"] == receipt["sequence"] == 1


def test_empty_lane_shape_refuses_and_retry_succeeds(core):
    p = policy()
    state = core.initial_state(p)
    row = core.add_request(state, raw(request()), "coordinator-1")
    participants = {"writer": {"cid": "operator-1", "generation": 1},
                    "reviewer": {"cid": "reviewer-1", "generation": 1}}
    plan = {"writing_lanes": [], "reviewer": "reviewer-1"}
    with pytest.raises(core.LifecycleRefusal):
        core.small_change_participants(p, state, row, plan, participants)
    plan["writing_lanes"] = [{"lane": "work", "writer": "operator-1"}]
    assert core.small_change_participants(p, state, row, plan, participants) is None


def test_initial_and_targeted_dispatch_ownership(core):
    from aegis_core import team_lifecycle_initial as initial

    assert initial.__all__ == ["reduce_initial"]
    assert core._reduce_initial is initial.reduce_initial
    assert "event_fields" in schema_module.__all__
    assert core._event_fields is schema_module.event_fields
    assert set(core.__all__) == set("""
        INITIAL_ENVELOPE JOURNAL LifecycleRefusal MAX_BYTES MAX_EVENTS POLICY SHA256 SLUG
        active_seconds actor_for add_request approved_authority boundary bounded_tree checkpoint covered
        delegated_decision digest encoded evidence fields initial_key initial_state inspect_request
        matching parse_time policy_field provider_handle raw_value reduce_event require resolve_row
        safe_path small_change_approval small_change_event small_change_execution small_change_participant
        small_change_participants small_change_review small_change_started source strict_json target
        unknown_effect validate_association validate_mapping validate_observation validate_policy validate_request
    """.split())
    source = inspect.getsource(core)
    lifecycle = ast.parse(source)
    schema = ast.parse(inspect.getsource(schema_module))
    bootstrap = ast.parse(inspect.getsource(initial))
    trees = (lifecycle, schema, bootstrap)
    for tree, owner, name in ((bootstrap, initial, "reduce_initial"), (schema, schema_module, "event_fields")):
        definitions = [node for module in trees for node in ast.walk(module)
                       if isinstance(node, ast.FunctionDef) and node.name.lstrip("_") == name]
        assert len(definitions) == 1 and definitions[0] in tree.body
        aliases = [(node.module, alias.asname) for node in lifecycle.body if isinstance(node, ast.ImportFrom)
                   for alias in node.names if alias.name == name]
        assert aliases == [(owner.__name__, "_" + name)]
        forbidden = {core.__name__}
        if tree is schema:
            forbidden.add(initial.__name__)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(alias.name not in forbidden for alias in node.names)
            if isinstance(node, ast.ImportFrom):
                module = ("aegis_core." if node.level else "") + (node.module or "")
                assert module not in forbidden
                assert all(module.rstrip(".") + "." + alias.name not in forbidden for alias in node.names)

    # Detect a second inline implementation even under a different name.
    assert [tree for tree in trees for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and n.value == "initial-genesis"] == [bootstrap]
    targeted = set(legacy.PERMISSIONS) - {"publish", "meter", "succeed"}
    assert [tree for tree in trees for n in ast.walk(tree) if isinstance(n, ast.Dict)
            and targeted == {k.value for k in n.keys if isinstance(k, ast.Constant)}] == [schema]
    # Without a module object there is no qualified call: both owners come in by name only.
    owners = {initial.__name__, schema_module.__name__}
    for node in ast.walk(lifecycle):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            prefix = "" if isinstance(node, ast.Import) else (
                ("aegis_core." if node.level else "") + (node.module or "")).rstrip(".") + "."
            assert owners.isdisjoint(prefix + alias.name for alias in node.names)
    dispatch, = [n for n in lifecycle.body if isinstance(n, ast.FunctionDef) and n.name == "_reduce_event"]

    def only_call(name):
        call, = [n for n in ast.walk(lifecycle) if isinstance(n, ast.Call)
                 and name in (getattr(n.func, "id", None), getattr(n.func, "attr", None))]
        assert isinstance(call.func, ast.Name) and call in ast.walk(dispatch)
        return call

    def only_use(name):
        # Neither an alias, nor an attribute, nor a name kept as text leads to the owner's function.
        uses = [n for n in ast.walk(lifecycle) if name.lstrip("_") in (
            str(getattr(n, "id", "")).lstrip("_"), str(getattr(n, "attr", "")).lstrip("_"),
            n.value.lstrip("_") if isinstance(n, ast.Constant) and isinstance(n.value, str) else "")]
        call = only_call(name)
        assert uses == [call.func]
        return call

    leaving = [n for n in dispatch.body if isinstance(n, ast.If) and isinstance(n.body[-1], ast.Return)]
    # Every type outside these branches goes on to the field check; the dispatch has no other way out.
    assert [n for n in ast.walk(dispatch) if isinstance(n, ast.Return)] == [n.body[-1] for n in leaving]
    assert [ast.unparse(n.test) for n in leaving[1:]] == ["kind == 'publish'", "kind == 'meter'", "kind == 'succeed'"]
    assert leaving[0] is dispatch.body[0] and len(leaving[0].body) == 1
    bootstrap_call = only_use("_reduce_initial")
    assert leaving[0].body[0].value is bootstrap_call
    # The bootstrap reducer takes no check of its own: the caller's check goes in with the bound evidence reader.
    assert {kw.arg: ast.unparse(kw.value) for kw in bootstrap_call.keywords} == {
        "digest": "digest", "evidence": "partial(evidence, path_check=path_check)", "initial_key": "_initial_key"}
    after = dispatch.body[dispatch.body.index(leaving[-1]) + 1:]
    assert after[0].value is only_use("_event_fields") and after[1].value is only_call("_target")
    assert after[-1].value is only_call("_request_effect")
    assert len(source.splitlines()) <= 940


def assert_invalid_reduction(core, p, state, envelope):
    before = copy.deepcopy(state)
    with pytest.raises(core.LifecycleRefusal) as caught:
        core.reduce_event(p, state, envelope, NOW)
    assert caught.value.code == "invalid_record"
    assert str(caught.value) == "lifecycle refused: invalid_record"
    assert state == before


def genesis_envelope(runtime, reservations):
    return {"schema": legacy.INITIAL_ENVELOPE, "id": "initial-genesis",
            "event": {"type": "initial_reservations", "approved_plan": runtime.approved_plan_ref,
                      "channel_witness": runtime.channel_witness,
                      "reservations": [copy.deepcopy(item.witness) for item in reservations]}}


def test_genesis_reservations_are_atomic_and_detached(bootstrap, core):
    runtime, reservations, *_ = bootstrap
    for fault in ("duplicate", "order", "profile_sha256", "approved_plan_sha256"):
        p = policy()
        state = core.initial_state(p)
        envelope = genesis_envelope(runtime, reservations)
        bad = copy.deepcopy(envelope)
        rows = bad["event"]["reservations"]
        if fault == "duplicate":
            rows[-1]["reservation_sequence"] = rows[0]["reservation_sequence"]
        elif fault == "order":
            rows[-2], rows[-1] = rows[-1], rows[-2]
        else:
            rows[-1][fault] = "e" * 64
        assert_invalid_reduction(core, p, state, bad)
        expected = legacy.initial_state(p)
        legacy.reduce_event(p, expected, copy.deepcopy(envelope), NOW)
        assert core.reduce_event(p, state, envelope, NOW) is None
        assert state == expected
        assert_invalid_reduction(core, p, state, envelope)
        envelope["event"]["reservations"][-1]["generation"] += 1
        assert state == expected
        assert core.checkpoint(p, state) == legacy.checkpoint(p, expected)


def journal_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def journal_digest(value):
    return hashlib.sha256(journal_json(value)).hexdigest()


def assert_journal_transition(reader, p, prior, envelope):
    record = {"schema": legacy.JOURNAL, "sequence": prior["sequence"] + 1, "previous": prior["head"],
              "policy_sha256": journal_digest(p), "at": NOW, "envelope": envelope,
              "event_sha256": journal_digest(envelope)}
    path = reader.root / "events" / ("%06d.json" % record["sequence"])
    assert path.read_bytes() == journal_json(record) + b"\n"
    expected = copy.deepcopy(prior)
    legacy.reduce_event(p, expected, envelope, NOW)
    receipt = legacy.Lifecycle.finish(expected, record)
    loaded, state = reader.load()
    assert state["head"] == journal_digest(record)
    assert (loaded, state) == (p, expected)
    assert core_module.checkpoint(loaded, state) == legacy.checkpoint(p, expected)
    return receipt


def test_initial_creation_key_spend_and_recovery(bootstrap, core):
    runtime, reservations, guard, port, enrollment, box = bootstrap
    enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    reader = writers_module.Lifecycle(runtime.canonical_root, mailbox=box)
    p, prior = reader.load()
    genesis = genesis_envelope(runtime, reservations)
    receipt = assert_journal_transition(reader, p, legacy.initial_state(p), genesis)
    witness = reservations[0].witness
    cid = witness["actor_cid"]
    value = {key: witness[key] for key in ("actor_cid", "role", "generation", "profile_sha256",
        "cap_seconds", "channel_instance_sha256", "approved_plan_sha256")}
    value.update(type="initial_creation", genesis_event_sha256=receipt["event_sha256"],
                 reservation_set_sha256=journal_digest(genesis["event"]["reservations"]),
                 reservation_witness_sha256=journal_digest(witness))
    envelope = {"schema": legacy.INITIAL_ENVELOPE, "id": core.initial_key(p, cid), "event": value}
    missing = copy.deepcopy(prior)
    missing["initial_bootstrap"]["reservations"].pop(0)
    assert_invalid_reduction(core, p, missing, envelope)
    state = copy.deepcopy(prior)
    assert_invalid_reduction(core, p, state, {**envelope, "id": "other-key"})
    expected = copy.deepcopy(prior)
    legacy.reduce_event(p, expected, copy.deepcopy(envelope), NOW)
    supplied = copy.deepcopy(envelope)
    assert core.reduce_event(p, state, supplied, NOW) is None
    supplied["event"]["generation"] += 1
    assert state == expected
    assert_invalid_reduction(core, p, state, envelope)

    writer = writers_module.ProtectedCanonicalBootstrapWriter(
        reader.root, mailbox=box, host_authority=port, clock=lambda: NOW)
    first = writer.commit_initial_creation(guard, reservations[0])
    assert first["state"] == "recorded"
    assert first["receipt"] == assert_journal_transition(reader, p, prior, envelope)
    saved = lifecycle_bytes(reader.root)
    recovered = writer.commit_initial_creation(guard, reservations[0])
    assert recovered["state"] == "recovered" and recovered["receipt"] == first["receipt"]
    assert lifecycle_bytes(reader.root) == saved


def test_targeted_field_refusal_and_retry(core):
    p = policy()
    state, expected = core.initial_state(p), legacy.initial_state(p)

    def apply(envelope):
        legacy.reduce_event(p, expected, copy.deepcopy(envelope), NOW)
        assert core.reduce_event(p, state, envelope, NOW) is None
        assert state == expected
        assert core.checkpoint(p, state) == legacy.checkpoint(p, expected)

    apply(event("publish", request=raw(request())))
    assert_invalid_reduction(core, p, state, event("read", "router-1", reason="extra", **target()))
    assert_invalid_reduction(core, p, state, event("decision", "root-1", decision="approve", **target()))
    apply(event("read", "router-1", **target()))
    assert state["requests"]["work"]["read"] == {"actor": "router-1", "generation": 1, "at": NOW}
    apply(event("decision", "root-1", decision="approve", reason="approved", **target()))


def test_ordinary_events_carry_no_genesis(bootstrap, core):
    runtime, reservations, *_ = bootstrap
    p, genesis = policy(), genesis_envelope(runtime, reservations)
    state = core.initial_state(p)
    core.reduce_event(p, state, event("publish", request=raw(request())), NOW)
    for kind, actor in (("read", "router-1"), ("wait", "operator-1"), ("meter", "operator-1")):
        assert_invalid_reduction(core, p, state, event(kind, actor, envelope=genesis, **target()))
        assert_invalid_reduction(core, p, state, {**event(kind, actor, **target()), "event": genesis["event"]})
    # The same record is valid by itself: only its place in an ordinary event was refused.
    assert core.reduce_event(p, state, genesis, NOW) is None and "initial_bootstrap" in state


def test_every_targeted_type_proves_fields_and_target_before_its_effect(core, monkeypatch):
    names, = [n for n in ast.walk(ast.parse(inspect.getsource(schema_module.event_fields))) if isinstance(n, ast.Dict)]
    fields = ast.literal_eval(names)
    assert set(fields) == set(legacy.PERMISSIONS) - {"publish", "meter", "succeed"}
    p, reached = policy(), []
    p["actors"]["decider-1"] = {**copy.deepcopy(p["actors"]["root-1"]), "role": "decider"}
    p["current"]["decider"] = "decider-1"
    state = core.initial_state(p)
    core.reduce_event(p, state, event("publish", request=raw(request())), NOW)
    # The effect refuses nothing here, so a refusal comes from the checks before it.
    monkeypatch.setattr(core_module, "_request_effect", lambda _policy, _state, row, event, *_rest, path_check:
                        reached.append((event["type"], row["request"]["id"])))
    for kind, extra in fields.items():
        actor = next(cid for role, cid in sorted(p["current"].items()) if role in legacy.PERMISSIONS[kind])
        # Values of the right shape: the entry's shape check must not answer in place of the field check.
        payload = {**{name: {} if name in schema_module.MAP_FIELDS else "value" for name in extra}, **target()}
        for fault in ({"unchecked": True}, {"request_sha256": "0" * 64}, {"request_id": "other"}):
            assert_invalid_reduction(core, p, state, event(kind, actor, **{**payload, **fault}))
        assert reached == []
        assert core.reduce_event(p, state, event(kind, actor, **payload), NOW) is None
        assert reached == [(kind, "work")]
        reached.clear()


def test_targeted_successor_rolls_back_before_retry(core):
    p = policy()
    state = core.initial_state(p)
    core.reduce_event(p, state, event("publish", request=raw(request())), NOW)
    following = {**request(), "id": "following", "authority": "following"}
    change = event("disposition", status="FINAL", resolution={"kind": "next",
                   "request": raw(following), "evidence": p["authority"]}, **target())
    # An absent list passes shape validation. The append fails after adding the successor.
    del state["requests"]["work"]["dispositions"]
    core.validate_mapping(state)
    assert_invalid_reduction(core, p, state, change)
    state["requests"]["work"]["dispositions"] = []
    assert core.reduce_event(p, state, change, NOW) is None
    assert state["requests"]["following"]["request"] == following
    assert len(state["requests"]["work"]["dispositions"]) == 1


def test_journal_record_bytes_and_head(journal):
    reader, _ = journal
    for envelope in (event("publish", request=raw(request())), event("read", "router-1", **target()),
                     event("decision", "root-1", decision="approve", reason="approved", **target())):
        p, prior = reader.load()
        first = reader.record(envelope)
        assert first == assert_journal_transition(reader, p, prior, envelope)
        saved = lifecycle_bytes(reader.root)
        assert reader.record(envelope) == first
        assert lifecycle_bytes(reader.root) == saved


def test_missing_reservation_shape_refuses_atomically_then_retries(bootstrap, core):
    runtime, reservations, guard, port, enrollment, box = bootstrap
    enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
    reader = writers_module.Lifecycle(runtime.canonical_root, mailbox=box)
    p, state = reader.load()
    witness, snapshot = reservations[0].witness, reader.initial_bootstrap()
    value = {key: witness[key] for key in ("actor_cid", "role", "generation", "profile_sha256",
        "cap_seconds", "channel_instance_sha256", "approved_plan_sha256")}
    value.update(type="initial_creation", genesis_event_sha256=snapshot["genesis_receipt"]["event_sha256"],
        reservation_set_sha256=core.digest(snapshot["reservations"]), reservation_witness_sha256=core.digest(witness))
    envelope = {"schema": core.INITIAL_ENVELOPE, "id": core.initial_key(p, witness["actor_cid"]), "event": value}
    retained = state["initial_bootstrap"]["reservations"]
    state["initial_bootstrap"]["reservations"] = []
    before = copy.deepcopy(state)
    with pytest.raises(core.LifecycleRefusal):
        core.reduce_event(p, state, envelope, NOW)
    assert state == before
    state["initial_bootstrap"]["reservations"] = retained
    assert core.reduce_event(p, state, envelope, NOW) is None


def test_decoded_terminal_outcome_types_refuse_atomically_and_retry(core):
    p, state = policy(), core.initial_state(policy())
    prefix = [event("publish", request=raw(request())),
        event("decision", "root-1", decision="approve", reason="approved", **target()),
        event("admit", "operator-1", source=SOURCE, gates={gate: p["authority"] for gate in legacy.GATES}, **target()),
        event("intent", "operator-1", intent_id="attempt-1", **target()),
        event("start", "operator-1", intent_id="attempt-1", **target())]
    for envelope in prefix:
        core.reduce_event(p, state, envelope, NOW)
    result = {"request_sha256": target()["request_sha256"], "intent_id": "attempt-1", "outcome": "passed",
              "exit_code": 0, "source": SOURCE, "evidence": p["authority"]}
    for outcome in ([], {}, None, 0, False):
        before = copy.deepcopy(state)
        with pytest.raises(core.LifecycleRefusal) as caught:
            core.reduce_event(p, state, event("terminal", "operator-1", result=raw({**result, "outcome": outcome}), **target()), NOW)
        assert caught.value.code == "invalid_record"
        assert state == before
    core.reduce_event(p, state, event("terminal", "operator-1", result=raw(result), **target()), NOW)
    assert state["requests"]["work"]["terminal"]["value"]["outcome"] == "passed"


def policy_wrong_shapes(value):
    """Mutate every populated JSON position to an incompatible JSON shape."""
    yield object()
    if isinstance(value, (dict, list)):
        yield None
        yield [] if isinstance(value, dict) else {}
        for key in value if isinstance(value, dict) else range(len(value)):
            item = value[key]
            replacements = ({}, []) if not isinstance(item, (dict, list)) else (None,)
            for replacement in replacements:
                changed = copy.deepcopy(value)
                changed[key] = replacement
                yield changed
            if isinstance(item, (dict, list)):
                for replacement in policy_wrong_shapes(item):
                    changed = copy.deepcopy(value)
                    changed[key] = replacement
                    yield changed


@pytest.fixture
def pytest_request(request):
    return request


@pytest.mark.parametrize("entry", list(public_entries()),
                         ids=lambda entry: entry[0].__name__ + "." +
                         ((entry[1].__name__ + ".") if entry[1] is not None else "") + entry[2])
def test_generated_public_wrong_types(entry, pytest_request, tmp_path):
    module, cls, name, function = entry
    p = policy()
    successor = copy.deepcopy(p["actors"]["root-1"])
    successor["generation"] = 2
    p["actors"]["root-2"], p["successors"]["root-1"] = successor, "root-2"
    state = core_module.initial_state(p)
    row = core_module.add_request(state, raw(request_value := request()), "coordinator-1")
    envelope = event("publish", request=raw(request_value))
    seeds = dict(policy=p, state=state, row=row, value=p if name == "validate_policy" else raw(request_value),
        raw=raw(request_value), envelope=envelope, event=envelope["event"], mark={"actor": "operator-1", "generation": 1, "at": NOW},
        cid="operator-1", publisher="coordinator-1", at=NOW, name="schema", role="operator", expected="operator-1",
        condition=True, message="", function=lambda: None, scope=request_value["paths"], path=request_value["paths"][0],
        binding={"cid": "operator-1", "generation": 1}, participants={"writer": {"cid": "operator-1", "generation": 1},
        "reviewer": {"cid": "reviewer-1", "generation": 1}}, resolution={"kind": "blocked", "evidence": p["authority"],
        "owner": "coordinator", "next_decision": "review", "condition": "blocked"}, code="ROOT_ALREADY_EXISTS" if cls is writers_module.CanonicalGenesisError else "invalid_record")
    signature = inspect.signature(function)
    if not signature.parameters:
        assert isinstance(function(), core_module.LifecycleRefusal)
        return
    values = {parameter: seeds.get(parameter, spec.default if spec.default is not inspect.Parameter.empty else None)
              for parameter, spec in signature.parameters.items()}
    if "self" in values:
        if cls is writers_module.Lifecycle:
            values["self"] = pytest_request.getfixturevalue("journal")[0]
        elif issubclass(cls, core_module.LifecycleRefusal):
            values["self"] = cls(seeds["code"])
        else:
            values["self"] = cls((tmp_path / "unqualified").as_posix())
    if "mailbox" in values or "store" in values:
        reader, box = pytest_request.getfixturevalue("journal")
        values.update({key: value for key, value in dict(mailbox=box, store=box.store,
                      root=reader.root, path=reader.root / "policy.json").items() if key in values})
    # Host objects are owner-injected capabilities; the native method's public
    # data/refusal boundary is tested with its absent-port context.
    opaque = {"authority", "host_authority", "clock"}
    for parameter in signature.parameters:
        if parameter in opaque:
            continue
        variants = list(policy_wrong_shapes(values[parameter])) if name == "validate_policy" else [object()]
        if not (name in {"encoded", "digest"} and parameter == "value"):
            for malformed in (None, [], {}, 0, False, "untrusted-input"):
                if type(malformed) is type(values[parameter]):
                    continue
                if malformed is None and signature.parameters[parameter].default is None:
                    continue
                if parameter in {"root", "path"} and isinstance(malformed, str):
                    continue
                variants.append(malformed)
        for malformed in variants:
            supplied = copy.copy(values)
            supplied[parameter] = malformed
            try:
                answer = function(**supplied)
                if hasattr(answer, "__enter__"):
                    with answer:
                        answer = None
            except (core_module.LifecycleRefusal, MailboxRefusal) as error:
                answer = error.as_dict()
            if isinstance(answer, core_module.LifecycleRefusal):
                answer = answer.as_dict()
            assert isinstance(answer, dict), (name, parameter)
            assert answer.get("state", answer.get("status")) in {"refused", "unknown"}, (name, parameter)
            assert answer.get("code") and answer.get("reason") and answer.get("next_action"), (name, parameter)
            json.dumps(answer, sort_keys=True)


def tree_nodes(value):
    if isinstance(value, dict):
        return 1 + sum(1 + tree_nodes(child) for child in value.values())
    if isinstance(value, list):
        return 1 + sum(map(tree_nodes, value))
    return 1


def capacity_envelopes(state, budget):
    """Generate actual node-limit crossings, including receipt-only growth."""
    for index, width in itertools.product(range(20), (255,)):
        value = {**request(), "id": "request-%d" % index, "authority": "request-%d" % index,
                 "paths": request()["paths"] * 256,
                 "prerequisites": ["prior-%d" % item for item in range(256)]}
        value["continuation"] = {**value["continuation"], "members": [
            {"id": "member-%d" % item, "sha256": "a" * 64, "phase": "validation", "operation": "tests"}
            for item in range(width)]}
        envelope = event("publish", identifier="insert-%d" % index, request=raw(value))
        projected = copy.deepcopy(state)
        legacy.reduce_event(policy(), projected, envelope, NOW)
        if budget == "receipts" and tree_nodes(projected) > 32768:
            value["paths"], value["prerequisites"] = request()["paths"], []
            value["continuation"]["members"] = []
            base = copy.deepcopy(state)
            legacy.reduce_event(policy(), base, event("publish", request=raw(value)), NOW)
            members, extras = divmod(32765 - tree_nodes(base), 9)
            assert 0 <= members <= 255 and 0 <= extras <= 256
            value["prerequisites"] = ["prior-%d" % item for item in range(extras)]
            value["continuation"]["members"] = [
                {"id": "member-%d" % item, "sha256": "a" * 64, "phase": "validation", "operation": "tests"}
                for item in range(members)]
            envelope["event"]["request"] = raw(value)
            projected = copy.deepcopy(state)
            legacy.reduce_event(policy(), projected, envelope, NOW)
            assert tree_nodes(projected) == 32765
        yield envelope


@pytest.mark.parametrize("budget", list(itertools.chain(("nodes", "receipts"), ("genesis",))))
def test_generated_state_sequences(decision, core, monkeypatch, budget, pytest_request):
    if budget == "genesis":
        runtime, reservations, guard, port, enrollment, box = pytest_request.getfixturevalue("bootstrap")
        original = copy.deepcopy(runtime.accepted_plan)
        witnesses = [copy.deepcopy(reservation.witness) for reservation in reservations]
        p = {"schema": core.POLICY, "authority": [runtime.approved_plan_ref], **runtime.accepted_plan}
        remaining = 32700 - tree_nodes(p)
        for actor in p["actors"].values():
            count = min(10000 - len(actor["profile"]["tools"]), remaining)
            actor["profile"]["tools"].extend(["read"] * count)
            remaining -= count
        assert remaining == 0 and core.validate_policy(p) == p
        for reservation in reservations:
            reservation.witness["profile_sha256"] = core.digest(p["actors"][reservation.actor_cid]["profile"])
        with pytest.raises(writers_module.CanonicalGenesisError) as caught:
            enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
        assert caught.value.code == "POLICY_INVALID" and not runtime.canonical_root.exists()
        refusal = caught.value.as_dict()
        assert (refusal["code"], refusal["reason"]) == (
            "POLICY_INVALID", "protected bootstrap evidence is invalid",
        )
        runtime.accepted_plan = original
        for reservation, witness in zip(reservations, witnesses):
            reservation.witness = witness
        enrollment.initialize_reserved_genesis(runtime, reservations, runtime.approved_plan_ref)
        assert writers_module.Lifecycle(runtime.canonical_root, mailbox=box).load()[1]["sequence"] == 1
        return
    reader, writer, invocation, command, hooks = decision
    assert writer.commit_decision(invocation, command)["state"] == "recorded"
    with reader.view(write=True) as fds:
        p, state, _ = reader.replay(*fds)
        saved = copy.deepcopy(state)
        original_publish = store_module.Store.publish
        def failed_publication(self, *args, **kwargs):
            raise OSError(errno.EIO, "fixture publication failure")
        monkeypatch.setattr(store_module.Store, "publish", failed_publication)
        try:
            with pytest.raises(core.LifecycleRefusal) as caught:
                reader.record_under_lock(event("read", "router-1", identifier="io-retry", **target()), p, state)
        finally:
            monkeypatch.setattr(store_module.Store, "publish", original_publish)
        assert caught.value.code == "io" and state == saved
        assert store_module.Store.publish is original_publish
        reader.record_under_lock(event("read", "router-1", identifier="io-retry", **target()), p, state)
        for envelope in (event("admit", "operator-1", source=SOURCE,
                              gates={gate: p["authority"] for gate in legacy.GATES}, **target()),
                         event("intent", "operator-1", intent_id="attempt", **target()),
                         event("start", "operator-1", intent_id="attempt", **target()),
                         event("terminal", "operator-1", result=raw({"request_sha256": target()["request_sha256"],
                               "intent_id": "attempt", "outcome": "passed", "exit_code": 0,
                               "source": SOURCE, "evidence": p["authority"]}), **target())):
            receipt = reader.record_under_lock(envelope, p, state)
            assert state["sequence"] == receipt["sequence"]
        expected = copy.deepcopy(state)
        foreign = event("meter", "operator-1", identifier="foreign", subject="operator-1", active_seconds=0, open_since=None)
        record = {"schema": core.JOURNAL, "sequence": state["sequence"] + 1, "previous": state["head"],
                  "policy_sha256": core.digest(p), "at": NOW, "envelope": foreign, "event_sha256": core.digest(foreign)}
        path = reader.root / "events" / ("%06d.json" % record["sequence"])
        path.write_bytes(core.encoded(record) + b"\n")
        with pytest.raises(core.LifecycleRefusal) as caught:
            reader.record_under_lock(event("read", "router-1", identifier="retry", **target()), p, state)
        assert caught.value.code == "target_changed" and state == expected
    assert writers_module.Lifecycle(reader.root, mailbox=writer.mailbox).load()[1]["sequence"] == record["sequence"]
    reader.record(event("read", "router-1", identifier="retry", **target()))
    with reader.view(write=True) as fds:
        p, state, _ = reader.replay(*fds)
        values = capacity_envelopes(state, budget)
        refused = False
        for envelope in values:
            before = {path.name: path.read_bytes() for path in (reader.root / "events").iterdir()}
            saved = copy.deepcopy(state)
            try:
                reader.record_under_lock(envelope, p, state)
            except core.LifecycleRefusal as error:
                assert error.code == "too_large"
                assert state == saved
                assert {path.name: path.read_bytes() for path in (reader.root / "events").iterdir()} == before
                refused = True
                break
        assert refused, "generated sequence never crossed the retained budget"
        reader.record_under_lock(event("meter", "operator-1", identifier="valid-retry", subject="operator-1", active_seconds=0, open_since=None), p, state)
        expected = copy.deepcopy(state)
    assert writers_module.Lifecycle(reader.root, mailbox=writer.mailbox).load() == (p, expected)


@pytest.mark.parametrize("suffix", ["a\\b", "space name", "part/" * 129 + "leaf"])
def test_inert_path_references_keep_legacy_characters_with_bounds(core, tmp_path, suffix):
    if os.name == "nt":
        pytest.skip("POSIX inert-path spelling parity")
    path = (tmp_path / suffix).as_posix()
    p, value = policy(), request()
    p["authority"][0]["path"], value["paths"] = path, [path]
    assert legacy.validate_policy(p) == p
    assert legacy.validate_request(raw(value)) == value
    proposal = {"schema": legacy.SMALL_CHANGE_PLAN, "request": raw(value), "plan": {
        "request_sha256": raw(value)["sha256"], "projects": ["alpha"],
        "writing_lanes": [{"lane": "work", "writer": "operator-1"}], "path_scopes": [[path]],
        "checks": ["unit"], "reviewer": "reviewer-1", "shared_interface_change": False,
        "migration": False, "governance_change": False, "budget_expansion": False, "scope_certain": True}}
    expected = legacy.inspect_request(proposal)
    if suffix.startswith("part/"):
        # Inert spellings still have a fixed component budget.
        for function, argument, code in ((core_module.validate_policy, p, "invalid_policy"),
                                         (core_module.validate_request, raw(value), "unsafe_path"),
                                         (core_module.inspect_request, proposal, "unsafe_path")):
            with pytest.raises(core.LifecycleRefusal) as caught:
                function(argument)
            assert caught.value.code == code
            assert path not in json.dumps(caught.value.as_dict())
        for cls in (writers_module.ProtectedCanonicalEnrollmentWriter, writers_module.ProtectedCanonicalBootstrapWriter,
                    writers_module.ProtectedCanonicalDecisionWriter):
            with pytest.raises(core.LifecycleRefusal) as caught:
                cls(path)
            assert caught.value.code == "unsafe_path"
            assert cls(tmp_path / "bounded-retry").root == tmp_path / "bounded-retry"
        return
    assert core.validate_policy(p) == p
    assert core.validate_request(raw(value)) == value
    assert core.inspect_request(proposal) == expected
    for cls in (writers_module.ProtectedCanonicalEnrollmentWriter, writers_module.ProtectedCanonicalBootstrapWriter,
                writers_module.ProtectedCanonicalDecisionWriter):
        assert cls(path).root == Path(path)


def test_inert_root_character_rules_apply_only_when_opened(journal, core):
    reader, box = journal
    if os.name == "nt":
        pytest.skip("POSIX inert-path spelling parity")
    root = reader.root.parent / "a\\b"
    assert legacy.Lifecycle(root).root == root
    inert = writers_module.Lifecycle(root, mailbox=box)
    assert inert.root == root
    with pytest.raises(core.LifecycleRefusal) as caught:
        inert.load()
    assert caught.value.code == "unsafe_path"
    with pytest.raises(core.LifecycleRefusal) as caught:
        writers_module.initialize(root, policy(), mailbox=box)
    assert caught.value.code == "unsafe_path" and not root.exists()
    retry = root.parent / "bounded-root-retry"
    writers_module.initialize(retry, policy(), mailbox=box)
    assert writers_module.Lifecycle(retry, mailbox=box).load()[1]["sequence"] == 0


def test_long_bounded_history_replays_and_publishes_like_legacy(journal, core, monkeypatch):
    reader, box = journal
    monkeypatch.setattr(legacy, "timestamp", lambda: NOW)
    old_root = reader.root.parent / "legacy-long-history"
    legacy.initialize(old_root, policy())
    old = legacy.Lifecycle(old_root)
    p, state = old.load()
    value = raw(request())
    assert core.validate_request(value) == legacy.validate_request(value)
    total = (old_root / "policy.json").stat().st_size
    former_limit = 64 * 1024 * 1024
    # Build bounded fixtures in one pass; public readers/writers below exercise
    # the real journal without quadratic fixture publication/replay work.
    for sequence in range(1, core.MAX_EVENTS):
        envelope = event("publish", identifier="history-%06d" % sequence, request=value)
        record = {"schema": core.JOURNAL, "sequence": sequence, "previous": state["head"],
                  "policy_sha256": legacy.digest(p), "at": NOW, "envelope": envelope,
                  "event_sha256": legacy.digest(envelope)}
        body = legacy.encoded(record) + b"\n"
        if total + len(body) > former_limit:
            break
        # JSON whitespace belongs to the wire record, not the resulting state.
        # Leave less than one canonical record before the old cap, so the next
        # ordinary append (without padding) must cross it.
        padding = min(800000, max(0, former_limit - total - len(body) - 100))
        body = body[:-1] + b" " * padding + b"\n"
        assert len(body) <= core.MAX_BYTES
        legacy.reduce_event(p, state, envelope, NOW)
        legacy.Lifecycle.finish(state, record)
        for root in (old_root, reader.root):
            (root / "events" / ("%06d.json" % sequence)).write_bytes(body)
        total += len(body)
    else:
        pytest.fail("bounded history did not reach the former cumulative limit")
    assert len(state["requests"]) == 1
    core.bounded_tree(state, limit=core.MAX_STATE_BYTES, ascii_strings=True)
    with reader.view(write=True) as fds:
        loaded_policy, loaded_state, _ = reader.replay(*fds)
        assert (loaded_policy, loaded_state) == old.load() == (p, state)
        assert reader.record_under_lock(envelope, loaded_policy, loaded_state) == old.record(envelope)
    assert total + len(body) > former_limit
    restarted = writers_module.Lifecycle(reader.root, mailbox=box, clock=lambda: NOW)
    with restarted.view(write=True) as fds:
        p, state, _ = restarted.replay(*fds)
        assert (p, state) == old.load()
        # A malformed record still refuses atomically after the old cap.
        before = copy.deepcopy(state)
        with pytest.raises(core.LifecycleRefusal) as caught:
            restarted.record_under_lock(event("unknown", identifier="invalid-after-long-history"), p, state)
        assert caught.value.code == "invalid_record" and state == before
        assert not (reader.root / "events" / ("%06d.json" % (state["sequence"] + 1))).exists()
        retry = event("meter", "operator-1", identifier="retry-after-long-history",
                      subject="operator-1", active_seconds=0, open_since=None)
        assert restarted.record_under_lock(retry, p, state) == old.record(retry)
        assert (p, state) == old.load()


def test_replay_retains_only_bounded_state_and_history_fingerprints():
    """Structural memory check: no retained record bodies or aggregate cap."""
    tree = ast.parse(inspect.getsource(writers_module))
    lifecycle = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Lifecycle")
    replay = next(node for node in lifecycle.body if isinstance(node, ast.FunctionDef) and node.name == "replay")
    loop = next(node for node in replay.body if isinstance(node, ast.For))
    reads = [node for node in ast.walk(loop) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and node.func.attr == "read"]
    assert len(reads) == 1
    limit = next(keyword.value for keyword in reads[0].keywords if keyword.arg == "limit")
    assert ast.dump(limit) == ast.dump(ast.parse("domain.MAX_BYTES", mode="eval").body)
    mutations = [node for node in ast.walk(loop) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and node.func.attr in {"append", "extend", "update"}]
    assert len(mutations) == 1
    assert ast.dump(mutations[0]) == ast.dump(ast.parse("snapshot.append((path.name, hashlib.sha256(raw).hexdigest()))", mode="eval").body)
    retained = [node.targets[0].attr for node in ast.walk(replay) if isinstance(node, ast.Assign)
                and len(node.targets) == 1 and isinstance(node.targets[0], ast.Attribute)]
    assert retained == ["snapshot"]
    assert not {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} & {"_MAX_HISTORY_BYTES", "retained_bytes", "remaining"}


class LifecyclePathLike(os.PathLike):
    def __init__(self, value):
        self.value = value

    def __fspath__(self):
        return self.value


def lifecycle_path_input(kind, spelling):
    if kind in {"str", "Path", "PurePosixPath", "bytes"}:
        return {"str": spelling, "Path": Path(spelling), "PurePosixPath": PurePosixPath(spelling),
                "bytes": os.fsencode(spelling)}[kind]
    binding, result = kind.split("-")
    value = {"str": spelling, "bytes": os.fsencode(spelling), "list": [], "none": None, "int": 1}[result]

    class StaticPathLike(os.PathLike):
        @staticmethod
        def __fspath__():
            return value

    class ClassPathLike(os.PathLike):
        @classmethod
        def __fspath__(cls):
            return value

    return {"pathlike": LifecyclePathLike(value), "static": StaticPathLike(), "class": ClassPathLike()}[binding]


PATHLIKE_KINDS = ("str", "Path", "PurePosixPath", "bytes", *(
    binding + "-" + result for binding, result in itertools.product(
        ("pathlike", "static", "class"), ("str", "bytes", "list", "none", "int"))))


def valid_pathlike_kind(kind):
    return kind in {"str", "Path", "PurePosixPath"} or kind.endswith("-str")


@pytest.mark.parametrize("kind,entry", itertools.product(
    PATHLIKE_KINDS,
    ("safe_path", "covered", *(name for module, cls, name, function in public_entries()
                    if module is writers_module and function is cls and "root" in inspect.signature(function).parameters))))
def test_generated_pathlike_inputs(core, tmp_path, kind, entry, pytest_request):
    spelling = (tmp_path / "pathlike-root").as_posix()
    value = lifecycle_path_input(kind, spelling)
    old = getattr(legacy, entry)
    new = getattr(core_module, entry) if entry in {"safe_path", "covered"} else getattr(writers_module, entry)
    old_options = {"authority": None} if "authority" in inspect.signature(old).parameters else {}
    new_options = {"mailbox": pytest_request.getfixturevalue("journal")[1]} if entry == "Lifecycle" else {}
    if entry == "covered":
        for left, right in (([value], spelling), ([spelling], value)):
            if valid_pathlike_kind(kind):
                assert new(left, right) is old(left, right)
            else:
                with pytest.raises(TypeError):
                    old(left, right)
                with pytest.raises(core.LifecycleRefusal) as caught:
                    new(left, right)
                assert caught.value.code == "invalid_record"
                assert spelling not in json.dumps(caught.value.as_dict())
                assert new([spelling], spelling) is True
        return
    if valid_pathlike_kind(kind):
        left, right = old(value, **old_options), new(value, **new_options)
        assert (left if entry == "safe_path" else left.root) == (right if entry == "safe_path" else right.root) == Path(spelling)
    else:
        with pytest.raises(TypeError):
            old(value, **old_options)
        with pytest.raises(core.LifecycleRefusal) as caught:
            new(value, **new_options)
        assert caught.value.code == "invalid_record"
        assert spelling not in json.dumps(caught.value.as_dict())
        retried = new(spelling, **new_options)
        assert (retried if entry == "safe_path" else retried.root) == Path(spelling)
    assert not Path(spelling).exists()


@pytest.mark.parametrize("kind,entry", itertools.product(
    PATHLIKE_KINDS,
    ("initialize", "load_json")))
def test_generated_opened_pathlike_inputs(journal, core, kind, entry):
    reader, box = journal
    if entry == "initialize":
        old_path, new_path = (reader.root.parent / name for name in ("legacy-pathlike", "core-pathlike"))
        old_args, new_args, options = (policy(),), (policy(),), {"mailbox": box}
    else:
        old_path = new_path = reader.root / "policy.json"
        old_args, new_args, options = (), (), {"store": box.store}
    old_value = lifecycle_path_input(kind, old_path.as_posix())
    new_value = lifecycle_path_input(kind, new_path.as_posix())
    new = getattr(writers_module, entry)
    def old(value):
        # The pinned initializer receives Path from its CLI/callers, whereas
        # pinned load_json and constructors perform their own Path conversion.
        return getattr(legacy, entry)(Path(value) if entry == "initialize" else value, *old_args)
    if valid_pathlike_kind(kind):
        assert new(new_value, *new_args, **options) == old(old_value)
    else:
        with pytest.raises(TypeError):
            old(old_value)
        with pytest.raises(core.LifecycleRefusal) as caught:
            new(new_value, *new_args, **options)
        assert caught.value.code == "invalid_record"
        assert str(new_path) not in json.dumps(caught.value.as_dict())
        if entry == "initialize":
            assert not new_path.exists() and not old_path.exists()
        assert new(str(new_path), *new_args, **options) == old(str(old_path))
    if entry == "initialize":
        assert writers_module.Lifecycle(new_path, mailbox=box).load() == legacy.Lifecycle(old_path).load()


def lifecycle_path_call(entry, value, reader, box):
    if entry == "safe_path":
        return core_module.safe_path(value)
    if entry == "covered_target":
        return core_module.covered([reader.root.as_posix()], value)
    if entry == "covered_scope":
        return core_module.covered([value], reader.root.as_posix())
    if entry == "load_json":
        return writers_module.load_json(value, store=box.store)
    if entry == "initialize":
        return writers_module.initialize(value, policy(), mailbox=box)
    return getattr(writers_module, entry)(value, mailbox=box)


@pytest.mark.parametrize("entry,kind,shape", itertools.product(
    ("safe_path", "covered_target", "covered_scope", "initialize", "load_json", *(
        name for module, cls, name, function in public_entries()
        if module is writers_module and function is cls and "root" in inspect.signature(function).parameters)),
    ("str", "pathlike-str", "static-str", "class-str"), ("components", "byte_length")))
def test_generated_deep_paths_refuse_before_ancestor_or_io(journal, core, monkeypatch, entry, kind, shape):
    reader, box = journal
    spelling = "/" + ("a/" * 50000 if shape == "components" else "a" * 32768)
    value = lifecycle_path_input(kind, spelling)
    observed = {"allow": False, "parents": 0, "io": 0}

    class ObservedPath(type(reader.root)):
        @property
        def parents(self):
            observed["parents"] += 1
            assert observed["allow"], "ancestor expansion preceded lexical bounds"
            return super().parents

        def is_symlink(self):
            observed["io"] += 1
            assert observed["allow"], "filesystem access preceded lexical bounds"
            return super().is_symlink()

    monkeypatch.setattr(core_module, "Path", ObservedPath)
    with pytest.raises(core.LifecycleRefusal) as caught:
        lifecycle_path_call(entry, value, reader, box)
    assert caught.value.code == "unsafe_path"
    assert observed["parents"] == observed["io"] == 0
    assert spelling not in json.dumps(caught.value.as_dict())
    assert not list((reader.root / "events").iterdir())

    def refuse_again(_):
        with pytest.raises(core.LifecycleRefusal) as error:
            lifecycle_path_call(entry, lifecycle_path_input(kind, spelling), reader, box)
        return error.value.code

    with box.store.evidence_transaction():
        with ThreadPoolExecutor(max_workers=3) as pool:
            assert list(pool.map(refuse_again, range(3))) == ["unsafe_path"] * 3
    assert observed["parents"] == observed["io"] == 0
    observed["allow"] = True
    retry = reader.root / "policy.json" if entry == "load_json" else reader.root.parent / "bounded-retry"
    result = lifecycle_path_call(entry, lifecycle_path_input(kind, retry.as_posix()), reader, box)
    if entry == "load_json":
        assert result == policy()
    elif entry == "initialize":
        assert writers_module.Lifecycle(retry, mailbox=box).load()[1]["sequence"] == 0
    elif entry.startswith("covered_"):
        assert result is False
    else:
        assert (result if entry == "safe_path" else result.root) == retry


def test_generated_pathlike_conversions_are_isolated_across_threads(journal, core):
    reader, box = journal
    entries = ("safe_path", "covered_target", "covered_scope", "load_json", *(
        name for module, cls, name, function in public_entries()
        if module is writers_module and function is cls and "root" in inspect.signature(function).parameters))
    cases = list(enumerate(itertools.product(("pathlike-str", "static-str", "class-str"), entries)))

    def convert(case):
        index, (kind, entry) = case
        path = reader.root / "policy.json" if entry == "load_json" else reader.root.parent / ("parallel-%d" % index)
        with pytest.raises(core.LifecycleRefusal) as caught:
            lifecycle_path_call(entry, lifecycle_path_input(kind.replace("-str", "-bytes"), path.as_posix()), reader, box)
        assert caught.value.code == "invalid_record"
        result = lifecycle_path_call(entry, lifecycle_path_input(kind, path.as_posix()), reader, box)
        if entry == "load_json":
            assert result == policy()
        elif entry.startswith("covered_"):
            assert result is False
        else:
            assert (result if entry == "safe_path" else result.root) == path
        return index

    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(convert, cases)) == list(range(len(cases)))
    assert reader.load()[1]["sequence"] == 0


def path_limit_input(kind, reference):
    base = reference.as_posix()

    class Misleading(str):
        def __str__(self):
            return base

    if kind == "backslash":
        return reference.parent.as_posix() + "/a\\b"
    if kind in {"str", "Path", "PurePosixPath", "pathlike-str", "static-str", "class-str"}:
        return lifecycle_path_input(kind, base)
    if kind in {"surrogate", "surrogate_path", "surrogate_windows"}:
        value = reference.parent.as_posix() + "/\udcffchild"
        return {"surrogate": value, "surrogate_path": Path(value), "surrogate_windows": PureWindowsPath(value)}[kind]
    if kind in {"absolute_reset", "windows_absolute_reset"}:
        cls = PurePosixPath if kind == "absolute_reset" else PureWindowsPath
        return cls("a" * 20000, "b" * 20000, base)
    if kind == "misleading_deep":
        return Misleading("/" + "a/" * 50000)
    if kind in {"pure_deep", "windows_deep"}:
        cls = PurePosixPath if kind == "pure_deep" else PureWindowsPath
        return cls("/" + "a/" * 50000, base)
    if kind == "windows_bounded":
        return PureWindowsPath(base)
    if "bytes" in kind:
        prefix = reference.parent.as_posix() + "/"
        remaining = 32768 - len(prefix.encode("utf-8"))
        tail = "z" * remaining if kind.startswith("ascii") else "é" * (remaining // 2) + "z" * (remaining % 2)
        return prefix + tail + ("x" if kind.endswith("over") else "")
    count = 128 - len(reference.parts) + int(kind.endswith("over"))
    value = reference.joinpath(*(["a"] * count))
    return PurePosixPath(value) if kind.startswith("pure_") else value.as_posix()


def call_path_consumer(entry, value, reader, box, *, old=False):
    wire = str.__str__(os.fspath(value))
    if entry in {"evidence", "validate_policy", "validate_request", "plan_paths", "replay"}:
        p, requested = policy(), request()
        if entry == "evidence":
            return legacy.evidence([{"path": wire, "sha256": "d" * 64}]) if old else core_module.evidence([{"path": wire, "sha256": "d" * 64}])
        if entry == "validate_policy":
            p["authority"][0]["path"] = wire
            return legacy.validate_policy(p) if old else core_module.validate_policy(p)
        if entry in {"validate_request", "replay"}:
            requested["paths"] = [wire]
        if entry == "validate_request":
            return legacy.validate_request(raw(requested)) if old else core_module.validate_request(raw(requested))
        if entry == "plan_paths":
            proposal = {"schema": legacy.SMALL_CHANGE_PLAN, "request": raw(requested), "plan": {
                "request_sha256": raw(requested)["sha256"], "projects": ["alpha"],
                "writing_lanes": [{"lane": "work", "writer": "operator-1"}], "path_scopes": [[wire]],
                "checks": ["unit"], "reviewer": "reviewer-1", "shared_interface_change": False,
                "migration": False, "governance_change": False, "budget_expansion": False, "scope_certain": True}}
            return legacy.inspect_request(proposal) if old else core_module.inspect_request(proposal)
        envelope = event("publish", request=raw(requested))
        record = {"schema": legacy.JOURNAL, "sequence": 1, "previous": "0" * 64,
                  "policy_sha256": legacy.digest(p), "at": NOW, "envelope": envelope,
                  "event_sha256": legacy.digest(envelope)}
        (reader.root / "events" / "000001.json").write_bytes(legacy.encoded(record) + b"\n")
        return legacy.Lifecycle(reader.root).load() if old else reader.load()
    if entry.startswith("covered_"):
        scope, target = ([reader.root.as_posix()], value) if entry == "covered_target" else ([value], reader.root.as_posix())
        return legacy.covered(scope, target) if old else core_module.covered(scope, target)
    if entry == "safe_path":
        return legacy.safe_path(value) if old else core_module.safe_path(value)
    if entry == "load_json":
        return legacy.load_json(value) if old else writers_module.load_json(value, store=box.store)
    if entry == "initialize":
        return legacy.initialize(Path(value), policy()) if old else writers_module.initialize(value, policy(), mailbox=box)
    cls = getattr(legacy, entry) if old else getattr(writers_module, entry)
    options = {"authority": None} if "authority" in inspect.signature(cls).parameters else {}
    if not old:
        options["mailbox"] = box
    return cls(value, **options).root


def exceeds_path_limits(value, *, posix=False):
    parsed = PurePosixPath(value) if posix else Path(value)
    return len(str(parsed).encode("utf-8", "surrogatepass")) > 32768 or len(parsed.parts) > 128


def observe_path_checks(reader, observed):
    class ObservedPath(type(reader.root)):
        @property
        def parents(self):
            if exceeds_path_limits(self):
                observed["bad_walk"] += 1
                raise AssertionError("unbounded ancestor walk")
            return super().parents

        def is_symlink(self):
            if exceeds_path_limits(self):
                observed["bad_io"] += 1
                raise AssertionError("unbounded filesystem observation")
            observed["io"] += 1
            return False
    return ObservedPath


PATH_LIMIT_CONSUMERS = ("safe_path", "evidence", "validate_policy", "validate_request", "plan_paths",
                   "covered_target", "covered_scope", "load_json", "initialize", "replay", *(
    name for module, cls, name, function in public_entries()
    if module is writers_module and function is cls and "root" in inspect.signature(function).parameters))


@pytest.mark.parametrize("entry,kind", itertools.product(PATH_LIMIT_CONSUMERS, (
    "backslash", "misleading_deep", "pure_deep", "windows_deep", "windows_bounded",
    "ascii_bytes_at", "ascii_bytes_over", "unicode_bytes_at", "unicode_bytes_over",
    "components_at", "components_over", "pure_components_at", "pure_components_over",
    "str", "Path", "PurePosixPath", "pathlike-str", "static-str", "class-str",
    "surrogate", "surrogate_path", "surrogate_windows", "absolute_reset", "windows_absolute_reset")))
def test_generated_path_consumers_enforce_limits_across_representations(journal, core, monkeypatch, entry, kind):
    reader, box = journal
    reference = reader.root / "policy.json" if entry == "load_json" else reader.root.parent / "path-limit-target"
    value = path_limit_input(kind, reference)
    observed = {"bad_walk": 0, "bad_io": 0, "io": 0}
    probe = observe_path_checks(reader, observed)
    monkeypatch.setattr(core_module, "Path", probe)
    is_wire = entry in {"evidence", "validate_policy", "validate_request", "plan_paths", "replay"}
    candidate = str.__str__(os.fspath(value)) if is_wire else value
    parsed = None if exceeds_path_limits(candidate, posix=entry.startswith("covered_")) else (
        PurePosixPath(candidate) if entry.startswith("covered_") else Path(candidate))
    code = "unsafe_path" if parsed is None else None
    if is_wire and (len(candidate) > 4096 or any(0xD800 <= ord(c) <= 0xDFFF for c in candidate)):
        code = "invalid_record"
    elif parsed is not None and not entry.startswith("covered_") and not parsed.is_absolute():
        code = "invalid_record"
    if entry == "validate_policy" and code:
        code = "invalid_policy"
    if entry in {"load_json", "initialize"} and code is None:
        if kind == "backslash" or "bytes" in kind or kind.startswith("surrogate"):
            code = "unsafe_path"
        elif "components" in kind:
            code = "unsafe_path" if entry == "load_json" else "missing"
    if code:
        with pytest.raises(core.LifecycleRefusal) as caught:
            call_path_consumer(entry, value, reader, box)
        assert caught.value.code == code
        assert not any(observed[key] for key in ("bad_walk", "bad_io"))
        assert "a/" * 50000 not in json.dumps(caught.value.as_dict())
        if entry not in {"initialize", "replay"}:
            def refuse_again(_):
                with pytest.raises(core.LifecycleRefusal) as error:
                    call_path_consumer(entry, value, reader, box)
                return error.value.code
            with box.store.evidence_transaction():
                with ThreadPoolExecutor(max_workers=3) as pool:
                    assert list(pool.map(refuse_again, range(3))) == [code] * 3
            assert not any(observed[key] for key in ("bad_walk", "bad_io"))
    else:
        answer = call_path_consumer(entry, value, reader, box)
        if "bytes_at" in kind and entry not in {"covered_target", "covered_scope"}:
            # These lexical boundary values exceed kernel filename limits.
            # The module-owned observation seam isolates the converter gate.
            expected = Path(value)
        elif entry == "initialize":
            expected = {"policy_sha256": legacy.digest(policy()), "execution_enabled": False, "native_enforcement": "unqualified"}
        else:
            expected = call_path_consumer(entry, value, reader, box, old=True)
        assert answer == expected
    if entry == "replay":
        saved = (reader.root / "events" / "000001.json").read_bytes()
        if code:
            with pytest.raises(core.LifecycleRefusal):
                reader.load()
        assert (reader.root / "events" / "000001.json").read_bytes() == saved
        assert call_path_consumer(entry, reference.as_posix(), reader, box)[1]["sequence"] == 1
    elif code:
        retry = reader.root / "policy.json" if entry == "load_json" else reader.root.parent / "path-limit-retry"
        call_path_consumer(entry, retry.as_posix(), reader, box)


def test_generated_cross_flavour_coverage_keeps_legacy_results(core):
    values = ("/tmp/reference", "C:/tmp/reference", PurePosixPath("/tmp/reference"),
              PureWindowsPath("/tmp/reference"), PureWindowsPath("C:/", "/tmp/reference"),
              PureWindowsPath("C:/base", "D:child"), "/tmp/\udcffreference", PurePosixPath("/tmp/\udcffreference"),
              PurePosixPath("a" * 20000, "b" * 20000, "/tmp/reference"),
              PureWindowsPath("a" * 20000, "b" * 20000, "/tmp/reference"))
    with ThreadPoolExecutor(max_workers=3) as pool:
        outcomes = list(pool.map(lambda pair: core_module.covered([pair[0]], pair[1]), itertools.product(values, repeat=2)))
    assert outcomes == [legacy.covered([left], right) for left, right in itertools.product(values, repeat=2)]


@pytest.mark.parametrize("entry,kind", itertools.product(
    ("safe_path", "covered_target", "covered_scope", "load_json", "initialize", *(
        name for module, cls, name, function in public_entries()
        if module is writers_module and function is cls and "root" in inspect.signature(function).parameters)),
    ("str", "Path", "PurePosixPath", "PureWindowsPath", "pathlike-str", "static-str", "class-str")))
def test_generated_deep_paths_use_linear_work_after_one_conversion(journal, core, monkeypatch, entry, kind):
    reader, box = journal
    spelling = "/" + "a/" * 16000
    value = PureWindowsPath(spelling) if kind == "PureWindowsPath" else lifecycle_path_input(kind, spelling)
    observed = {"parses": 0, "work": 0, "parents": 0, "io": 0}

    def counted(factory):
        class Counted(factory):
            def __new__(cls, *args):
                if args and (args[0] is value or isinstance(args[0], str) and args[0] == spelling):
                    observed["parses"] += 1
                return super().__new__(cls, *args)

            @property
            def parents(self):
                observed["parents"] += 1
                return super().parents

            def is_symlink(self):
                observed["io"] += 1
                return super().is_symlink()
        return Counted

    monkeypatch.setattr(core_module, "Path", counted(type(reader.root)))
    monkeypatch.setattr(core_module, "PurePosixPath", counted(PurePosixPath))

    def trace(frame, event, arg):
        if event == "line" and frame.f_code.co_filename == core_module.__file__:
            observed["work"] += 1
            assert observed["work"] <= 8 * len(spelling), "path conversion exceeded linear work budget"
        return trace

    previous = sys.gettrace()
    try:
        sys.settrace(trace)
        with pytest.raises(core.LifecycleRefusal) as caught:
            lifecycle_path_call(entry, value, reader, box)
    finally:
        sys.settrace(previous)
    assert caught.value.code == "unsafe_path"
    assert observed["parses"] == 1
    assert observed["parents"] == observed["io"] == 0
    assert not list((reader.root / "events").iterdir())
    retry = reader.root / "policy.json" if entry == "load_json" else reader.root.parent / "linear-retry"
    lifecycle_path_call(entry, retry.as_posix(), reader, box)


def delegated_path_case(grant_path, target_path):
    parent = request()
    parent.update(id="grant", operation="delegate-merge", authority="grant", paths=[grant_path])
    value = {**request(), "operation": "merge", "paths": [target_path]}
    state = legacy.initial_state(policy())
    state["requests"] = {"grant": {"request": parent, "raw": {"sha256": "d" * 64}},
                         "work": {"request": value, "publisher": "coordinator-1"}}
    state["decisions"] = [{"request_id": "grant", "decision": "approve"}]
    decision = {"delegation_id": "grant", "delegation_sha256": "d" * 64, "decision": "approve",
                "commit": SOURCE["commit"], "review": policy()["authority"], "reason": "reviewed"}
    mark = {"actor": "decider-1", "at": NOW}
    return state, decision, mark


@pytest.mark.parametrize("entry,shape", itertools.product(("grant", "target"), ("bounded", "deep", "root", "surrogate")))
def test_generated_delegation_paths_bound_before_comparison_and_retry(core, tmp_path, monkeypatch, entry, shape):
    base = tmp_path.as_posix()
    path = {"bounded": base, "deep": "/" + "a/" * 16000, "root": "/", "surrogate": base + "/\udcffchild"}[shape]
    paths = (path, base) if entry == "grant" else (base, path)
    observed = {"unbounded_comparison": 0}

    class Parts(tuple):
        def __ne__(self, other):
            if len(self) > 128:
                observed["unbounded_comparison"] += 1
                raise AssertionError("delegation compared an unbounded path")
            return super().__ne__(other)

    class ComparedPath(PurePosixPath):
        @property
        def parts(self):
            return Parts(super().parts)

    monkeypatch.setattr(core_module, "PurePosixPath", ComparedPath)

    def apply(module, values):
        state, decision, mark = values
        module.delegated_decision(state, state["requests"]["work"], decision, mark)
        return state

    state, decision, mark = delegated_path_case(*paths)
    before = copy.deepcopy(state)
    if shape == "bounded":
        assert apply(core, (state, decision, mark)) == apply(legacy, delegated_path_case(*paths))
    else:
        with pytest.raises(core.LifecycleRefusal) as caught:
            apply(core, (state, decision, mark))
        assert caught.value.code == ("unsafe_path" if shape == "deep" else "invalid_record")
        assert state == before and path not in json.dumps(caught.value.as_dict())
    assert observed["unbounded_comparison"] == 0
    expected = apply(legacy, delegated_path_case(base, base))
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda _: apply(core, delegated_path_case(base, base)), range(3)))
    assert results == [expected] * 3


def test_own_store_reaches_a_team_run_and_the_default_stays(tmp_path, owner_plane):
    """A journal outside the mailbox store needs the caller's store; the default is unchanged."""
    if not store_module.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    from aegis_core import team_mailbox as mail
    from tests.unit.core.test_team_mailbox import MANIFEST, ROLES

    tmp_path.chmod(0o700)
    run = tmp_path / "run"
    for path in (run, run / "initiatives", run / "initiatives" / "alpha"):
        path.mkdir(mode=0o700)
        path.chmod(0o700)
    box_root = run / "initiatives" / "alpha" / "mailbox"
    mail.initialize(box_root, MANIFEST, roles=ROLES, caller_role="owner")
    journal = run / "lifecycle"
    with mailbox(box_root) as box:
        with pytest.raises(core_module.LifecycleRefusal) as caught:
            writers_module.initialize(journal, policy(), mailbox=box)
        assert caught.value.code == "unsafe_path"
        reader = writers_module.Lifecycle(journal, mailbox=box, clock=lambda: NOW)
        with pytest.raises(core_module.LifecycleRefusal) as caught:
            reader.load()
        assert caught.value.code == "unsafe_path"
        for bad in (object(), "run"):
            with pytest.raises(core_module.LifecycleRefusal) as caught:
                writers_module.Lifecycle(journal, mailbox=box, store=bad)
            assert caught.value.code == "invalid_record"
            with pytest.raises(core_module.LifecycleRefusal) as caught:
                writers_module.initialize(tmp_path / "unused", policy(), mailbox=box, store=bad)
            assert caught.value.code == "invalid_record"
        held = store_module.Store(run)
        try:
            writers_module.initialize(journal, policy(), mailbox=box, store=held)
            reader = writers_module.Lifecycle(journal, mailbox=box, store=held, clock=lambda: NOW)
            envelope = event("publish", request=raw(request()))
            receipt = reader.record(envelope)
            assert reader.record(envelope) == receipt
            assert reader.load()[1]["sequence"] == 1
            assert reader.load()[1]["receipts"]["publish"] == receipt
            assert held.fd is not None
        finally:
            held.close()
    near = make_store(tmp_path, "near-mail")
    with mailbox(near) as box:
        path = near.parent / "near-journal"
        writers_module.initialize(path, policy(), mailbox=box)
        assert writers_module.Lifecycle(path, mailbox=box, clock=lambda: NOW).load()[1]["sequence"] == 0
