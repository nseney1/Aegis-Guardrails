# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Per-occurrence vetoes on new lifecycle input, independent of journal replay."""
import ast
import copy
import inspect
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from conftest import symlink_or_skip
from aegis_core import team_lifecycle as life
from aegis_core import team_lifecycle_schema as schema
from aegis_core import team_lifecycle_writers as writers
from aegis_core import team_mailbox_store as storage
from aegis_core.team_mailbox_primitives import MailboxRefusal
from tests.unit.core import test_team_lifecycle as cases
from tests.unit.core.test_team_lifecycle import (
    NOW, SOURCE, bootstrap, core, event, journal, lifecycle_bytes, policy, raw, target,
)
from tests.unit.core.test_team_mailbox import mailbox, owner_plane


class Trace:
    def __init__(self, deny=None):
        self.calls = []
        self.deny = deny

    def __bool__(self):
        return False

    def __call__(self, kind, spelling, /):
        self.calls.append((kind, spelling))
        if len(self.calls) == self.deny:
            return False


def refused(call, code="unsafe_path", field=None):
    with pytest.raises(life.LifecycleRefusal) as caught:
        call()
    error = caught.value
    reason = "lifecycle refused: " + code
    assert str(error) == reason
    assert repr(error) == f"LifecycleRefusal({reason!r})"
    assert error.field == field
    assert error.as_dict() == dict(
        state="refused", code=code, field=field, reason=reason,
        next_action="Reconcile the lifecycle input and canonical history before retrying.",
    )
    return error


def test_keyword_only_boundary_and_pathless_events():
    entries = (life.evidence, life.validate_policy, life.validate_observation, life.delegated_decision,
               life.validate_request, life.add_request, life.inspect_request, life.small_change_event,
               life.resolve_row, life.reduce_event, writers.initialize, writers.prepare_initial,
               writers.Lifecycle.record, writers.Lifecycle.record_under_lock, writers.Lifecycle.publish)
    for entry in entries:
        params = inspect.signature(entry).parameters
        assert list(params)[-1] == "path_check"
        assert params["path_check"].kind == inspect.Parameter.KEYWORD_ONLY
        assert params["path_check"].default is None
    assert "optional_path_check" in schema.__all__
    p = policy()
    meter = event("meter", "operator-1", subject="operator-1", active_seconds=1, open_since=None)
    state = life.initial_state(p)
    args = p, state, meter, NOW
    for bad in (False, 0, "", [], object()):
        refused(lambda: life.reduce_event(*args, path_check=bad), "invalid_record")
        refused(lambda: life.validate_policy(p, path_check=bad), "invalid_record")
    refused(lambda: life.evidence(p["authority"], path_check=0), "invalid_record")
    refused(lambda: life.inspect_request(raw(cases.request()), path_check=0), "invalid_record")
    refused(lambda: life.reduce_event(*args, None), "invalid_record")
    refused(lambda: life.reduce_event(*args, extra=None), "invalid_record")
    refused(lambda: life.reduce_event(*args, at=NOW), "invalid_record")
    assert state == life.initial_state(p)
    trace = Trace(1)
    for options in ({}, {"path_check": None}, {"path_check": trace}):
        current = life.initial_state(p)
        assert life.reduce_event(p, current, meter, NOW, **options) is None
        if not options:
            expected = current
        assert current == expected
    assert not trace.calls


def proposal(value):
    payload = {}

    def capture(kind, **fields):
        payload.update(fields)

    plan = cases.continuation_plan(capture, policy(), value)
    return life.raw_value(payload["proposal"]), plan["participants"]


def check_spelling(kind, spelling, code):
    trace = Trace()
    expected = [(kind, spelling)]
    if kind == "evidence":
        call = lambda: life.evidence([dict(path=spelling, sha256="a" * 64)], path_check=trace)
    elif kind == "request":
        call = lambda: life.validate_request(raw(dict(cases.request(), paths=[spelling])), path_check=trace)
    else:
        value, _ = proposal(cases.request())
        value["plan"]["path_scopes"] = [[spelling]]
        expected.insert(0, ("request", cases.request()["paths"][0]))
        call = lambda: life.inspect_request(value, path_check=trace)
    if code:
        refused(call, code)
        expected.pop()
    else:
        call()
    assert trace.calls == expected


@pytest.mark.parametrize("kind", ["evidence", "request", "plan"])
def test_baseline_before_original_spelling(tmp_path, kind):
    for spelling in ("relative", (tmp_path / ".." / "leaf").as_posix()):
        check_spelling(kind, spelling, "invalid_record")
    check_spelling(kind, tmp_path.as_posix() + "/a" * 130, "unsafe_path")
    check_spelling(kind, tmp_path.as_posix() + "/dir//leaf", None)


def test_symlink_before_callback(tmp_path):
    link = tmp_path / "link"
    symlink_or_skip(tmp_path, link, target_is_directory=True)
    for kind in ("evidence", "request", "plan"):
        for path in (link, link / "child"):
            check_spelling(kind, path.as_posix(), "invalid_record")


def test_callback_failure_is_closed_and_detached():
    refs = policy()["authority"]

    def check(callback):
        error = refused(lambda: life.evidence(refs, path_check=callback))
        assert error.__cause__ is error.__context__ is None
        assert life.evidence(refs, path_check=Trace()) is None

    check(lambda: None)
    for result in (False, True, 0, 1, "", [], {}, object()):
        check(lambda *args: result)
    for failure in (ValueError("private"), RuntimeError("private"), OSError("private"),
                    life.LifecycleRefusal("forged", field="private"), KeyboardInterrupt()):
        def fail(*args):
            raise failure
        if isinstance(failure, Exception):
            check(fail)
        else:
            with pytest.raises(KeyboardInterrupt):
                life.evidence(refs, path_check=fail)
    trace = Trace()
    refused(lambda: life.evidence([dict(refs[0], sha256="bad")], path_check=trace), "invalid_record")
    assert trace.calls == [("evidence", refs[0]["path"])]


def test_policy_veto_precedes_creation(journal):
    reader, box = journal
    root = reader.root.parent / "new"
    p = policy()
    for call in (lambda cb: life.validate_policy(p, path_check=cb),
                 lambda cb: writers.initialize(root, p, mailbox=box, path_check=cb)):
        refused(lambda: call(False), "invalid_record")
        trace = Trace(1)
        refused(lambda: call(trace), "invalid_policy", "authority")
        assert trace.calls == [("evidence", p["authority"][0]["path"])]
        assert not root.exists()
    assert life.validate_policy(p, path_check=Trace()) == p
    trace = Trace()
    result = writers.initialize(root, p, mailbox=box, path_check=trace)
    assert trace.calls == [("evidence", p["authority"][0]["path"])]
    assert result["policy_sha256"] == life.digest(p)
    assert lifecycle_bytes(root) == lifecycle_bytes(reader.root)


def test_occurrences_and_scope_equality():
    refs = policy()["authority"]
    trace = Trace()
    life.evidence(refs * 2, path_check=trace)
    assert trace.calls == [("evidence", refs[0]["path"])] * 2
    a = cases.request()["paths"][0]
    b = a + "-other"
    value, _ = proposal(dict(cases.request(), paths=[a, b]))
    for scope in ([a], [b, a], [a, a]):
        trace = Trace()
        value["plan"]["path_scopes"] = [scope]
        if scope == [a, a]:
            refused(lambda: life.inspect_request(value, path_check=trace), "invalid_record")
        else:
            result = life.inspect_request(value, path_check=trace)
            assert result["escalation_reasons"] == (["path_scope_mismatch"] if scope == [a] else [])
            assert result["classification"] == ("full_planning_required" if scope == [a] else "declared_eligible")
        assert trace.calls == [("request", a), ("request", b)] + [("plan", path) for path in scope]


def exercise(call, args, expected):
    before = copy.deepcopy(args)
    baseline = copy.deepcopy(args)
    result = call(*baseline)
    refused(lambda: call(*args, path_check=False), "invalid_record")
    for index in range(1, len(expected) + 1):
        trace = Trace(index)
        refused(lambda: call(*args, path_check=trace))
        assert trace.calls == expected[:index]
        assert args == before
    trace = Trace()
    assert call(*args, path_check=trace) == result
    assert trace.calls == expected
    assert args == baseline


def test_request_new_and_existing():
    state = life.initial_state(policy())
    value = cases.request()
    visits = [("request", value["paths"][0])]
    exercise(life.validate_request, (raw(value),), visits)
    for _ in range(2):
        exercise(life.add_request, (state, raw(value), "coordinator-1"), visits)


def admission(p):
    return {name: [dict(p["authority"][0], path=p["authority"][0]["path"] + "-" + name)]
            for name in sorted(schema.GATES)}


def route(kind, p, state, record):
    value = cases.request()
    path = value["paths"][0]
    refs = p["authority"]
    evidence = [("evidence", refs[0]["path"])]
    if kind == "publish":
        return event(kind, request=raw(value)), [("request", path)]
    record("publish", request=raw(value))
    if kind == "small_change_plan":
        plan, participants = proposal(value)
        return (event(kind, proposal=raw(plan), participants=participants, **target()),
                [("request", path), ("plan", path)])
    gates = admission(p)
    gate_visits = [("evidence", items[0]["path"]) for items in gates.values()]
    if kind == "small_change_admit":
        plan = cases.continuation_plan(record, p, value)
        cases.record_plan_decision(record, value, plan)
        digest = life.digest(state["requests"]["work"]["small_change"]["decisions"][-1])
        plan["gates"] = {**gates, "reviewer": refs}
        return (event(kind, "operator-1", decision_sha256=digest, **target(), **plan),
                evidence + gate_visits + evidence)
    if kind == "delegated_decision":
        decision = cases.delegated_path_case(path, path)[1]
        grant = cases.continuation_request("grant", operation="delegate-merge")
        record("publish", request=raw(grant))
        decision.update(delegation_sha256=raw(grant)["sha256"], decision="escalate")
        return event(kind, "decider-1", **target(), **decision), evidence
    if kind in ("disposition", "resolve"):
        resolution = dict(kind="next", request=raw(cases.continuation_request("more")), evidence=refs)
        extra = dict(status="FINAL")
        if kind == "resolve":
            blocker = dict(kind="blocked", condition="wait", owner="team", next_decision="ask", evidence=refs)
            record("disposition", value=value, resolution=blocker, status="HOLD")
            extra = dict(blocker_sha256=life.digest(blocker))
        return event(kind, resolution=resolution, **target(), **extra), evidence + [("request", path)] * 2
    cases.record_authority_decision(record, value)
    if kind == "admit":
        return event(kind, "operator-1", source=SOURCE, gates=gates, **target()), gate_visits
    cases.admit_continuation(record, p, value)
    record("intent", "operator-1", value=value, intent_id="attempt")
    record("start", "operator-1", value=value, intent_id="attempt")
    if kind == "observe":
        association = life.digest({"thread_id": "worker"})
        state["requests"]["work"].update(association={"sha256": association}, observations=[])
        observation = dict(association_sha256=association, provider_state="running", provider_handle=None,
                           exit_code=None, quiescent=False, evidence=refs)
        return (event(kind, "operator-1", association_sha256=association, intent_id="attempt",
                      observation=observation, **target()), evidence)
    if kind == "terminal":
        result = dict(request_sha256=target()["request_sha256"], intent_id="attempt",
                      outcome="passed", exit_code=0, source=SOURCE, evidence=refs)
        return event(kind, "operator-1", result=raw(result), **target()), evidence
    digest = cases.record_passed_continuation(record, p, value)
    review = dict(source=SOURCE, result_sha256=digest, verdict="accept", evidence=refs)
    if kind == "review":
        return event(kind, "reviewer-1", **target(), **review), evidence
    record("review", "reviewer-1", value=value, **review)
    return event("delivery", evidence=refs, **target()), evidence


@pytest.mark.parametrize("kind", [
    "publish", "small_change_plan", "small_change_admit", "admit", "observe",
    "terminal", "review", "delivery", "delegated_decision", "disposition", "resolve",
])
def test_event_routes(kind):
    p = policy()
    p["actors"]["decider-1"] = dict(p["actors"]["reviewer-1"], role="decider")
    p["current"]["decider"] = "decider-1"
    state, record, _ = cases.continuation_reducer(life, p)
    envelope, visits = route(kind, p, state, record)
    body = envelope["event"]
    mark = dict(actor=envelope["actor"], generation=1, at=NOW)
    row = state["requests"].get("work")
    if kind.startswith("small_change"):
        exercise(life.small_change_event, copy.deepcopy((p, state, row, body, mark, NOW)), visits)
    if kind == "observe":
        exercise(life.validate_observation, (row, body["observation"]), visits)
    if kind == "delegated_decision":
        exercise(life.delegated_decision, copy.deepcopy((state, row, body, mark)), visits)
    if kind in ("disposition", "resolve"):
        exercise(life.resolve_row, copy.deepcopy((state, row, body["resolution"], mark["actor"])), visits)
    exercise(life.reduce_event, (p, state, envelope, NOW), visits)


def test_genesis_preparation_and_publication(bootstrap, journal):
    reader, _ = journal
    p, state = reader.load()
    envelope = cases.genesis_envelope(*bootstrap[:2])
    visits = [("evidence", p["authority"][0]["path"])]
    args = p, state, envelope, NOW
    exercise(life.reduce_event, copy.deepcopy(args), visits)
    exercise(writers.prepare_initial, args, visits)
    record, receipt = writers.prepare_initial(*args)
    assert writers.prepare_initial(*args, path_check=None) == (record, receipt)
    with reader.view(write=True) as fds:
        reader.replay(*fds)
        denied = Trace(1)
        refused(lambda: reader.publish(record, *fds, path_check=denied))
        assert denied.calls == visits
        allowed = Trace()
        reader.publish(record, *fds, path_check=allowed)
        assert allowed.calls == visits
    assert reader.initial_bootstrap()["genesis_receipt"] == receipt


def publish_input():
    return event("publish", request=raw(cases.request()))


def test_publication_is_atomic_and_byte_identical(journal):
    reader, box = journal
    envelope = publish_input()
    p, state = reader.load()
    before = lifecycle_bytes(reader.root)
    visit = [("request", cases.request()["paths"][0])]
    record, _ = writers.prepare_initial(p, state, envelope, NOW)
    with reader.view(write=True) as fds:
        current, loaded, _ = reader.replay(*fds)
        for call in (lambda cb: reader.publish(record, *fds, path_check=cb),
                     lambda cb: reader.record_under_lock(envelope, current, loaded, path_check=cb)):
            refused(lambda: call(0), "invalid_record")
            denied = Trace(1)
            refused(lambda: call(denied))
            assert denied.calls == visit
            assert loaded == state
    assert lifecycle_bytes(reader.root) == before
    for deny in (1, 2):
        trace = Trace(deny)
        refused(lambda: reader.record(envelope, path_check=trace))
        assert trace.calls == visit * deny
        assert reader.load() == (p, state)
        assert lifecycle_bytes(reader.root) == before
    allowed = Trace()
    receipt = reader.record(envelope, path_check=allowed)
    assert allowed.calls == visit * 2
    for name, options in (("default", {}), ("none", {"path_check": None})):
        root = reader.root.parent / name
        writers.initialize(root, p, mailbox=box, **options)
        other = writers.Lifecycle(root, mailbox=box, clock=lambda: NOW)
        assert other.record(envelope, **options) == receipt
        assert other.load() == reader.load()
        assert life.checkpoint(*other.load()) == life.checkpoint(*reader.load())
        assert lifecycle_bytes(root) == lifecycle_bytes(reader.root)


@pytest.mark.parametrize("direct", [True, False])
def test_stable_publication_input(journal, direct):
    reader, _ = journal
    envelope = publish_input()
    with reader.view(write=True) as fds:
        p, state, _ = reader.replay(*fds)
        record, receipt = writers.prepare_initial(p, state, envelope, NOW)
        original = copy.deepcopy(record)

        def change_original(kind, spelling):
            envelope["id"] = "changed"
            p["authority"].clear()
            record["sequence"] = 9

        if direct:
            reader.publish(record, *fds, path_check=change_original)
        else:
            assert reader.record_under_lock(envelope, p, state, path_check=change_original) == receipt
            assert state["receipts"] == {"publish": receipt}
            assert state["head"] == life.digest(original)
    assert reader.load()[1]["head"] == life.digest(original)
    assert (reader.root / "events" / "000001.json").read_bytes() == life.encoded(original) + b"\n"


def test_history_recovery_and_new_occurrence(journal):
    reader, _ = journal
    old = publish_input()
    receipt = reader.record(old)
    before = lifecycle_bytes(reader.root)
    deny = Trace(1)
    refused(lambda: reader.record(old, path_check=False), "invalid_record")
    assert reader.record(old, path_check=deny) == receipt
    fresh = cases.continuation_request("fresh", paths=[cases.request()["paths"][0] + "-fresh"])
    new = event("publish", identifier="fresh", request=raw(fresh))
    refused(lambda: reader.record(dict(new, id=old["id"]), path_check=deny), "invalid_record")
    assert deny.calls == []
    assert lifecycle_bytes(reader.root) == before
    trace = Trace()
    reader.record(new, path_check=trace)
    assert trace.calls == [("request", fresh["paths"][0])] * 2
    saved = lifecycle_bytes(reader.root)
    duplicate = dict(old, id="duplicate")
    refused(lambda: reader.record(duplicate, path_check=deny))
    assert deny.calls == [("request", cases.request()["paths"][0])]
    assert lifecycle_bytes(reader.root) == saved
    # Damage the last record so no later previous-head check can mask a missing digest check.
    path = reader.root / "events" / "000002.json"
    original = path.read_bytes()
    damaged = dict(life.strict_json(original), event_sha256=schema.ZERO)
    path.write_bytes(life.encoded(damaged) + b"\n")
    refused(reader.load, "invalid_record")
    path.write_bytes(original)
    assert reader.record(old, path_check=deny) == receipt
    assert reader.record(duplicate)["event_id"] == "duplicate"


def test_overlapping_repeated_paths():
    p = policy()
    value = cases.request()
    value["paths"] *= 2
    envelope = event("publish", request=raw(value))
    barrier = Barrier(2, timeout=5)
    visits = [("request", value["paths"][0])] * 2

    def reduce(deny):
        state = life.initial_state(p)
        trace = Trace(deny)

        def check(kind, spelling):
            result = trace(kind, spelling)
            barrier.wait()
            return result

        def call():
            life.reduce_event(p, state, envelope, NOW, path_check=check)

        if deny:
            refused(call)
            assert state == life.initial_state(p)
        else:
            call()
        assert trace.calls == visits
        return state

    with ThreadPoolExecutor(max_workers=2) as pool:
        rejected, accepted = [pool.submit(reduce, deny) for deny in (2, None)]
        left, right = rejected.result(timeout=15), accepted.result(timeout=15)
    life.reduce_event(p, left, envelope, NOW)
    assert left == right


def test_forwarding_and_default_surfaces():
    from aegis_mcp import mail_journal

    assert "path_check" not in inspect.getsource(mail_journal)
    assert set(mail_journal.JOURNAL_TOOLS) == {"root_decide", "decider_record"}
    domain = {"_validate_observation", "evidence", "_validate_request", "inspect_request", "validate_policy",
              "_add_request", "_small_change_event", "_delegated_decision", "_resolve_row", "_reduce_event",
              "_request_effect", "_request_completion", "reduce_event", "_check_path"}
    writer = {"_advance", "initialize", "prepare_initial", "record", "record_under_lock", "publish"}
    for module, expected in ((life, domain), (writers, writer), (schema, set())):
        tree = ast.parse(inspect.getsource(module))
        functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
        assert {f.name for f in functions if any(a.arg == "path_check" for a in f.args.kwonlyargs)} == expected
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [alias.name for alias in node.names] + [getattr(node, "module", "") or ""]
                assert not any(name.split(".")[0] in {"tools", "contextvars", "FunctionType"} for name in names)
        for f in functions:
            if f.name not in expected:
                continue
            parents = {child: parent for parent in ast.walk(f) for child in ast.iter_child_nodes(parent)}
            for node in ast.walk(f):
                if isinstance(node, ast.Call):
                    callee = ast.unparse(node.func)
                    name = callee.split(".")[-1]
                    assert name not in {"open", "fdopen", "read_text", "read_bytes", "ContextVar", "FunctionType"}
                    if callee in {"store.publish", "self.store.publish"}:
                        assert all(k.arg != "path_check" for k in node.keywords)
                    elif name in domain | writer | {"partial", "validate_request"}:
                        if callee in {"self.publish", "self.record_under_lock", "domain.reduce_event"}:
                            statement = parents[node]
                            branch = parents[statement]
                            if isinstance(branch, ast.If) and statement in branch.body:
                                assert ast.unparse(branch.test) == "path_check is None"
                                assert not node.keywords
                                continue
                        assert any(k.arg == "path_check" and ast.unparse(k.value) == "path_check"
                                   for k in node.keywords), (f.name, name)
                if isinstance(node, ast.Name) and node.id == "path_check":
                    parent = parents[node]
                    assert (isinstance(parent, ast.keyword) and parent.arg == "path_check"
                            or isinstance(parent, ast.Compare)
                            or isinstance(parent, ast.Call) and parent.func is node)
                assert not isinstance(node, (ast.Global, ast.Nonlocal))


def test_unsupported_storage_still_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "descriptor_supported", lambda: False)
    with pytest.raises(MailboxRefusal) as caught:
        mailbox(tmp_path / "absent")
    assert caught.value.reason == "unsupported_platform"


def test_locked_second_pass_preserves_caller_state(journal):
    reader, _ = journal
    envelope = publish_input()
    with reader.view(write=True) as fds:
        p, state, _ = reader.replay(*fds)
        before = copy.deepcopy(state)
        denied = Trace(2)
        refused(lambda: reader.record_under_lock(envelope, p, state, path_check=denied))
        assert denied.calls == [("request", cases.request()["paths"][0])] * 2
        assert state == before

        def clock():
            p["authority"].clear()
            return NOW

        reader.clock = clock
        receipt = reader.record_under_lock(envelope, p, state, path_check=Trace())
        assert state["receipts"] == {"publish": receipt}
    assert reader.load() == (policy(), state)


def test_journal_proposal_and_gates(journal):
    reader, _ = journal
    p = policy()
    reader.record(publish_input())
    state, record, _ = cases.continuation_reducer(life, p)
    proposal_event, visits = route("small_change_plan", p, state, record)
    for kind in ("small_change_plan", "small_change_admit"):
        if kind == "small_change_plan":
            envelope = proposal_event
        else:
            state, record, _ = cases.continuation_reducer(life, p)
            envelope, visits = route(kind, p, state, record)
            reader.record(event("small_change_decision", "root-1", decision="approve", reason="approve",
                                plan_sha256=envelope["event"]["plan_sha256"], **target()))
        before = lifecycle_bytes(reader.root)
        for index in (len(visits), len(visits) * 2):
            denied = Trace(index)
            refused(lambda: reader.record(envelope, path_check=denied))
            assert denied.calls == (visits * 2)[:index]
            assert lifecycle_bytes(reader.root) == before
        allowed = Trace()
        receipt = reader.record(envelope, path_check=allowed)
        assert allowed.calls == visits * 2
        recovered = Trace(1)
        assert reader.record(envelope, path_check=recovered) == receipt
        assert not recovered.calls
