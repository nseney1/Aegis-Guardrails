"""Manager audit behavior never establishes repository credit or native execution."""
import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier, local
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe as git_discovery
from aegis_core import gitsafe_run, manager_store
from aegis_core.manager import ManagerService
from aegis_core.manager_policy import ManagerError, digest
from tests.helpers_manager import active, approve, git, manager_root, prepare


@pytest.fixture
def env(manager_root):
    return prepare(manager_root)


_LAYOUT = ("rev-parse", "--git-common-dir", "--show-prefix", "--is-shallow-repository", "--show-toplevel")
_COMMON = ("rev-parse", "--git-common-dir")
_TOP = ("rev-parse", "--show-toplevel")
_GIT_DIR = ("rev-parse", "--absolute-git-dir")


def _member_transport(env, monkeypatch, respond):
    def execute(args, cwd, **kwargs):
        def run():
            return gitsafe_run.execute(args, cwd, **kwargs)

        return respond(tuple(args), run) if cwd == env["member"] else run()

    transport = SimpleNamespace(**{**vars(gitsafe_run), "execute": execute})
    monkeypatch.setattr(git_discovery, "gitsafe_run", transport)


def _declare_member(env, path, common):
    payload = env["control"] / "manager-policy" / "membership.json"
    membership = json.loads(payload.read_text())
    member = membership["repositories"][0]
    member["common_dir"] = str(common)
    member["worktrees"][0]["path"] = str(path)
    payload.write_text(json.dumps(membership))
    git(env["control"], "add", "manager-policy/membership.json")
    git(env["control"], "commit", "--allow-empty", "-qm", "member placement")
    return git(env["control"], "rev-parse", "HEAD")


def _pending_source_report(service, env):
    scan = service.scan("handoff", env["context"])
    rule = scan["rules"][0]
    evidence = {"member_id": "aegis", "worktree_id": "main",
                "source_tree": git(env["member"], "rev-parse", "HEAD^{tree}"),
                "check": "pytest", "rule_id": rule["id"], "rule_revision": rule["revision"],
                "reference": "log:member-source"}
    return scan["decision_ref"], [rule["id"]], "success", [evidence], "member-source"


def _assert_source_report(service, audit, report, state):
    receipt = service.report(*report)
    assert receipt["evidence"][0]["source_status"] == state
    stored = json.loads(audit.read_bytes().splitlines()[-1])
    assert stored["result"]["evidence"][0]["source_status"] == state


def _reply(code, stdout=b"", stderr=b""):
    return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)


@pytest.mark.parametrize(("site", "failure"), [
    (site, failure)
    for site in ("validation-layout", "runtime-layout", "git-dir")
    for failure in ("timeout", "empty-1", "empty-128", "partial-1", "incomplete", "framing", "encoding", "limit")
] + [
    (site, failure)
    for site in ("validation-layout", "runtime-layout")
    for failure in ("malformed-128", "lookalike-128", "extra-field", "missing-common", "missing-top",
                    "bad-shallow", "bad-prefix", "extra-prefix-field")
] + [
    (site, failure)
    for site in ("validation-common", "validation-top", "runtime-common", "runtime-top")
    for failure in ("partial-1", "incomplete", "encoding")
] + [("git-dir", "relative")])
def test_manager_git_discovery_refuses_before_publication_and_recovers(env, monkeypatch, site, failure):
    service = active(env)
    before = service.status()
    audit = env["store"] / "audit.jsonl"
    audit_before = audit.read_bytes()
    candidate = service.candidate(env["revision"])
    approval = approve(env, candidate)
    request = local()
    concurrent = (site, failure) == ("runtime-layout", "partial-1")
    together = Barrier(3, timeout=20)
    top = os.fsencode(env["member"].as_posix())
    ambiguous_top = top + b"\ncontinued"
    ambiguous = b".git\n\nfalse\n" + ambiguous_top + b"\n"
    target = {"layout": _LAYOUT, "common": _COMMON, "top": _TOP, "dir": _GIT_DIR}[site.split("-", 1)[1]]
    faults = {
        "empty-1": _reply(1), "empty-128": _reply(128), "partial-1": _reply(1, b".git\n"),
        "malformed-128": _reply(128, b".git\nwrong\nfalse\n", b"fatal: this operation must be run in a work tree\n"),
        "lookalike-128": _reply(128, b".git\n\nfalse\n", b"fatal: other failure\n"),
        "extra-field": _reply(0, ambiguous),
        "missing-common": _reply(0, b"\n\nfalse\n" + top + b"\n"),
        "missing-top": _reply(0, b".git\n\nfalse\n\n"),
        "bad-shallow": _reply(0, b".git\n\nunknown\n" + top + b"\n"),
        "bad-prefix": _reply(0, b".git\nunexpected/\nfalse\n" + top + b"\n"),
        "extra-prefix-field": _reply(0, b".git\nextra\nunexpected/\nfalse\n" + top + b"\n"),
        "incomplete": _reply(0, b".git\n\nfalse\n" if target == _LAYOUT else b"\n"),
        "encoding": _reply(0, b"invalid-\xff\n"),
        "framing": _reply(0, b"invalid\0path\n"),
        "limit": _reply(0, b"x" * 65536 + b"\n"),
        "relative": _reply(0, b".git\n"),
    }
    fault_active = True

    def invoke(operation, *args):
        request.layout = 0
        request.failed = False
        runtime_only = operation in (service.status, _assert_source_report)
        request.fault_at = 2 if site.startswith("runtime-") and not runtime_only else 1
        request.synchronize = concurrent and operation != _assert_source_report
        return operation(*args)

    def respond(args, run):
        if not fault_active or request.failed:
            return run()
        if args == _LAYOUT:
            request.layout += 1
        if args == target and (target == _GIT_DIR or request.layout == request.fault_at):
            request.failed = True
            if request.synchronize:
                together.wait()
            if failure == "timeout":
                raise git_discovery.GitError("test transport timed out", code="git_timeout")
            return faults[failure]
        if args == _LAYOUT and target in (_COMMON, _TOP) and request.layout == request.fault_at:
            return _reply(0, ambiguous)
        return run()

    _member_transport(env, monkeypatch, respond)
    refusal = "membership_unavailable" if failure in ("encoding", "framing", "limit") else "git_unavailable"
    if concurrent:
        with ThreadPoolExecutor(max_workers=3) as workers:
            preview = workers.submit(invoke, service.candidate, env["revision"])
            activation = workers.submit(invoke, service.activate, env["revision"], before["active_revision"], approval)
            observation = workers.submit(invoke, service.status)
            for result in (preview, activation):
                with pytest.raises(ManagerError, match=f"^{refusal}$"):
                    result.result(timeout=30)
            status = observation.result(timeout=30)
    else:
        with pytest.raises(ManagerError, match=f"^{refusal}$"):
            invoke(service.candidate, env["revision"])
        with pytest.raises(ManagerError, match=f"^{refusal}$"):
            invoke(service.activate, env["revision"], before["active_revision"], approval)
        status = invoke(service.status)
    assert status["membership"][0]["state"] == "unavailable"
    assert status["audit_head"] == before["audit_head"]
    assert audit.read_bytes() == audit_before

    fault_active = False
    report = _pending_source_report(service, env)
    fault_active = True
    invoke(_assert_source_report, service, audit, report, "unavailable")
    fault_active = False
    restored = service.status()
    assert restored["membership"][0]["state"] == "available"
    assert restored["evidence"][0]["source_status"] == "source_match"
    fresh = service.candidate(env["revision"])
    assert fresh["bindings"] == candidate["bindings"]
    activation = service.activate(env["revision"], before["active_revision"], approve(env, fresh))
    assert activation["status"] == "activated"
    assert service.status()["active_revision"] == activation["active_revision"]


@pytest.mark.parametrize("kind", ["bare", "git-directory", "core-bare"])
def test_manager_real_no_worktree_is_a_verified_mismatch(env, kind):
    service = active(env)
    report = _pending_source_report(service, env)
    member = env["member"]
    common = member / ".git"
    saved = member.with_name("saved-member")
    if kind == "core-bare":
        git(member, "config", "core.bare", "true")
    else:
        member.rename(saved)
        common = member
        if kind == "bare":
            member.mkdir()
            git(member, "init", "--bare", "-q")
        else:
            (saved / ".git").rename(member)
    revision = _declare_member(env, member, common)
    audit = env["store"] / "audit.jsonl"
    before = audit.read_bytes()
    head = json.loads(before.splitlines()[-1])["hash"]
    with pytest.raises(ManagerError, match="^membership_identity_mismatch$"):
        service.candidate(revision)
    with pytest.raises(ManagerError, match="^membership_identity_mismatch$"):
        service.activate(revision, None, {})
    status = service.status()
    assert status["membership"][0]["state"] == "mismatched"
    assert status["audit_head"] == head
    assert audit.read_bytes() == before
    _assert_source_report(service, audit, report, "mismatched")

    if kind == "core-bare":
        git(member, "config", "core.bare", "false")
    else:
        if kind == "git-directory":
            member.rename(saved / ".git")
        else:
            member.rename(member.with_name("saved-bare"))
        saved.rename(member)
    assert service.status()["membership"][0]["state"] == "available"
    assert service.status()["evidence"][0]["source_status"] == "source_match"


def test_manager_no_worktree_detected_after_live_validation_refuses_binding(env, monkeypatch):
    service = active(env)
    member = env["member"]
    before = service.status()
    candidate = service.candidate(env["revision"])
    approval = approve(env, candidate)
    audit = env["store"] / "audit.jsonl"
    audit_before = audit.read_bytes()
    switch = SimpleNamespace(pending=False)

    def respond(args, run):
        answer = run()
        if switch.pending and args == _LAYOUT:
            git(member, "config", "core.bare", "true")
            switch.pending = False
        return answer

    _member_transport(env, monkeypatch, respond)
    for operation, args in ((service.candidate, (env["revision"],)),
                            (service.activate, (env["revision"], before["active_revision"], approval))):
        switch.pending = True
        with pytest.raises(ManagerError, match="^membership_unavailable$"):
            operation(*args)
        assert service.status()["membership"][0]["state"] == "mismatched"
        assert audit.read_bytes() == audit_before
        git(member, "config", "core.bare", "false")

    assert service.status() == before
    assert service.activate(env["revision"], before["active_revision"], approval)["status"] == "activated"


@pytest.mark.parametrize("newline", [
    False, pytest.param(True, marks=pytest.mark.skipif(os.name == "nt", reason="Windows paths cannot contain newline")),
])
def test_manager_git_discovery_preserves_paths(env, newline):
    member = env["member"].with_name(" member\nfalse\n root " if newline else " member")
    env["member"].rename(member)
    git_dir_name = " git\nfalse\n dir " if newline else " git-dir"
    common = member.with_name(git_dir_name if os.name == "nt" or newline else git_dir_name + " ")
    git(member, "init", "-q", "--separate-git-dir", str(common))
    revision = _declare_member(env, member, common)
    service = ManagerService(env["config"])
    candidate = service.candidate(revision)
    binding = candidate["bindings"]["aegis/main"]
    assert {key: item["path"] for key, item in binding.items()} == {
        "root": str(member), "common_dir": str(common), "git_dir": str(common),
    }
    assert service.activate(revision, None, approve(env, candidate))["status"] == "activated"
    assert service.status()["membership"][0]["state"] == "available"


@pytest.mark.parametrize("operation", ["report", "status"])
@pytest.mark.parametrize("observation", ["clean", "dirty", "unavailable", "git_error", "missing", "mismatched"])
def test_repeated_evidence_observes_worktree_once_per_request(env, monkeypatch, operation, observation):
    import subprocess
    from types import SimpleNamespace
    from aegis_core import manager

    service = active(env)
    scan = service.scan("handoff", env["context"])
    rule = scan["rules"][0]
    tree = git(env["member"], "rev-parse", "HEAD^{tree}")
    evidence = [{"member_id": "aegis", "worktree_id": "main", "source_tree": tree if index % 2 else "0" * 40,
                 "check": "pytest", "rule_id": rule["id"],
                 "rule_revision": rule["revision"] if index % 3 else "0" * 64,
                 "reference": "log:" + str(index)} for index in range(20)]
    if operation == "status":
        service.report(scan["decision_ref"], [rule["id"]], "success", evidence, "seed")
    if observation == "dirty":
        (env["member"] / "source.txt").write_text("changed\n")
    elif observation == "missing":
        env["member"].rename(env["member"].with_name("missing-member"))
    elif observation == "mismatched":
        (env["member"] / ".git").rename(env["member"] / ".git-saved")
        git(env["member"], "init", "-q")

    calls = []
    real_run = manager.gitsafe.run
    def observed_run(args, cwd, **kwargs):
        if str(cwd) == str(env["member"]):
            calls.append(tuple(args))
            if observation == "unavailable" and args == ["rev-parse", "HEAD^{tree}"]:
                return subprocess.CompletedProcess(args, 128, b"", b"unavailable")
            if observation == "git_error" and args == ["rev-parse", "HEAD^{tree}"]:
                raise manager.gitsafe.GitError("test Git timeout")
        return real_run(args, cwd, **kwargs)
    # Replace this module's reference, leaving shared Git/OS helpers untouched.
    monkeypatch.setattr(manager, "gitsafe", SimpleNamespace(**{**vars(manager.gitsafe), "run": observed_run}))

    for request in range(2):
        calls.clear()
        result = (service.status() if operation == "status" else
                  service.report(scan["decision_ref"], [rule["id"]], "success", evidence, "once-" + str(request)))
        expected = (["stale", "source_match"] * 10 if observation == "clean" else
                    ["unavailable" if observation == "git_error" else observation] * 20)
        assert [entry["source_status"] for entry in result["evidence"]] == expected
        assert [entry["reference"] for entry in result["evidence"]] == [entry["reference"] for entry in evidence]
        assert [entry["rule_status"] for entry in result["evidence"]] == [
            "match" if index % 3 else "unavailable" for index in range(20)]
        assert all(entry["check_execution"] == "unverified"
                   and entry["reference_status"] == "not_retrieved" for entry in result["evidence"])
        assert calls.count(("rev-parse", "--absolute-git-dir")) == (0 if observation == "missing" else 1)
        assert calls.count(("rev-parse", "HEAD^{tree}")) == (1 if observation in {"clean", "dirty", "unavailable", "git_error"} else 0)
        assert sum("diff-index" in args for args in calls) == (1 if observation in {"clean", "dirty", "unavailable"} else 0)
        if operation == "status":
            expected_identity = "available" if observation in {"clean", "dirty", "unavailable", "git_error"} else observation
            assert result["membership"][0]["state"] == expected_identity


def test_published_request_vocabulary_matches_manager_wire_contract():
    from aegis_core import manager_policy as policy
    from aegis_mcp.manager import TOOL_DEFINITIONS

    schemas = {tool["name"]: tool["inputSchema"]["properties"] for tool in TOOL_DEFINITIONS}
    scan, report = schemas["aegis_scan"], schemas["aegis_report_outcome"]
    assert set(scan["action"]["enum"]) == set(policy.ACTIONS)
    assert set(report["outcome"]["enum"]) == set(policy.OUTCOMES)
    assert {key: value["maxLength"] for key, value in scan["context"]["properties"].items()} == policy.CONTEXT_LIMITS
    assert set(scan["context"]["required"]) == policy.REQUIRED_CONTEXT_FIELDS
    evidence = report["evidence"]
    assert {key: value["maxLength"] for key, value in evidence["items"]["properties"].items()} == policy.EVIDENCE_LIMITS
    assert set(evidence["items"]["required"]) == set(policy.EVIDENCE_LIMITS)
    assert evidence["maxItems"] == policy.MAX_EVIDENCE
    assert report["rules_used"]["maxItems"] == policy.MAX_RULES
    assert report["rules_used"]["items"]["maxLength"] == policy.MAX_RULE_ID_LENGTH
    assert report["idempotency_key"]["maxLength"] == policy.MAX_IDEMPOTENCY_KEY_LENGTH
    assert report["decision_ref"]["minLength"] == report["decision_ref"]["maxLength"] == policy.DECISION_REF_LENGTH


def test_status_observations_keep_different_approved_bindings_separate(env):
    service = active(env)
    scan = service.scan("handoff", env["context"])
    rule = scan["rules"][0]
    evidence = {"member_id": "aegis", "worktree_id": "main",
                "source_tree": git(env["member"], "rev-parse", "HEAD^{tree}"),
                "check": "pytest", "rule_id": rule["id"], "rule_revision": rule["revision"],
                "reference": "log:previous-binding"}
    service.report(scan["decision_ref"], [rule["id"]], "success", [evidence], "previous")
    (env["member"] / ".git").rename(env["member"].parent / "previous-git")
    git(env["member"], "init", "-q")
    git(env["member"], "add", "source.txt")
    git(env["member"], "commit", "-qm", "replacement")
    previous = service.status()["active_revision"]
    candidate = service.candidate(env["revision"])
    service.activate(env["revision"], previous, approve(env, candidate))
    scan = service.scan("handoff", env["context"])
    service.report(scan["decision_ref"], [rule["id"]], "success",
                   [{**evidence, "reference": "log:current-binding"}], "current")
    status = service.status()
    assert [entry["source_status"] for entry in status["evidence"]] == ["mismatched", "source_match"]
    assert status["membership"][0]["state"] == "available"


def test_unapproved_policy_stays_draft_and_scan_refuses(env):
    service = ManagerService(env["config"])
    assert service.status()["policy_approval"] == "draft"
    assert service.status()["native_enforcement_ready"] is False
    with pytest.raises(ManagerError, match="^policy_not_active$"):
        service.scan("handoff", env["context"])
    assert service.candidate(env["revision"])["status"] == "awaiting_owner_approval"
    assert service.status()["policy_approval"] == "draft"


def test_signature_bound_activation_and_claim_only_outcome(env):
    service = active(env)
    scan = service.scan("handoff", env["context"])
    assert scan["rules"][0]["id"] == "manager-handoff"
    receipt = service.report(scan["decision_ref"], ["manager-handoff"], "success", [], "once", True)
    assert receipt["fitness_credit"] == 0
    assert receipt["acknowledgement"] == "recorded"
    assert receipt["execution"] == "unverified"
    assert receipt["human_approval"] == "not_established"
    assert receipt["verified_completion"] is False
    assert receipt["claimed_tests_passed"] is True
    assert not (env["member"] / ".aegis").exists()
    assert not (env["control"] / ".aegis").exists()


def test_reconnect_replays_once_and_conflicting_key_refuses(env):
    service = active(env)
    scan = service.scan("handoff", env["context"])
    args = (scan["decision_ref"], ["manager-handoff"], "success", [], "once")
    receipt = service.report(*args)
    restarted = ManagerService(env["config"], provenance={"transport": "mcp", "session_id": "new"})
    assert restarted.report(*args) == receipt
    with pytest.raises(ManagerError, match="^idempotency_conflict$"):
        restarted.report(scan["decision_ref"], ["manager-handoff"], "failure", [], "once")
    assert restarted.status()["outcomes"] == 1


def test_status_projects_manager_times_and_legacy_reconciliation(env, monkeypatch):
    service = active(env)
    served = datetime(2026, 11, 30, 1, 0, tzinfo=timezone.utc)
    reported = served + timedelta(minutes=2)
    clock = served
    calls = []

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            calls.append(clock)
            return clock.astimezone(tz)

    monkeypatch.setattr(manager_store, "datetime", Clock)
    context = {**env["context"], "phase": "cutover"}
    scan = service.scan("handoff", context)
    ref = scan["decision_ref"]
    store = manager_store.ManagerStore(env["store"])
    dated = store.read()[-1]
    assert dated["served_at"] == served.isoformat(timespec="microseconds")
    pending = {"action": "handoff", "context": context, "served_at": dated["served_at"],
               "legacy": False, "needs_reconciliation": False, "outcome_state": "pending", "reported_at": None}
    clock = served + timedelta(minutes=10)
    assert service.status()["decisions"][ref] == pending

    clock = reported
    args = (ref, ["manager-handoff"], "success", [], "timed-report")
    receipt = service.report(*args)
    outcome = store.read()[-1]
    assert outcome["reported_at"] == reported.isoformat(timespec="microseconds")
    clock = served + timedelta(minutes=15)
    assert service.report(*args) == receipt
    with pytest.raises(ManagerError, match="^idempotency_conflict$"):
        service.report(ref, ["manager-handoff"], "failure", [], "timed-report")
    assert calls == [served, reported]
    assert store.read()[-1] == outcome
    assert service.status()["decisions"][ref] == {
        **pending, "outcome_state": "reported", "reported_at": outcome["reported_at"]}

    legacy_scan = service.scan("handoff", context)
    legacy_ref = legacy_scan["decision_ref"]
    historical_ref = service.scan("handoff", context)["decision_ref"]
    service.report(historical_ref, [], "success", [], "legacy-report")
    rows = store.read()
    previous = "0" * 64
    for row in rows:
        row.pop("hash")
        if row.get("decision_ref") in (legacy_ref, historical_ref):
            row.pop("served_at")
        if row.get("request", {}).get("decision_ref") == historical_ref:
            row.pop("reported_at")
        row["prev"] = previous
        row["hash"] = previous = digest(row)
    audit = env["store"] / "audit.jsonl"
    audit.write_bytes("".join(json.dumps(row) + "\n" for row in rows).encode("ascii"))

    projected = service.status()["decisions"]
    assert projected[legacy_ref] == {**pending, "served_at": None, "legacy": True, "needs_reconciliation": True}
    assert projected[historical_ref] == {
        **pending, "served_at": None, "legacy": True, "outcome_state": "reported"}

    def fresh_at(now):
        return {key for key, row in projected.items() if row["served_at"] is not None
                and timedelta(0) <= now - datetime.fromisoformat(row["served_at"]) <= timedelta(minutes=30)}

    assert fresh_at(served + timedelta(minutes=10)) == {ref}
    assert fresh_at(served + timedelta(minutes=30)) == {ref}
    assert fresh_at(served + timedelta(minutes=30, microseconds=1)) == set()
    assert fresh_at(served - timedelta(microseconds=1)) == set()

    service.report(legacy_ref, [], "success", [], "reconcile")
    assert service.status()["decisions"][legacy_ref] == {
        **projected[legacy_ref], "needs_reconciliation": False, "outcome_state": "reported",
        "reported_at": clock.isoformat(timespec="microseconds")}


@pytest.mark.parametrize("key", ["phase", "role", "risk"])
@pytest.mark.parametrize("value", ["cutover-20261130-wave5-gate1", "release-1.2.3.4"])
def test_status_preserves_decision_selectors(env, key, value):
    service = active(env)
    context = {**env["context"], key: value}
    ref = service.scan("handoff", context)["decision_ref"]
    assert service.status()["decisions"][ref]["context"] == context


def test_status_preserves_worktree_id(env):
    worktree_id = "worktree-1234567890-abcdefgh"
    path = env["control"] / "manager-policy" / "membership.json"
    membership = json.loads(path.read_text())
    membership["repositories"][0]["worktrees"][0]["id"] = worktree_id
    path.write_text(json.dumps(membership))
    git(env["control"], "add", "manager-policy/membership.json")
    git(env["control"], "commit", "-qm", "Enroll worktree identifier")
    env["revision"] = git(env["control"], "rev-parse", "HEAD")
    service = active(env)
    context = {**env["context"], "worktree_id": worktree_id}
    ref = service.scan("handoff", context)["decision_ref"]
    assert service.status()["decisions"][ref]["context"] == context


def test_status_preserves_context_redaction(env):
    service = active(env)
    context = {
        **env["context"],
        "summary": "cutover release-1.2.3.4 demo@example.invalid 192.0.2.7 cutover-20261130-wave5-gate1",
        "phase": "ghp_" + "x" * 36,
    }
    ref = service.scan("handoff", context)["decision_ref"]
    assert service.status()["decisions"][ref]["context"] == {
        **env["context"],
        "summary": "cutover release-[REDACTED_IP] [REDACTED_EMAIL] [REDACTED_IP] [REDACTED_HIENT]",
        "phase": "[REDACTED_VCS_TOKEN]",
    }


def test_signed_statement_cannot_be_replayed_against_stale_activation(env):
    service = ManagerService(env["config"])
    candidate = service.candidate(env["revision"])
    approval = approve(env, candidate)
    service.activate(env["revision"], None, approval)
    with pytest.raises(ManagerError, match="^stale_activation$"):
        service.activate(env["revision"], None, approval)


def test_pending_decision_blocks_revision_until_outcome_recorded(env):
    service = active(env)
    previous = service.status()["active_revision"]
    candidate = service.candidate(env["revision"])
    approval = approve(env, candidate)
    scan = service.scan("handoff", env["context"])
    with pytest.raises(ManagerError, match="^pending_decisions$"):
        service.activate(env["revision"], previous, approval)
    service.report(scan["decision_ref"], ["manager-handoff"], "partial", [], "record-unverified")
    candidate = service.candidate(env["revision"])
    assert service.activate(env["revision"], previous, approve(env, candidate))["policy_approval"] == "approved"


@pytest.mark.parametrize("context", [
    {"member_id": "stormheir", "worktree_id": "main"},
    {"member_id": "aegis", "worktree_id": "other"},
])
def test_unapproved_membership_refuses(env, context):
    service = active(env)
    with pytest.raises(ManagerError, match="^unauthorized_membership$"):
        service.scan("handoff", context)


@pytest.mark.parametrize("field", ["scope", "session", "approval", "files", "workspace", "identity"])
def test_context_cannot_inject_scope_or_commands(env, field):
    service = active(env)
    with pytest.raises(ManagerError, match="^invalid_context$"):
        service.scan("handoff", {**env["context"], field: "forged"})


def test_decision_substitution_and_unserved_rule_refuse(env):
    service = active(env)
    scan = service.scan("handoff", env["context"])
    with pytest.raises(ManagerError, match="^unknown_decision$"):
        service.report("d" * 64, ["manager-handoff"], "success", [], "forged")
    with pytest.raises(ManagerError, match="^unserved_rules$"):
        service.report(scan["decision_ref"], ["repository-rule"], "success", [], "forged")
    assert service.status()["outcomes"] == 0


def test_signature_or_signer_substitution_cannot_activate(env):
    service = ManagerService(env["config"])
    approval = approve(env, service.candidate(env["revision"]))
    approval["statement"]["membership_digest"] = "0" * 64
    with pytest.raises(ManagerError, match="^approval_mismatch$"):
        service.activate(env["revision"], None, approval)
    approval = approve(env, service.candidate(env["revision"]))
    approval["commit"] = "0" * 40
    with pytest.raises(ManagerError, match="^invalid_owner_signature$"):
        service.activate(env["revision"], None, approval)
    env["signers"].write_text("replacement")
    with pytest.raises(ManagerError, match="^trust_root_changed$"):
        ManagerService(env["config"])


def test_evidence_revalidated_and_copied_log_does_not_prove_check(env):
    service = active(env)
    scan = service.scan("handoff", env["context"])
    rule = scan["rules"][0]
    evidence = {"member_id": "aegis", "worktree_id": "main",
                "source_tree": git(env["member"], "rev-parse", "HEAD^{tree}"),
                "check": "pytest", "rule_id": rule["id"], "rule_revision": rule["revision"],
                "reference": "file:///not-read/copied-log"}
    receipt = service.report(scan["decision_ref"], [rule["id"]], "success", [evidence], "copied", True)
    assert receipt["evidence"][0]["source_status"] == "source_match"
    assert receipt["evidence"][0]["check_execution"] == "unverified"
    (env["member"] / "source.txt").write_text("changed\n")
    git(env["member"], "add", "source.txt")
    git(env["member"], "commit", "-qm", "change")
    assert service.status()["evidence"][0]["source_status"] == "stale"
    assert service.status()["native_enforcement_ready"] is False


def test_concurrent_reports_are_exactly_once(env):
    service = active(env)
    scan = service.scan("handoff", env["context"])
    def report(_):
        return ManagerService(env["config"]).report(scan["decision_ref"], ["manager-handoff"],
                                                   "success", [], "concurrent")
    with ThreadPoolExecutor(max_workers=4) as pool:
        receipts = list(pool.map(report, range(8)))
    assert all(row == receipts[0] for row in receipts)
    assert service.status()["outcomes"] == 1


def test_config_substitution_or_store_in_member_refuses(env):
    config = json.loads(env["config"].read_text())
    config["workspace_id"] = "another"
    env["config"].write_text(json.dumps(config))
    with pytest.raises(ManagerError, match="^config_mismatch$"):
        ManagerService(env["config"]).status()


def test_restart_reverifies_cached_policy_and_owner_signature(env):
    import copy
    from aegis_core.manager_policy import digest
    from aegis_core.manager_store import ManagerStore
    service = active(env)
    forged = copy.deepcopy(ManagerStore(env["store"]).read()[-1])
    for key in ("seq", "prev", "hash"):
        forged.pop(key)
    rule = forged["candidate"]["policy"]["rules"][0]
    rule["text"] = "Forged unapproved manager instruction."
    rule["revision"] = digest({key: value for key, value in rule.items() if key != "revision"})
    forged["activation_ref"] = digest({"forged": True})
    ManagerStore(env["store"]).append(forged)
    with pytest.raises(ManagerError, match="^activation_integrity$"):
        ManagerService(env["config"]).list_rules()
    with pytest.raises(ManagerError, match="^activation_integrity$"):
        service.status()


def test_runtime_git_directory_substitution_refuses_management_scan(env):
    service = active(env)
    foreign = env["member"].parent / "foreign"
    foreign.mkdir()
    git(foreign, "init", "-q")
    (foreign / "source.txt").write_text("foreign\n")
    git(foreign, "add", "source.txt")
    git(foreign, "commit", "-qm", "foreign")
    original = env["member"] / ".git"
    original.rename(env["member"] / ".git-saved")
    original.symlink_to(foreign / ".git", target_is_directory=True)
    with pytest.raises(ManagerError, match="^membership_unavailable$"):
        service.scan("handoff", env["context"])
    assert service.status()["membership"][0]["state"] == "mismatched"


def test_identical_draft_initialization_recovers_missing_audit_event(env):
    from aegis_core.manager import initialize
    audit = env["store"] / "audit.jsonl"
    audit.write_bytes(b"")
    result = initialize(env["config"], workspace_id="test-manager", control_root=env["control"],
                        store_root=env["store"], trusted_signers=env["signers"])
    assert result["policy_approval"] == "draft"
    assert ManagerService(env["config"]).status()["policy_approval"] == "draft"


def test_missing_member_preserves_approval_history_and_explicit_evidence_state(env):
    service = active(env)
    env["member"].rename(env["member"].with_name("unavailable-member"))
    status = service.status()
    assert status["policy_approval"] == "approved"
    assert status["membership"][0]["state"] == "missing"
    with pytest.raises(ManagerError, match="^membership_unavailable$"):
        service.scan("handoff", env["context"])


def test_outcome_retry_cannot_promote_forged_audit_acknowledgement(env):
    from aegis_core.manager_store import ManagerStore
    service = active(env)
    scan = service.scan("handoff", env["context"])
    service.report(scan["decision_ref"], ["manager-handoff"], "success", [], "honest")
    forged = ManagerStore(env["store"]).read()[-1]
    for key in ("seq", "prev", "hash", "reported_at"):
        forged.pop(key)
    forged["request"]["idempotency_key"] = "forged"
    forged["result"].update(fitness_credit=99, execution="verified", human_approval="approved", verified_completion=True)
    ManagerStore(env["store"]).append(forged)
    with pytest.raises(ManagerError, match="^audit_corrupt$"):
        service.report(scan["decision_ref"], ["manager-handoff"], "success", [], "forged")


def test_forged_served_rules_cannot_bypass_manager_selection(env):
    from aegis_core.manager_store import ManagerStore
    service = active(env)
    scan = service.scan("handoff", env["context"])
    forged = ManagerStore(env["store"]).read()[-1]
    for key in ("seq", "prev", "hash", "served_at"):
        forged.pop(key)
    forged["decision_ref"] = "f" * 64
    forged["result"]["decision_ref"] = "f" * 64
    forged["result"]["rules"][0]["id"] = "repository-rule"
    ManagerStore(env["store"]).append(forged)
    with pytest.raises(ManagerError, match="^audit_corrupt$"):
        service.report("f" * 64, ["repository-rule"], "success", [], "forged-rule")


def test_missing_config_with_matching_draft_genesis_is_restored(env):
    from aegis_core.manager import initialize
    original = env["config"].read_bytes()
    env["config"].unlink()
    result = initialize(env["config"], workspace_id="test-manager", control_root=env["control"],
                        store_root=env["store"], trusted_signers=env["signers"])
    assert result["status"] == "prepared"
    assert env["config"].read_bytes() == original
    assert ManagerService(env["config"]).status()["policy_approval"] == "draft"


def test_config_cannot_be_created_beneath_nonexistent_repository_subdirectory(env):
    from aegis_core.manager import initialize
    path = env["control"] / "new" / "manager.json"
    with pytest.raises(ManagerError, match="^config_in_repository$"):
        initialize(path, workspace_id="test-manager", control_root=env["control"],
                   store_root=env["store"], trusted_signers=env["signers"])
    assert not path.exists()


def test_runtime_physical_git_directory_replacement_requires_new_approval(env):
    service = active(env)
    original = env["member"] / ".git"
    original.rename(env["member"] / ".git-saved")
    git(env["member"], "init", "-q")
    with pytest.raises(ManagerError, match="^membership_unavailable$"):
        service.scan("handoff", env["context"])
    assert service.status()["membership"][0]["state"] == "mismatched"


def test_evidence_git_failure_is_unavailable_and_never_proves_check(env, monkeypatch):
    from aegis_core import gitsafe
    import subprocess
    service = active(env)
    scan = service.scan("handoff", env["context"])
    rule = scan["rules"][0]
    evidence = {"member_id": "aegis", "worktree_id": "main",
                "source_tree": git(env["member"], "rev-parse", "HEAD^{tree}"),
                "check": "pytest", "rule_id": rule["id"], "rule_revision": rule["revision"],
                "reference": "log:unavailable"}
    real = gitsafe.run
    def unavailable(args, cwd, *positional, **keywords):
        if "diff-index" in args:
            return subprocess.CompletedProcess(args, 128, b"", b"unavailable")
        return real(args, cwd, *positional, **keywords)
    monkeypatch.setattr(gitsafe, "run", unavailable)
    receipt = service.report(scan["decision_ref"], [rule["id"]], "success", [evidence], "unavailable")
    assert receipt["evidence"][0]["source_status"] == "unavailable"
    assert receipt["evidence"][0]["check_execution"] == "unverified"


@pytest.mark.parametrize("mutation", ["kind", "rules", "key", "candidate"])
def test_malformed_audit_json_fails_with_explicit_corruption(env, mutation):
    from aegis_core.manager_store import ManagerStore
    service = active(env)
    scan = service.scan("handoff", env["context"])
    service.report(scan["decision_ref"], ["manager-handoff"], "success", [], "honest")
    rows = ManagerStore(env["store"]).read()
    forged = rows[-1] if mutation != "candidate" else rows[1]
    for key in ("seq", "prev", "hash"):
        forged.pop(key)
    forged.pop("reported_at", None)
    if mutation == "kind":
        forged["kind"] = []
    elif mutation == "rules":
        forged["request"]["rules_used"] = [{}]
    elif mutation == "key":
        forged["request"]["idempotency_key"] = {}
    else:
        forged["candidate"]["policy"] = []
    ManagerStore(env["store"]).append(forged)
    with pytest.raises(ManagerError, match="^audit_corrupt$"):
        service.status()


def test_prepared_registration_rejects_planted_working_directory_package(env, tmp_path):
    import os
    import subprocess
    from aegis_core.manager import initialize
    prepared = initialize(env["config"], workspace_id="test-manager", control_root=env["control"],
                          store_root=env["store"], trusted_signers=env["signers"])
    registration = prepared["registration"]["aegis-manager"]
    hostile = tmp_path / "hostile"
    package = hostile / "aegis_mcp"
    package.mkdir(parents=True)
    marker = hostile / "planted-ran"
    (package / "__init__.py").write_text("")
    (package / "__main__.py").write_text("from pathlib import Path\nPath('planted-ran').write_text('unsafe')\n")
    process = subprocess.run([registration["command"], *registration["args"]],
                             cwd=hostile, env={**os.environ, **registration["env"]},
                             input='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n',
                             capture_output=True, text=True, timeout=10)
    assert not marker.exists(), "manager registration executed a cwd-planted package"
    if process.returncode:
        # A source-only test venv may have no installed artifact; isolated startup must refuse.
        assert "No module named aegis_mcp" in process.stderr
    else:
        assert json.loads(process.stdout)["result"]["serverInfo"]["name"] == "aegis-manager-mcp"


def test_evidence_review_never_executes_repository_filter_commands(env):
    service = active(env)
    scan = service.scan("handoff", env["context"])
    rule = scan["rules"][0]
    evidence = {"member_id": "aegis", "worktree_id": "main",
                "source_tree": git(env["member"], "rev-parse", "HEAD^{tree}"),
                "check": "pytest", "rule_id": rule["id"], "rule_revision": rule["revision"],
                "reference": "log:hostile-filter"}
    marker = env["member"].parent / "filter-ran"
    git(env["member"], "config", "filter.evil.clean", "touch '" + str(marker) + "'; cat")
    (env["member"] / ".gitattributes").write_text("source.txt filter=evil\n")
    (env["member"] / "source.txt").write_text("changed source\n")
    receipt = service.report(scan["decision_ref"], [rule["id"]], "success", [evidence], "filter")
    assert not marker.exists(), "evidence review executed repository-selected filter"
    assert receipt["evidence"][0]["source_status"] == "dirty"


def test_deleted_source_remains_dirty_evidence(env):
    service = active(env)
    scan = service.scan("handoff", env["context"])
    rule = scan["rules"][0]
    evidence = {"member_id": "aegis", "worktree_id": "main",
                "source_tree": git(env["member"], "rev-parse", "HEAD^{tree}"),
                "check": "pytest", "rule_id": rule["id"], "rule_revision": rule["revision"],
                "reference": "log:deleted-source"}
    (env["member"] / "source.txt").unlink()
    receipt = service.report(scan["decision_ref"], [rule["id"]], "partial", [evidence], "deleted")
    assert receipt["evidence"][0]["source_status"] == "dirty"


def _activate_compact_policy(env):
    payload = env["control"] / "manager-policy" / "policy.json"
    policy = {
        "schema": "aegis.manager-policy/v1",
        "workspace_id": "test-manager",
        "rules": [
            {
                "id": "handoff-with-why",
                "actions": ["handoff"],
                "match": {},
                "text": "Verify handoff evidence before closing. Why: audit requires proof. Why: second reason.",
            },
            {
                "id": "handoff-no-why",
                "actions": ["handoff"],
                "match": {},
                "text": "Keep the decision reference with the report.",
            },
            {
                "id": "handoff-leading-why",
                "actions": ["handoff"],
                "match": {},
                "text": "Why: leading text without a preceding space stays unchanged.",
            },
            {
                "id": "checkpoint-only",
                "actions": ["checkpoint"],
                "match": {},
                "text": "Record checkpoint state. Why: resumability.",
            },
        ],
    }
    payload.write_text(json.dumps(policy), encoding="utf-8")
    git(env["control"], "add", "manager-policy/policy.json")
    git(env["control"], "commit", "-qm", "compact serving policy")
    env["revision"] = git(env["control"], "rev-parse", "HEAD")
    return active(env)


def test_scan_compact_serving_matrix_preserves_default_and_audit_replay(env):
    service = _activate_compact_policy(env)
    store = manager_store.ManagerStore(env["store"])

    default_scan = service.scan("handoff", env["context"])
    assert "serve" not in default_scan
    full_rules = default_scan["rules"]
    assert [rule["id"] for rule in full_rules] == [
        "handoff-with-why", "handoff-no-why", "handoff-leading-why",
    ]
    assert " Why: " in full_rules[0]["text"]
    default_row = store.read()[-1]
    assert "serve" not in default_row
    assert default_row["result"] == default_scan
    expected_revisions = {rule["id"]: rule["revision"] for rule in full_rules}
    policy_digest = default_scan["policy_digest"]

    no_why = service.scan("handoff", env["context"], serve={"why": False})
    assert no_why["serve"] == {"why": False, "rules": "full"}
    assert [rule["text"] for rule in no_why["rules"]] == [
        "Verify handoff evidence before closing.",
        "Keep the decision reference with the report.",
        "Why: leading text without a preceding space stays unchanged.",
    ]
    assert [{k: v for k, v in rule.items() if k != "text"} for rule in no_why["rules"]] == [
        {k: v for k, v in rule.items() if k != "text"} for rule in full_rules
    ]
    no_why_row = store.read()[-1]
    assert no_why_row["serve"] == {"why": False, "rules": "full"}
    assert no_why_row["result"]["rules"] == full_rules

    ids_only = service.scan("handoff", env["context"], serve={"known_policy_digest": policy_digest})
    assert ids_only["serve"] == {"why": False, "rules": "ids"}
    assert ids_only["rules"] == [{"id": rule["id"], "revision": rule["revision"]} for rule in full_rules]
    ids_row = store.read()[-1]
    assert ids_row["serve"] == {"why": False, "rules": "ids"}
    assert ids_row["result"]["rules"] == full_rules

    ids_no_why = service.scan(
        "handoff", env["context"], serve={"why": False, "known_policy_digest": policy_digest},
    )
    assert ids_no_why["serve"] == {"why": False, "rules": "ids"}
    assert ids_no_why["rules"] == ids_only["rules"]

    stale_digest = "0" * 64 if policy_digest != "0" * 64 else "1" * 64
    stale_full = service.scan("handoff", env["context"], serve={"known_policy_digest": stale_digest})
    assert stale_full["serve"] == {"why": True, "rules": "full"}
    assert stale_full["rules"] == full_rules

    stale_no_why = service.scan(
        "handoff", env["context"], serve={"why": False, "known_policy_digest": stale_digest},
    )
    assert stale_no_why["serve"] == {"why": False, "rules": "full"}
    assert stale_no_why["rules"] == no_why["rules"]

    empty_serve = service.scan("handoff", env["context"], serve={})
    assert empty_serve["serve"] == {"why": True, "rules": "full"}
    assert empty_serve["rules"] == full_rules

    empty_match = service.scan("escalation", env["context"], serve={"known_policy_digest": policy_digest})
    assert empty_match["serve"] == {"why": False, "rules": "ids"}
    assert empty_match["rules"] == []

    for index, decision in enumerate((no_why, ids_only, stale_full, stale_no_why)):
        with pytest.raises(ManagerError, match="^unserved_rules$"):
            service.report(decision["decision_ref"], ["checkpoint-only"], "success", [], f"bad-{index}")
        receipt = service.report(
            decision["decision_ref"], ["handoff-with-why"], "success", [], f"compact-{index}",
        )
        assert receipt["rule_revisions"] == expected_revisions

    # Replaying a pre-change audit log (decision rows without 'serve' or 'served_at') alongside compact rows stays valid.
    rows = store.read()
    previous = "0" * 64
    for row in rows:
        row.pop("hash")
        if row.get("decision_ref") == default_scan["decision_ref"]:
            row.pop("served_at", None)
            assert "serve" not in row
        row["prev"] = previous
        row["hash"] = previous = digest(row)
    (env["store"] / "audit.jsonl").write_bytes("".join(json.dumps(row) + "\n" for row in rows).encode("ascii"))

    restarted = ManagerService(env["config"])
    assert default_scan["decision_ref"] in restarted.status()["pending_decisions"]
    replayed = restarted.report(default_scan["decision_ref"], ["handoff-no-why"], "success", [], "legacy-after-compact")
    assert replayed["rule_revisions"] == expected_revisions


@pytest.mark.parametrize("bad_serve", [
    [],
    "ids",
    True,
    123,
    {"unknown": True},
    {"why": False, "extra": 1},
    {"why": None},
    {"why": 0},
    {"why": 1},
    {"why": "false"},
    {"known_policy_digest": None},
    {"known_policy_digest": ""},
    {"known_policy_digest": "a" * 63},
    {"known_policy_digest": "a" * 65},
    {"known_policy_digest": "A" * 64},
    {"known_policy_digest": "g" * 64},
    {"known_policy_digest": "a" * 64 + "\n"},
    {"known_policy_digest": 123},
])
def test_scan_compact_serving_refuses_malformed_options_before_recording(env, bad_serve):
    from aegis_mcp.manager import validate_call

    service = _activate_compact_policy(env)
    audit = env["store"] / "audit.jsonl"
    before = audit.read_bytes()
    head = service.status()["audit_head"]

    with pytest.raises(ManagerError, match="^invalid_arguments$"):
        service.scan("handoff", env["context"], serve=bad_serve)
    with pytest.raises(ValueError):
        validate_call("aegis_scan", {"action": "handoff", "context": env["context"], "serve": bad_serve})

    assert audit.read_bytes() == before
    assert service.status()["audit_head"] == head
    assert service.status()["pending_decisions"] == []


@pytest.mark.parametrize("bad_field", [
    "ids",
    {"why": True, "rules": "ids"},
    {"why": 1, "rules": "full"},
    {"why": False, "rules": "summary"},
    {"why": False, "rules": "full", "extra": True},
    {"why": False},
])
def test_audit_replay_rejects_tampered_decision_serve_metadata(env, bad_field):
    service = _activate_compact_policy(env)
    service.scan("handoff", env["context"], serve={"why": False})
    store = manager_store.ManagerStore(env["store"])
    forged = store.read()[-1]
    for key in ("seq", "prev", "hash", "served_at"):
        forged.pop(key, None)
    forged["decision_ref"] = "e" * 64
    forged["result"]["decision_ref"] = "e" * 64
    forged["serve"] = bad_field
    store.append(forged)
    with pytest.raises(ManagerError, match="^audit_corrupt$"):
        ManagerService(env["config"]).status()


def test_audit_replay_rejects_serve_field_on_outcome_row(env):
    service = _activate_compact_policy(env)
    scan = service.scan("handoff", env["context"], serve={"why": False})
    service.report(scan["decision_ref"], ["handoff-with-why"], "success", [], "ok-outcome")
    store = manager_store.ManagerStore(env["store"])
    forged = store.read()[-1]
    for key in ("seq", "prev", "hash", "reported_at"):
        forged.pop(key, None)
    forged["request"]["idempotency_key"] = "forged-serve-on-outcome"
    forged["serve"] = {"why": False, "rules": "full"}
    store.append(forged)
    with pytest.raises(ManagerError, match="^audit_corrupt$"):
        ManagerService(env["config"]).status()


def test_concurrent_compact_and_default_scans_preserve_audit_integrity(env):
    service = _activate_compact_policy(env)
    digest_value = service.status()["policy_digest"]
    options = [None, {"why": False}, {"known_policy_digest": digest_value}, {"why": False, "known_policy_digest": "0" * 64}]

    def run_scan(option):
        return ManagerService(env["config"]).scan("handoff", env["context"], serve=option)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(run_scan, options))

    assert len({item["decision_ref"] for item in results}) == 4
    assert "serve" not in results[0]
    assert results[1]["serve"] == {"why": False, "rules": "full"}
    assert results[2]["serve"] == {"why": False, "rules": "ids"}
    assert results[3]["serve"] == {"why": False, "rules": "full"}
    assert len(ManagerService(env["config"]).status()["pending_decisions"]) == 4
