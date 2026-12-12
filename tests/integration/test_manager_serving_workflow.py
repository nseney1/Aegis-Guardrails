"""Reconcile manager reports through the shipped CLI and isolated stdio server."""
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Barrier

import pytest

from aegis_core.manager_policy import OUTCOMES, digest
from aegis_core.manager_store import ManagerStore
from tests.helpers_manager import manager_environment
from tests.helpers_manager import manager_root as manager_root
from tests.helpers_manager_wire import (
    ADAPTER_SELECTION,
    NativePath,
    WorkspaceCLI,
    assert_direct_connection,
    capture_command,
    checkout_runtime as checkout_runtime,
    connect,
    disposable_host,
    is_registered_observation,
    make_non_ascii_child,
    probe_git_ssh,
    signing_result,
    signing_tools,
)
from tests.integration.test_manager_decision_serving import (
    SUBJECT,
    WORKSPACE,
    replay_historical_cli_report,
    report,
    scan,
    write_cutover_policy,
)


@pytest.fixture
def report_workflow(manager_root, checkout_runtime):
    root = make_non_ascii_child(NativePath.from_parent(manager_root), "r\u00e9view-report")
    environment = manager_environment(root.child("signing-home").path)
    tools = signing_tools(root, environment)
    control = root.child("control")
    member = root.child("member")
    for repo in (control, member):
        repo.mkdir()
        tools.git_text(repo, "init", "-q")
    probe_git_ssh(tools, control, checkout_runtime)
    tools.git_text(member, "commit", "--allow-empty", "-qm", "baseline")
    rule = {
        "id": "review-handoff", "actions": ["handoff"], "match": {},
        "text": "Review the handoff record before acknowledging its outcome.",
    }
    revision = write_cutover_policy(tools, control, member, [rule])
    store = root.child("audit")
    cli = WorkspaceCLI(checkout_runtime, root.child("manager.json"), environment)
    proposal = cli.call(
        "init", "--workspace-id", WORKSPACE, "--control-repo", control,
        "--store", store, "--trusted-signers", tools.signers_id,
    )
    host = disposable_host(root, proposal["registration"], checkout_runtime, environment, cli.config_id)

    def activate(expected="none"):
        options = ("--revision", revision, "--expect", expected)
        statement = cli.call("activate", *options)["approval_statement"]
        signed = tools.sign(control, "Owner approval\n\nAegis-Manager-Approve: " + digest(statement))
        signing_result(signed, "sign disposable owner approval")
        approval = {"statement": statement, "commit": tools.git_text(control, "rev-parse", "HEAD")}
        approval_file = root.child("approval.json")
        approval_file.path.write_text(json.dumps(approval), encoding="ascii")
        return cli.call("activate", *options, "--approval", approval_file)["active_revision"]

    return cli, host, ManagerStore(store.path), activate, rule


def invoke_cli_report(cli, *arguments):
    return capture_command(
        [cli.runtime.command_id, "-I", *cli.runtime.flags, "-m", "aegis_cli",
         "workspace", "report", "--config", cli.config_id, "--json", *arguments],
        cwd=cli.parent_id, env=cli.environment, timeout=30,
    )


def assert_outcome_advice(cli, decision, rule_id, key):
    help_result = invoke_cli_report(cli, "--help")
    free_text = "unrecognized-report-value"
    refused = invoke_cli_report(
        cli, "--decision", decision, "--rules", rule_id, "--outcome", free_text,
        "--idempotency-key", key,
    )
    choices = ", ".join(sorted(OUTCOMES))
    help_text = " ".join(help_result.stdout.decode("ascii").split())
    advice = refused.stderr.decode("ascii").strip()
    assert help_result.returncode == 0
    assert (refused.returncode, refused.stdout) == (1, b"")
    assert free_text not in advice
    assert (
        f"Accepted outcomes: {choices}" in help_text,
        advice == f"Error: invalid_outcome: choose --outcome from {choices}",
    ) == (True, True), (help_text, advice)


def test_workspace_report_lists_outcomes_before_loading_configuration(tmp_path, checkout_runtime):
    config = tmp_path / "absent-manager.json"
    cli = WorkspaceCLI(checkout_runtime, config, checkout_runtime.environment)
    assert_outcome_advice(cli, "0" * 64, "review-handoff", "review-report")
    assert not config.exists()


def assert_original_audit_record(store, action, decision, request, acknowledgement, *, reporting_provenance=None):
    if reporting_provenance is None:
        reporting_provenance = decision["provenance"]
    rows = store.read(lock=False)
    [served] = [row for row in rows if row["kind"] == "decision"
                and row["decision_ref"] == request["decision_ref"]]
    [recorded] = [row for row in rows if row["kind"] == "outcome"]
    assert served["action"] == action
    assert served["context"] == SUBJECT
    assert served["result"] == decision
    assert served["activation_ref"] == acknowledgement["activation_ref"]
    assert served["provenance"] == decision["provenance"]
    assert recorded["provenance"] == acknowledgement["provenance"] == reporting_provenance
    assert recorded["request"] == {**request, "evidence": [], "tests_passed": None}
    assert recorded["result"] == acknowledgement
    assert acknowledgement["acknowledgement_ref"] == digest({
        "request": recorded["request"], "activation_ref": served["activation_ref"],
    })


def assert_registered_evidence_hold(host):
    sessions = sorted(host.sessions_id.path.iterdir())
    with pytest.raises(pytest.fail.Exception, match=r"^HOLD: registered-host qualification"):
        with connect(host, environ={ADAPTER_SELECTION: "registered-adapter"}):
            pytest.fail("registered-host selection started without an observed thread")
    assert sorted(host.sessions_id.path.iterdir()) == sessions


def test_workspace_report_reconciles_the_original_decision(report_workflow):
    cli, host, store, activate, rule = report_workflow
    activation = activate()
    with connect(host) as original:
        assert_direct_connection(original)
        policy = original.call("aegis_list_rules", {})
        assert policy["activation_ref"] == activation
        assert policy["rules"] == [dict(rule, revision=digest(rule))]
        decision = scan(original, "handoff")
        reference = decision["decision_ref"]
        assert decision["activation_ref"] == activation
        assert decision["rules"] == policy["rules"]
        request = {"decision_ref": reference, "rules_used": [rule["id"]], "outcome": "success",
                   "idempotency_key": "review-report"}
        before = cli.status()
        before_rows = store.read(lock=False)
        assert before["pending_decisions"] == [reference]
        assert before["outcomes"] == 0
        assert_outcome_advice(cli, reference, rule["id"], request["idempotency_key"])
        assert cli.status() == before
        assert store.read(lock=False) == before_rows

        with connect(host) as other, ThreadPoolExecutor(max_workers=2) as workers:
            assert_direct_connection(other)
            assert other.process.pid != original.process.pid
            ready = Barrier(2, timeout=5)

            def refuse_invalid_outcome():
                ready.wait()
                return invoke_cli_report(
                    cli, "--decision", reference, "--rules", rule["id"],
                    "--outcome", "success\nfailure", "--idempotency-key", request["idempotency_key"],
                )

            invalid = workers.submit(refuse_invalid_outcome)
            ready.wait()
            acknowledgement = report(original, request)
            refusal = invalid.result(timeout=35)
            assert refusal.returncode == 1 and b"invalid_outcome" in refusal.stderr
            assert b"success\nfailure" not in refusal.stderr
            assert report(other, request) == acknowledgement

    assert original.process.poll() == 0
    assert acknowledgement["decision_ref"] == reference
    assert acknowledgement["rule_revisions"] == {rule["id"]: digest(rule)}
    assert acknowledgement["acknowledgement"] == "recorded"
    assert acknowledgement["fitness_credit"] == 0
    assert acknowledgement["provenance"] == decision["provenance"]
    assert acknowledgement["provenance"]["native_identity"] is None
    assert_original_audit_record(store, "handoff", decision, request, acknowledgement)
    recorded = cli.status()
    assert recorded["outcomes"] == 1
    assert recorded["pending_decisions"] == []
    assert recorded["decisions"][reference]["outcome_state"] == "reported"
    assert cli.call(
        "report", "--decision", reference, "--rules", rule["id"],
        "--outcome", request["outcome"], "--idempotency-key", request["idempotency_key"],
    ) == acknowledgement
    assert cli.status() == recorded

    assert activate(activation) != activation
    with connect(host) as reconnected:
        assert_direct_connection(reconnected)
        before_replay = cli.status()
        assert report(reconnected, request) == acknowledgement
        assert report(reconnected, dict(request, outcome="failure"), refused=True)["error"] == "idempotency_conflict"
        assert report(reconnected, dict(request, idempotency_key="new-stale-key"), refused=True)["error"] == "stale_decision"
        assert report(reconnected, dict(request, decision_ref="0" * 64, idempotency_key="unknown"),
                      refused=True)["error"] == "unknown_decision"
        assert cli.status() == before_replay
        current = scan(reconnected, "handoff")
        assert current["decision_ref"] != reference
        assert current["provenance"]["session_id"] != decision["provenance"]["session_id"]
        assert report(reconnected, dict(request, decision_ref=current["decision_ref"]),
                      refused=True)["error"] == "idempotency_conflict"
        pending = cli.status()
        assert pending["pending_decisions"] == [current["decision_ref"]]
        assert pending["decisions"][current["decision_ref"]]["outcome_state"] == "pending"
        assert pending["outcomes"] == 1

    direct = {"observed_transport": "stdio", "adapter": "direct-wire", "registration_fingerprint": None,
              "decision_ref": reference, "session_id": decision["provenance"]["session_id"]}
    assert not is_registered_observation(direct)
    assert not is_registered_observation(dict(direct, session_id=current["provenance"]["session_id"]))
    assert not is_registered_observation(direct, status="skipped")
    assert_registered_evidence_hold(host)
    assert_original_audit_record(store, "handoff", decision, request, acknowledgement)
    historical = replay_historical_cli_report(host, cli, rule)
    assert historical not in {reference, current["decision_ref"]}
    assert cli.status()["pending_decisions"] == [current["decision_ref"]]


def test_workspace_report_retries_pending_mcp_decision_through_cli(report_workflow):
    cli, host, store, activate, rule = report_workflow
    activation = activate()
    with connect(host) as original:
        assert_direct_connection(original)
        decision = scan(original, "handoff")

    reference = decision["decision_ref"]
    assert decision["activation_ref"] == activation
    assert decision["provenance"]["transport"] == "mcp"
    assert decision["provenance"]["session_id"]
    request = {"decision_ref": reference, "rules_used": [rule["id"]], "outcome": "success",
               "idempotency_key": "cli-correction"}
    options = ("--decision", reference, "--rules", rule["id"],
               "--idempotency-key", request["idempotency_key"])
    before = cli.status()
    before_rows = store.read(lock=False)
    assert before["pending_decisions"] == [reference]
    assert before["outcomes"] == 0

    refusal = invoke_cli_report(cli, *options, "--outcome", "unrecognized-report-value")
    choices = ", ".join(sorted(OUTCOMES))
    assert (refusal.returncode, refusal.stdout) == (1, b"")
    assert refusal.stderr.decode("ascii").strip() == f"Error: invalid_outcome: choose --outcome from {choices}"
    assert cli.status() == before
    assert store.read(lock=False) == before_rows

    acknowledgement = cli.call("report", *options, "--outcome", request["outcome"])
    assert acknowledgement["decision_ref"] == reference
    assert acknowledgement["rule_revisions"] == {rule["id"]: digest(rule)}
    assert acknowledgement["acknowledgement"] == "recorded"
    assert acknowledgement["fitness_credit"] == 0
    assert_original_audit_record(
        store, "handoff", decision, request, acknowledgement,
        reporting_provenance={"transport": "cli", "native_identity": None},
    )
    recorded_rows = store.read(lock=False)
    assert recorded_rows[:-1] == before_rows
    assert recorded_rows[-1]["kind"] == "outcome"
    recorded = cli.status()
    assert recorded["outcomes"] == 1
    assert recorded["pending_decisions"] == []
    assert recorded["decisions"][reference]["outcome_state"] == "reported"

    with connect(host) as reconnected:
        assert_direct_connection(reconnected)
        assert report(reconnected, request) == acknowledgement
    assert cli.call("report", *options, "--outcome", request["outcome"]) == acknowledgement
    assert cli.status() == recorded
    assert store.read(lock=False) == recorded_rows
