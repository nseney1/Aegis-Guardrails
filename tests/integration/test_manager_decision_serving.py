"""Exercise the manager decision workflow over direct stdio wire sessions."""
from __future__ import annotations

import codecs
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime, timezone
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_core.config import ENV_MANAGER_CONFIG, ENV_MANAGER_CONFIG_SHA256
from aegis_core.manager_policy import ACTIONS, digest
from tests import helpers_manager
from tests.helpers_manager import manager_environment, platform_environment
from tests.helpers_manager_wire import (
    ADAPTER_SELECTION,
    CLIENT,
    CODEX_SELECTION,
    MAX_FRAME,
    REPO,
    SERVER,
    CheckoutRuntime,
    ManagerHost,
    NativePath,
    RegistrationRefused,
    SigningTools,
    SshEvidence,
    StdioClient,
    WorkspaceCLI,
    assert_direct_connection,
    bind_owned_config,
    build_direct_environment,
    capture_command,
    checkout_runtime as checkout_runtime,
    classify_observation,
    connect,
    discover_wire,
    disposable_host,
    finish_stdio_process,
    guard_direct_only,
    is_registered_observation,
    make_non_ascii_child,
    probe_git_ssh,
    read_bounded_artifact,
    read_json,
    read_regular_bytes,
    require_product_owner_verification,
    require_ssh_capability,
    run_tool,
    shipped_manager_actions,
    shipped_manager_schemas,
    signing_result,
    signing_tools,
    verify_json_identity,
)

SUBJECT = {"member_id": "aegis", "worktree_id": "orchard-review", "phase": "cutover"}
WORKSPACE = "orchard-management"
manager_root = helpers_manager.manager_root


class LegacyContextRuntime(CheckoutRuntime):
    """EnvBuilder contexts that only expose env_exe still launch the checkout."""

    def post_setup(self, context):
        super().post_setup(SimpleNamespace(env_exe=context.env_exe, env_dir=context.env_dir))


def write_cutover_policy(
    tools: SigningTools,
    control_id: NativePath,
    member_id: NativePath,
    rules: list[dict],
) -> str:
    control_id.require_existing("control repository", kind="dir")
    member_id.require_existing("member repository", kind="dir")
    policy_dir = control_id.child("manager-policy")
    policy_dir.mkdir()
    policy_dir.child("policy.json").path.write_text(
        json.dumps({"schema": "aegis.manager-policy/v1", "workspace_id": WORKSPACE, "rules": rules}),
        encoding="utf-8",
    )
    policy_dir.child("membership.json").path.write_text(
        json.dumps({
            "schema": "aegis.manager-membership/v1",
            "workspace_id": WORKSPACE,
            "repositories": [{
                "id": SUBJECT["member_id"],
                "common_dir": member_id.child(".git").utf8(),
                "worktrees": [{"id": SUBJECT["worktree_id"], "path": member_id.utf8()}],
            }],
        }),
        encoding="utf-8",
    )
    tools.git_text(control_id, "add", "manager-policy")
    tools.git_text(control_id, "commit", "-qm", "review cutover policy")
    return tools.git_text(control_id, "rev-parse", "HEAD")


def review_rules() -> list[dict]:
    return [
        {
            "id": "review-" + action,
            "actions": [action],
            "match": {"phase": "cutover"},
            "text": "Review the cutover record before the management decision.",
        }
        for action in (
            "delegation",
            "ownership",
            "hierarchy",
            "resource_budget",
            "checkpoint",
            "handoff",
            "evidence_review",
            "escalation",
            "policy_change",
        )
    ]


@pytest.fixture
def direct_manager(manager_root, checkout_runtime):
    guard_direct_only()
    rules = review_rules()
    expected_actions = shipped_manager_actions()
    rule_actions = [rule["actions"][0] for rule in rules]
    assert rule_actions == list(expected_actions)
    assert len(rule_actions) == len(ACTIONS) and set(rule_actions) == set(ACTIONS)
    root_id = NativePath.from_parent(manager_root)
    root_id.require_existing("manager root", kind="dir")
    environment = manager_environment(root_id.child("signing-home").path)
    tools = signing_tools(root_id, environment)
    control_id = root_id.child("control")
    member_id = root_id.child("member")
    for repo in (control_id, member_id):
        repo.mkdir()
        tools.git_text(repo, "init", "-q")
    probe_git_ssh(tools, control_id, checkout_runtime)
    tools.git_text(member_id, "commit", "--allow-empty", "-qm", "baseline")
    revision = write_cutover_policy(tools, control_id, member_id, rules)
    config_id = root_id.child("cutover-config.json")
    cli = WorkspaceCLI(checkout_runtime, config_id, environment)
    proposal = cli.call(
        "init",
        "--workspace-id",
        WORKSPACE,
        "--control-repo",
        control_id,
        "--store",
        root_id.child("cutover-audit"),
        "--trusted-signers",
        tools.signers_id,
    )
    host = disposable_host(
        root_id,
        proposal["registration"],
        checkout_runtime,
        environment,
        config_id,
    )
    digests = {}
    for name in ("policy", "membership"):
        result = tools.git_result(control_id, "show", revision + ":manager-policy/" + name + ".json")
        assert result.returncode == 0 and len(result.stdout) <= MAX_FRAME, "disposable Git policy lookup failed"
        digests[name + "_digest"] = hashlib.sha256(result.stdout).hexdigest()
    env = {"control": control_id, "member": member_id, "revision": revision, "tools": tools}
    return env, host, cli, rules, digests


def activate(env, cli: WorkspaceCLI) -> None:
    revision, control_id, tools = env["revision"], NativePath.from_parent(env["control"]), env["tools"]
    options = ("--revision", revision, "--expect", "none")
    candidate = cli.call("activate", *options)
    statement = candidate["approval_statement"]
    approval_digest = digest(statement)
    assert re.fullmatch(r"[0-9a-f]{64}", approval_digest)
    signed = tools.sign(control_id, "Owner approval\n\nAegis-Manager-Approve: " + approval_digest)
    signing_result(signed, "sign owner approval")
    approval = {"statement": statement, "commit": tools.git_text(control_id, "rev-parse", "HEAD")}
    approval_id = cli.parent_id.child("approval.json")
    approval_id.path.write_text(json.dumps(approval), encoding="ascii")
    cli.call("activate", *options, "--approval", approval_id)


def scan(client: StdioClient, action: str, context=SUBJECT, **options):
    return client.call("aegis_scan", {"action": action, "context": context}, **options)


def report(client: StdioClient, request: dict, **options):
    return client.call("aegis_report_outcome", request, **options)


def assert_projected_decision(status, decision, action, started, *, outcome_state):
    row = status["decisions"][decision["decision_ref"]]
    assert row["action"] == action
    assert row["context"] == SUBJECT
    assert row["legacy"] is False
    assert row["needs_reconciliation"] is False
    served = datetime.fromisoformat(row["served_at"])
    assert served.tzinfo == timezone.utc
    assert started <= served <= datetime.now(timezone.utc)
    assert row["outcome_state"] == outcome_state
    if outcome_state == "pending":
        assert row["reported_at"] is None
    else:
        reported = datetime.fromisoformat(row["reported_at"])
        assert reported.tzinfo == timezone.utc
        assert served <= reported <= datetime.now(timezone.utc)


def first_report(client: StdioClient, action: str, decision: dict, request: dict, revisions: dict):
    assert re.fullmatch("[0-9a-f]{64}", decision["decision_ref"])
    provenance = decision["provenance"]
    assert provenance["transport"] == "mcp"
    assert provenance["client_name"] == CLIENT
    assert provenance["client_identity"] == "self_reported"
    assert provenance["native_identity"] is None
    assert re.fullmatch("[0-9a-f]{32}", provenance["session_id"])
    acknowledgement = report(client, request)
    assert acknowledgement["acknowledgement"] == "recorded"
    assert acknowledgement["decision_ref"] == decision["decision_ref"]
    assert acknowledgement["rule_revisions"] == revisions
    assert acknowledgement["provenance"] == provenance
    assert acknowledgement["fitness_credit"] == 0
    assert acknowledgement["human_approval"] == "not_established"
    assert acknowledgement["execution"] == "unverified"
    assert acknowledgement["verified_completion"] is False
    transcript_row = {
        "action": action,
        "observed_transport": "stdio",
        "adapter": "direct-wire",
        "registration_fingerprint": client.registration_fingerprint,
        "server_transport": provenance["transport"],
        "claimed_client_name": CLIENT,
        "session_id": provenance["session_id"],
        "decision_ref": decision["decision_ref"],
        "rule_revisions": revisions,
        "acknowledgement": "recorded",
    }
    assert classify_observation(transcript_row) == "direct-wire"
    assert is_registered_observation(transcript_row) is False
    print(json.dumps(transcript_row, sort_keys=True))
    return acknowledgement


def serve_compound(host: ManagerHost, cli: WorkspaceCLI, rules: list[dict], digests: dict, revision: str):
    with connect(host) as client:
        assert_direct_connection(client)
        assert "each action in a compound decision" in client.instructions
        listed = client.call("aegis_list_rules", {})
        assert listed["workspace_id"] == WORKSPACE
        assert listed["control_commit"] == revision
        assert {rule["id"] for rule in listed["rules"]} >= {rule["id"] for rule in rules}
        started = datetime.now(timezone.utc)
        decisions = [scan(client, rule["actions"][0]) for rule in rules]
        decision_refs = [item["decision_ref"] for item in decisions]
        assert len(set(decision_refs)) == len(decisions)
        pending = cli.status()
        assert pending["pending_decisions"] == sorted(decision_refs)
        for rule, decision in zip(rules, decisions):
            assert_projected_decision(pending, decision, rule["actions"][0], started, outcome_state="pending")
            served = dict(rule, revision=digest(rule))
            assert served in listed["rules"]
            assert decision["rules"] == [served]
            assert {key: decision[key] for key in digests} == digests
            assert decision["activation_ref"] == listed["activation_ref"]
            request = {
                "decision_ref": decision["decision_ref"],
                "rules_used": [rule["id"]],
                "outcome": "success",
                "idempotency_key": "cutover-" + rule["id"],
            }
            acknowledgement = first_report(
                client,
                rule["actions"][0],
                decision,
                request,
                {rule["id"]: served["revision"]},
            )
        completed = cli.status()
        assert completed["pending_decisions"] == []
        for rule, decision in zip(rules, decisions):
            assert_projected_decision(completed, decision, rule["actions"][0], started, outcome_state="reported")
    return request, decision, acknowledgement


def replay_historical_cli_report(host: ManagerHost, cli: WorkspaceCLI, rule: dict) -> str:
    action = rule["actions"][0]
    started = datetime.now(timezone.utc)
    historical = cli.call("scan", "--action", action, "--context", json.dumps(SUBJECT))
    assert historical["provenance"] == {"transport": "cli", "native_identity": None}
    assert_projected_decision(cli.status(), historical, action, started, outcome_state="pending")
    previous = cli.call(
        "report",
        "--decision",
        historical["decision_ref"],
        "--rules",
        rule["id"],
        "--outcome",
        "success",
        "--idempotency-key",
        "prior-cli",
    )
    assert previous["decision_ref"] == historical["decision_ref"]
    assert previous["provenance"] == historical["provenance"]
    assert previous["acknowledgement"] == "recorded"
    assert re.fullmatch("[0-9a-f]{64}", historical["decision_ref"])
    cli_row = {
        "action": action,
        "observed_transport": "cli",
        "decision_ref": historical["decision_ref"],
        "acknowledgement": "recorded",
    }
    assert classify_observation(cli_row) == "historical-cli"
    assert is_registered_observation(cli_row) is False
    print(json.dumps(cli_row, sort_keys=True))
    before = cli.status()
    assert_projected_decision(before, historical, action, started, outcome_state="reported")
    request = {
        "decision_ref": historical["decision_ref"],
        "rules_used": [rule["id"]],
        "outcome": "success",
        "idempotency_key": "prior-cli",
    }
    with connect(host) as reconnected:
        assert_direct_connection(reconnected)
        assert report(reconnected, request) == previous
    assert cli.status() == before
    return historical["decision_ref"]


def test_direct_manager_serves_each_action_and_replays_matching_report(direct_manager):
    env, host, cli, rules, digests = direct_manager
    assert [rule["actions"][0] for rule in rules] == list(shipped_manager_actions())
    assert {rule["actions"][0] for rule in rules} == set(ACTIONS)
    activate(env, cli)
    historical_ref = replay_historical_cli_report(host, cli, rules[-1])
    action = rules[-1]["actions"][0]
    # Two compound decisions, with the public report rate limit applied per connection.
    serve_compound(host, cli, rules[:4], digests, env["revision"])
    request, decision, acknowledgement = serve_compound(host, cli, rules[4:], digests, env["revision"])
    assert decision["decision_ref"] != historical_ref
    before_retry = cli.status()
    assert before_retry["outcomes"] == len(rules) + 1
    assert before_retry["pending_decisions"] == []
    with connect(host) as reconnected:
        assert_direct_connection(reconnected)
        assert report(reconnected, request) == acknowledgement
        assert (
            report(reconnected, dict(request, outcome="failure"), refused=True)["error"]
            == "idempotency_conflict"
        )
        assert cli.status()["audit_head"] == before_retry["audit_head"]
        repeated = scan(reconnected, action)
        assert repeated["decision_ref"] != decision["decision_ref"]
        assert repeated["provenance"]["session_id"] != decision["provenance"]["session_id"]
        assert repeated["rules"] == decision["rules"]
        assert {key: repeated[key] for key in digests} == digests
        assert repeated["activation_ref"] == decision["activation_ref"]
        assert cli.status()["pending_decisions"] == [repeated["decision_ref"]]
        replay = dict(request, decision_ref=repeated["decision_ref"], idempotency_key="repeat-cutover")
        before = cli.status()["audit_head"]
        assert (
            report(reconnected, dict(replay, rules_used=["other-rule"]), refused=True)["error"]
            == "unserved_rules"
        )
        unchanged_status = cli.status()
        assert unchanged_status["audit_head"] == before
        assert unchanged_status["pending_decisions"] == [repeated["decision_ref"]]
        recorded = first_report(reconnected, action, repeated, replay, acknowledgement["rule_revisions"])
        after_first = cli.status()
        assert after_first["outcomes"] == before_retry["outcomes"] + 1
        assert after_first["pending_decisions"] == []

        with connect(host) as competing, ThreadPoolExecutor(max_workers=2) as workers:
            assert_direct_connection(competing)
            ready = Barrier(2, timeout=5)

            def submit_report(connection):
                ready.wait()
                return report(connection, replay)

            first = workers.submit(submit_report, reconnected)
            second = workers.submit(submit_report, competing)
            assert first.result(timeout=35) == second.result(timeout=35) == recorded
    status = cli.status()
    assert status == after_first
    assert status["pending_decisions"] == []
    lock = cli.config.parent / "cutover-audit" / "audit.lock"
    lock.unlink()
    assert cli.status() == status
    assert not lock.exists()


def test_direct_manager_review_paths_never_record_an_outcome(direct_manager):
    env, host, cli, _, _ = direct_manager
    draft_head = cli.status()["audit_head"]
    member_path = env["member"].path
    with connect(host) as client:
        assert_direct_connection(client)
        assert "Stop and request review" in client.instructions
        inactive = {"status": "FAIL", "error": "policy_not_active"}
        assert client.call("aegis_list_rules", {}, refused=True) == inactive
        assert scan(client, "handoff", refused=True) == inactive
        assert cli.status()["audit_head"] == draft_head
        activate(env, cli)
        assert client.call("aegis_list_rules", {})["rules"]
        unchanged = cli.status()["audit_head"]
        wrong_subject = dict(SUBJECT, worktree_id="unknown")
        assert scan(client, "handoff", wrong_subject, refused=True)["error"] == "unauthorized_membership"
        removed = member_path.with_name("removed")
        member_path.rename(removed)
        assert scan(client, "handoff", refused=True)["error"] == "membership_unavailable"
        assert cli.status()["audit_head"] == unchanged
        assert cli.status()["pending_decisions"] == []
        removed.rename(member_path)
        empty = scan(client, "handoff", dict(SUBJECT, phase="planning"))
        assert empty["rules"] == []
        status = cli.status()
        assert status["pending_decisions"] == [empty["decision_ref"]]
        assert status["outcomes"] == 0
        review_row = {
            "adapter": "direct-wire",
            "observed_transport": "stdio",
            "registration_fingerprint": client.registration_fingerprint,
            "review": [
                "policy_not_active",
                "unauthorized_membership",
                "membership_unavailable",
                "empty_match",
            ],
            "pending": len(status["pending_decisions"]),
            "outcomes": status["outcomes"],
        }
        assert classify_observation(review_row) == "direct-wire"
        assert is_registered_observation(review_row) is False
        print(json.dumps(review_row, sort_keys=True))


def test_isolated_checkout_identity_under_native_non_ascii_paths(manager_root):
    """One native identity under a valid non-ASCII ancestor across runtime, checkout, repos, config, and CLI."""
    guard_direct_only()
    observed_encoding = codecs.lookup(sys.getfilesystemencoding()).name
    root_id = NativePath.from_parent(manager_root)
    ancestor = make_non_ascii_child(root_id, "r\u00e9view-space")
    checkout_id = ancestor.child("r\u00e9view-checkout")
    runtime_root = ancestor.child("r\u00e9view-runtime")
    control_id = ancestor.child("r\u00e9view-control")
    member_id = ancestor.child("r\u00e9view-member")
    config_id = ancestor.child("r\u00e9view-config.json")

    checkout_id.mkdir()
    repo_id = NativePath.from_parent(REPO)
    for package in ("aegis_core", "aegis_mcp", "aegis_cli", "aegis_sdk"):
        shutil.copytree(
            repo_id.child(package).process_text(),
            checkout_id.child(package).process_text(),
            ignore=shutil.ignore_patterns("__pycache__"),
        )

    environment = manager_environment(ancestor.child("r\u00e9view-signing-home").path)
    runtime = LegacyContextRuntime(checkout_id, environment=environment)
    runtime.create(runtime_root)

    probe = capture_command(
        [
            runtime.command_id,
            "-I",
            "-c",
            "import sys; print(sys.getfilesystemencoding())",
        ],
        env=environment,
        timeout=15,
    )
    assert probe.returncode == 0, "isolated filesystem encoding probe failed"
    child_encoding = codecs.lookup(probe.stdout.decode("ascii").strip()).name
    assert child_encoding == observed_encoding

    for package in ("aegis_mcp", "aegis_cli"):
        imported = runtime.query_native_path("import " + package + " as module; path = module.__file__")
        assert imported.same_entry(checkout_id.child(package).child("__init__.py"))

    tools = signing_tools(ancestor, environment)
    for repo in (control_id, member_id):
        repo.mkdir()
        tools.git_text(repo, "init", "-q")
    probe_git_ssh(tools, control_id, runtime)
    tools.git_text(member_id, "commit", "--allow-empty", "-qm", "baseline")
    rules = review_rules()
    assert [rule["actions"][0] for rule in rules] == list(shipped_manager_actions())
    revision = write_cutover_policy(tools, control_id, member_id, rules)

    cli = WorkspaceCLI(runtime, config_id, environment)
    proposal = cli.call(
        "init",
        "--workspace-id",
        WORKSPACE,
        "--control-repo",
        control_id,
        "--store",
        ancestor.child("r\u00e9view-audit"),
        "--trusted-signers",
        tools.signers_id,
    )
    host = disposable_host(
        ancestor,
        proposal["registration"],
        runtime,
        environment,
        config_id,
        child_encoding=observed_encoding,
    )
    spelled = host.entry["env"][ENV_MANAGER_CONFIG]
    pinned = host.entry["env"][ENV_MANAGER_CONFIG_SHA256]
    assert spelled == config_id.process_text()
    assert config_id.same_entry(spelled)
    assert hashlib.sha256(read_regular_bytes(config_id)).hexdigest() == pinned
    assert verify_json_identity(config_id, host.json_entry()["env"][ENV_MANAGER_CONFIG])
    assert verify_json_identity(host.home_id, host.home_id.utf8())
    print(
        json.dumps(
            {"native_encoding": observed_encoding, "config_digest": pinned, "same_file": True},
            sort_keys=True,
        )
    )

    status = cli.status()
    assert status["workspace_id"] == WORKSPACE and status["policy_approval"] == "draft"
    with connect(host) as client:
        assert_direct_connection(client)
        assert client.call("aegis_list_rules", {}, refused=True) == {
            "status": "FAIL",
            "error": "policy_not_active",
        }
    env = {"control": control_id, "member": member_id, "revision": revision, "tools": tools}
    activate(env, cli)
    with connect(host) as active_client:
        assert_direct_connection(active_client)
        listed = active_client.call("aegis_list_rules", {})
        assert listed["control_commit"] == revision
        decision = scan(active_client, rules[0]["actions"][0])
        served = dict(rules[0], revision=digest(rules[0]))
        assert decision["rules"] == [served]
        report_request = {
            "decision_ref": decision["decision_ref"],
            "rules_used": [rules[0]["id"]],
            "outcome": "success",
            "idempotency_key": "identity-" + rules[0]["id"],
        }
        acknowledged = first_report(
            active_client,
            rules[0]["actions"][0],
            decision,
            report_request,
            {rules[0]["id"]: served["revision"]},
        )
    before_reconnect = cli.status()
    with connect(host) as reconnected:
        assert_direct_connection(reconnected)
        assert report(reconnected, report_request) == acknowledged
    assert cli.status() == before_reconnect
    replay_historical_cli_report(host, cli, rules[-1])


def test_explicit_registered_qualification_holds_before_any_launch(tmp_path):
    root_id = NativePath.from_parent(tmp_path.resolve())
    home_id = root_id.child("home")
    home_id.mkdir(mode=0o700)
    sessions_id = root_id.child("sessions")
    sessions_id.mkdir(mode=0o700)
    launcher_id = root_id.child("manager-python")
    launcher_id.path.write_text("", encoding="ascii")
    config_id = root_id.child("manager.json")
    payload = b'{"schema":"aegis.manager-config/v1"}\n'
    config_id.path.write_bytes(payload)
    pinned = hashlib.sha256(payload).hexdigest()
    entry = {
        "command": launcher_id.process_text(),
        "args": ["-I", "-m", "aegis_mcp"],
        "env": {ENV_MANAGER_CONFIG: config_id.process_text(), ENV_MANAGER_CONFIG_SHA256: pinned},
    }
    host = ManagerHost(
        home_id,
        sessions_id,
        entry,
        {"PATH": os.defpath},
        config_id=config_id,
        command_id=launcher_id,
    )

    launches: list[object] = []

    def forbidden_popen(*args, **kwargs):
        launches.append((args, kwargs))
        raise AssertionError("registered qualification request launched a subprocess")

    for env_case in (
        {CODEX_SELECTION: "codex"},
        {CODEX_SELECTION: sys.executable},
        {CODEX_SELECTION: ""},
        {ADAPTER_SELECTION: "registered-adapter"},
        {ADAPTER_SELECTION: "codex-app-server"},
        {"AEGIS_TEST_MANAGER_HOST": "1"},
    ):
        with pytest.raises(
            pytest.fail.Exception,
            match=r"^HOLD: registered-host qualification is deferred to MANAGER-RULES-SERVING-d",
        ):
            with connect(host, popen=forbidden_popen, environ=env_case):
                pass
        assert launches == []

    for bad_kwargs in (
        {"adapter": "registered-adapter"},
        {"requested": "codex"},
        {"requested": ""},
        {"environ": {CODEX_SELECTION: "codex"}},
    ):
        with pytest.raises(
            pytest.fail.Exception,
            match=r"^HOLD: registered-host qualification is deferred to MANAGER-RULES-SERVING-d",
        ):
            disposable_host(
                root_id,
                {SERVER: entry},
                SimpleNamespace(command_id=launcher_id, flags=()),
                {"PATH": os.defpath},
                config_id,
                **bad_kwargs,
            )
    assert launches == []
    assert list(sessions_id.path.iterdir()) == []


def test_direct_cli_and_skipped_observations_never_count_as_registered():
    direct_row = {
        "action": "handoff",
        "observed_transport": "stdio",
        "adapter": "direct-wire",
        "registration_fingerprint": None,
        "server_transport": "mcp",
        "claimed_client_name": CLIENT,
        "session_id": "a" * 32,
        "decision_ref": "b" * 64,
        "rule_revisions": {"review-handoff": "c" * 64},
        "acknowledgement": "recorded",
    }
    serialized = json.dumps(direct_row, sort_keys=True)
    assert '"adapter": "direct-wire"' in serialized
    assert '"registration_fingerprint": null' in serialized
    assert classify_observation(direct_row) == "direct-wire"
    assert is_registered_observation(direct_row) is False

    cli_row = {
        "action": "handoff",
        "observed_transport": "cli",
        "decision_ref": "d" * 64,
        "acknowledgement": "recorded",
    }
    assert classify_observation(cli_row) == "historical-cli"
    assert is_registered_observation(cli_row) is False
    assert classify_observation(None, status="skipped") == "skipped"
    assert classify_observation(direct_row, status="skipped") == "skipped"
    assert is_registered_observation(direct_row, status="skipped") is False

    for invalid_row in (
        dict(direct_row, adapter="codex-app-server"),
        dict(direct_row, registration_fingerprint="e" * 64),
        {k: v for k, v in direct_row.items() if k != "registration_fingerprint"},
        dict(cli_row, adapter="direct-wire"),
        {"observed_transport": "http"},
    ):
        with pytest.raises(RegistrationRefused):
            is_registered_observation(invalid_row)


def test_direct_launch_enforces_exact_args_env_config_digest_and_existing_identities(
    tmp_path, checkout_runtime
):
    from tests.conftest import symlink_or_skip

    root_id = NativePath.from_parent(tmp_path.resolve())
    config_id = root_id.child("draft-config.json")
    payload = b'{"schema":"aegis.manager-config/v1"}\n'
    config_id.path.write_bytes(payload)
    pinned = hashlib.sha256(payload).hexdigest()
    source = dict(os.environ, MANAGER_AMBIENT_SENTINEL="ambient-value")
    sentinel_env = manager_environment(root_id.child("child-home").path, source=source, overrides={
        "MANAGER_PARENT_SENTINEL": "exact-parent-value",
    })
    registration = {
        SERVER: {
            "command": checkout_runtime.command_id.cli_serialized(),
            "args": ["-I", "-m", "aegis_mcp"],
            "env": {
                ENV_MANAGER_CONFIG: config_id.cli_serialized(),
                ENV_MANAGER_CONFIG_SHA256: pinned,
            },
        }
    }
    host = disposable_host(root_id, registration, checkout_runtime, sentinel_env, config_id)
    explicit_cwd = root_id.child("explicit-cwd")
    explicit_cwd.mkdir(mode=0o700)

    recorded_spawns: list[tuple[list[str], dict[str, str], str]] = []

    def recording_popen(command, *, env, cwd, stdin, stdout, stderr):
        recorded_spawns.append((list(command), dict(env), cwd))
        return subprocess.Popen(
            command,
            env=env,
            cwd=cwd,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
        )

    with connect(host, session_cwd=explicit_cwd, popen=recording_popen) as client:
        assert_direct_connection(client)
        assert "Aegis manager decision audit" in client.instructions
        refusal = client.call("aegis_list_rules", {}, refused=True)
        assert refusal.get("status") == "FAIL" or isinstance(refusal.get("reason"), str)

    assert len(recorded_spawns) == 1
    launched_cmd, launched_env, launched_cwd = recorded_spawns[0]
    assert launched_cmd == [checkout_runtime.command_id.process_text(), "-I", *checkout_runtime.flags, "-m", "aegis_mcp"]
    assert launched_cwd == explicit_cwd.process_text()
    ambient_marker_present = "MANAGER_AMBIENT_SENTINEL" in launched_env
    assert not ambient_marker_present
    assert launched_env["MANAGER_PARENT_SENTINEL"] == "exact-parent-value"
    assert launched_env[ENV_MANAGER_CONFIG] == config_id.process_text()
    assert launched_env[ENV_MANAGER_CONFIG_SHA256] == pinned
    assert "AEGIS_WORKSPACE" not in {k.upper() for k in launched_env}
    assert launched_env["HOME"] == root_id.child("child-home").process_text()

    # Verify Windows case-insensitive environment key replacement in build_direct_environment.
    win_merged = build_direct_environment(
        {"Path": r"C:\Windows\System32", "TEMP": r"C:\Temp"},
        {ENV_MANAGER_CONFIG: r"C:\Private\manager.json", ENV_MANAGER_CONFIG_SHA256: pinned},
        is_windows=True,
    )
    assert win_merged[ENV_MANAGER_CONFIG] == r"C:\Private\manager.json"

    launches: list[object] = []

    def never_popen(*args, **kwargs):
        launches.append((args, kwargs))
        raise AssertionError("invalid direct launch was not refused before spawn")

    missing_cmd = root_id.child("absent-python")
    missing_cfg = root_id.child("absent-config.json")
    missing_cwd = root_id.child("absent-cwd")
    regular_file = root_id.child("not-a-dir")
    regular_file.path.write_text("file", encoding="ascii")
    unresolvable_child = NativePath.from_parent(regular_file.path / "nested")

    bad_hosts_and_cwds = [
        (ManagerHost(host.home_id, host.sessions_id, dict(host.entry, command=missing_cmd.process_text()), sentinel_env, config_id=config_id, command_id=missing_cmd), explicit_cwd),
        (ManagerHost(host.home_id, host.sessions_id, host.entry, sentinel_env, config_id=config_id, command_id=explicit_cwd), explicit_cwd),
        (ManagerHost(host.home_id, host.sessions_id, dict(host.entry, env={ENV_MANAGER_CONFIG: missing_cfg.process_text(), ENV_MANAGER_CONFIG_SHA256: pinned}), sentinel_env, config_id=missing_cfg, command_id=checkout_runtime.command_id), explicit_cwd),
        (ManagerHost(host.home_id, host.sessions_id, host.entry, sentinel_env, config_id=config_id, command_id=checkout_runtime.command_id), missing_cwd),
        (ManagerHost(host.home_id, host.sessions_id, host.entry, sentinel_env, config_id=config_id, command_id=checkout_runtime.command_id), regular_file),
        (ManagerHost(host.home_id, host.sessions_id, host.entry, sentinel_env, config_id=config_id, command_id=checkout_runtime.command_id), unresolvable_child),
        (ManagerHost(host.home_id, host.sessions_id, dict(host.entry, args=["-m", "aegis_mcp"]), sentinel_env, config_id=config_id, command_id=checkout_runtime.command_id), explicit_cwd),
        (ManagerHost(host.home_id, host.sessions_id, dict(host.entry, args=["-I", "-O", "-m", "aegis_mcp"]), sentinel_env, config_id=config_id, command_id=checkout_runtime.command_id), explicit_cwd),
        (ManagerHost(host.home_id, host.sessions_id, dict(host.entry, env={**host.entry["env"], "AEGIS_WORKSPACE": str(REPO)}), sentinel_env, config_id=config_id, command_id=checkout_runtime.command_id), explicit_cwd),
        (ManagerHost(host.home_id, host.sessions_id, host.entry, {**sentinel_env, "AEGIS_WORKSPACE": str(REPO)}, config_id=config_id, command_id=checkout_runtime.command_id), explicit_cwd),
    ]
    for candidate_host, candidate_cwd in bad_hosts_and_cwds:
        with pytest.raises(RegistrationRefused):
            with connect(candidate_host, session_cwd=candidate_cwd, popen=never_popen):
                pass

    # Config digest mismatch after post-bind modification must refuse before spawn.
    tampered_cfg = root_id.child("tampered.json")
    tampered_cfg.path.write_bytes(b'{"schema":"aegis.manager-config/v1","tampered":true}\n')
    tampered_host = ManagerHost(
        host.home_id,
        host.sessions_id,
        dict(host.entry, env={ENV_MANAGER_CONFIG: tampered_cfg.process_text(), ENV_MANAGER_CONFIG_SHA256: pinned}),
        sentinel_env,
        config_id=tampered_cfg,
        command_id=checkout_runtime.command_id,
    )
    with pytest.raises(RegistrationRefused, match="digest mismatch"):
        with connect(tampered_host, session_cwd=explicit_cwd, popen=never_popen):
            pass

    # Symlink config, dangling symlink command/cwd, and symlink loop refusal before spawn.
    try:
        cfg_link = root_id.child("config-link.json")
        symlink_or_skip(config_id.path, cfg_link.path)
    except pytest.skip.Exception:
        pass
    else:
        dangling_link = root_id.child("dangling-link")
        symlink_or_skip(root_id.path / "no-such-target", dangling_link.path)
        loop_a = root_id.child("loop-a")
        loop_b = root_id.child("loop-b")
        symlink_or_skip(loop_b.path, loop_a.path)
        symlink_or_skip(loop_a.path, loop_b.path)

        for sym_host, sym_cwd in (
            (ManagerHost(host.home_id, host.sessions_id, dict(host.entry, env={ENV_MANAGER_CONFIG: cfg_link.process_text(), ENV_MANAGER_CONFIG_SHA256: pinned}), sentinel_env, config_id=cfg_link, command_id=checkout_runtime.command_id), explicit_cwd),
            (ManagerHost(host.home_id, host.sessions_id, dict(host.entry, command=dangling_link.process_text()), sentinel_env, config_id=config_id, command_id=dangling_link), explicit_cwd),
            (ManagerHost(host.home_id, host.sessions_id, dict(host.entry, command=loop_a.process_text()), sentinel_env, config_id=config_id, command_id=loop_a), explicit_cwd),
            (host, dangling_link),
            (host, loop_a),
        ):
            with pytest.raises(RegistrationRefused):
                with connect(sym_host, session_cwd=sym_cwd, popen=never_popen):
                    pass

    # Non-executable regular file as launcher surfaces a fixed refusal rather than raw OSError.
    non_exec = root_id.child("non-exec-launcher")
    non_exec.path.write_text("", encoding="ascii")
    non_exec_host = ManagerHost(
        host.home_id,
        host.sessions_id,
        dict(host.entry, command=non_exec.process_text()),
        sentinel_env,
        config_id=config_id,
        command_id=non_exec,
    )
    with pytest.raises(RegistrationRefused, match="^direct manager launch failed$"):
        with connect(non_exec_host, session_cwd=explicit_cwd):
            pass

    assert launches == []


def test_read_regular_bytes_enforces_limits_and_closes_fd_when_fdopen_raises(tmp_path):
    valid = tmp_path / "valid.json"
    valid.write_bytes(b"{}\n")
    closed_check: list[int] = []

    def failing_fdopen(fd, *_args, **_kwargs):
        closed_check.append(fd)
        raise RuntimeError("simulated fdopen failure")

    with pytest.raises(RuntimeError, match="^simulated fdopen failure$"):
        read_regular_bytes(valid, fdopen_fn=failing_fdopen)
    assert len(closed_check) == 1
    with pytest.raises(OSError) as err:
        os.fstat(closed_check[0])
    assert err.value.errno == errno.EBADF

    io_closed: list[int] = []

    def io_failing_fdopen(fd, *_args, **_kwargs):
        io_closed.append(fd)
        raise OSError(errno.EIO, "raw secret path /private/valid.json")

    with pytest.raises(RegistrationRefused, match="^direct manager file unreadable$") as refused_io:
        read_regular_bytes(valid, fdopen_fn=io_failing_fdopen)
    assert "valid.json" not in str(refused_io.value)
    assert len(io_closed) == 1
    with pytest.raises(OSError) as io_err:
        os.fstat(io_closed[0])
    assert io_err.value.errno == errno.EBADF

    reparse_stat = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=3, st_file_attributes=0x400)
    with pytest.raises(RegistrationRefused, match="^direct manager file mismatch$"):
        read_regular_bytes(valid, lstat_fn=lambda _p: reparse_stat)

    oversize = tmp_path / "oversize.json"
    oversize.write_bytes(b"x" * (MAX_FRAME + 1))
    with pytest.raises(RegistrationRefused, match="exceeds the test budget"):
        read_regular_bytes(oversize)


def test_required_and_optional_artifact_admission(tmp_path):
    valid = tmp_path / "valid"
    valid.write_bytes(b"valid")
    missing = tmp_path / "missing"
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"other")
    oversize = tmp_path / "oversize"
    with oversize.open("wb") as handle:
        handle.truncate(MAX_FRAME + 1)

    budget_message = "artifact exceeds test budget"
    descriptors = []

    def filesystem(**changes):
        operations = {"lstat": os.lstat, "open": os.open, "fstat": os.fstat, "fdopen": os.fdopen}
        return SimpleNamespace(**(operations | changes))

    def open_replacement(_target, flags):
        fd = os.open(replacement, flags)
        descriptors.append(fd)
        return fd

    def metadata(info, **changes):
        fields = {
            "st_mode": info.st_mode,
            "st_size": info.st_size,
            "st_dev": info.st_dev,
            "st_ino": info.st_ino,
        }
        return SimpleNamespace(**(fields | changes))

    def opened_metadata(fd, **changes):
        descriptors.append(fd)
        return metadata(os.fstat(fd), **changes)

    def failing_fdopen(fd, *_args, **_kwargs):
        descriptors.append(fd)
        raise OSError(errno.EIO, "unexpected artifact path")

    def forbidden_open(_target, _flags):
        pytest.fail("file rejected by preflight must never be opened")

    def optional(path, **options):
        return read_bounded_artifact(path, budget_message=budget_message, **options)

    def assert_unavailable(read, path, reason, **options):
        if read is optional:
            assert read(path, **options) == b""
        else:
            with pytest.raises(RegistrationRefused, match="^direct manager file " + reason + "$"):
                read(path, **options)

    def assert_closed():
        with pytest.raises(OSError) as err:
            os.fstat(descriptors.pop())
        assert err.value.errno == errno.EBADF

    reparse_flag = stat.FILE_ATTRIBUTE_REPARSE_POINT

    def lstat_reparse(target):
        return metadata(os.lstat(target), st_file_attributes=reparse_flag)

    for read in (read_regular_bytes, optional):
        error = pytest.fail.Exception if read is optional else RegistrationRefused
        message = budget_message if read is optional else "direct manager file exceeds the test budget"
        assert read(NativePath.from_parent(valid)) == b"valid"
        assert_unavailable(read, missing, "missing")
        assert_unavailable(read, tmp_path / "invalid\0path", "missing")
        with pytest.raises(error, match="^" + message + "$"):
            read(oversize, filesystem=filesystem(open=forbidden_open))
        assert_unavailable(
            read, valid, "mismatch", filesystem=filesystem(open=forbidden_open, lstat=lstat_reparse),
        )

        if os.name != "nt":
            assert_unavailable(read, valid, "mismatch", filesystem=filesystem(open=open_replacement))
            assert_closed()

        reparse_on_open = filesystem(fstat=lambda fd: opened_metadata(fd, st_file_attributes=reparse_flag))
        assert_unavailable(read, valid, "mismatch", filesystem=reparse_on_open)
        assert_closed()

        assert_unavailable(read, valid, "unreadable", filesystem=filesystem(fdopen=failing_fdopen))
        assert_closed()

        oversize_on_open = filesystem(fstat=lambda fd: opened_metadata(fd, st_size=MAX_FRAME + 1))
        with pytest.raises(error, match="^" + message + "$"):
            read(valid, filesystem=oversize_on_open)
        assert_closed()

        oversize_on_read = filesystem(
            lstat=lambda target: metadata(os.lstat(target), st_size=MAX_FRAME),
            fstat=lambda fd: opened_metadata(fd, st_size=MAX_FRAME),
        )
        with pytest.raises(error, match="^" + message + "$"):
            read(oversize, filesystem=oversize_on_read)
        assert_closed()
        assert read(valid) == b"valid"


def _fake_stdio_exchange(tools_payload) -> tuple[StdioClient, list[dict]]:
    sent: list[dict] = []
    replies = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "serverInfo": {"name": "aegis-manager-mcp", "version": "1"},
                "instructions": "Aegis manager decision audit.",
            },
        },
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": tools_payload}},
    ]
    stdout_bytes = b"".join((json.dumps(frame) + "\n").encode("ascii") for frame in replies)

    class _Stdin:
        def write(self, data: bytes) -> None:
            for line in data.splitlines():
                if line:
                    sent.append(json.loads(line.decode("ascii")))

        def flush(self) -> None:
            return None

    fake_proc = SimpleNamespace(stdin=_Stdin(), stdout=io.BytesIO(stdout_bytes), returncode=0)
    return StdioClient(fake_proc), sent


def test_discover_wire_checks_each_advertised_input_schema_against_shipped_contract():
    from aegis_mcp.manager import TOOL_DEFINITIONS

    shipped = shipped_manager_schemas()
    assert shipped == {item["name"]: item["inputSchema"] for item in TOOL_DEFINITIONS}

    baseline_tools = [
        {"name": name, "inputSchema": copy.deepcopy(schema)}
        for name, schema in sorted(shipped.items())
    ]
    ok_client, sent = _fake_stdio_exchange(baseline_tools)
    # Calling tools before discover_wire verifies schemas is refused before sending tools/call.
    with pytest.raises(RegistrationRefused, match="^direct manager tool schemas unverified$"):
        ok_client.call("aegis_list_rules", {})
    assert [msg["method"] for msg in sent] == []

    assert discover_wire(ok_client) == "Aegis manager decision audit."
    assert ok_client.schemas_verified is True

    mutations: list[object] = [
        baseline_tools[:-1],
        [*baseline_tools, {"name": "aegis_create_rule", "inputSchema": {"type": "object"}}],
        [baseline_tools[0], baseline_tools[0], baseline_tools[1]],
        "not-a-list",
    ]
    for target_name in ("aegis_scan", "aegis_list_rules", "aegis_report_outcome"):
        relaxed = copy.deepcopy(baseline_tools)
        for item in relaxed:
            if item["name"] == target_name:
                item["inputSchema"]["additionalProperties"] = True
        mutations.append(relaxed)

        injected_prop = copy.deepcopy(baseline_tools)
        for item in injected_prop:
            if item["name"] == target_name:
                item["inputSchema"] = dict(item["inputSchema"], properties={**item["inputSchema"].get("properties", {}), "workspace": {"type": "string"}})
        mutations.append(injected_prop)

    for bad_tools in mutations:
        bad_client, bad_sent = _fake_stdio_exchange(bad_tools)
        with pytest.raises(RegistrationRefused, match="^direct manager tool schema mismatch$"):
            discover_wire(bad_client)
        assert bad_client.schemas_verified is False
        with pytest.raises(RegistrationRefused, match="^direct manager tool schemas unverified$"):
            bad_client.call("aegis_list_rules", {})
        assert "tools/call" not in [msg.get("method") for msg in bad_sent]


def test_review_rules_match_shipped_canonical_action_order_and_refuse_drift():
    expected = shipped_manager_actions()
    rule_actions = tuple(rule["actions"][0] for rule in review_rules())
    assert rule_actions == expected
    assert len(rule_actions) == len(ACTIONS) and set(rule_actions) == set(ACTIONS)

    doc_text = (REPO / "docs" / "manager-workspaces.md").read_text(encoding="utf-8")
    doc_match = re.search(r"Supported actions are ([^.]+)\.", doc_text, re.DOTALL)
    assert doc_match is not None
    documented = tuple(re.findall(r"`([a-z_]+)`", doc_match.group(1)))
    assert documented == expected

    scrambled_set = frozenset(reversed(expected))
    assert shipped_manager_actions(policy_actions=scrambled_set) == expected

    base_schemas = shipped_manager_schemas()
    reordered = copy.deepcopy(base_schemas)
    reordered["aegis_scan"]["properties"]["action"]["enum"] = list(reversed(expected))
    truncated = copy.deepcopy(base_schemas)
    truncated["aegis_scan"]["properties"]["action"]["enum"] = list(expected[:-1])
    duplicated = copy.deepcopy(base_schemas)
    duplicated["aegis_scan"]["properties"]["action"]["enum"] = [expected[0], *expected[:-1]]

    for bad_schemas, bad_set in (
        (reordered, ACTIONS),
        (truncated, ACTIONS),
        (duplicated, ACTIONS),
        (base_schemas, frozenset(expected[:-1])),
        (base_schemas, frozenset((*expected[:-1], "other_action"))),
    ):
        with pytest.raises(RegistrationRefused, match="^shipped manager action contract invalid$"):
            shipped_manager_actions(expected_schemas=bad_schemas, policy_actions=bad_set)


def _build_stub_server_runtime(tmp_path: Path) -> tuple[CheckoutRuntime, NativePath, str]:
    root_id = NativePath.from_parent(tmp_path.resolve() / "stub-runtime-root")
    root_id.mkdir(mode=0o700)
    config_id = root_id.child("config.json")
    payload = b'{"schema":"aegis.manager-config/v1"}\n'
    config_id.path.write_bytes(payload)
    pinned = hashlib.sha256(payload).hexdigest()

    pkg_dir = root_id.child("aegis_mcp")
    pkg_dir.mkdir(mode=0o700)
    pkg_dir.child("__init__.py").path.write_text("", encoding="ascii")
    shipped_json = json.dumps(
        [{"name": k, "inputSchema": v} for k, v in sorted(shipped_manager_schemas().items())]
    )
    stub_main = f"""\
import json, os, sys
from threading import Event, Timer

# Bound the child even if the client never closes stdin or reaps it.
watchdog = Timer(30, os._exit, args=(4,))
watchdog.daemon = True
watchdog.start()
hang = Event()

MODE = os.environ.get("MANAGER_STUB_MODE", "")
TOOLS = json.loads({shipped_json!r})
if MODE == "bad_schema_hang":
    TOOLS[0]["inputSchema"]["additionalProperties"] = True

for line in sys.stdin:
    req = json.loads(line)
    method = req.get("method")
    if method == "initialize":
        reply = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"serverInfo": {{"name": "aegis-manager-mcp"}}, "instructions": "stub instructions"}}}}
        sys.stdout.write(json.dumps(reply) + "\\n")
        sys.stdout.flush()
    elif method == "tools/list":
        reply = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"tools": TOOLS}}}}
        sys.stdout.write(json.dumps(reply) + "\\n")
        sys.stdout.flush()
        if MODE == "bad_schema_hang":
            hang.wait()

if MODE == "hang_on_eof":
    hang.wait()
if MODE in ("exit_nonzero", "body_refusal_and_nonzero"):
    raise SystemExit(3)
raise SystemExit(0)
"""
    pkg_dir.child("__main__.py").path.write_text(stub_main, encoding="utf-8")
    runtime = CheckoutRuntime(root_id)
    runtime.create(root_id.child("runtime"))
    return runtime, config_id, pinned


def _make_stub_server_host(
    tmp_path: Path,
    runtime: CheckoutRuntime,
    config_id: NativePath,
    pinned: str,
    mode: str,
) -> tuple[ManagerHost, NativePath]:
    case_root = NativePath.from_parent(tmp_path.resolve() / mode)
    case_root.mkdir(mode=0o700)
    home_id = case_root.child("home")
    home_id.mkdir(mode=0o700)
    sessions_id = case_root.child("sessions")
    sessions_id.mkdir(mode=0o700)
    cwd_id = case_root.child("cwd")
    cwd_id.mkdir(mode=0o700)
    entry = {
        "command": runtime.command_id.process_text(),
        "args": ["-I", "-m", "aegis_mcp"],
        "env": {ENV_MANAGER_CONFIG: config_id.process_text(), ENV_MANAGER_CONFIG_SHA256: pinned},
    }
    host = ManagerHost(
        home_id,
        sessions_id,
        entry,
        manager_environment(home_id.path, overrides={"MANAGER_STUB_MODE": mode}),
        config_id=config_id,
        command_id=runtime.command_id,
    )
    return host, cwd_id


class _ObservedStdioChild(subprocess.Popen):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.teardown_calls = []

    def wait(self, timeout=None):
        try:
            return super().wait(timeout=timeout)
        finally:
            self.teardown_calls.append(("wait", timeout, self.returncode))

    def kill(self):
        super().kill()
        self.teardown_calls.append(("kill",))


def test_connect_teardown_preserves_first_refusal_bounds_cleanup_and_surfaces_bad_exit(tmp_path):
    stub_runtime, config_id, pinned = _build_stub_server_runtime(tmp_path)
    cases = (
        ("exit_nonzero", "direct manager process exited unsuccessfully", False),
        ("bad_schema_hang", "direct manager tool schema mismatch", True),
        ("body_refusal_and_nonzero", "caller body refusal preserved", False),
        ("hang_on_eof", "direct manager process teardown timed out", True),
    )
    killed_exit = 1 if os.name == "nt" else -signal.SIGKILL
    for mode, message, hangs in cases:
        host, cwd = _make_stub_server_host(tmp_path, stub_runtime, config_id, pinned, mode)
        timeout = 0.3 if hangs else 5.0
        children = []

        def recording_popen(*args, **kwargs):
            child = _ObservedStdioChild(*args, **kwargs)
            children.append(child)
            return child

        caller_refusal = RegistrationRefused("caller body refusal preserved")
        try:
            with pytest.raises(RegistrationRefused, match=f"^{message}$") as caught:
                with connect(host, session_cwd=cwd, popen=recording_popen, teardown_timeout=timeout) as client:
                    assert mode != "bad_schema_hang", "schema refusal must precede the connection body"
                    assert_direct_connection(client)
                    if mode == "body_refusal_and_nonzero":
                        raise caller_refusal
            if mode == "body_refusal_and_nonzero":
                assert caught.value is caller_refusal

            child, = children
            if hangs:
                assert child.teardown_calls == [
                    ("wait", timeout, None),
                    ("kill",),
                    ("wait", timeout, killed_exit),
                ], mode
                assert child.returncode == killed_exit, mode
            else:
                assert child.teardown_calls == [("wait", timeout, 3)], mode
                assert child.returncode == 3, mode
            assert child.stdin.closed and child.stdout.closed, mode
        finally:
            # Reclaim leaked children after checking the connection's own observations.
            for child in children:
                try:
                    if child.returncode is None:
                        child.kill()
                        child.wait(timeout=5.0)
                finally:
                    try:
                        child.stdin.close()
                    finally:
                        child.stdout.close()

    # 5. Pipe close failures preserve prior refusal when had_error=True and surface when False.
    class _BrokenStdin:
        def close(self):
            raise BrokenPipeError("broken pipe")

    class _BrokenStdout:
        def close(self):
            raise BufferError("exported pointers exist")

    proc = SimpleNamespace(
        stdin=_BrokenStdin(),
        stdout=io.BytesIO(b""),
        returncode=1,
        wait=lambda timeout=None: 1,
        kill=lambda: None,
    )
    finish_stdio_process(proc, None, had_error=True, timeout=0.2)
    with pytest.raises(RegistrationRefused, match="^direct manager stdin close failed$"):
        finish_stdio_process(proc, None, had_error=False, timeout=0.2)

    proc_stdout_err = SimpleNamespace(
        stdin=io.BytesIO(b""),
        stdout=_BrokenStdout(),
        returncode=0,
        wait=lambda timeout=None: 0,
        kill=lambda: None,
    )
    finish_stdio_process(proc_stdout_err, None, had_error=True, timeout=0.2)
    with pytest.raises(RegistrationRefused, match="^direct manager stdout close failed$"):
        finish_stdio_process(proc_stdout_err, None, had_error=False, timeout=0.2)


def test_native_path_identity_across_boundaries_and_windows_unicode(tmp_path):
    from tests.conftest import symlink_or_skip

    base = NativePath.from_parent(tmp_path.resolve())
    ancestor = make_non_ascii_child(base, "r\u00e9view-boundary")
    home_id = ancestor.child("r\u00e9view-home")
    home_id.mkdir(mode=0o700)
    cwd_id = ancestor.child("r\u00e9view-cwd")
    cwd_id.mkdir(mode=0o700)
    config_id = ancestor.child("r\u00e9view.json")
    command_id = NativePath.from_parent(sys.executable)
    payload = b'{"schema":"aegis.manager-config/v1"}\n'
    config_id.path.write_bytes(payload)
    pinned = hashlib.sha256(payload).hexdigest()

    # Verify JSON UTF-8 spelling + existing native same-file identity.
    for target in (home_id, cwd_id, config_id):
        assert verify_json_identity(target, target.utf8())
        assert not verify_json_identity(target, target.utf8() + "-other")

    # Absent and unresolvable filesystem identities are unconditionally refused.
    absent_id = ancestor.child("absent.json")
    assert absent_id.resolve_existing() is None
    assert not absent_id.same_entry(absent_id)
    assert not verify_json_identity(absent_id, absent_id.utf8())
    with pytest.raises(RegistrationRefused, match="identity unavailable"):
        absent_id.require_existing("config", kind="file")

    # Unsupported/unresolvable real_key returning None and Windows samefile checks refuse resolution.
    win_probe = NativePath.from_parent("C:\\Users\\r\u00e9view\\config.json", mode="nt")
    if os.name != "nt":
        assert win_probe.resolve_existing() is None
    fake_reg_stat = lambda _p: os.stat_result((stat.S_IFREG | 0o600, 1, 1, 1, 0, 0, 4, 0, 0, 0))
    assert (
        win_probe.resolve_existing(
            os_name="nt",
            key_fn=lambda _p: None,
            path_fn=lambda p: p,
            stat_fn=fake_reg_stat,
            samefile_fn=lambda _a, _b: True,
        )
        is None
    )
    assert (
        win_probe.resolve_existing(
            os_name="nt",
            key_fn=lambda _p: "c:\\users\\r\u00e9view\\config.json",
            path_fn=lambda p: p,
            stat_fn=fake_reg_stat,
            samefile_fn=lambda _a, _b: False,
        )
        is None
    )
    resolved_win = win_probe.resolve_existing(
        os_name="nt",
        key_fn=lambda _p: "c:\\users\\r\u00e9view\\config.json",
        path_fn=lambda p: p,
        stat_fn=fake_reg_stat,
        samefile_fn=lambda _a, _b: True,
        kind="file",
    )
    assert resolved_win == win_probe
    assert (
        win_probe.resolve_existing(
            os_name="nt",
            key_fn=lambda _p: "c:\\users\\r\u00e9view\\config.json",
            path_fn=lambda p: p,
            stat_fn=fake_reg_stat,
            samefile_fn=lambda _a, _b: True,
            kind="dir",
        )
        is None
    )

    try:
        dangling = ancestor.child("dangling.json")
        symlink_or_skip(ancestor.path / "missing-target.json", dangling.path)
    except pytest.skip.Exception:
        pass
    else:
        assert dangling.resolve_existing() is None
        assert not dangling.same_entry(dangling)
        assert not verify_json_identity(dangling, dangling.utf8())

    # Keep the inexpensive ASCII-parent boundary regression alongside UTF-8.
    for encoding in ("utf-8",) if os.name == "nt" else ("ascii", "utf-8"):
        entry = {
            "command": command_id.cli_serialized(encoding),
            "args": ["-I", "-m", "aegis_mcp"],
            "env": {
                ENV_MANAGER_CONFIG: config_id.cli_serialized(encoding),
                ENV_MANAGER_CONFIG_SHA256: pinned,
            },
        }
        bound, verified_cfg, verified_cmd = bind_owned_config(
            config_id, command_id, entry, child_encoding=encoding
        )
        assert verified_cfg == config_id and verified_cmd == command_id
        assert bound["command"] == command_id.process_text()
        assert bound["env"][ENV_MANAGER_CONFIG] == config_id.process_text()
        assert config_id.utf8().endswith("r\u00e9view.json")
        assert config_id.same_entry(bound["env"][ENV_MANAGER_CONFIG])

    # Absent command_id or absent config_id in bind_owned_config refuses immediately.
    valid_entry = {
        "command": command_id.cli_serialized("utf-8"),
        "args": ["-I", "-m", "aegis_mcp"],
        "env": {ENV_MANAGER_CONFIG: config_id.cli_serialized("utf-8"), ENV_MANAGER_CONFIG_SHA256: pinned},
    }
    with pytest.raises(RegistrationRefused, match="command identity unavailable"):
        bind_owned_config(config_id, ancestor.child("missing-python"), valid_entry, child_encoding="utf-8")
    with pytest.raises(RegistrationRefused, match="config identity unavailable"):
        bind_owned_config(absent_id, command_id, valid_entry, child_encoding="utf-8")

    if os.name != "nt":
        wrong_encoding_entry = {
            "command": command_id.cli_serialized("ascii"),
            "args": ["-I", "-m", "aegis_mcp"],
            "env": {
                ENV_MANAGER_CONFIG: config_id.cli_serialized("utf-8"),
                ENV_MANAGER_CONFIG_SHA256: pinned,
            },
        }
        with pytest.raises(RegistrationRefused, match="^CLI manager registration mismatch$"):
            bind_owned_config(config_id, command_id, wrong_encoding_entry, child_encoding="ascii")

    other = ancestor.child("other.json")
    other.path.write_bytes(payload)
    wrong_file = {
        "command": command_id.cli_serialized("utf-8"),
        "args": ["-I", "-m", "aegis_mcp"],
        "env": {ENV_MANAGER_CONFIG: other.cli_serialized("utf-8"), ENV_MANAGER_CONFIG_SHA256: pinned},
    }
    with pytest.raises(RegistrationRefused, match="^CLI manager registration mismatch$"):
        bind_owned_config(config_id, command_id, wrong_file, child_encoding="utf-8")

    wrong_digest = {
        "command": command_id.cli_serialized("utf-8"),
        "args": ["-I", "-m", "aegis_mcp"],
        "env": {ENV_MANAGER_CONFIG: config_id.cli_serialized("utf-8"), ENV_MANAGER_CONFIG_SHA256: "0" * 64},
    }
    with pytest.raises(RegistrationRefused, match="^CLI manager registration mismatch$"):
        bind_owned_config(config_id, command_id, wrong_digest, child_encoding="utf-8")

    # Native Windows Unicode spelling and absent-path refusal across platforms.
    win_id = NativePath.from_parent("C:\\Users\\r\u00e9view\\nonexistent-9912\\config.json", mode="nt")
    assert win_id.process_text() == win_id.utf8() == win_id.cli_serialized("ascii")
    assert win_id.child("nested.json").utf8().endswith("nested.json")
    assert not win_id.same_entry("c:\\users\\r\u00e9view\\nonexistent-9912\\config.json")
    assert not verify_json_identity(win_id, "c:\\users\\r\u00e9view\\nonexistent-9912\\config.json")
    with pytest.raises(TypeError, match="native Unicode"):
        NativePath.from_parent(b"C:\\Users\\config.json", mode="nt")
    with pytest.raises(ValueError, match="lone surrogates"):
        NativePath.from_parent("C:\\Users\\\udcc3\\config.json", mode="nt")


def test_runtime_accepts_legacy_env_builder_context_under_non_ascii_ancestor(tmp_path):
    base = NativePath.from_parent(tmp_path.resolve())
    ancestor = make_non_ascii_child(base, "r\u00e9view-space")
    runtime_dir = ancestor.child("runtime")
    runtime = LegacyContextRuntime(REPO)
    runtime.create(runtime_dir)
    imported = runtime.query_native_path("import aegis_mcp; path = aegis_mcp.__file__")
    assert imported.same_entry(REPO / "aegis_mcp" / "__init__.py")
    assert not (runtime_dir.path / "aegis-launches").exists()
    assert list(runtime_dir.path.rglob("_aegis_test_runtime_hook.py")) == []


@pytest.mark.parametrize(
    "evidence,expected",
    [
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 1, stderr=b"artifact left behind"),
                principals=subprocess.CompletedProcess([], 0, stdout=b"owner\n"),
                verify=subprocess.CompletedProcess([], 0),
                signature_ready=True,
                signature_armor=True,
            ),
            "sign commit",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                signature_ready=False,
                signature_armor=False,
            ),
            "sign commit",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                signature_ready=True,
                signature_armor=False,
            ),
            "sign commit",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 1, stderr=b"invalid option -- Y"),
                signature_ready=False,
                signature_armor=False,
            ),
            "sign commit",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], -11),
                signature_ready=False,
                signature_armor=False,
            ),
            r"interrupted \(sign commit\)",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], None),
                signature_ready=False,
                signature_armor=False,
            ),
            r"timeout \(sign commit\)",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                principals=subprocess.CompletedProcess([], -11),
                verify=subprocess.CompletedProcess([], 0),
                signature_ready=True,
                signature_armor=True,
            ),
            r"interrupted \(owner lookup\)",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                principals=None,
                verify=subprocess.CompletedProcess([], 0),
                signature_ready=True,
                signature_armor=True,
            ),
            r"timeout \(owner lookup\)",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                principals=subprocess.CompletedProcess([], 0, stdout=b"other\n"),
                verify=subprocess.CompletedProcess([], 0),
                signature_ready=True,
                signature_armor=True,
            ),
            "wrong owner",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                principals=subprocess.CompletedProcess([], 0, stdout=b"owner\nextra\n"),
                verify=subprocess.CompletedProcess([], 0),
                signature_ready=True,
                signature_armor=True,
            ),
            "wrong owner",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                principals=subprocess.CompletedProcess([], 0, stdout=b""),
                verify=subprocess.CompletedProcess([], 0),
                signature_ready=True,
                signature_armor=True,
            ),
            "wrong owner",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                principals=subprocess.CompletedProcess([], 0, stdout=b"owner\n"),
                verify=None,
                signature_ready=True,
                signature_armor=True,
            ),
            r"timeout \(verify signature\)",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                principals=subprocess.CompletedProcess([], 0, stdout=b"owner\n"),
                verify=subprocess.CompletedProcess([], 1),
                signature_ready=True,
                signature_armor=True,
            ),
            "verify signature",
        ),
        (
            SshEvidence(
                sign=subprocess.CompletedProcess([], 0),
                principals=subprocess.CompletedProcess([], 0, stdout=b"owner\n"),
                verify=subprocess.CompletedProcess([], -9),
                signature_ready=True,
                signature_armor=True,
            ),
            r"interrupted \(verify signature\)",
        ),
    ],
)
def test_ssh_capability_fails_closed_on_every_incomplete_or_wrong_step(evidence, expected):
    with pytest.raises(pytest.fail.Exception, match="disposable Git SSH capability failed: " + expected):
        require_ssh_capability(evidence)


def test_ssh_capability_accepts_complete_verified_owner_and_enforces_bounds():
    require_ssh_capability(
        SshEvidence(
            sign=subprocess.CompletedProcess([], 0),
            principals=subprocess.CompletedProcess([], 0, stdout=b"owner\n"),
            verify=subprocess.CompletedProcess([], 0, stdout=b'Good "git" signature for owner\n'),
            signature_ready=True,
            signature_armor=True,
        )
    )
    require_product_owner_verification(subprocess.CompletedProcess([], 0, stdout=b"G\nowner\n"))
    for bad_product, expected_msg in (
        (None, r"timeout \(verify commit\)"),
        (subprocess.CompletedProcess([], 1, stdout=b"G\nowner\n"), "verify commit"),
        (subprocess.CompletedProcess([], 0, stdout=b"U\nowner\n"), "product owner verification"),
        (subprocess.CompletedProcess([], 0, stdout=b"B\nowner\n"), "product owner verification"),
        (subprocess.CompletedProcess([], 0, stdout=b"G\nother\n"), "product owner verification"),
        (subprocess.CompletedProcess([], 0, stdout=b"G\nowner\nextra\n"), "product owner verification"),
    ):
        with pytest.raises(pytest.fail.Exception, match="disposable Git SSH capability failed: " + expected_msg):
            require_product_owner_verification(bad_product)
    oversize = SshEvidence(
        sign=subprocess.CompletedProcess([], 0, stdout=b"x" * (MAX_FRAME + 1)),
        signature_ready=True,
        signature_armor=True,
    )
    with pytest.raises(pytest.fail.Exception, match="exceeds the test budget"):
        require_ssh_capability(oversize)


@pytest.mark.parametrize("path_kind", ["missing", "relative", "inside-control"])
def test_signing_lookup_refuses_unsuitable_tool_locations(tmp_path, checkout_runtime, path_kind):
    root = tmp_path.resolve() / "control"
    root.mkdir()
    bin_dir = root / "bin"
    bin_dir.mkdir()
    suffix = ".exe" if os.name == "nt" else ""
    for name in ("git", "ssh-keygen"):
        program = bin_dir / (name + suffix)
        program.touch()
        if os.name != "nt":
            program.chmod(0o700)
    path = {
        "missing": str(tmp_path.resolve() / "missing"),
        "relative": "bin",
        "inside-control": str(bin_dir),
    }[path_kind]
    environment = manager_environment(tmp_path / "lookup-home", overrides={"PATH": path})
    program = (
        "import json, os; from aegis_core.pathlookup import which; "
        "print(json.dumps([which(name, outside=os.getcwd()) for name in ('git', 'ssh-keygen')]))"
    )
    result = capture_command(
        [checkout_runtime.command, "-I", "-c", program],
        cwd=root,
        env=environment,
        timeout=15,
    )
    assert result.returncode == 0, "isolated executable lookup failed"
    assert read_json(result.stdout) == [None, None]
    with pytest.raises(pytest.skip.Exception, match="git or ssh-keygen missing"):
        signing_tools(root, environment)
    with pytest.raises(pytest.fail.Exception, match="git or ssh-keygen missing"):
        signing_tools(root, environment, release=True)


def test_manager_platform_environment_uses_windows_key_casing():
    source = {"PATH": "first", "Path": "last", "SystemRoot": "system", "pAtHeXt": ".EXE",
              "Temp": "temp", "lc_all": "C", "Home": "ambient", "GIT_CONFIG_GLOBAL": "ambient"}
    assert platform_environment(source, is_windows=True) == {
        "PATH": "last", "SYSTEMROOT": "system", "PATHEXT": ".EXE", "TEMP": "temp", "LC_ALL": "C",
    }
    assert platform_environment(source, is_windows=False) == {"PATH": "first"}


def test_git_ssh_probe_and_approval_ignore_ambient_signer(manager_root, checkout_runtime):
    ambient = manager_root / "ambient-home"
    ambient.mkdir()
    ambient_git = ambient / ".gitconfig"
    ambient_git.write_text('[gpg "ssh"]\n\tprogram = unavailable-signing-program\n', encoding="ascii")
    ambient_env = manager_environment(ambient / "unrelated-home")
    ambient_env.update(HOME=str(ambient), USERPROFILE=str(ambient), GIT_CONFIG_GLOBAL=str(ambient_git))
    ambient_env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="gpg.ssh.program",
                       GIT_CONFIG_VALUE_0="unavailable-signing-program")
    environment = manager_environment(manager_root / "disposable-home", source=ambient_env)
    tools = signing_tools(manager_root, environment)
    control = manager_root / "control"
    control.mkdir()
    tools.git_text(control, "init", "-q")
    inherited = run_tool(tools.git, ("config", "--get", "gpg.ssh.program"), control, ambient_env)
    assert inherited.returncode == 0 and inherited.stdout.strip() == b"unavailable-signing-program"
    probe_git_ssh(tools, control, checkout_runtime)
    assert tools.git_result(control, "config", "--get", "gpg.ssh.program").returncode == 1
    signing_result(tools.sign(control, "owner approval control"), "sign owner approval")

    basic_root = manager_root / "basic"
    basic_root.mkdir()
    prepared = helpers_manager.prepare(basic_root, source=ambient_env)
    approval = helpers_manager.approve(prepared, {"approval_statement": {"revision": prepared["revision"]}})
    assert Path(prepared["signer"]).is_absolute()
    assert helpers_manager.git(
        prepared["control"], "-c", "gpg.format=ssh", "-c", "gpg.ssh.program=" + prepared["signer"],
        "-c", "gpg.ssh.allowedSignersFile=" + str(prepared["signers"]),
        "log", "-1", "--format=%G?%n%GS", approval["commit"],
    ) == "G\nowner"


def _raw_tool_error(client: StdioClient, name: str, arguments: dict) -> dict:
    client.request_id += 1
    client.send({"jsonrpc": "2.0", "id": client.request_id, "method": "tools/call",
                 "params": {"name": name, "arguments": arguments}})
    line = client.responses.get(timeout=30)
    assert line is not None
    response = read_json(line)
    assert response["id"] == client.request_id
    assert "error" in response and "result" not in response
    return response["error"]


def test_direct_manager_compact_serving_over_mcp_wire(manager_root, checkout_runtime):
    guard_direct_only()
    rules = [
        {
            "id": "compact-with-why",
            "actions": ["handoff"],
            "match": {"phase": "cutover"},
            "text": "Review handoff record before closing. Why: preserves audit trace. Why: second clause.",
        },
        {
            "id": "compact-no-why",
            "actions": ["handoff"],
            "match": {"phase": "cutover"},
            "text": "Retain decision_ref for outcome reporting.",
        },
        {
            "id": "compact-checkpoint",
            "actions": ["checkpoint"],
            "match": {"phase": "cutover"},
            "text": "Confirm checkpoint state. Why: enables resume.",
        },
    ]
    root_id = NativePath.from_parent(manager_root)
    environment = manager_environment(root_id.child("signing-home").path)
    tools = signing_tools(root_id, environment)
    control_id = root_id.child("control")
    member_id = root_id.child("member")
    for repo in (control_id, member_id):
        repo.mkdir()
        tools.git_text(repo, "init", "-q")
    probe_git_ssh(tools, control_id, checkout_runtime)
    tools.git_text(member_id, "commit", "--allow-empty", "-qm", "baseline")
    revision = write_cutover_policy(tools, control_id, member_id, rules)
    config_id = root_id.child("compact-config.json")
    audit_dir = root_id.child("compact-audit")
    cli = WorkspaceCLI(checkout_runtime, config_id, environment)
    proposal = cli.call(
        "init",
        "--workspace-id",
        WORKSPACE,
        "--control-repo",
        control_id,
        "--store",
        audit_dir,
        "--trusted-signers",
        tools.signers_id,
    )
    host = disposable_host(root_id, proposal["registration"], checkout_runtime, environment, config_id)
    env = {"control": control_id, "member": member_id, "revision": revision, "tools": tools}
    activate(env, cli)

    expected_handoff = [dict(rule, revision=digest(rule)) for rule in rules[:2]]
    expected_revisions = {rule["id"]: rule["revision"] for rule in expected_handoff}
    policy_digest = cli.status()["policy_digest"]
    stale_digest = "0" * 64 if policy_digest != "0" * 64 else "1" * 64

    with connect(host) as client:
        assert_direct_connection(client)

        default_scan = scan(client, "handoff")
        assert "serve" not in default_scan
        assert default_scan["rules"] == expected_handoff

        no_why = client.call("aegis_scan", {"action": "handoff", "context": SUBJECT, "serve": {"why": False}})
        assert no_why["serve"] == {"why": False, "rules": "full"}
        assert [rule["text"] for rule in no_why["rules"]] == [
            "Review handoff record before closing.",
            "Retain decision_ref for outcome reporting.",
        ]
        assert {rule["id"]: rule["revision"] for rule in no_why["rules"]} == expected_revisions

        ids_only = client.call(
            "aegis_scan",
            {"action": "handoff", "context": SUBJECT, "serve": {"known_policy_digest": policy_digest}},
        )
        assert ids_only["serve"] == {"why": False, "rules": "ids"}
        assert ids_only["rules"] == [{"id": rule["id"], "revision": rule["revision"]} for rule in expected_handoff]

        stale_no_why = client.call(
            "aegis_scan",
            {"action": "handoff", "context": SUBJECT, "serve": {"why": False, "known_policy_digest": stale_digest}},
        )
        assert stale_no_why["serve"] == {"why": False, "rules": "full"}
        assert stale_no_why["rules"] == no_why["rules"]

        stale_full = client.call(
            "aegis_scan",
            {"action": "handoff", "context": SUBJECT, "serve": {"known_policy_digest": stale_digest}},
        )
        assert stale_full["serve"] == {"why": True, "rules": "full"}
        assert stale_full["rules"] == expected_handoff

        head_before_bad = cli.status()["audit_head"]
        pending_before_bad = cli.status()["pending_decisions"]
        for bad_serve in (
            None,
            {"extra": True},
            {"why": "false"},
            {"known_policy_digest": "A" * 64},
            {"known_policy_digest": "short"},
        ):
            error = _raw_tool_error(
                client, "aegis_scan", {"action": "handoff", "context": SUBJECT, "serve": bad_serve},
            )
            assert error["code"] == -32602
        assert cli.status()["audit_head"] == head_before_bad
        assert cli.status()["pending_decisions"] == pending_before_bad

        compact_decisions = (no_why, ids_only, stale_no_why)
        for index, decision in enumerate(compact_decisions):
            assert (
                report(
                    client,
                    {
                        "decision_ref": decision["decision_ref"],
                        "rules_used": ["compact-checkpoint"],
                        "outcome": "success",
                        "idempotency_key": f"wire-bad-{index}",
                    },
                    refused=True,
                )["error"]
                == "unserved_rules"
            )

    stored_decisions = [
        json.loads(line)
        for line in (audit_dir.path / "audit.jsonl").read_text(encoding="ascii").splitlines()
        if json.loads(line)["kind"] == "decision"
    ]
    assert len(stored_decisions) == 5
    assert "serve" not in stored_decisions[0]
    assert [row["serve"] for row in stored_decisions[1:]] == [
        {"why": False, "rules": "full"},
        {"why": False, "rules": "ids"},
        {"why": False, "rules": "full"},
        {"why": True, "rules": "full"},
    ]
    assert all(row["result"]["rules"] == expected_handoff for row in stored_decisions)

    with connect(host) as reconnected:
        assert_direct_connection(reconnected)
        for index, decision in enumerate(compact_decisions):
            ack = report(
                reconnected,
                {
                    "decision_ref": decision["decision_ref"],
                    "rules_used": ["compact-with-why"],
                    "outcome": "success",
                    "idempotency_key": f"wire-compact-{index}",
                },
            )
            assert ack["acknowledgement"] == "recorded"
            assert ack["rule_revisions"] == expected_revisions

        ack = report(
            reconnected,
            {
                "decision_ref": default_scan["decision_ref"],
                "rules_used": ["compact-no-why"],
                "outcome": "success",
                "idempotency_key": "wire-default-after-compact",
            },
        )
        assert ack["rule_revisions"] == expected_revisions
