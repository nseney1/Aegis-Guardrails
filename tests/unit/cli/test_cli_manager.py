"""Manager CLI selects an explicit configuration without making cwd a repository."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from aegis_core import manager
from tests.helpers_manager import manager_root

REPO = Path(__file__).resolve().parents[3]


def invoke(tmp_path, *arguments, env=None):
    selected = dict(os.environ, PYTHONPATH=str(REPO))
    selected.pop("AEGIS_WORKSPACE", None)
    selected.pop("AEGIS_MANAGER_CONFIG", None)
    selected.update(env or {})
    return subprocess.run([sys.executable, "-m", "aegis_cli", "workspace", *arguments],
                          cwd=tmp_path, env=selected, capture_output=True, text=True, timeout=30)


def test_manager_help_names_only_manager_commands(tmp_path):
    result = invoke(tmp_path, "--help")
    assert result.returncode == 0, result.stderr
    for command in ("init", "activate", "status", "scan", "report"):
        assert command in result.stdout
    assert not (tmp_path / ".git").exists()
    assert not (tmp_path / ".aegis").exists()


@pytest.mark.parametrize("environment, arguments", [
    ({"AEGIS_WORKSPACE": "/forged"}, []),
    ({}, ["--workspace", "/forged"]),
])
def test_manager_rejects_repository_scope_selection(tmp_path, environment, arguments):
    result = invoke(tmp_path, *arguments, "status", "--config", str(tmp_path / "missing.json"),
                    env=environment)
    assert result.returncode == 1
    assert "manager mode cannot use --workspace or AEGIS_WORKSPACE" in result.stderr
    assert not (tmp_path / ".aegis").exists()


def test_manager_requires_explicit_config(tmp_path):
    result = invoke(tmp_path, "status")
    assert result.returncode == 1
    assert "manager mode requires --config" in result.stderr


def test_manager_scan_rejects_malformed_context_before_loading_config(tmp_path):
    result = invoke(tmp_path, "scan", "--config", str(tmp_path / "missing.json"),
                    "--action", "handoff", "--context", "{broken")
    assert result.returncode == 1
    assert "invalid JSON object" in result.stderr


def test_manager_scan_rejects_duplicate_context_keys(tmp_path):
    result = invoke(tmp_path, "scan", "--config", str(tmp_path / "missing.json"),
                    "--action", "handoff", "--context", '{"role":"owner","role":"worker"}')
    assert result.returncode == 1
    assert "duplicate key 'role'" in result.stderr


def test_activation_has_no_self_approval_flag(tmp_path):
    result = invoke(tmp_path, "activate", "--config", str(tmp_path / "missing.json"),
                    "--revision", "a" * 40, "--expect", "none", "--approved")
    assert result.returncode == 2
    assert "--approved" in result.stderr


def test_manager_init_and_status_work_without_parent_repository(manager_root):
    from tests.helpers_manager import prepare

    tmp_path = manager_root
    prepared = prepare(tmp_path)
    control = prepared["control"]
    config = tmp_path / "manager.json"
    result = invoke(tmp_path, "init", "--config", str(config), "--workspace-id", "aegis-pilot",
                    "--control-repo", str(control), "--store", str(tmp_path / "audit2"),
                    "--trusted-signers", str(prepared["signers"]), "--json")
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["registration"]["aegis-manager"]["env"]["AEGIS_MANAGER_CONFIG"] == str(config)
    result = invoke(tmp_path, "status", "--config", str(config), "--json")
    assert result.returncode == 0, result.stderr
    status = json.loads(result.stdout)
    assert status["policy_approval"] == "draft"
    assert status["native_enforcement_ready"] is False
    assert not (tmp_path / ".git").exists()
    assert not (tmp_path / ".aegis").exists()


@pytest.mark.parametrize("evidence", ['[],"scope":"forged"', "{}", "NaN", "1e999"])
def test_manager_report_refuses_invalid_evidence_before_config_read(tmp_path, evidence):
    result = invoke(tmp_path, "report", "--config", str(tmp_path / "missing.json"),
                    "--decision", "a" * 64, "--outcome", "success", "--idempotency-key", "retry",
                    "--evidence", evidence)
    assert result.returncode == 1
    assert "config_unavailable" not in result.stderr


def test_owner_reviews_and_activates_exact_policy_through_cli(manager_root):
    from tests.helpers_manager import approve, prepare

    tmp_path = manager_root
    prepared = prepare(tmp_path)
    result = invoke(tmp_path, "activate", "--config", str(prepared["config"]),
                    "--revision", prepared["revision"], "--expect", "none", "--json")
    assert result.returncode == 0, result.stderr
    candidate = json.loads(result.stdout)
    assert candidate["status"] == "awaiting_owner_approval"
    approval = approve(prepared, candidate)
    approval_path = tmp_path / "reviewed-approval.json"
    approval_path.write_text(json.dumps(approval))
    result = invoke(tmp_path, "activate", "--config", str(prepared["config"]),
                    "--revision", prepared["revision"], "--expect", "none", "--approval", str(approval_path))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["policy_approval"] == "approved"


def test_activation_handoff_rechecks_current_proposal(manager_root, monkeypatch, capsys):
    from aegis_cli.cli import main
    from tests.helpers_manager import approve, git, prepare

    env = prepare(manager_root)
    audit = env["store"] / "audit.jsonl"
    config = ("--config", str(env["config"]), "--json")

    def call(operation, *arguments, exit_code=0):
        result = invoke(manager_root, operation, *config, *arguments)
        assert result.returncode == exit_code, (result.stdout, result.stderr)
        return json.loads(result.stdout)

    def activation(expected, *arguments, revision=None, exit_code=0):
        return call("activate", "--revision", revision or env["revision"], "--expect", expected,
                    *arguments, exit_code=exit_code)

    def sign(proposal):
        path = manager_root / "approval.json"
        path.write_text(json.dumps(approve(env, proposal)), encoding="utf-8")
        return "--approval", str(path)

    def scan():
        return call("scan", "--action", "handoff", "--context", json.dumps(env["context"]))["decision_ref"]

    def assert_hold(result, reason, next_action):
        assert result["status"] == "hold"
        assert result["reason"] == reason
        assert result["next_action"] == next_action
        assert {"approval_statement", "approval_digest", "required_trailer"}.isdisjoint(result)

    initial = activation("none")
    previous = activation("none", *sign(initial))["active_revision"]
    before = audit.read_bytes()
    ready = activation(previous)
    assert activation(previous) == ready
    assert call("status") == call("status")
    assert audit.read_bytes() == before
    stale = sign(ready)

    read_candidate = manager.read_candidate
    concurrent = []
    concurrent_audit = []

    def read_with_append(*args, **kwargs):
        candidate = read_candidate(*args, **kwargs)
        if not concurrent and kwargs.get("verify_membership") is False:
            concurrent.append(scan())
            concurrent_audit.append(audit.read_bytes())
        return candidate

    monkeypatch.setattr(manager, "read_candidate", read_with_append)
    result = main(["workspace", "activate", *config, "--revision", env["revision"], "--expect", previous])
    output = capsys.readouterr()
    assert result == 1, (output.out, output.err)
    race = json.loads(output.out)
    assert_hold(race, "pending_decisions", "reconcile_pending_decisions_and_preview_again")
    assert race["pending_decisions"] == concurrent

    pending = audit.read_bytes()
    assert [pending] == concurrent_audit
    refusal = activation(previous, exit_code=1)
    assert_hold(refusal, "pending_decisions", "reconcile_pending_decisions_and_preview_again")
    assert refusal["pending_decisions"] == concurrent
    assert call("status")["pending_decisions"] == concurrent
    assert_hold(activation(previous, *stale, exit_code=1), "pending_decisions",
                "reconcile_pending_decisions_and_preview_again")
    assert audit.read_bytes() == pending

    call("report", "--decision", concurrent[0], "--rules", "manager-handoff", "--outcome", "partial",
         "--idempotency-key", "record-handoff")
    reconciled = audit.read_bytes()
    status = call("status")
    assert status["pending_decisions"] == []
    assert status["audit_head"] != ready["approval_statement"]["expected_audit_head"]
    refusal = activation(previous, *stale, exit_code=1)
    assert_hold(refusal, "approval_mismatch", "regenerate_activation_proposal")
    assert refusal["changed"] == {"expected_audit_head": status["audit_head"]}
    assert audit.read_bytes() == reconciled

    fresh = activation(previous)
    assert fresh["approval_statement"]["expected_audit_head"] == status["audit_head"]
    packet = sign(fresh)
    git(env["control"], "commit", "--allow-empty", "-qm", "revised control")
    revised = git(env["control"], "rev-parse", "HEAD")
    refusal = activation(previous, *packet, revision=revised, exit_code=1)
    assert_hold(refusal, "approval_mismatch", "regenerate_activation_proposal")
    assert refusal["changed"] == {"control_commit": revised}
    assert audit.read_bytes() == reconciled

    member = env["member"]
    original = member.rename(manager_root / "original-member")
    member.mkdir()
    git(member, "init", "-q")
    git(member, "commit", "--allow-empty", "-qm", "replacement")
    refusal = activation(previous, *packet, exit_code=1)
    assert_hold(refusal, "approval_mismatch", "regenerate_activation_proposal")
    replaced = activation(previous)
    bindings_digest = replaced["approval_statement"]["membership_bindings_digest"]
    assert bindings_digest != fresh["approval_statement"]["membership_bindings_digest"]
    assert refusal["changed"] == {"membership_bindings_digest": bindings_digest}
    member.rename(manager_root / "replacement-member")
    original.rename(member)
    assert audit.read_bytes() == reconciled

    malformed = manager_root / "invalid-approval.json"
    malformed.write_text('{"untrusted-marker": 1, "untrusted-marker": 2}', encoding="utf-8")
    invalid = activation(previous, "--approval", str(malformed), exit_code=1)
    assert_hold(invalid, "invalid_approval", "resolve_refusal_and_preview_again")
    assert "untrusted-marker" not in json.dumps(invalid)
    assert audit.read_bytes() == reconciled

    audit.write_bytes(reconciled + b"invalid audit record\n")
    unreadable = audit.read_bytes()
    for arguments in ((), packet):
        refusal = activation(previous, *arguments, exit_code=1)
        assert_hold(refusal, "audit_corrupt", "resolve_refusal_and_preview_again")
    unreadable_status = invoke(manager_root, "status", *config)
    assert unreadable_status.returncode == 1
    assert unreadable_status.stdout == ""
    assert unreadable_status.stderr.strip() == "Error: audit_corrupt"
    assert audit.read_bytes() == unreadable
    audit.write_bytes(reconciled)
    assert call("status") == status
    assert activation(previous) == fresh
    applied = activation(previous, *packet)
    assert applied["status"] == "activated"
    assert call("status")["active_revision"] == applied["active_revision"]
