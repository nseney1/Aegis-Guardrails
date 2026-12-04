"""Exercise a recorded check, a registered MCP session, and the CI confirmation step."""
from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
from io import StringIO
from itertools import count
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
import tempfile
from threading import Thread

import pytest

from aegis_cli.cli import main
from aegis_cli.install_hosts import register_workspace
from aegis_core.credit import GhRestClient
from aegis_core.sync import sync
from tests import helpers_humangate as hg
from tests import helpers_verified as hv


def _test_environment(repo):
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]), **repo.home.env)
    for name in ("AEGIS_MANAGER_CONFIG", "AEGIS_MANAGER_CONFIG_SHA256", "CLAUDE_PROJECT_DIR", "AEGIS_WORKSPACE"):
        env.pop(name, None)
    return env


@contextmanager
def _registered_stdio(repo, control):
    env = dict(_test_environment(repo), AEGIS_CLIENT="claude-code", AEGIS_WORKSPACE=str(repo.root))
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
        [sys.executable, "-m", "aegis_mcp"], cwd=control.root, env=env, text=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, encoding="utf-8",
    ) as proc:
        responses = Queue()

        def read_frames():
            for line in proc.stdout:
                responses.put(line)
            responses.put(None)

        reader = Thread(target=read_frames, daemon=True)
        reader.start()
        request_ids = count(1)

        def request(method, params):
            request_id = next(request_ids)
            frame = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
            proc.stdin.write(json.dumps(frame) + "\n")
            proc.stdin.flush()
            line = responses.get(timeout=15)
            assert line is not None, "MCP exited before responding"
            response = json.loads(line)
            assert response["id"] == request_id
            return response["result"]

        try:
            init = request("initialize", {"clientInfo": {"name": "claude-code", "version": "1.0"}})
            assert init["serverInfo"]["name"] == "aegis-mcp"

            def call(name, *, receipt=False, **arguments):
                params = {"name": name, "arguments": arguments}
                if receipt:
                    params["_meta"] = {"aegis/returnScanRef": True}
                reply = request("tools/call", params)
                payload = json.loads(reply["content"][0]["text"])
                assert reply["isError"] is False, payload
                payload["_mcp_meta"] = reply.get("_meta", {})
                return payload

            yield call
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)
                reader.join(timeout=10)
        errors.seek(0)
        assert proc.returncode == 0, errors.read().decode("utf-8", "replace")


def _python_json(repo, *args):
    result = subprocess.run([sys.executable, *args], cwd=repo.root, env=_test_environment(repo),
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


def _cli_json(repo, command, *flags):
    return _python_json(repo, "-m", "aegis_cli", command, "--workspace", str(repo.root), "--json", *flags)


@pytest.fixture
def witness_repositories(tmp_path):
    if not hg.git_ok() or not hv.hermetic_pytest_ok():
        pytest.skip("needs Git and pytest in the hermetic interpreter")
    repo = hv.make_project(tmp_path, runner=None, real_tests=True)
    control = hg.Repo(tmp_path / "control", repo.home)
    control.write("README.md", "# Control\n")
    control.commit("initial control tree")
    workflow = "qualification.yml"
    hv.write_user_config(repo.home.path, ci={"workflow": workflow})
    assert register_workspace(repo.home.path, repo.root, ["claude-code"]) == "added"
    repo.write("src/app.py", "def app():\n    return 2\n")
    repo.write("tests/test_app.py", hv.REAL_TEST.replace("app() == 1", "app() == 2"))
    return repo, control, workflow


def test_checked_same_tree_earns_one_pair_only_after_required_ci(witness_repositories):
    repo, control, workflow = witness_repositories
    report = {"rules_used": ["trap-sample"], "outcome": "success", "tests_passed": True}
    with _registered_stdio(repo, control) as call:
        assert call("aegis_report_outcome", **report, idempotency_key="before-check")["status"] == "claimed"
        scan = call("aegis_scan", files=["src/app.py", "tests/test_app.py"])
        assert [rule["name"] for rule in scan["relevant_rules"]] == report["rules_used"]
        doc = _cli_json(repo, "check", "--record", "--tests", "--base", "main")
        check = doc["check"]
        assert check["tests"]["passed"] == 2
        assert doc["qualification"]["code"] == "report_same_session"
        assert _cli_json(repo, "status")["qualification"]["code"] == "report_unknown"
        for _ in range(2):
            linked = call("aegis_report_outcome", **report, idempotency_key="after-check")
            assert (linked["check"], linked["tree"], linked["credited"]) == (
                check["id"], check["tree"], report["rules_used"],
            )
    claim, = hv.rows_of(repo.root, "claimed")
    exposure, = hv.rows_of(repo.root, "exposure")
    link, = hv.rows_of(repo.root, "report")
    assert claim["session"] == link["session"] == exposure["session"]
    assert hv.ledger_rows(control.root) == []
    pending = _cli_json(repo, "status")
    assert pending["qualification"]["code"] == "awaiting_landing"
    assert pending["claimed"]["claimed"] == 1 and pending["rules"][0]["triggers"] == 0
    before_landing = _cli_json(repo, "check", "--record", "--tests", "--base", check["base"])
    assert before_landing["check"]["id"] != check["id"]
    assert before_landing["check"]["tree"] == check["tree"]
    assert before_landing["qualification"] == pending["qualification"]
    assert before_landing["qualification"]["check"] == check["id"]
    assert _cli_json(repo, "status")["qualification"] == pending["qualification"]

    commit = repo.commit("qualifying change")
    repo.git("branch", "-f", "main", commit)
    before = hv.ledger_path(repo.root).read_bytes()
    pending = _cli_json(repo, "status")
    assert pending["qualification"]["code"] == "awaiting_ci"
    assert "aegis sync" in pending["qualification"]["next_action"]
    assert hv.ledger_path(repo.root).read_bytes() == before
    after_landing = _cli_json(repo, "check", "--record", "--tests", "--base", check["base"])
    assert after_landing["check"]["id"] not in (check["id"], before_landing["check"]["id"])
    assert after_landing["check"]["tree"] == check["tree"]
    assert after_landing["qualification"] == pending["qualification"]
    assert _cli_json(repo, "status")["qualification"] == pending["qualification"]

    confirmed = _python_json(repo, str(Path(__file__).resolve()), str(repo.root), commit, workflow)
    assert confirmed["calls"] and len(hv.rows_of(repo.root, "ci")) == 1
    assert confirmed["status"]["qualification"]["code"] == "confirmed"
    assert confirmed["status"]["qualification"]["check"] == check["id"]
    assert confirmed["status"]["claimed"]["claimed"] == 1
    assert confirmed["status"]["rules"][0]["triggers"] == 1
    assert confirmed["sync_counts"] == [[1, 1], [1, 1]]
    assert hv.rows_of(repo.root, "report") == [link]
    assert hv.ledger_rows(control.root) == []


@pytest.mark.parametrize("mode", ["ancestral", "squash"])
def test_witness_guidance_observes_real_landing_ancestry(witness_repositories, mode):
    repo, control, workflow = witness_repositories
    base = repo.git("rev-parse", "main")
    topic = repo.commit("topic carries the tested tree")
    with _registered_stdio(repo, control) as call:
        scan = call("aegis_scan", files=["src/app.py", "tests/test_app.py"], receipt=True)
        first = _cli_json(repo, "check", "--record", "--tests", "--base", base)["check"]
        assert first["head"] == topic
        report = call("aegis_report_outcome", rules_used=["trap-sample"], outcome="success",
                      scan_ref=scan["_mcp_meta"]["aegis/scanRef"], idempotency_key="ancestry")
        assert report["check"] == first["id"] and report["credited"] == ["trap-sample"]
    assert _cli_json(repo, "status")["qualification"]["code"] == "awaiting_landing"

    landing = topic if mode == "ancestral" else repo.git("commit-tree", first["tree"], "-p", base, "-m", "squash")
    repo.git("update-ref", "refs/heads/main", landing)
    repo.git("checkout", "-q", "main")
    retry = _cli_json(repo, "check", "--record", "--tests", "--base", base)
    assert retry["check"]["head"] == landing and retry["check"]["tree"] == first["tree"]
    status = _cli_json(repo, "status")["qualification"]
    if mode == "ancestral":
        assert retry["qualification"] == status
        assert status["code"] == "awaiting_ci" and status["check"] == first["id"]
        assert status["commit"] == landing
        confirmed = _python_json(repo, str(Path(__file__).resolve()), str(repo.root), landing, workflow)
        assert confirmed["status"]["qualification"]["check"] == first["id"]
        assert confirmed["status"]["qualification"]["commit"] == landing
        assert confirmed["sync_counts"] == [[1, 1], [1, 1]]
    else:
        assert retry["qualification"]["code"] == "report_same_session"
        assert status["code"] == "report_unknown" and status["check"] == retry["check"]["id"]
        assert retry["qualification"]["check"] == retry["check"]["id"]
    assert len(hv.rows_of(repo.root, "report")) == 1
    assert hv.ledger_rows(control.root) == []


def test_witness_guidance_consumes_the_mcp_empty_join_observation(witness_repositories):
    repo, control, _ = witness_repositories
    base = repo.git("rev-parse", "main")
    with _registered_stdio(repo, control) as call:
        scan = call("aegis_scan", files=["tests/test_app.py"], receipt=True)
        first = _cli_json(repo, "check", "--record", "--tests", "--base", base)["check"]
        result = call("aegis_report_outcome", rules_used=["trap-sample"], outcome="success",
                      scan_ref=scan["_mcp_meta"]["aegis/scanRef"], idempotency_key="empty")
        assert result["check"] == first["id"] and result["credited"] == []
        observation, = (item for item in hv.ledger_rows(repo.root) if item.get("observation") == "empty_join")
        assert (observation["check"], observation["tree"]) == (first["id"], first["tree"])
        status = _cli_json(repo, "status")["qualification"]
        assert status["code"] == "empty_join" and status["check"] == first["id"]

        scan = call("aegis_scan", files=["src/app.py"], receipt=True)
        joined = call("aegis_report_outcome", rules_used=["trap-sample"], outcome="success",
                      scan_ref=scan["_mcp_meta"]["aegis/scanRef"], idempotency_key="actual-link")
        assert joined["check"] == first["id"] and joined["credited"] == ["trap-sample"]
    assert _cli_json(repo, "status")["qualification"]["code"] == "awaiting_landing"
    assert hv.ledger_rows(control.root) == []


def test_witness_guidance_keeps_protected_receipt_through_approval(witness_repositories, tmp_path):
    from aegis_core import human_gate

    if not hg.signing_ok():
        pytest.skip("needs Git SSH signing and ssh-keygen")
    repo, control, workflow = witness_repositories
    key, public = hg.keygen(tmp_path / "fixture-owner", "approver")
    repo.git("checkout", "-q", "main")
    repo.write("allowed_signers", hg.allowed_signers_text(public))
    repo.git("add", "allowed_signers")
    repo.git("commit", "-qm", "register the fixture approver")
    base = repo.head()
    repo.branch("protected-change")
    repo.write(".aegis/config.json", "{}\n")
    with _registered_stdio(repo, control) as call:
        scan = call("aegis_scan", files=["src/app.py"], receipt=True)
        first = _cli_json(repo, "check", "--record", "--tests", "--base", base)["check"]
        assert first["protected_changed"] is True
        report = call("aegis_report_outcome", rules_used=["trap-sample"], outcome="success",
                      scan_ref=scan["_mcp_meta"]["aegis/scanRef"], idempotency_key="protected")
        assert report["check"] == first["id"] and report["credited"] == ["trap-sample"]

    landing = repo.commit("land fixture governance change")
    repo.git("update-ref", "refs/heads/main", landing)
    retry = _cli_json(repo, "check", "--record", "--tests", "--base", base)
    pending = _cli_json(repo, "status")["qualification"]
    assert retry["qualification"] == pending
    assert (pending["code"], pending["check"], pending["commit"]) == ("approval_required", first["id"], landing)
    before = _python_json(repo, str(Path(__file__).resolve()), str(repo.root), landing, workflow)
    assert before["status"]["qualification"] == pending
    assert before["sync_counts"] == [[0, 0], [0, 0]]

    digest = human_gate.governance_tree_hash(repo.root, landing, base=base)
    repo.commit(human_gate.approval_message(digest), sign_key=key, allow_empty=True)
    approved = _cli_json(repo, "check", "--record", "--tests", "--base", base)
    assert approved["qualification"] == _cli_json(repo, "status")["qualification"]
    assert approved["qualification"]["code"] == "awaiting_ci"
    assert approved["qualification"]["check"] == first["id"]
    after = _python_json(repo, str(Path(__file__).resolve()), str(repo.root), landing, workflow)
    result = after["status"]["qualification"]
    assert (result["code"], result["check"], result["commit"]) == ("confirmed", first["id"], landing)
    assert after["sync_counts"] == [[1, 1], [1, 1]]
    assert len(hv.rows_of(repo.root, "report")) == 1
    assert hv.ledger_rows(control.root) == []


def _confirm_via_forge(root, commit, workflow):
    """Run sync and its same-process status read under the test-owned HOME."""
    calls = []

    def forge(argv, **_kwargs):
        calls.append(argv)
        path = argv[1]
        if path == "repos/{owner}/{repo}":
            doc = {"default_branch": "main"}
        else:
            assert path == f"repos/{{owner}}/{{repo}}/actions/runs?head_sha={commit}&per_page=100"
            doc = {"workflow_runs": [hv.ci_run(commit, workflow=workflow),
                                     hv.ci_run(commit, workflow="other.yml", conclusion="failure", run_id=2)]}
        return subprocess.CompletedProcess(argv, 0, json.dumps(doc), "")

    client = GhRestClient(runner=forge, cwd=root)
    sync_counts = []
    for _ in range(2):
        rule = sync(root, ci_client=client).derived["rules"]["trap-sample"]
        sync_counts.append((rule["tp"], rule["triggers"]))
    output = StringIO()
    with redirect_stdout(output):
        assert main(["status", "--workspace", root, "--json"]) == 0
    print(json.dumps({"calls": calls, "sync_counts": sync_counts, "status": json.loads(output.getvalue())}))


if __name__ == "__main__":
    _confirm_via_forge(*sys.argv[1:])
