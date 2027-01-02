"""Team teardown retains custody when job completion or configuration is uncertain."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import types
import uuid

import pytest

from aegis_core import storage_confined
from tests.conftest import symlink_or_skip
from tests.integration.test_hierarchy_team import (
    REVIEWER, TEAM, Run, cli_json, command_bytes, expect_cli, expect_receipts, git, historical_prefix,
    in_process, no_plan_cli, no_plan_main, no_plan_tool, prepare_no_plan, role_turn_result,
)
from tests.integration.test_hierarchy_team_homes import (
    BUSY, CLAUDE, CODEX, cli_environment, files, make, public_result, refresh_run, state,
)


pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the team runner reads /proc")


@pytest.fixture
def run(tmp_path, monkeypatch):
    return Run(tmp_path, monkeypatch)


def test_down_keeps_resources_for_a_job_interrupted_before_its_result(run):
    run.team("init")
    # A crash after creating the job folder and before writing the claim/result
    # leaves exactly this durable state. The public jobs clean command reports it
    # as not_finished, even when no runner can be observed.
    job = run.run / "store" / "jobs" / "pilot" / "interrupted"
    job.mkdir(parents=True)
    before = run.leases()
    answer = run.team("down", expect=3)
    assert answer["error"] == "unfinished jobs retain this run's leases, slots and worktrees"
    assert run.leases() == before
    assert (run.run / "worktrees" / "f2").is_dir()
    assert run.workspace("status")["capacity"]["writer"]["holders"]


def test_down_refuses_changed_config_before_removing_another_worktree(run):
    run.team("init")
    unrelated = run.tmp / "unrelated"
    git(run.project, "worktree", "add", "-q", "-b", "feature/unrelated", str(unrelated), run.base)
    run.config["lanes"][0]["worktree"] = str(unrelated)
    run.save()
    before = run.leases()
    answer = run.team("down", expect=2)
    assert answer["error"] == "run custody changed since init; restore the recorded configuration"
    assert unrelated.is_dir() and (run.run / "worktrees" / "f2").is_dir()
    assert run.leases() == before


def test_a_finished_run_cannot_restart_roles_against_archived_evidence(run):
    run.team("init")
    run.team("root", "--session", "root-session")
    run.team("down")
    answer = run.team("up", "--no-loop", expect=2)
    assert answer["error"] == "teardown has started; a new run needs a new run folder"
    assert run.calls("start") == []


def test_partial_init_cannot_continue_after_teardown_has_started(run):
    run.config["preflight"]["expect"]["targeted-tests"]["min_passed"] = 5
    run.save()
    assert run.team("init", expect=3)["step"] == "preflight"
    run.team("down")
    run.config["preflight"]["expect"]["targeted-tests"]["min_passed"] = 1
    run.save()
    answer = run.team("init", "--continue", expect=2)
    assert answer["error"] == "teardown has started; a new run needs a new run folder"


def test_init_continue_does_not_repeat_a_slot_request_after_its_reply_is_lost(run, monkeypatch, capsys):
    executed = []
    original = subprocess.run

    def lose_reply(argv, *args, **kwargs):
        result = original(argv, *args, **kwargs)
        if any(str(word).endswith("hierarchy_workspace.py") for word in argv) and "request" in argv:
            executed.append(list(argv))
            if len(executed) == 1:
                assert result.returncode == 0
                raise OSError("fixture: slot request reply lost")
        return result

    monkeypatch.setattr(subprocess, "run", lose_reply)
    code, failure = in_process(run, "init", capsys=capsys)
    assert code == 3 and failure["error"] == "fixture: slot request reply lost"
    assert len(executed) == 1
    code, held = in_process(run, "init", "--continue", capsys=capsys)
    assert code == 3, held
    assert held["error"] == ("init step slot-request:f2 has an unresolved outcome; "
                             "inspect durable records before continuing")
    assert len(executed) == 1
    code, cleanup = in_process(run, "down", capsys=capsys)
    assert code == 3
    assert cleanup["error"] == "init has an unresolved outcome; resources were kept for inspection"
    assert len(executed) == 1


@pytest.mark.parametrize("missing", ["recipes.json", "store"])
def test_down_keeps_resources_when_job_cleanup_inputs_are_missing(run, missing):
    run.team("init")
    job = run.run / "store" / "jobs" / "pilot" / "interrupted"
    job.mkdir(parents=True)
    before = run.leases()
    source = run.run / missing
    source.rename(run.run / (missing + "-retained"))
    answer = run.team("down", expect=3)
    assert answer["error"] == "job cleanup inputs are unavailable; resources were kept for inspection"
    assert run.leases() == before
    assert (run.run / "worktrees" / "f2").is_dir()


@pytest.mark.parametrize("payload", [{}, {"not_finished": None}, {"not_finished": ""}])
def test_down_keeps_resources_when_job_cleanup_reporting_is_malformed(run, monkeypatch, capsys, payload):
    run.team("init")
    job = run.run / "store" / "jobs" / "pilot" / "interrupted"
    job.mkdir(parents=True)
    before = run.leases()
    original = subprocess.run
    seen = []

    def bad_report(argv, *args, **kwargs):
        result = original(argv, *args, **kwargs)
        if any(str(word).endswith("hierarchy_jobs.py") for word in argv) and "clean" in argv:
            seen.append(list(argv))
            assert result.returncode == 0
            return subprocess.CompletedProcess(result.args, 0, json.dumps(payload), result.stderr)
        return result

    monkeypatch.setattr(subprocess, "run", bad_report)
    code, answer = in_process(run, "down", capsys=capsys)
    assert code == 3, answer
    assert answer["error"] == "jobs clean returned invalid completion evidence; resources were kept for inspection"
    assert len(seen) == 1
    assert run.leases() == before
    assert (run.run / "worktrees" / "f2").is_dir()


def test_owner_turn_retains_its_marker_after_a_lost_reply(run, monkeypatch, capsys):
    run.ready("--no-loop")
    original = subprocess.run
    executed = []
    marker = run.mailbox().wake_marker(REVIEWER)

    def lose_reply(argv, *args, **kwargs):
        result = original(argv, *args, **kwargs)
        if argv[0] == "codex":
            executed.append(list(argv))
            assert result.returncode == 0
            raise OSError("fixture: owner turn reply lost")
        return result

    monkeypatch.setattr(subprocess, "run", lose_reply)
    for key, value in run.env().items():
        monkeypatch.setenv(key, value)
    code, answer = in_process(run, "turn", REVIEWER, "Check in.", capsys=capsys)
    assert code == 3 and answer["error"] == "fixture: owner turn reply lost"
    assert len(executed) == 1
    assert marker.exists(), "a lost reply cannot establish that the turn never ran"
    code, answer = in_process(run, "turn", REVIEWER, "Check in again.", capsys=capsys)
    assert code == 2
    assert answer["error"] == "a wake is running for %s (%s); try again after it ends" % (REVIEWER, marker)
    assert len(executed) == 1


@pytest.mark.parametrize("command", ["approve", "turn"])
@pytest.mark.parametrize("host", [CODEX, CLAUDE])
@pytest.mark.parametrize("initial", ["absent", "complete", "partial", "absent-write-failure", "no-plan"])
def test_fix13_incomplete_turn_log_refuses_before_any_model_effect(make, request, capsys, monkeypatch,
                                                                 command, host, initial):
    if not storage_confined.descriptor_supported():
        pytest.skip("requires descriptor-relative opens without symlink following")
    if initial == "no-plan" and host == CLAUDE:
        pytest.skip("the historical planless runner supports Codex")
    if host == CLAUDE and command == "approve" and initial != "partial":
        pytest.skip("Claude ROOT binding is unavailable at this entry point")
    run = request.getfixturevalue("refresh_run") if host == CLAUDE and command == "turn" else make(
        host, CODEX, v1=host == CODEX)
    if host == CODEX or command == "approve":
        run.config["lanes"] = [{"id": "review", "kind": "reviewer"}]
        run.config["preflight"] = {"recipes": [], "expect": {}}
        run.save()
    if host == CLAUDE and command == "approve":
        run.team("init")
        before = command_bytes(run)
        assert run.team("root", "--session", "root-session", expect=2) == {
            "error": "this team command binds a claude-code ROOT from T2(a) PR 6"}
        expect_receipts(run, before)
        assert not run.claude_calls()
        return
    if initial == "no-plan":
        prepare_no_plan(run, capsys)
    elif host == CODEX:
        run.ready("--no-loop")
    endpoint = "pilot/root" if command == "approve" else REVIEWER
    words = ("approve", "feature-1", "--reason", "agreed") if command == "approve" else ("turn", endpoint, "Check in.")
    published = None
    if command == "approve":
        draft = run.request(paths=[str(run.project / "src")])
        published = run.team("request", "feature-1", "--file", str(run.write("draft.json", draft)))
    name = "root-turns.jsonl" if command == "approve" else "role-turns-pilot%2Flane%2Freview.jsonl"
    log, marker = run.evidence / name, run.mailbox().wake_marker(endpoint)
    partial, complete = b'{"historical_partial":', b'{"historical":true}\n'
    if initial in ("partial", "no-plan", "complete"):
        log.write_bytes(complete if initial == "complete" else partial)
    before = command_bytes(run)
    launches, output = [], []
    tool = no_plan_tool()
    cli_environment(run)
    write_failure = initial in ("complete", "absent-write-failure")
    retained = log.with_suffix(".retained")

    def execute(argv, **kwargs):
        if argv[0] not in ("codex", "claude") or not ("resume" in argv or "--resume" in argv):
            return subprocess.run(argv, **kwargs)
        launches.append(marker.exists())
        if write_failure and marker.exists():
            assert no_plan_cli(run, *words).returncode == 2
            expect_receipts(run, before, *([("turn", 2)] if command == "turn" else []))
        result = subprocess.run(argv, **kwargs, timeout=30)
        assert result.returncode == 0, result.stderr
        output.append(result.stdout)
        if write_failure:
            if log.exists():
                log.rename(retained)
            log.mkdir()
        return result

    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    if initial == "partial":
        snapshot = files(run.run)
        expected = {"error": f"turn log has an incomplete final line: {name}; preserve or repair its trailing bytes "
                             "before starting another turn"}
        for _ in range(2):
            assert no_plan_main(tool, run, capsys, *words) == (2, cli_json(expected), b"")
            assert not launches and not marker.exists() and log.read_bytes() == partial
            assert files(run.run) == snapshot
            expect_receipts(run, before)
        log.write_bytes(complete)
        descriptor_supported = storage_confined.descriptor_supported
        monkeypatch.setattr(storage_confined, "descriptor_supported", lambda: False)
        try:
            assert no_plan_main(tool, run, capsys, *words) == (
                2, cli_json({"error": "cannot verify this run's host plan history"}), b"")
        finally:
            monkeypatch.setattr(storage_confined, "descriptor_supported", descriptor_supported)
        parked = run.run / "parked-evidence"

        def rename_after_read(fd, size):
            tail = os.read(fd, size)
            assert size == 1 and not marker.exists()
            run.evidence.rename(parked)
            symlink_or_skip(parked, run.evidence, target_is_directory=True)
            return tail

        tool.os = types.SimpleNamespace(**{**vars(os), "read": rename_after_read})
        try:
            assert no_plan_main(tool, run, capsys, *words) == (
                2, cli_json({"error": "cannot verify the turn log; inspect the evidence directory before retrying"}), b"")
        finally:
            tool.os = os
            if parked.exists():
                run.evidence.unlink(missing_ok=True)
                parked.rename(run.evidence)
        assert not launches and not marker.exists() and log.read_bytes() == complete
        expect_receipts(run, before)
        if command == "turn":
            expect_role_refuses_a_late_wake(run, tool, capsys, words, log, marker, complete, partial)
            assert not launches
            before = command_bytes(run)

    observed = no_plan_main(tool, run, capsys, *words)
    if write_failure:
        expected = {"error": "could not append the turn log; preserve it and inspect the retained wake before retrying"}
        assert observed == (3, cli_json(expected), b"")
        assert launches == [True] and marker.exists() and log.is_dir()
        assert (retained.read_bytes() if retained.exists() else None) == (complete if initial == "complete" else None)
        expect_receipts(run, before, *([("turn", 2)] if command == "turn" else []), (command, 3))
        busy = ("a ROOT wake is retained; inspect it before retrying" if command == "approve" else
                f"a wake is running for {endpoint} ({marker}); try again after it ends")
        expect_cli(no_plan_cli(run, *words), 2, {"error": busy})
        assert len(output) == 1 and marker.exists()
        return

    assert len(output) == 1 and not marker.exists()
    prefix = {"partial": complete, "no-plan": partial}.get(initial, b"")
    assert log.read_bytes() == prefix + output[0]
    if command == "approve":
        answer = {"request_id": "feature-1", "decision": "approve", "request_sha256": published["sha256"],
                  "event_id": "root-feature-1-approve", "root_last_message": "Recorded."}
    else:
        answer = role_turn_result(run, text=None if host == CLAUDE else "DONE")
    assert observed == (0, cli_json(answer), b"")
    expect_receipts(run, before, (command, 0))
    if initial == "no-plan" and command == "approve":
        expect_approval_refuses_a_newly_issued_plan(run, tool, capsys, log, partial)
        assert len(launches) == 1


def expect_approval_refuses_a_newly_issued_plan(run, tool, capsys, log, partial):
    draft = run.request("feature-2", paths=[str(run.project / "src")])
    run.team("request", "feature-2", "--file", str(run.write("another-draft.json", draft)))
    log.write_bytes(partial)
    before = command_bytes(run)
    plan_path = run.base_dir / tool.hierarchy_hosts.PLAN_FILE
    assert not plan_path.exists()
    plan = tool.hierarchy_hosts.plan_record(
        hierarchy="pilot", root=CODEX, team=CODEX, stand_ins={"pilot/front-door": CLAUDE},
        config_sha256=hashlib.sha256(run.config_path.read_bytes()).hexdigest())
    child_env = tool.child_env

    def issue_plan(owner):
        env = child_env(owner)
        plan_path.write_bytes(cli_json(plan))
        return env

    tool.child_env = issue_plan
    expected = {"error": "a host plan appeared during approval; retry with the issued plan"}
    assert no_plan_main(tool, run, capsys, "approve", "feature-2", "--reason", "agreed") == (2, cli_json(expected), b"")
    assert log.read_bytes() == partial and not run.mailbox().wake_marker("pilot/root").exists()
    expect_receipts(run, before)


def expect_role_refuses_a_late_wake(run, tool, capsys, words, log, marker, complete, partial):
    before = command_bytes(run)
    child_env = tool.child_env
    wake = cli_json({"pid": os.getpid(), "created_at": "2026-01-02T03:04:05Z"})

    def claim_while_preparing(owner):
        env = child_env(owner)
        marker.write_bytes(wake)
        return env

    def finish_after_inspection(path, **options):
        info = os.stat(path, **options)
        if path == log.name and options.get("dir_fd") is not None:
            with log.open("ab") as stream:
                stream.write(partial)
            marker.unlink()
        return info

    tool.child_env = claim_while_preparing
    tool.os = types.SimpleNamespace(**{**vars(os), "stat": finish_after_inspection})
    try:
        expected = {"error": "a wake is already in progress for this endpoint; inspect the lock before retrying"}
        assert no_plan_main(tool, run, capsys, *words) == (2, cli_json(expected), b"")
        assert log.read_bytes() == complete and marker.read_bytes() == wake
        expect_receipts(run, before, ("turn", 2))
    finally:
        tool.child_env = child_env
        tool.os = os
        marker.unlink(missing_ok=True)


def test_no_plan_parser_bytes(tmp_path):
    config = tmp_path / "missing-team-run.json"
    prefix = [sys.executable, "-I", "-B", str(TEAM), "--config", str(config)]
    heading = b"optional arguments:" if sys.version_info < (3, 10) else b"options:"
    # Measured at d63115c7. argparse spells the heading differently on Python 3.9.
    approve_usage = b"usage: hierarchy_team.py approve [-h] [--deny] --reason REASON id\n"
    turn_usage = b"usage: hierarchy_team.py turn [-h] endpoint prompt\n"
    help_tail = b"show this help message and exit\n"
    cases = (
        (["approve", "feature-1"], approve_usage, b"approve", b"--reason"),
        (["approve", "feature-1", "--reconcile"], approve_usage, b"approve", b"--reason"),
        (["turn"], turn_usage, b"turn", b"endpoint, prompt"),
        (["turn", REVIEWER], turn_usage, b"turn", b"prompt"),
        (["turn", REVIEWER, "--reconcile"], turn_usage, b"turn", b"prompt"),
    )
    for words, usage, command, missing in cases:
        result = subprocess.run([*prefix, *words], capture_output=True, timeout=30)
        error = b"hierarchy_team.py " + command + b": error: the following arguments are required: " + missing
        assert (result.returncode, result.stdout, result.stderr) == (2, b"", usage + error + b"\n")
    help_cases = (
        ("approve", approve_usage + b"\npositional arguments:\n  id\n\n" + heading
         + b"\n  -h, --help       " + help_tail + b"  --deny\n  --reason REASON\n"),
        ("turn", turn_usage + b"\npositional arguments:\n  endpoint\n  prompt\n\n" + heading
         + b"\n  -h, --help  " + help_tail),
    )
    for command, expected in help_cases:
        result = subprocess.run([*prefix, command, "--reconcile", "--help"], capture_output=True, timeout=30)
        assert (result.returncode, result.stdout, result.stderr) == (0, expected, b"")
    assert not config.exists()


@pytest.mark.parametrize("fault", ["malformed-pid", "missing-loop-state", "unknown-loop-state",
                                  "missing-launcher", "failed-launcher"])
def test_no_plan_status_observation_bytes(run, capsys, fault):
    prepare_no_plan(run, capsys, ready=False)
    tool = no_plan_tool()
    before = command_bytes(run)
    probe_hits = []
    if fault == "malformed-pid":
        (run.run / "loop.pid").write_bytes(b"garbage\n")
    elif fault == "missing-launcher":
        (run.base_dir / "provision.json").unlink()

    def execute(argv, **kwargs):
        if len(argv) > 3 and argv[-1] == "status":
            executable = Path(argv[3]).name
            if executable == "hierarchy_loop.py" and fault in ("missing-loop-state", "unknown-loop-state"):
                probe_hits.append(executable)
                value = {"state": "unexpected"} if fault == "unknown-loop-state" else {}
                return subprocess.CompletedProcess(argv, 7, cli_json(value).decode(), "")
            if executable == "hierarchy_launcher.py" and fault == "failed-launcher":
                probe_hits.append(executable)
                return subprocess.CompletedProcess(argv, 2, '{"error":"fixture launcher observation refused"}\n', "")
        return subprocess.run(argv, **kwargs, timeout=30)

    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    state = "unexpected" if fault == "unknown-loop-state" else "not_running"
    expected = ("team pilot at %s\ninit: complete\nloop: %s\npending ROOT decisions: none\n" % (run.run, state)).encode()
    assert no_plan_main(tool, run, capsys, "status", "--text") == (0, expected, b"")
    expect_receipts(run, before)
    if fault in ("failed-launcher", "missing-loop-state", "unknown-loop-state"):
        assert probe_hits == ["hierarchy_launcher.py" if fault == "failed-launcher" else "hierarchy_loop.py"]
    assert (run.run / "worktrees" / "f2").is_dir()


def test_no_plan_first_down_refusal_and_retry_receipts(run, capsys):
    prepare_no_plan(run, capsys, ready=False)
    tool = no_plan_tool()
    seen = []

    def execute(argv, **kwargs):
        if len(argv) > 3 and Path(argv[3]).name == "hierarchy_launcher.py" and argv[-1] == "status":
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 3, '{"error":"fixture launcher observation failed"}\n', "")
        return subprocess.run(argv, **kwargs, timeout=30)

    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    before = command_bytes(run)
    expected = (b'{"error": "launcher status: fixture launcher observation failed", '
                b'"result": {"error": "fixture launcher observation failed"}}\n')
    assert no_plan_main(tool, run, capsys, "down") == (3, expected, b"")
    assert len(seen) == 2
    saved = json.loads((run.run / "team-state.json").read_bytes())
    assert saved["down"]["started_at"] and "evidence" not in saved["down"]["done"]
    assert (run.run / "worktrees/f2").is_dir()
    expect_receipts(run, before, ("down", 3))

    first = run.team("down")
    assert first["codex_home"] == "kept"
    assert first["evidence"] == {"files": 30, "tokens": 0, "turns": 0}
    assert first["sha256sums"] == 32
    assert not (run.run / "worktrees/f2").exists()
    # Repeated teardown uses the measured ordinary response and keeps all retained hashes.
    manifest = (run.evidence / "SHA256SUMS").read_bytes()
    expected_manifest = evidence_manifest_bytes(run.evidence)
    expect_manifest_bytes(manifest, expected_manifest)
    expected_retry = {
        "loop": {"state": "already_stopped"}, "roles": [], "evidence": "already_collected",
        "jobs": {"cleaned": 0, "not_finished": []}, "codex_home": "kept", "review_copies": [],
        "leases": [{"lane": "pilot-f2", "state": "already_released"}],
        "slots": [{"lane": "f2", "state": "already_released"}],
        "worktrees": [{"lane": "f2", "path": str(run.run / "worktrees/f2"), "state": "already_removed"}],
        "sha256sums": 32,
    }
    assert no_plan_main(tool, run, capsys, "down") == (0, cli_json(expected_retry), b"")
    assert len(seen) == 3
    assert (run.evidence / "SHA256SUMS").read_bytes() == manifest
    expect_manifest_bytes((run.evidence / "SHA256SUMS").read_bytes(), expected_manifest)
    expect_receipts(run, before, ("down", 3), ("down", 0), ("down", 0))


def evidence_manifest_bytes(evidence):
    """Render the measured line format independently from the retained fixture files."""
    files = sorted(path for path in evidence.rglob("*") if path != evidence / "SHA256SUMS"
                   and not path.is_symlink() and path.is_file())
    return "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(evidence)}\n"
                   for path in files).encode("utf-8")


def expect_manifest_bytes(actual, expected):
    assert actual == expected


def test_no_plan_down_manifest_oracle_detects_reordered_lines(run, capsys):
    # Stopped before provisioning. Fix the inputs and consumer clock so hashes can be pinned as bytes.
    run.run.mkdir()
    run.evidence.mkdir()
    (run.run / "team-state.json").write_bytes(cli_json({"init": {"steps": {}, "done": {}}}))
    (run.evidence / "b.txt").write_bytes(b"second\n")
    nested = run.evidence / "a"
    nested.mkdir()
    (nested / "entry.txt").write_bytes(b"first\n")
    tool = no_plan_tool()
    tool.timestamp = lambda: "2026-01-02T03:04:05.000000Z"
    expected = {
        "codex_home": "kept", "evidence": {"files": 4, "tokens": 0, "turns": 0}, "leases": [],
        "loop": {"state": "already_stopped"}, "review_copies": [], "roles": [], "sha256sums": 4,
        "slots": [], "worktrees": [],
    }
    manifest = (
        b"b640e840b19d378660b32fb51ae18d67dccb4a8596a29e7bd72c1b2ae5928f41  a/entry.txt\n"
        b"480c2336b410f1ad5f8bf1b28944490255804b65350c527787e74ebdd511e3a4  b.txt\n"
        b"e39e3223a23df96e06a166ba1e1b47e767ba1f506db21a6532a124e057a565cc  index.json\n"
        b"7ecc155bee119d29cba45badcfcae8f41483ed5631011305fec9ec8743fa50f4  turn-ledger.json\n"
    )
    assert no_plan_main(tool, run, capsys, "down") == (0, cli_json(expected), b"")
    path = run.evidence / "SHA256SUMS"
    measured = path.read_bytes()
    expect_manifest_bytes(measured, manifest)
    first, second, *rest = measured.splitlines(keepends=True)
    with pytest.raises(AssertionError):
        expect_manifest_bytes(b"".join((second, first, *rest)), manifest)
    expected["evidence"] = "already_collected"
    assert no_plan_main(tool, run, capsys, "down") == (0, cli_json(expected), b"")
    expect_manifest_bytes(path.read_bytes(), manifest)


@pytest.mark.parametrize("fault", ["unowned-stop", "malformed-pid", "missing-loop-state"])
def test_no_plan_down_preserves_ordinary_stop_and_manifest_bytes(run, capsys, fault):
    prepare_no_plan(run, capsys)
    tool = no_plan_tool()
    stops = []
    if fault == "malformed-pid":
        (run.run / "loop.pid").write_bytes(b"garbage\n")

    def execute(argv, **kwargs):
        if len(argv) > 3 and Path(argv[3]).name == "hierarchy_launcher.py" and "stop" in argv:
            stops.append(argv[-1])
            if fault == "unowned-stop":
                return subprocess.CompletedProcess(argv, 0,
                    '{"state":"stopped","pids":[],"unowned_pids":[12345]}\n', "")
        if len(argv) > 3 and Path(argv[3]).name == "hierarchy_loop.py" and argv[-1] == "status":
            if fault == "missing-loop-state":
                return subprocess.CompletedProcess(argv, 7, "{}\n", "")
        return subprocess.run(argv, **kwargs, timeout=30)

    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    before = command_bytes(run)
    code, stdout, stderr = no_plan_main(tool, run, capsys, "down")
    manifest = (run.evidence / "SHA256SUMS").read_bytes()
    expect_manifest_bytes(manifest, evidence_manifest_bytes(run.evidence))
    lease = json.loads((run.evidence / "lease-claim-f2.json").read_bytes())["lease"]
    roles = ["pilot/router", "pilot/orchestrator", "pilot/decider", REVIEWER, "pilot/lane/f2"]
    assert stops == roles
    stopped = "stopped" if fault == "unowned-stop" else "not_running"
    collected, final = {"unowned-stop": (60, 62), "malformed-pid": (66, 68), "missing-loop-state": (65, 67)}[fault]
    expected = {
        "loop": {"state": "already_stopped"}, "roles": [{"endpoint": role, "pids": [], "state": stopped} for role in roles],
        "evidence": {"files": collected, "tokens": 0, "turns": 5}, "codex_home": "kept",
        "jobs": {"cleaned": 0, "not_finished": []}, "review_copies": [],
        "leases": [{"lane": "pilot-f2", "oid": lease["oid"], "state": "released"}],
        "slots": [{"lane": "f2", "state": "released"}],
        "worktrees": [{"lane": "f2", "path": str(run.run / "worktrees/f2"), "state": "removed"}],
        "sha256sums": final,
    }
    assert (code, stdout, stderr) == (0, cli_json(expected), b"")
    assert not (run.run / "worktrees/f2").exists()
    assert run.leases() == {}
    expect_receipts(run, before, ("down", 0))


def test_no_plan_early_interpreter_refusal_receipt(run, capsys):
    prepare_no_plan(run, capsys, ready=False)
    run.config["recipes"].pop("python")
    run.save()
    path = run.run / "team-state.json"
    saved = json.loads(path.read_bytes())
    recorded = str(run.tmp / "previous-python")
    saved["init"].update(complete_at=None, python=recorded)
    path.write_bytes(cli_json(saved))
    before = command_bytes(run)
    current = sys.executable
    message = ("the interpreter changed since init: recorded %s; current %s; re-run with the recorded "
               "interpreter or set recipes.python to %s" % (recorded, current, recorded))
    expect_cli(no_plan_cli(run, "turn", REVIEWER, "Check in."), 2, {"error": message})
    assert path.read_bytes() == cli_json(saved)
    expect_receipts(run, before, ("turn", 2))


def malformed_record(raw, fault):
    if fault == "duplicate":
        return b'{"fixture":"old","fixture":"new",' + raw[1:]
    if fault == "utf8":
        return b'{"fixture":"\xff",' + raw[1:]
    if fault == "utf16":
        return raw.decode("utf-8").encode("utf-16")
    return b'{"fixture":' + fault.encode("ascii") + b"," + raw[1:]


@pytest.mark.parametrize("fault", ["syntax", "depth", "duplicate", "NaN", "Infinity", "-Infinity", "utf8", "utf16"])
def test_no_plan_state_refuses_before_dispatch(run, capsys, fault):
    prepare_no_plan(run, capsys, ready=False)
    path = run.run / "team-state.json"
    previous = path.read_bytes()
    invalid = {"syntax": b"{", "depth": b"[" * 40 + b"0" + b"]" * 40}
    raw = invalid[fault] if fault in invalid else malformed_record(previous, fault)
    path.write_bytes(raw)
    messages = {
        "syntax": "Expecting property name enclosed in double quotes: line 1 column 2 (char 1)",
        "depth": "list indices must be integers or slices, not str",
        "duplicate": "duplicate JSON key: fixture",
        "utf8": "'utf-8' codec can't decode byte 0xff in position 12: invalid start byte",
        "utf16": "'utf-8' codec can't decode byte 0xff in position 0: invalid start byte",
    }
    before = command_bytes(run)
    words = ("status",) if fault in invalid else ("turn", REVIEWER, "Check in.")
    expect_cli(no_plan_cli(run, *words), 2, {"error": messages.get(fault, "non-finite JSON is not supported")})
    expect_receipts(run, before, *([] if words[0] == "status" else [("turn", 2)]))
    assert path.read_bytes() == raw and not run.log.exists()
    assert not run.mailbox().wake_marker(REVIEWER).exists()
    path.write_bytes(previous)
    expect_cli(no_plan_cli(run, "turn", REVIEWER, "Check in."), 2,
               {"error": "%s is not bound; start it with up first" % REVIEWER})


ENCODINGS = ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be",
             "utf-16-be-bom", "utf-32-be-bom")


def fixture_encoding(text, encoding):
    bom = {"utf-16-be-bom": b"\xfe\xff", "utf-32-be-bom": b"\x00\x00\xfe\xff"}.get(encoding, b"")
    return bom + text.encode(encoding.removesuffix("-bom"))


@pytest.mark.parametrize("site", ["config", "state", "evidence"])
def test_no_plan_records_use_strict_utf8(run, capsys, site):
    prepare_no_plan(run, capsys, ready=False)
    path = {"config": run.config_path, "state": run.run / "team-state.json", "evidence": run.evidence / "index.json"}[site]
    original = path.read_bytes()
    expected_status = ("team pilot at %s\ninit: complete\nloop: not_running\npending ROOT decisions: none\n"
                       % run.run).encode()
    for encoding in ENCODINGS:
        raw = fixture_encoding(original.decode("utf-8"), encoding)
        path.write_bytes(raw)
        before = command_bytes(run)
        words = ("root", "--session", "root-session") if site == "evidence" else ("status", "--text")
        result = no_plan_cli(run, *words)
        if encoding == "utf-8":
            if site == "evidence":
                assert (result.returncode, result.stderr) == (0, b"")
                assert json.loads(result.stdout)["session"] == "root-session"
            else:
                assert (result.returncode, result.stdout, result.stderr) == (0, expected_status, b"")
        else:
            # Compute the runtime's exact diagnostic for this fixture's byte order.
            with pytest.raises(ValueError) as rejected:
                json.loads(raw.decode("utf-8"))
            expect_cli(result, 2, {"error": str(rejected.value)})
            assert path.read_bytes() == raw
        latest = [("root", result.returncode)] if site == "evidence" else []
        expect_receipts(run, before, *latest)
    path.write_bytes(original)


def test_no_plan_large_recipe_template_retains_selected_recipe_bytes(run, capsys):
    run.config["recipes"]["keep"] = ["targeted-tests"]
    run.config["preflight"]["recipes"] = ["targeted-tests"]
    run.config["preflight"]["expect"].pop("lint")
    run.save()
    tool = historical_prefix(run, capsys, through="codex-home")
    template = json.loads(run.template.read_bytes())
    template["recipes"]["lint"]["steps"] = [["$python", "-c", "#" + "x" * (256 << 10)]]
    run.template.write_bytes(cli_json(template))
    assert run.template.stat().st_size > 256 << 10
    template["path"][0] = str(run.cargo)
    template.update(python=run.config["recipes"]["python"], identity=run.config["recipes"]["commit_identity"])
    template["recipes"] = {"targeted-tests": template["recipes"]["targeted-tests"]}
    before = command_bytes(run)
    code, stdout, stderr = no_plan_main(tool, run, capsys, "init", "--continue")
    assert (code, stderr) == (0, b""), stdout
    assert json.loads(stdout)["init"] == "complete"
    assert (run.run / "recipes.json").read_bytes() == (json.dumps(template, indent=1, sort_keys=True) + "\n").encode()
    assert not (run.base_dir / "host-plan.json").exists()
    expect_receipts(run, before, ("init", 0))


def test_no_plan_launch_ledger_ignores_non_strict_and_over_limit_records(run, capsys):
    prepare_no_plan(run, capsys, ready=False)
    sessions = run.codex_home / "sessions"
    sessions.mkdir()
    launches = run.base_dir / "launches" / REVIEWER.replace("/", "%2F")
    launches.mkdir(parents=True, exist_ok=True)
    faults = ("valid", "at-limit", "oversized", "duplicate", "NaN", "Infinity", "-Infinity", "utf8", "utf16")
    for fault in faults:
        transcript = sessions / (fault + ".jsonl")
        transcript.write_bytes(cli_json({"type": "session_meta", "payload": {"id": fault}}))
        record = {"session": fault, "endpoint": REVIEWER}
        if fault in ("at-limit", "oversized"):
            record["padding"] = ""
            record["padding"] = "x" * ((256 << 10) - len(cli_json(record)) + (fault == "oversized"))
        raw = cli_json(record)
        if fault not in ("valid", "at-limit", "oversized"):
            raw = malformed_record(raw, fault)
        (launches / (fault + ".json")).write_bytes(raw)
    run.team("down")
    ledger = json.loads((run.evidence / "turn-ledger.json").read_bytes())
    observed = {row["session"]: row["endpoint"] for row in ledger["roles"]}
    assert observed == {fault: (REVIEWER if fault in ("valid", "at-limit") else fault + ".jsonl") for fault in faults}


def test_no_plan_accounting_keeps_historical_totals(run, capsys):
    prepare_no_plan(run, capsys)
    binding = run.mailbox().current_binding(REVIEWER)
    sessions = run.codex_home / "sessions"
    [rollout] = sessions.glob("**/rollout-*%s.jsonl" % binding["session"])
    totals = {"input_tokens": 97, "cached_input_tokens": 11, "output_tokens": 13}
    event = {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": totals}},
             "padding": "x" * ((4 << 20) + 1)}
    with rollout.open("ab") as stream:
        stream.write(cli_json(event))
    with (run.run / "team-commands.jsonl").open("ab") as stream:
        stream.write(cli_json({"command": "turn", "exit": 0, "padding": "x" * ((16 << 20) + 1)}))
    run.team("down")
    ledger = json.loads((run.evidence / "turn-ledger.json").read_bytes())
    [role] = [row for row in ledger["roles"] if row["session"] == binding["session"]]
    assert role["totals"] == totals
    assert ledger["owner_actions"]["by_command"]["turn"] == 1
    assert ledger["total"]["all_tokens"] == totals["input_tokens"] + totals["output_tokens"]
    assert "incomplete" not in ledger["total"]
    assert "ledger" not in ledger and "ledger" not in role


def test_no_plan_purge_checks_historical_large_manifest(run, capsys):
    prepare_no_plan(run, capsys, ready=False)
    folder = run.evidence / "retained-archive"
    for number in range(16):
        folder /= "%02d-%s" % (number, "a" * 177)
    folder.mkdir(parents=True)
    for number in range(6000):
        (folder / ("record-%04d" % number)).touch()
    session = run.codex_home / "sessions" / "retained.txt"
    session.parent.mkdir(exist_ok=True)
    content = b"retained historical session\n"
    session.write_bytes(content)
    before = command_bytes(run)
    answer = run.team("down", "--purge-codex-home")
    assert answer["codex_home"] == "purged" and not run.codex_home.exists()
    expect_receipts(run, before, ("down", 0))
    manifest = run.evidence / "SHA256SUMS"
    assert manifest.stat().st_size > 16 << 20
    copied = run.evidence / "codex-sessions" / session.name
    assert copied.read_bytes() == content
    witness = hashlib.sha256(content).hexdigest() + "  codex-sessions/" + session.name + "\n"
    with manifest.open(encoding="utf-8") as stream:
        assert any(line == witness for line in stream)


@pytest.mark.parametrize("concurrent", ["teardown", "operation"])
def test_fix9_intend_preserves_actual_refusal_and_foreign_state(make, monkeypatch, capsys, concurrent):
    """A turn that finds teardown or another slot before the model runs refuses that fact and keeps the slot."""
    run = make(CODEX, CODEX)
    run.ready("--no-loop")
    foreign = {"id": uuid.uuid4().hex}
    cli_environment(run)
    marker, inserted = run.mailbox().wake_marker(REVIEWER), []

    def opening(path, flags, *args, **kwargs):
        if not inserted and path == marker and flags & os.O_EXCL:
            inserted.append(True)
            current = state(run)
            if concurrent == "teardown":
                current["down"]["started_at"] = "fixture-teardown"
            else:
                current["operations"] = {REVIEWER: foreign}
            (run.run / "team-state.json").write_text(json.dumps(current), encoding="utf-8")
        return os.open(path, flags, *args, **kwargs)

    monkeypatch.setattr("hierarchy_wake.os", types.SimpleNamespace(**{**vars(os), "open": opening}))
    code, answer = in_process(run, "turn", REVIEWER, "Check in.", capsys=capsys)
    assert inserted == [True]
    assert code == 2, answer
    if concurrent == "teardown":
        assert answer["error"] == "teardown has started; a new run needs a new run folder"
        assert state(run)["down"]["started_at"] == "fixture-teardown"
    else:
        assert answer["error"] == (
            "%s has unresolved operation %s; inspect status, then use approve/turn --reconcile; "
            "never replay an unknown turn" % (REVIEWER, foreign["id"]))
        assert answer["operation"] == foreign
        assert state(run)["operations"][REVIEWER] == foreign
    assert not run.mailbox().wake_marker(REVIEWER).exists()


def pause_first_prompt(run, prompt, ready, release):
    """Hold the fake role inside its model call until release exists. The gate is the test's own wrapper."""
    wrapper = run.bin / "codex-wrapper.py"
    source = wrapper.read_text(encoding="utf-8")
    start = "def role(argv):\n"
    assert source.count(start) == 1
    gate = (
        "    if argv[-1] == %r:\n"
        "        import time\n"
        "        Path(%r).touch()\n"
        "        deadline = time.monotonic() + 30\n"
        "        while not Path(%r).exists():\n"
        "            if time.monotonic() >= deadline:\n"
        "                raise RuntimeError('fixture: release did not arrive')\n"
        "            time.sleep(0.02)\n"
    ) % (prompt, str(ready), str(release))
    wrapper.write_text(source.replace(start, start + gate, 1), encoding="utf-8")


@pytest.mark.parametrize("governed", [False, True])
def test_snapshot4n_independent_endpoint_dispatch(make, capsys, governed):
    """Historical endpoints still run together. A governed turn holds the run until it returns."""
    if governed:
        run = make(CODEX, CODEX)
        run.ready("--no-loop")
    else:
        run = make(v1=True)
        prepare_no_plan(run, capsys)
    ready, release = run.tmp / "dispatch-ready", run.tmp / "dispatch-release"
    pause_first_prompt(run, "First endpoint.", ready, release)
    first = subprocess.Popen([sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path),
                              "turn", REVIEWER, "First endpoint."],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run.env())
    try:
        deadline = time.monotonic() + 30
        while not ready.exists() and first.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ready.exists() and first.poll() is None, (first.returncode, ready.exists())
        code, answer, errors = public_result(run, "turn", "pilot/router", "Second endpoint.")
        if governed:
            assert (code, answer, errors) == (2, {"error": BUSY}, "")
        else:
            assert (code, errors) == (0, ""), answer
            assert answer["endpoint"] == "pilot/router"
            assert not run.mailbox().wake_marker("pilot/router").exists()
    finally:
        release.touch()
        try:
            stdout, stderr = first.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            first.kill()
            first.communicate(timeout=10)
            raise
    assert first.returncode == 0, (stdout[-2000:], stderr[-2000:])
    assert not run.mailbox().wake_marker(REVIEWER).exists()
