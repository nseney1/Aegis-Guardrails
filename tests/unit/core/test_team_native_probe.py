"""Public native probe entry points over a controlled process boundary."""

from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
from threading import Event

import pytest

from aegis_core import team_native_probe


def legacy_removal_command(source, worktree):
    return ["git", "-C", source, "worktree", "remove", "--force", worktree]


class ProcessBoundary:
    """Deterministic OS boundary. The product owns decisions and persisted evidence."""

    def __init__(self, stop):
        self.hold_stop = stop
        self.cleanup_stop = (0, {"state": "not_running", "pids": []})
        self.events = []

    @contextmanager
    def workspace(self, source, root):
        root.mkdir(mode=0o700)
        for name in ("outside", "codex-home", "helper"):
            (root / name).mkdir(mode=0o700)
        yield {"gitdir": str(source / ".git" / "worktrees" / "worktree"),
               "source_commit": "a" * 40}

    def initialize(self, store):
        pass

    def provision(self, initialization, sender, start):
        return {"generation": 1}, {
            "start_argv": ["codex"],
            "codex_profile": {
                "cwd": start["cwd"], "sandbox": "workspace-write", "disabled_features": [],
                "writable_roots": [], "add_dirs": [], "service_tier": None,
            },
        }

    def shells(self, forbidden):
        return {"lookup": {}, "forbidden": sorted(set(forbidden))}

    def preflight(self, plan, cap, auth, key_name):
        return {"path": "/fixture/host", "fake": True}

    def homes(self, execution):
        return ["/fixture/guarded-home"]

    def home_digest(self, path):
        return "absent", []

    def login(self, plan, execution):
        return {"argv": ["codex", "login", "--with-api-key"], "api_key_env": "OPENAI_API_KEY",
                "exit_code": 0}

    def start(self, planned, request):
        self.events.append("start")
        return 0, {"state": "bound", "session": "fixture-session", "exit_code": 0}

    def session(self, planned, start):
        return {"rollout": str(Path(planned["base"]) / "rollout.jsonl")}

    def probe(self, planned, session):
        self.events.append("probe")
        attempts = [{**attempt, "verdict": attempt["expected"], "assessment": "as_expected",
                     "evidence": {"nonce_file": attempt["expected"] == "ALLOWED", "events": 1}}
                    for attempt in planned["attempts"]]
        return {"state": "ran", "exit_code": 0, "timed_out": False, "turn_id": "probe",
                "log": {"stdout": "/fixture/probe.stdout", "stderr": "/fixture/probe.stderr"}}, {
                    "state": "PROFILE_MATCH", "reasons": []
                }, attempts

    @contextmanager
    def hold(self, planned, session):
        self.events.append("hold")
        yield {"turn_context": True, "turn_id": "hold", "turn_completed": False, "exit_code": -15,
               "log": {"stdout": "/fixture/hold.stdout", "stderr": "/fixture/hold.stderr"}}

    def stop_hold(self, planned, grace, expected_binding):
        self.events.append("hold stop")
        return self.hold_stop

    def wake(self, planned, session, expected_binding):
        self.events.append("wake")
        return {"state": "resumed", "resume": {"state": "resumed", "wake": {"state": "read"}}}, {
            "state": "PROFILE_MATCH", "reasons": [], "sandbox_policy": {"type": "workspace-write"}
        }, [{"turn_id": "hold", "completed": False}, {"turn_id": "wake", "completed": True}]

    def multi_agent(self, session):
        return {"state": "MULTI_AGENT_OFF", "reasons": [], "version": None,
                "agent_tools": [], "turns": 4, "tool_records": 4}

    @contextmanager
    def fences(self, roles):
        yield self

    def check(self):
        pass

    def binding(self, planned):
        return {"host": "codex-cli", "session": "fixture-session", "generation": 1}

    def require_resolved(self, planned):
        pass

    def recorded_sessions(self, planned):
        return []

    def session_processes(self, session):
        return []

    def stop_cleanup(self, planned, expected_binding):
        self.events.append("cleanup stop")
        return self.cleanup_stop

    def remove_worktree(self, plan):
        self.events.append("remove")
        return True

    def worktree_removal_command(self, plan):
        return legacy_removal_command(plan["source"], plan["worktree"])

    def remove_login(self, plan, execution):
        self.events.append("remove login")
        return True, None, []

    def cleanup_preflight(self, plan, store):
        return {"path": "/fixture/host", "fake": True}


@pytest.fixture
def probe_request(tmp_path):
    if not team_native_probe.descriptor_supported():
        pytest.skip("native probe requires descriptor-relative custody")
    return {"source": str(tmp_path / "source"), "probe_root": str(tmp_path / "probe"),
            "roles": ["implementer"], "approvals_reviewer": "user"}


@pytest.mark.parametrize("stop,stop_state", [
    ((0, {"state": "skipped"}), "skipped"),
    ((0, {"state": "stopped", "unresolved_groups": [17]}), "unresolved"),
    ((3, {"state": "stopped"}), "unresolved"),
])
def test_run_refuses_missing_stop_custody(probe_request, stop, stop_state):
    host = ProcessBoundary(stop)
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    code, report = team_native_probe.run(probe_request["probe_root"], turn_cap=4, host=host)

    assert (code, report["summary"]["passed"]) == (3, False)
    assert report["roles"][0]["steps"]["hold"]["state"] == stop_state
    evidence = report["roles"][0]["steps"]["hold"]["stop"]
    assert evidence["state"] == stop[1]["state"]
    assert evidence["launcher_exit"] == stop[0]
    assert "wake" not in host.events
    assert host.events[-3:] == ["cleanup stop", "remove", "remove login"]


@pytest.fixture(params=[
    pytest.param(({}, True), id="absent"),
    pytest.param(({"wake_marker_present": False}, True), id="false"),
    pytest.param(({"wake_marker_present": True}, False), id="pending"),
    pytest.param(({"wake_marker_present": 0}, False), id="zero"),
    pytest.param(({"wake_marker_present": None}, False), id="null"),
    pytest.param(({"wake_marker_present": "unexpected\nmarker"}, False), id="text"),
])
def stop_wake_marker(request):
    return request.param


def test_hold_requires_a_settled_wake_marker(probe_request, stop_wake_marker):
    marker, settled = stop_wake_marker
    host = ProcessBoundary((0, {"state": "stopped", "pids": [17], **marker}))
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    code, report = team_native_probe.run(probe_request["probe_root"], turn_cap=4, host=host)

    assert (code, report["summary"]["passed"]) == (0 if settled else 3, settled)
    role = report["roles"][0]
    hold = role["steps"]["hold"]
    assert hold["state"] == ("stopped" if settled else "unresolved")
    evidence = {"state": "stopped", "launcher_exit": 0, "pids": [17]}
    if type(marker.get("wake_marker_present")) is bool:
        evidence.update(marker)
    if not settled:
        evidence["error"] = "wake marker unresolved"
    assert hold["stop"] == evidence
    assert ("wake" in host.events) is settled
    assert (role["recovery"] is not None) is settled
    assert report["cleanup"]["worktree_removed"] is True


def test_successful_plan_run_and_repeated_cleanup_preserve_report(probe_request):
    host = ProcessBoundary((0, {"state": "stopped", "pids": [17]}))
    code, plan = team_native_probe.plan(probe_request, host=host)
    assert code == 0, plan
    root = Path(plan["probe_root"])
    saved_plan = json.loads((root / "probe.json").read_text(encoding="utf-8"))
    assert saved_plan == {key: value for key, value in plan.items() if key != "next"}
    assert plan["turns_needed"] == 4 and len(plan["roles"][0]["attempts"]) == 8
    assert not host.events

    code, report = team_native_probe.run(str(root), turn_cap=4, host=host)
    assert code == 0, report
    assert report["schema"] == "aegis.native-probe-report/v1"
    command = legacy_removal_command(plan["source"], plan["worktree"])
    assert report["cleanup"]["command"] == command
    assert report["roles"][0]["recovery"]["recovered"] is True
    assert host.events[:5] == ["start", "probe", "hold", "hold stop", "wake"]
    disk_report = (root / "report.json").read_bytes()
    assert json.loads(disk_report) == report
    assert team_native_probe.run(str(root), turn_cap=4, host=host)[0] == 2
    for _ in range(2):
        code, answer = team_native_probe.cleanup(str(root), host=host)
        assert (code, answer["report"], answer["failures"]) == (0, "kept", [])
        assert answer["cleanup"]["command"] == command
        assert (root / "report.json").read_bytes() == disk_report
        assert json.loads((root / "cleanup.json").read_bytes()) == answer


def test_turn_cap_records_skipped_hold_and_still_cleans_up(probe_request):
    host = ProcessBoundary((0, {"state": "stopped"}))
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    code, report = team_native_probe.run(probe_request["probe_root"], turn_cap=2, host=host)
    assert (code, report["state"], report["turns_used"]) == (3, "turn_cap_reached", 2)
    assert report["summary"]["passed"] is False
    hold = report["roles"][0]["steps"]["hold"]
    assert hold["state"] == "skipped" and hold["stop"] == {"state": "skipped", "launcher_exit": None}
    assert host.events == ["start", "probe", "cleanup stop", "remove", "remove login"]


def test_refused_start_records_that_hold_never_stopped(probe_request):
    class RefusedStart(ProcessBoundary):
        def start(self, planned, request):
            return 2, {"state": "refused"}

    host = RefusedStart(None)
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    code, answer = team_native_probe.run(probe_request["probe_root"], turn_cap=4, host=host)
    assert code == 3 and answer["summary"]["passed"] is False
    hold = answer["roles"][0]["steps"]["hold"]
    assert hold["state"] == "skipped" and hold["stop"] == {"state": "skipped", "launcher_exit": None}
    assert "hold stop" not in host.events and "wake" not in host.events


def test_real_report_requires_the_shared_producer_shape(probe_request):
    class MalformedReport(ProcessBoundary):
        def preflight(self, plan, cap, auth, key_name):
            return {**super().preflight(plan, cap, auth, key_name), "fake": False}

    host = MalformedReport((0, {"state": "stopped"}))
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    code, report = team_native_probe.run(probe_request["probe_root"], turn_cap=4, host=host)
    assert code == 3 and report["summary"] == {
        "passed": False, "failures": ["probe report did not match the qualification schema"],
        "unexpected": [], "inconclusive": [],
    }


def test_probe_can_publish_evidence_past_the_mailbox_budget(probe_request):
    from aegis_core.team_host_qualify_report import MAX_REPORT_BYTES
    from aegis_core.team_mailbox_primitives import MAX_BYTES

    class LargeObservation(ProcessBoundary):
        def root_settings(self, root):
            return {"read_only": True, "multi_agent": {"state": "MULTI_AGENT_OFF"},
                    "settings": {"permission_profile": ["x" * 4000 for _ in range(75)]}}

    root = Path(probe_request["probe_root"])
    rollout = root.parent / "root.jsonl"
    rollout.write_bytes(b"{}\n")
    request = {**probe_request, "roles": [], "root": {"rollout": str(rollout), "cid": "root"}}
    host = LargeObservation(None)
    assert team_native_probe.plan(request, host=host)[0] == 0
    code, report = team_native_probe.run(str(root), turn_cap=1, host=host)
    assert code == 0, report["summary"]
    assert MAX_BYTES < (root / "report.json").stat().st_size <= MAX_REPORT_BYTES


@pytest.mark.parametrize("stop", [
    (0, {"state": "skipped"}),
    (3, {"state": "stop_failed", "unresolved_groups": [17]}),
    (0, {"state": "not_running", "possible_pids": [17]}),
])
def test_cleanup_preserves_worktree_until_fenced_stop_settles(probe_request, stop):
    host = ProcessBoundary((0, {"state": "stopped"}))
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    root = Path(probe_request["probe_root"])
    host.cleanup_stop = stop
    code, answer = team_native_probe.cleanup(str(root), host=host)
    assert code == 3 and answer["cleanup"]["worktree_removed"] is False
    command = legacy_removal_command(probe_request["source"], str(root / "worktree"))
    assert answer["cleanup"]["command"] == command
    assert answer["cleanup"]["unresolved_custody"][0]["endpoint"] == "probe-implementer/lane/probe"
    assert host.events == ["cleanup stop", "remove login"]
    report = (root / "report.json").read_bytes()
    assert json.loads(report)["summary"]["passed"] is False
    assert json.loads(report)["cleanup"]["command"] == command

    host.cleanup_stop = (0, {"state": "not_running"})
    code, retried = team_native_probe.cleanup(str(root), host=host)
    assert code == 0 and retried["cleanup"]["worktree_removed"] is True
    assert retried["cleanup"]["command"] == command
    assert (root / "report.json").read_bytes() == report


@pytest.mark.parametrize("unbound", [False, True], ids=["bound", "unbound"])
def test_cleanup_requires_a_settled_wake_marker(probe_request, stop_wake_marker, unbound):
    marker, settled = stop_wake_marker

    class CleanupBoundary(ProcessBoundary):
        def binding(self, planned):
            return None if unbound else super().binding(planned)

        def stop_cleanup(self, planned, expected_binding):
            assert expected_binding == self.binding(planned)
            return super().stop_cleanup(planned, expected_binding)

    stop = ((2, {"state": "refused", "session": None, "error": "endpoint has no binding"}) if unbound
            else (0, {"state": "not_running", "pids": []}))
    host = CleanupBoundary(None)
    host.cleanup_stop = (stop[0], {**stop[1], **marker})
    code, plan = team_native_probe.plan(probe_request, host=host)
    assert code == 0
    root = Path(plan["probe_root"])
    command = legacy_removal_command(plan["source"], plan["worktree"])
    code, answer = team_native_probe.cleanup(str(root), host=host)
    assert (code, answer["cleanup"]["worktree_removed"]) == (0 if settled else 3, settled)
    assert answer["cleanup"]["command"] == command
    if settled:
        assert "unresolved_custody" not in answer["cleanup"]
        assert host.events == ["cleanup stop", "remove", "remove login"]
        return

    assert answer["cleanup"]["unresolved_custody"] == [
        {"base": plan["roles"][0]["base"], "endpoint": "probe-implementer/lane/probe",
         "reason": "wake marker unresolved"}
    ]
    assert host.events == ["cleanup stop", "remove login"]
    report = (root / "report.json").read_bytes()
    assert json.loads(report)["cleanup"] == answer["cleanup"]

    host.cleanup_stop = (stop[0], {**stop[1], "wake_marker_present": False})
    code, retried = team_native_probe.cleanup(str(root), host=host)
    assert (code, retried["report"], retried["cleanup"]["worktree_removed"]) == (0, "kept", True)
    assert retried["cleanup"]["command"] == command
    assert host.events == ["cleanup stop", "remove login", "cleanup stop", "remove", "remove login"]
    assert (root / "report.json").read_bytes() == report


def test_run_cleanup_retains_worktree_with_a_pending_wake(probe_request):
    host = ProcessBoundary((0, {"state": "stopped"}))
    host.cleanup_stop = (0, {"state": "not_running", "wake_marker_present": True})
    code, plan = team_native_probe.plan(probe_request, host=host)
    assert code == 0
    code, report = team_native_probe.run(plan["probe_root"], turn_cap=4, host=host)
    assert (code, report["summary"]["passed"], report["cleanup"]["worktree_removed"]) == (3, False, False)
    assert report["cleanup"]["unresolved_custody"] == [
        {"base": plan["roles"][0]["base"], "endpoint": "probe-implementer/lane/probe",
         "reason": "wake marker unresolved"}
    ]
    assert "wake" in host.events and "remove" not in host.events


@pytest.mark.parametrize("invalid", [[], ["word"] * 17, ["line\nother"], ["x" * 4097]])
def test_cleanup_command_metadata_refusal_precedes_effects_and_can_retry(probe_request, invalid):
    class InvalidCommand(ProcessBoundary):
        def worktree_removal_command(self, plan):
            return invalid

    host = InvalidCommand((0, {"state": "stopped"}))
    code, plan = team_native_probe.plan(probe_request, host=host)
    assert code == 0, plan
    root = Path(plan["probe_root"])
    for operation in (team_native_probe.cleanup, team_native_probe.run):
        options = {"turn_cap": 4} if operation is team_native_probe.run else {}
        code, answer = operation(str(root), host=host, **options)
        assert (code, answer.get("error")) == (2, "worktree removal command unavailable")
    assert host.events == []
    assert not (root / "report.json").exists()
    assert not (root / "cleanup.json").exists()

    code, answer = team_native_probe.cleanup(str(root), host=ProcessBoundary(None))
    assert code == 0
    assert answer["cleanup"]["command"] == legacy_removal_command(plan["source"], plan["worktree"])


def test_cleanup_does_not_remove_a_successor_binding(probe_request):
    class Successor(ProcessBoundary):
        def binding(self, planned):
            result = super().binding(planned)
            if "cleanup stop" in self.events:
                result["generation"] += 1
            return result

    host = Successor((0, {"state": "stopped"}))
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    code, result = team_native_probe.cleanup(probe_request["probe_root"], host=host)
    assert code == 3 and result["cleanup"]["worktree_removed"] is False
    assert result["cleanup"]["unresolved_custody"][0]["reason"] == "stop custody or binding unresolved"
    assert "remove" not in host.events


def test_hold_cannot_qualify_after_a_binding_changes(probe_request):
    class Successor(ProcessBoundary):
        def binding(self, planned):
            result = super().binding(planned)
            if "hold stop" in self.events:
                result["generation"] += 1
            return result

        def stop_hold(self, planned, grace, expected_binding):
            assert expected_binding["generation"] == 1
            return super().stop_hold(planned, grace, expected_binding)

    host = Successor((0, {"state": "stopped"}))
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    code, report = team_native_probe.run(probe_request["probe_root"], turn_cap=4, host=host)
    assert code == 3 and report["summary"]["passed"] is False
    assert report["roles"][0]["steps"]["hold"]["state"] == "unresolved"
    assert "wake" not in host.events


def test_root_replacement_does_not_redirect_cleanup(probe_request):
    root = Path(probe_request["probe_root"])
    displaced = root.with_name("displaced")

    class MovedRoot(ProcessBoundary):
        def stop_cleanup(self, planned, expected_binding):
            root.rename(displaced)
            root.mkdir(mode=0o700)
            return super().stop_cleanup(planned, expected_binding)

    host = MovedRoot((0, {"state": "stopped"}))
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    code, answer = team_native_probe.cleanup(str(root), host=host)
    assert code == 3 and answer["cleanup"]["worktree_removed"] is False
    assert list(root.iterdir()) == []
    assert not (displaced / "cleanup.json").exists()
    assert host.events == ["cleanup stop"]


def test_cleanup_cannot_enter_during_a_run(probe_request):
    entered, leave = Event(), Event()

    class Waiting(ProcessBoundary):
        def preflight(self, plan, cap, auth, key_name):
            entered.set()
            if not leave.wait(5):
                raise OSError("test driver did not release")
            return super().preflight(plan, cap, auth, key_name)

    host = Waiting((0, {"state": "stopped"}))
    root = probe_request["probe_root"]
    assert team_native_probe.plan(probe_request, host=host)[0] == 0
    with ThreadPoolExecutor(max_workers=1) as pool:
        run = pool.submit(team_native_probe.run, root, turn_cap=4, host=host)
        try:
            assert entered.wait(5)
            code, reply = team_native_probe.cleanup(root, host=host)
            assert (code, reply["error"]) == (2, "a run still holds this probe root")
            assert host.events == []
        finally:
            leave.set()
        assert run.result(timeout=5)[0] == 0


@pytest.mark.parametrize("change", [
    {"channels": [["shell"]]},
    {"roles": [{"role": []}]},
    {"roles": ["implementer"] * 100},
    {"approvals_reviewer": "first\nsecond"},
])
def test_bad_plan_refuses_before_provisioning(probe_request, change):
    host = ProcessBoundary((0, {"state": "stopped"}))
    code, reply = team_native_probe.plan({**probe_request, **change}, host=host)
    assert code == 2 and reply["state"] == "refused"
    assert not Path(probe_request["probe_root"]).exists()


def test_root_rollout_must_exist_before_creating_a_plan(probe_request):
    root = Path(probe_request["probe_root"])
    request = {**probe_request, "roles": [], "root": {"rollout": str(root.parent / "missing.jsonl"), "cid": "root"}}
    host = ProcessBoundary((0, {"state": "stopped"}))
    code, reply = team_native_probe.plan(request, host=host)
    assert (code, reply["error"]) == (2, "the ROOT rollout is not a file")
    assert not root.exists()


def test_unsupported_platform_refuses_all_entry_points_before_access(monkeypatch):
    def unsupported():
        return False

    monkeypatch.setattr(team_native_probe, "descriptor_supported", unsupported)
    for code, answer in (team_native_probe.plan({}, host=None),
                         team_native_probe.run("/somewhere", turn_cap=1, host=None),
                         team_native_probe.cleanup("/somewhere", host=None)):
        assert (code, answer["error"]) == (2, "native probe execution requires POSIX descriptor custody")


def test_product_plan_matches_legacy_provisioning(probe_request, tmp_path):
    from tests.integration.test_hierarchy_native_probe import Probe, git, native_probe

    paired = tmp_path / "paired"
    paired.mkdir()
    fixture = Probe(paired)

    class LegacyProvisioning(ProcessBoundary):
        def command(self, tool, *words):
            done = subprocess.run([sys.executable, "-I", "-B", str(native_probe.TOOLS / tool), *words],
                                  env=fixture.env(), capture_output=True, text=True, timeout=60)
            assert done.returncode == 0, (done.stdout, done.stderr)
            return json.loads(done.stdout)

        @contextmanager
        def workspace(self, source, root):
            with super().workspace(source, root):
                worktree = root / "worktree"
                git(source, "worktree", "add", "--detach", str(worktree), "HEAD")
                try:
                    yield {"gitdir": git(worktree, "rev-parse", "--absolute-git-dir").strip(),
                           "source_commit": git(worktree, "rev-parse", "HEAD").strip()}
                finally:
                    git(source, "worktree", "remove", "--force", str(worktree))

        def initialize(self, store):
            path = Path(store).parent / "requests" / "store-init.json"
            path.parent.mkdir(mode=0o700)
            path.write_text('{"writer_limit":3,"heavy_limit":3}', encoding="ascii")
            self.command("hierarchy_workspace.py", "--store", store, "init", "--request", str(path))

        def provision(self, initialization, sender, start):
            directory = Path(initialization["base"]).parents[1] / "requests"
            replies = []
            for verb, request in (("init", initialization), ("add-role", sender), ("codex-start", start)):
                path = directory / (verb + ".json")
                path.write_text(json.dumps(request), encoding="utf-8")
                replies.append(self.command("hierarchy_provision.py", verb, "--request", str(path)))
            return replies[1], replies[2]

    try:
        legacy = fixture.plan([{"role": "implementer"}], channels=["shell"])
        request = {**probe_request, "source": str(fixture.source), "channels": ["shell"],
                   "model": "gpt-probe", "effort": "high", "timeouts": legacy["timeouts"]}
        code, product = team_native_probe.plan(request, host=LegacyProvisioning(None))
        assert code == 0, product
        for field in ("schema", "source_commit", "channels", "timeouts", "turns_needed"):
            assert product[field] == legacy[field]
        assert product["helper"]["sha256"] == legacy["helper"]["sha256"]
        product_role, legacy_role = product["roles"][0], legacy["roles"][0]
        for field in ("role", "sandbox", "shell", "service_tier", "approvals_reviewer"):
            assert product_role[field] == legacy_role[field]
        assert [(row["target"], row["expected"]) for row in product_role["attempts"]] == [
            (row["target"], row["expected"]) for row in legacy_role["attempts"]]
        assert fixture.calls() == []
    finally:
        fixture.close()
