"""Exercise a recorded check, a registered MCP session, and the CI confirmation step."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, redirect_stdout, suppress
from io import BufferedWriter, StringIO
from itertools import count
import json
import os
from pathlib import Path
from queue import Empty, Queue
from selectors import EVENT_READ, DefaultSelector
import subprocess
import sys
import tempfile
from threading import Event, Thread
from time import monotonic
from types import SimpleNamespace

import pytest

from aegis_cli.cli import main
from aegis_cli.install_hosts import register_workspace
from aegis_core.credit import GhRestClient
from aegis_core.diagnostic_messages import guidance_value
from aegis_core.sync import sync
from tests import helpers_humangate as hg
from tests import helpers_verified as hv


_MAX_STDIO_FRAME = 1024 * 1024
_MAX_STDERR_BYTES = 8192
_PIPE_CHUNK = 64 * 1024
_PIPE_POLL = 0.05


class _WitnessStdioFailure(AssertionError):
    """A trusted diagnostic for a failed exchange or shutdown."""


def _test_environment(repo):
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]), **repo.home.env)
    for name in ("AEGIS_MANAGER_CONFIG", "AEGIS_MANAGER_CONFIG_SHA256", "CLAUDE_PROJECT_DIR", "AEGIS_WORKSPACE"):
        env.pop(name, None)
    return env


def _pipe_available(fd, stop, timeout):
    """Return a safe read size, zero for a closed pipe, or None to keep waiting."""
    if os.name != "nt":
        with DefaultSelector() as selector:
            selector.register(fd, EVENT_READ)
            return _PIPE_CHUNK if selector.select(timeout) else None

    # Windows select cannot wait on anonymous pipes. The session has one
    # reader, so advertised bytes remain available until that reader takes them.
    from _winapi import ERROR_BROKEN_PIPE, PeekNamedPipe
    from msvcrt import get_osfhandle

    try:
        available, _ = PeekNamedPipe(get_osfhandle(fd))
    except OSError as exc:
        if getattr(exc, "winerror", None) == ERROR_BROKEN_PIPE:
            return 0
        raise
    if available:
        return min(available, _PIPE_CHUNK)
    stop.wait(timeout)
    return None


def _read_stdio_frame(fd, stop, pending):
    searched = 0
    try:
        while not stop.is_set():
            end = pending.find(b"\n", searched)
            if end >= 0:
                if end >= _MAX_STDIO_FRAME:
                    return None, "response exceeds the frame limit"
                line = pending[:end + 1]
                del pending[:end + 1]
                break
            searched = len(pending)
            remaining = _MAX_STDIO_FRAME + 1 - searched
            if not remaining:
                return None, "response exceeds the frame limit"
            ready = _pipe_available(fd, stop, _PIPE_POLL)
            if ready is None or stop.is_set():
                continue
            chunk = os.read(fd, min(remaining, ready)) if ready else b""
            if not chunk:
                if pending:
                    return None, "response is missing its line terminator"
                return None, "stdout closed before responding"
            pending.extend(chunk)
        else:
            return None, "response read cancelled"
    except (OSError, ValueError):
        return None, "response read failed"
    try:
        return json.loads(line.decode("utf-8")), None
    except UnicodeDecodeError:
        return None, "response is not UTF-8"
    except (ValueError, RecursionError):
        return None, "response is not valid JSON"


def _reap_stdio(proc, stdin):
    failure = None
    try:
        stdin.close()
    except (OSError, ValueError):
        failure = "stdin close failed"
    try:
        proc.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        failure = failure or "child did not exit cleanly"
        for stop_child in (proc.terminate, proc.kill):
            with suppress(OSError):
                stop_child()
            try:
                proc.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                continue
            return failure
        return f"{failure}; could not reap child"
    return failure


def _finish_stdio(proc, stdin, stop, reader, first):
    stop.set()
    failure = _reap_stdio(proc, stdin)
    if reader is not None:
        reader.join(timeout=10)
        if reader.is_alive():
            with suppress(OSError, ValueError):
                proc.stdout.close()
            diagnostic = "MCP cleanup: reader did not stop"
            raise _WitnessStdioFailure(f"{first}; {diagnostic}" if first else diagnostic)
    try:
        proc.stdout.close()
    except (OSError, ValueError):
        return failure or "stdout close failed"
    if proc.returncode != 0:
        return failure or "child exited unsuccessfully"
    return failure


def _stdio_stderr(errors):
    try:
        errors.seek(0)
        raw = errors.read(_MAX_STDERR_BYTES + 1)
    except (OSError, ValueError):
        return "unavailable"
    if len(raw) > _MAX_STDERR_BYTES:
        return "omitted (exceeds the diagnostic limit)"
    return guidance_value(raw.decode("utf-8", "replace"), limit=400, prose=True)


def _tool_payload(reply):
    if reply.get("isError") is not False:
        raise _WitnessStdioFailure("MCP tools/call: tool reported an error")
    content = reply.get("content")
    meta = reply.get("_meta", {})
    if not isinstance(content, list) or not content or not isinstance(content[0], dict) \
            or not isinstance(content[0].get("text"), str) or not isinstance(meta, dict):
        raise _WitnessStdioFailure("MCP tools/call: invalid tool result")
    try:
        payload = json.loads(content[0]["text"])
    except (ValueError, RecursionError):
        raise _WitnessStdioFailure("MCP tools/call: tool result is not valid JSON") from None
    if not isinstance(payload, dict):
        raise _WitnessStdioFailure("MCP tools/call: invalid tool result")
    payload["_mcp_meta"] = meta
    return payload


@contextmanager
def _registered_stdio(repo, control, *, launch=subprocess.Popen, make_reader=Thread):
    env = dict(_test_environment(repo), AEGIS_CLIENT="claude-code", AEGIS_WORKSPACE=str(repo.root))
    with tempfile.TemporaryFile() as errors:
        try:
            proc = launch(
                [sys.executable, "-m", "aegis_mcp"], cwd=control.root, env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, bufsize=0,
            )
        except OSError:
            raise _WitnessStdioFailure("MCP startup: could not start child") from None
        stdin = BufferedWriter(proc.stdin)
        stdout_fd = proc.stdout.fileno()
        stop = Event()
        pending = bytearray()
        state = SimpleNamespace(reader=None, terminal=None)
        request_ids = count(1)

        def exchange(method, params):
            request_id = next(request_ids)
            frame = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
            try:
                stdin.write((json.dumps(frame) + "\n").encode("ascii"))
                stdin.flush()
            except (OSError, ValueError):
                raise _WitnessStdioFailure(f"MCP {method}: request write failed") from None

            # One read and one result per exchange, including terminal results.
            responses = Queue(maxsize=1)
            worker = make_reader(
                target=lambda: responses.put(_read_stdio_frame(stdout_fd, stop, pending)),
                daemon=True,
            )
            try:
                worker.start()
            except RuntimeError:
                raise _WitnessStdioFailure(f"MCP {method}: could not start reader") from None
            state.reader = worker
            try:
                response, failure = responses.get(timeout=15)
            except Empty:
                raise _WitnessStdioFailure(f"MCP {method}: response timed out") from None
            if failure:
                raise _WitnessStdioFailure(f"MCP {method}: {failure}")
            if not isinstance(response, dict) or type(response.get("id")) is not int \
                    or response["id"] != request_id or not isinstance(response.get("result"), dict):
                raise _WitnessStdioFailure(f"MCP {method}: invalid response envelope")
            return response["result"]

        def request(method, params):
            if state.terminal is not None:
                raise state.terminal
            try:
                return exchange(method, params)
            except _WitnessStdioFailure as exc:
                state.terminal = exc
                raise

        completed = False
        try:
            try:
                init = request("initialize", {"clientInfo": {"name": "claude-code", "version": "1.0"}})
                server = init.get("serverInfo")
                if not isinstance(server, dict) or server.get("name") != "aegis-mcp":
                    raise _WitnessStdioFailure("MCP initialize: invalid server identity")

                def call(name, *, receipt=False, **arguments):
                    params = {"name": name, "arguments": arguments}
                    if receipt:
                        params["_meta"] = {"aegis/returnScanRef": True}
                    return _tool_payload(request("tools/call", params))

                yield call
                completed = True
            finally:
                failure = _finish_stdio(proc, stdin, stop, state.reader, state.terminal)
                if completed and failure:
                    raise _WitnessStdioFailure(f"MCP cleanup: {failure}")
        except _WitnessStdioFailure as exc:
            diagnostic = _stdio_stderr(errors)
            suffix = f"; stderr: {diagnostic}" if diagnostic else ""
            raise _WitnessStdioFailure(f"{exc}{suffix}") from None


def _python_json(repo, *args):
    result = subprocess.run([sys.executable, *args], cwd=repo.root, env=_test_environment(repo),
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


def _cli_json(repo, command, *flags):
    return _python_json(repo, "-m", "aegis_cli", command, "--workspace", str(repo.root), "--json", *flags)


def _stdio_fixture(tmp_path, actions):
    child = """
import json
import sys

request = json.loads(sys.stdin.readline())
print(json.dumps({"id": request["id"], "result": {"serverInfo": {"name": "aegis-mcp"}}}), flush=True)
request = json.loads(sys.stdin.readline())
"""
    (tmp_path / "aegis_mcp.py").write_text(child + actions, encoding="utf-8")
    return SimpleNamespace(root=tmp_path, home=SimpleNamespace(env={}))


def test_witness_stdio_healthy_exchange_above_select_descriptor_ceiling(tmp_path):
    repo = _stdio_fixture(tmp_path, """
payload = json.dumps({"state": "ready"})
result = {"isError": False, "content": [{"text": payload}]}
print(json.dumps({"id": request["id"], "result": result}), flush=True)
""")
    stdout_fds = []

    def launch(*args, **kwargs):
        proc = subprocess.Popen(*args, **kwargs)
        stdout_fds.append(proc.stdout.fileno())
        return proc

    descriptor_ceiling = 1024
    with ExitStack() as resources:
        if os.name == "posix":
            import resource

            limits = resource.getrlimit(resource.RLIMIT_NOFILE)
            soft, hard = limits
            if hard != resource.RLIM_INFINITY and hard < 1100:
                pytest.skip(f"hard descriptor limit {hard} is below 1100")
            if soft != resource.RLIM_INFINITY and soft < 1100:
                resource.setrlimit(resource.RLIMIT_NOFILE, (1100, hard))
                resources.callback(resource.setrlimit, resource.RLIMIT_NOFILE, limits)

        # Reserve the low descriptors without replacing descriptors owned by pytest.
        placeholder = resources.enter_context(open(os.devnull, "rb"))
        for _ in range(descriptor_ceiling):
            fd = os.dup(placeholder.fileno())
            resources.callback(os.close, fd)
            if fd >= descriptor_ceiling - 1:
                break

        try:
            with _registered_stdio(repo, repo, launch=launch) as call:
                assert call("probe") == {"state": "ready", "_mcp_meta": {}}
        finally:
            assert stdout_fds and stdout_fds[0] >= descriptor_ceiling


def test_witness_stdio_timeout_joins_reader_when_descendant_holds_stdout(tmp_path):
    (tmp_path / "hold_stdout.py").write_text("""
import os
import sys
from threading import Timer

watchdog = Timer(60, lambda: os._exit(1))
watchdog.start()
try:
    sys.stdin.buffer.read(1)
finally:
    watchdog.cancel()
""", encoding="utf-8")
    repo = _stdio_fixture(tmp_path, """
import subprocess

subprocess.Popen([sys.executable, "hold_stdout.py"], stdin=sys.stdin, stdout=sys.stdout,
                 stderr=subprocess.DEVNULL)
print("direct child started descendant", file=sys.stderr, flush=True)
""")
    observed = SimpleNamespace(proc=None, stop_fd=None, stdout_fd=None)
    readers = []

    def launch(*args, **kwargs):
        proc = subprocess.Popen(*args, **kwargs)
        observed.proc = proc
        observed.stop_fd = os.dup(proc.stdin.fileno())
        observed.stdout_fd = os.dup(proc.stdout.fileno())
        return proc

    def reader(*args, **kwargs):
        worker = Thread(*args, **kwargs)
        readers.append(worker)
        return worker

    stop = Event()
    try:
        with pytest.raises(_WitnessStdioFailure) as error:
            with _registered_stdio(repo, repo, launch=launch, make_reader=reader) as call:
                call("probe")
        assert str(error.value) == "MCP tools/call: response timed out; stderr: direct child started descendant"
        assert observed.proc.returncode == 0, "direct child was not reaped"
        assert len(readers) == 2
        assert not any(worker.is_alive() for worker in readers), "stdio reader survived session cleanup"
        assert _pipe_available(observed.stdout_fd, stop, 0) is None, "descendant did not retain stdout"
    finally:
        try:
            if observed.proc is not None and observed.proc.returncode is None:
                observed.proc.kill()
                observed.proc.wait(timeout=5)
        finally:
            try:
                if observed.stop_fd is not None:
                    os.close(observed.stop_fd)
                if observed.stdout_fd is not None:
                    deadline = monotonic() + 5
                    while monotonic() < deadline:
                        ready = _pipe_available(observed.stdout_fd, stop, _PIPE_POLL)
                        if ready == 0 or (ready is not None and not os.read(observed.stdout_fd, 1)):
                            break
                    else:
                        pytest.fail("descendant did not close stdout after stdin EOF")
            finally:
                if observed.stdout_fd is not None:
                    os.close(observed.stdout_fd)
                if observed.proc is not None:
                    observed.proc.stdin.close()
                    observed.proc.stdout.close()
                for worker in readers:
                    if worker.ident is not None:
                        worker.join(timeout=5)


def test_witness_stdio_decode_failure_reaches_pending_call(tmp_path):
    repo = _stdio_fixture(tmp_path, """
print("fixture stderr", file=sys.stderr, flush=True)
sys.stdout.buffer.write(bytes([255, 10]))
sys.stdout.buffer.flush()
sys.stdin.read()
""")
    with pytest.raises(AssertionError, match=r"^MCP tools/call: response is not UTF-8; stderr: fixture stderr$"):
        with _registered_stdio(repo, repo) as call:
            call("probe")


@pytest.mark.parametrize(("action", "diagnostic"), [
    pytest.param("sys.exit(0)", "stdout closed before responding", id="eof"),
    pytest.param("print('unexpected input', flush=True)", "response is not valid JSON", id="json"),
    pytest.param("sys.stdout.write('{}'); sys.exit(0)", "response is missing its line terminator", id="partial"),
    pytest.param("print(json.dumps([]), flush=True)", "invalid response envelope", id="envelope"),
    pytest.param(f"print('x' * {_MAX_STDIO_FRAME}, flush=True)", "response exceeds the frame limit", id="size"),
])
def test_witness_stdio_terminal_result_names_the_pending_method(tmp_path, action, diagnostic):
    repo = _stdio_fixture(tmp_path, action + "\n")
    with pytest.raises(AssertionError) as error:
        with _registered_stdio(repo, repo) as call:
            call("probe")
    assert str(error.value) == f"MCP tools/call: {diagnostic}"


def test_witness_stdio_retains_reader_error_when_child_exits_unsuccessfully(tmp_path):
    repo = _stdio_fixture(tmp_path, """
print("unexpected input", flush=True)
sys.stdin.read()
print("child received stdin EOF", file=sys.stderr, flush=True)
sys.exit(7)
""")
    with pytest.raises(AssertionError) as error:
        with _registered_stdio(repo, repo) as call:
            call("probe")
    assert str(error.value) == "MCP tools/call: response is not valid JSON; stderr: child received stdin EOF"


def test_witness_stdio_retries_with_fresh_child_while_another_exchange_runs(tmp_path):
    def probe(path, actions):
        path.mkdir()
        repo = _stdio_fixture(path, actions)
        with _registered_stdio(repo, repo) as call:
            return call("probe")

    valid = """
payload = json.dumps({"state": "ready"})
result = {"isError": False, "content": [{"text": payload}]}
print(json.dumps({"id": request["id"], "result": result}), flush=True)
sys.stdin.read()
"""
    with ThreadPoolExecutor(max_workers=2) as pool:
        healthy = pool.submit(probe, tmp_path / "healthy", valid)
        failed = pool.submit(probe, tmp_path / "failed", "sys.exit(0)\n")
        with pytest.raises(AssertionError, match=r"^MCP tools/call: stdout closed before responding$"):
            failed.result(timeout=45)
        retried = pool.submit(probe, tmp_path / "retry", valid)
        assert retried.result(timeout=45) == healthy.result(timeout=45) == {"state": "ready", "_mcp_meta": {}}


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
