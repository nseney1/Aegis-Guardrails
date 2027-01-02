"""Public process-port parity, refusal, resource and concurrency contracts."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from threading import Barrier, Event, current_thread
import time
from types import SimpleNamespace
from unittest import mock

import pytest

from conftest import symlink_or_skip
from aegis_core import team_mailbox_store as storage
from aegis_core import team_native_bridge as bridge
from tests.helpers_owner_plane import owner_plane


HASH = "a" * 64


def test_owner_plane_uses_shared_fixture():
    from tests import helpers_owner_plane

    assert owner_plane is helpers_owner_plane.owner_plane


def _assert_bridge_only_collection(tests_root, bridge_test):
    from tests.helpers_reviewed_sources import run_isolated_test

    program = """
import json
from pathlib import Path
import sys

import pytest

tests_root = Path(sys.argv[2]).resolve()
status = pytest.main(sys.argv[3:])
if status:
    sys.exit(status)

suites = {}
for name, module in tuple(sys.modules.items()):
    filename = getattr(module, "__file__", None)
    if isinstance(filename, str) and Path(filename).name.startswith("test_"):
        source = Path(filename).resolve()
        if source.is_relative_to(tests_root):
            suites[name] = source.relative_to(tests_root).as_posix()

print(json.dumps({
    "helper_loaded": "tests.helpers_owner_plane" in sys.modules,
    "suites": suites,
}))
"""
    run = run_isolated_test(
        program, tests_root, "--collect-only", "-qq", "-n", "0", "-p", "no:cacheprovider",
        "--import-mode=importlib", bridge_test,
        cwd=tests_root.parent, import_path=[str(tests_root), *sys.path],
    )
    assert run.returncode == 0, run.stdout + run.stderr
    report = json.loads(run.stdout.splitlines()[-1])
    assert report["helper_loaded"], "bridge collection did not load tests.helpers_owner_plane"
    assert list(report["suites"].values()) == [bridge_test.relative_to(tests_root).as_posix()], (
        f"Unexpected test suites loaded during bridge collection: {', '.join(report['suites'])}"
    )


def test_bridge_only_collection_loads_owner_fixture_without_mailbox():
    bridge_test = Path(__file__).resolve()
    _assert_bridge_only_collection(bridge_test.parents[2], bridge_test)


@pytest.mark.parametrize("route", ["helper", "bridge"])
@pytest.mark.parametrize("statement", [
    pytest.param("import test_owner_plane_unexpected", id="import"),
    pytest.param("from test_owner_plane_unexpected import MARKER", id="from-import"),
])
def test_bridge_only_collection_refuses_other_suite_import(tmp_path, route, statement):
    tests_root = tmp_path / "tests"
    tests_root.mkdir()
    helper = tests_root / "helpers_owner_plane_shape.py"
    bridge_test = tests_root / "test_owner_plane_bridge_shape.py"
    other_suite = tests_root / "test_owner_plane_unexpected.py"
    sources = {
        "helper": "from tests.helpers_owner_plane import owner_plane\n",
        "bridge": "from helpers_owner_plane_shape import owner_plane\n",
    }
    sources[route] += statement + "\n"
    helper.write_text(sources["helper"], encoding="utf-8")
    bridge_test.write_text(sources["bridge"] + "\ndef test_example():\n    pass\n", encoding="utf-8")
    other_suite.write_text("MARKER = True\n", encoding="utf-8")

    with pytest.raises(
        AssertionError, match=r"Unexpected test suites loaded during bridge collection: .*test_owner_plane_unexpected",
    ):
        _assert_bridge_only_collection(tests_root, bridge_test)


@pytest.fixture
def build(tmp_path):
    if not bridge.process_supported():
        pytest.skip("descriptor process port requires POSIX waitid WNOWAIT")

    def create(program=None, *, evidence_dir=None, stop_grace=0.01, **options):
        if program is None:
            program = ("import json,sys; r=json.load(sys.stdin); "
                       "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")
        return bridge.ProcessBridge([sys.executable, "-I", "-B", "-c", program],
                                    cwd=tmp_path, evidence_dir=evidence_dir or tmp_path / "evidence",
                                    timeout_seconds=2, stop_grace=stop_grace,
                                    evidence_only=True, **options)
    return create


def descriptor(tmp_path, program="pass"):
    return {"schema": "aegis.fixture-process-provider/v1", "mode": "fixture", "provider": "fixture",
            "endpoint_id": "endpoint", "argv": [sys.executable, "-I", "-c", program],
            "cwd": tmp_path.as_posix(), "evidence_dir": (tmp_path / "evidence").as_posix(), "stop_grace": 0.01}


def test_native_refusal_parity_and_gate_never_enables_execution():
    from tools.hierarchy_watch_bridge import NativeBridge as Legacy
    for host in ("codex", "claude-code", "unknown-host"):
        current, legacy = bridge.NativeBridge(host), Legacy(host)
        assert current.capabilities() == legacy.capabilities()
        for result, expected in (
                (current.observe("work-one", HASH), legacy.observe("work-one", HASH)),
                (current.continue_request("work-one", HASH, "op"), legacy.continue_request("work-one", HASH, "op"))):
            assert {key: result[key] for key in expected} == expected
            assert result["next_action"]
    gated = bridge.NativeBridge(qualification_gate=lambda: True)
    assert gated.continue_request("work-one", HASH, "op")["state"] == "refused"
    assert gated.capabilities()["execution_enabled"] is False


@pytest.mark.parametrize("args", [("BAD", HASH), ("work-one", "bad"), ([], HASH)])
def test_bad_correlation_is_typed_and_input_free(args):
    with pytest.raises(bridge.BridgeRefusal) as caught:
        bridge.correlation(*args)
    assert caught.value.reason == "invalid_correlation"
    assert caught.value.next_action
    assert str(caught.value) == "native bridge refused: invalid_correlation"


def test_explicit_evidence_required_before_any_io(tmp_path):
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: evidence_only_required$"):
        bridge.ProcessBridge([sys.executable], cwd=tmp_path, evidence_dir=tmp_path / "evidence")
    assert list(tmp_path.iterdir()) == []


def test_unsupported_probe_refuses_without_io(tmp_path, monkeypatch):
    monkeypatch.setattr(bridge, "process_supported", lambda: False)
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsupported_platform$"):
        bridge.ProcessBridge([sys.executable], cwd=tmp_path, evidence_dir=tmp_path / "evidence", evidence_only=True)
    result = bridge.process_provider_call(descriptor(tmp_path), "inspect", {"id": "work-one", "source": {}},
                                          HASH, actor="operator", generation=1,
                                          deadline=time.monotonic() + 1, evidence_only=True)
    assert result["transport"] == "not_sent"
    assert result["reason"] == "process provider requires POSIX waitid WNOWAIT"
    assert result["next_action"]
    assert list(tmp_path.iterdir()) == []


def test_success_retains_correlated_evidence_and_reaps(build):
    result = build().observe("work-one", HASH)
    assert result["state"] == "eligible"
    assert result["process"]["reaped"] is True
    folder = Path(result["evidence_dir"])
    assert json.loads((folder / "request.json").read_bytes())["request_sha256"] == HASH
    assert json.loads((folder / "result.json").read_bytes()) == result


@pytest.mark.parametrize("program,reason", [
    ("print('{broken')", "invalid process bridge response"),
    ("raise SystemExit(7)", "process bridge exited unsuccessfully"),
    ("import sys;sys.stdout.write('x'*1100000)", "process bridge output limit exceeded"),
    ("import sys;sys.stderr.write('x'*1100000)", "process bridge output limit exceeded"),
    ("import json,sys;r=json.load(sys.stdin);r['request_sha256']='b'*64;"
     "print(json.dumps(dict(r,result={})))", "process bridge response correlation mismatch"),
    ("import json,sys;r=json.load(sys.stdin);print(json.dumps(dict(r,result=[])))",
     "invalid process bridge qualification"),
])
def test_process_failures_are_uncertain_bounded_and_retryable(build, program, reason):
    result = build(program).continue_request("work-one", HASH, "op")
    assert (result["state"], result["effect"], result["reason"]) == ("unknown", "possible", reason)
    assert result["process"]["reaped"] and result["next_action"]
    assert max((Path(result["evidence_dir"]) / name).stat().st_size for name in ("stdout", "stderr")) <= 1048576
    assert build().observe("work-one", HASH)["state"] == "eligible"


def test_cancel_before_launch_and_timeout_after_launch(build):
    event = Event()
    event.set()
    controlled = build().with_control(deadline=None, stop_event=event)
    result = controlled.continue_request("work-one", HASH, "op")
    assert (result["state"], result["effect"], result["evidence_dir"]) == ("refused", "none", None)
    hanging = build("import time;time.sleep(30)").with_control(deadline=time.monotonic() + 0.1, stop_event=None)
    result = hanging.continue_request("work-one", HASH, "op")
    assert result["reason"] == "process bridge deadline reached"
    assert result["state"] == "unknown" and result["process"]["reaped"]


def test_concurrent_calls_have_distinct_evidence(build):
    adapter = build()
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda _: adapter.observe("work-one", HASH), range(3)))
    assert all(result["state"] == "eligible" for result in results)
    assert len({result["evidence_dir"] for result in results}) == 3
    assert adapter.observe("work-one", HASH)["state"] == "eligible"


def test_symlink_evidence_is_refused_and_retry_succeeds(build, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    symlink_or_skip(outside, tmp_path / "evidence", target_is_directory=True)
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsafe_path$"):
        build()
    assert list(outside.iterdir()) == []
    (tmp_path / "evidence").unlink()
    assert build().observe("work-one", HASH)["state"] == "eligible"


def test_descriptor_validation_matches_legacy_without_mutation(tmp_path):
    from tools.hierarchy_watch_bridge import validate_process_provider as legacy
    spec = descriptor(tmp_path)
    assert bridge.validate_process_provider(spec) == legacy(spec)
    assert list(tmp_path.iterdir()) == []


def _provider_reply(call, root, method, handle, *, evidence="proof", echo_change=None, result_change=None):
    """Run one echo child and check the original frame, stdout and published receipt."""
    root.mkdir(mode=0o700)
    program = """import json, os, sys
with open('started', 'a') as marker:
    print(os.getpid(), file=marker)
frame = json.load(sys.stdin)
frame.update(json.loads(sys.argv[2]))
print(json.dumps(dict(frame, result=json.loads(sys.argv[1]))))
"""
    spec = descriptor(root, program)
    request = {"id": "work-one", "source": {}}
    pair = handle or {"thread_id": "Thread", "turn_id": "Turn"}
    if method == "inspect":
        association = digest = None
        reply = {"qualified": True, "mode": "fixture", "source": {}, "reason": "",
                 "gates": dict.fromkeys(("source", "capability", "lease", "capacity", "observer", "job"), 0)}
    else:
        association = {"request_id": "work-one", "request_sha256": HASH, "source": {},
                       "provider": "fixture", "endpoint_id": "endpoint", "thread_id": pair["thread_id"]}
        digest = hashlib.sha256(json.dumps(association, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        reply = {"association_sha256": digest, "provider_state": "running", "provider_handle": handle,
                 "exit_code": None, "evidence": [evidence], "quiescent": False}
    reply.update(result_change or {})
    changes = echo_change or {}
    spec["argv"].extend([json.dumps(reply), json.dumps(changes)])
    options = dict(actor="operator", generation=1, association=association,
                   provider_handle=pair if method == "cancel" else None,
                   reason="stop" if method == "cancel" else None)
    original = deepcopy((spec, request, options))
    answer = call(spec, method, request, HASH, **options, deadline=time.monotonic() + 4, evidence_only=True)
    assert (spec, request, options) == original
    process = answer["process"]
    assert set(process) == {"pid", "returncode", "reaped", "group_signalled"}
    assert type(process["group_signalled"]) is bool
    assert process["reaped"] is True and process["returncode"] == 0
    assert (root / "started").read_text().splitlines() == [str(process["pid"])]
    folder, = (root / "evidence").iterdir()
    assert answer["evidence_dir"] == str(folder)
    frame = json.loads((folder / "request.json").read_bytes())
    assert frame == dict(options, schema="aegis.fixture-process-call/v1", method=method, call_id=frame["call_id"],
                         request=request, request_sha256=HASH, association_sha256=digest)
    assert json.loads((folder / "stdout").read_bytes()) == {**frame, **changes, "result": reply}
    assert json.loads((folder / "result.json").read_bytes()) == answer
    assert answer["native_qualified"] is False
    return answer, reply


def _assert_legacy_received(answer, raw):
    assert answer == {"schema": "aegis.fixture-process-call-result/v1", "transport": "received",
                      "reason": "", "result": raw, "native_qualified": False,
                      "process": answer["process"], "evidence_dir": answer["evidence_dir"]}


def _assert_provider_answer(answer, result, reason=""):
    assert answer == {
        "schema": "aegis.fixture-process-call-result/v1", "transport": "uncertain" if reason else "received",
        "reason": reason, "result": result, "native_qualified": False,
        "next_action": "Inspect retained evidence and reconcile possible effects before retrying." if reason else "",
        "process": answer["process"], "evidence_dir": answer["evidence_dir"],
    }


@pytest.mark.parametrize("method", ["submit", "observe", "cancel"])
@pytest.mark.parametrize("handle,changed", [
    pytest.param({"thread_id": "Thread\nline", "turn_id": "Turn"}, True, id="thread_id"),
    pytest.param({"thread_id": "Thread", "turn_id": "Turn\nline"}, True, id="turn_id"),
    pytest.param({"thread_id": "Thread line", "turn_id": "Turn"}, False, id="thread-space"),
    pytest.param({"thread_id": "Thread", "turn_id": "Turn line"}, False, id="turn-space"),
    pytest.param({"thread_id": "Ab" * 128, "turn_id": "Cd" * 128}, False, id="boundary"),
    pytest.param(None, False, id="absent"),
])
def test_provider_handle_screening_parity_exception(build, tmp_path, method, handle, changed):
    """Owner ruling 2026-11-21 permits uncertainty only for changed handle IDs."""
    from tools.hierarchy_watch_bridge import process_provider_call as legacy

    old, raw = _provider_reply(legacy, tmp_path / "legacy", method, handle)
    current, _ = _provider_reply(bridge.process_provider_call, tmp_path / "current", method, handle)
    _assert_legacy_received(old, raw)
    assert current["schema"] == old["schema"] and current["native_qualified"] is old["native_qualified"]
    if changed:
        _assert_provider_answer(current, None, "process provider handle changed by display screening")
    else:
        _assert_provider_answer(current, raw)
        for key in ("transport", "reason", "result"):
            assert current[key] == old[key]


@pytest.mark.parametrize("method", ["submit", "observe", "cancel"])
@pytest.mark.parametrize("handle", [None, {"thread_id": "Thread", "turn_id": "Turn"}], ids=["absent", "safe"])
def test_provider_screening_keeps_handle_when_only_evidence_changes(build, tmp_path, method, handle):
    from tools.hierarchy_watch_bridge import process_provider_call as legacy

    old, raw = _provider_reply(legacy, tmp_path / "legacy", method, handle, evidence="proof\nline")
    current, _ = _provider_reply(bridge.process_provider_call, tmp_path / "current", method, handle,
                                 evidence="proof\nline")
    _assert_legacy_received(old, raw)
    _assert_provider_answer(current, dict(raw, evidence=["proof line"]))
    assert old["result"]["provider_handle"] == current["result"]["provider_handle"] == handle
    assert old["result"]["evidence"] == ["proof\nline"]


def test_provider_screening_preserves_inspection_without_handle(build, tmp_path):
    from tools.hierarchy_watch_bridge import process_provider_call as legacy

    old, raw = _provider_reply(legacy, tmp_path / "legacy", "inspect", None)
    _assert_legacy_received(old, raw)
    answer, _ = _provider_reply(bridge.process_provider_call, tmp_path / "inspection", "inspect", None)
    _assert_provider_answer(answer, raw)


@pytest.mark.parametrize("echo_change,result_change,reason", [
    ({"generation": True}, {}, "process bridge response correlation mismatch"),
    ({}, {"association_sha256": "bad"}, "invalid process provider observation"),
    ({}, {"provider_handle": {"thread_id": "Thread\nline"}}, "invalid process provider handle"),
    ({}, {"provider_handle": {"thread_id": "Other\nline", "turn_id": "Turn"}},
     "process provider handle correlation mismatch"),
    ({}, {"provider_handle": {"thread_id": "Thread\nline", "turn_id": "Other"}},
     "process provider handle correlation mismatch"),
], ids=["echo", "digest", "shape", "thread", "turn"])
def test_provider_rejects_invalid_reply_before_screening(build, tmp_path, echo_change, result_change, reason):
    handle = {"thread_id": "Thread\nline", "turn_id": "Turn"}
    answer, _ = _provider_reply(bridge.process_provider_call, tmp_path / "invalid", "cancel", handle,
                                echo_change=echo_change, result_change=result_change)
    _assert_provider_answer(answer, None, reason)


@pytest.mark.parametrize("field", ["thread_id", "turn_id"])
@pytest.mark.parametrize("invalid", ["", 1, "x" * 257], ids=["empty", "number", "oversize"])
def test_provider_checks_each_id_before_screening(build, tmp_path, field, invalid):
    handle = {"thread_id": "Thread\nline", "turn_id": "Turn\nline"}
    change = {"provider_handle": {**handle, field: invalid}}
    answer, _ = _provider_reply(bridge.process_provider_call, tmp_path / "invalid", "cancel", handle,
                                result_change=change)
    _assert_provider_answer(answer, None, "invalid process provider handle")


def test_concurrent_provider_replies_and_explicit_retry_keep_distinct_handles(build, tmp_path):
    def observe(name, turn):
        handle = {"thread_id": "Thread", "turn_id": turn}
        return _provider_reply(bridge.process_provider_call, tmp_path / name, "observe", handle)

    with ThreadPoolExecutor(max_workers=2) as pool:
        changed = pool.submit(observe, "changed", "Turn\nline")
        safe = pool.submit(observe, "safe", "Turn line")
        answer, _ = changed.result(timeout=6)
        received, raw = safe.result(timeout=6)
    _assert_provider_answer(answer, None, "process provider handle changed by display screening")
    _assert_provider_answer(received, raw)
    retry, _ = observe("retry", "Turn\nline")
    _assert_provider_answer(retry, None, "process provider handle changed by display screening")


@pytest.mark.parametrize("field,value", [("argv", ["relative"]), ("argv", ["x"] * 65),
                                          ("stop_grace", True), ("mode", "native"),
                                          ("endpoint_id", "https://host"), ("provider", "x" * 262145)],
                         ids=["relative", "argv-count", "bool-grace", "native", "url", "oversize"])
def test_descriptor_refusal_is_bounded_and_input_free(tmp_path, field, value):
    spec = descriptor(tmp_path)
    spec[field] = value
    with pytest.raises(bridge.BridgeRefusal) as caught:
        bridge.validate_process_provider(spec)
    assert caught.value.next_action
    assert len(str(caught.value)) < 128
    assert list(tmp_path.iterdir()) == []


def test_cyclic_provider_input_is_typed_before_spawn(tmp_path):
    spec = descriptor(tmp_path)
    spec["cycle"] = spec
    with pytest.raises(bridge.BridgeRefusal):
        bridge.validate_process_provider(spec)
    assert list(tmp_path.iterdir()) == []


def test_provider_inspection_closed_schema(build, tmp_path):
    program = ("import json,sys;r=json.load(sys.stdin);v={'qualified':True,'mode':'fixture',"
               "'source':r['request']['source'],'gates':{k:[] for k in "
               "['source','capability','lease','capacity','observer','job']},'reason':'fixture'};"
               "print(json.dumps(dict(r,result=v)))")
    result = bridge.process_provider_call(descriptor(tmp_path, program), "inspect",
                                          {"id": "work-one", "source": {}}, HASH,
                                          actor="operator", generation=1, deadline=time.monotonic() + 2,
                                          evidence_only=True)
    assert result["transport"] == "received"
    assert result["native_qualified"] is False


def test_provider_inspection_reply_budget(build, tmp_path, monkeypatch):
    program = """import json, sys
from pathlib import Path

frame = json.load(sys.stdin)
Path('started-' + frame['call_id']).touch()
result = dict(qualified=True, mode='fixture', source=frame['request']['source'],
              gates=dict.fromkeys(('source', 'capability', 'lease', 'capacity', 'observer', 'job'), 0),
              reason='')
raw = json.dumps(dict(frame, result=result), ensure_ascii=False, separators=(',', ':')).encode('utf-8')
sys.stdout.buffer.write(raw + ''.join(sys.argv[1:]).encode('ascii'))
"""

    def inspect(label, padding=""):
        spec = descriptor(tmp_path, program)
        if padding:
            spec["argv"].append(padding)
        return bridge.process_provider_call(spec, "inspect", {"id": "work-one", "source": {"label": label}},
                                            HASH, actor="operator", generation=1,
                                            deadline=time.monotonic() + 4, evidence_only=True)

    def evidence(result):
        assert result["process"]["reaped"] is True
        folder = Path(result["evidence_dir"])
        assert json.loads((folder / "result.json").read_bytes()) == result
        frame = json.loads((folder / "request.json").read_bytes())
        assert (tmp_path / ("started-" + frame["call_id"])).is_file()
        return folder, (folder / "stdout").read_bytes()

    baseline = inspect("")
    assert baseline["transport"] == "received"
    _, smallest = evidence(baseline)
    limit = len(smallest) + 600
    observed_paths = set(tmp_path.rglob("*"))
    constructed = []

    class ObservedBridge(bridge.ProcessBridge):
        MAX_OUTPUT = limit

        def __init__(self, *args, **kwargs):
            constructed.append(True)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(bridge, "ProcessBridge", ObservedBridge)

    def refused():
        with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: too_large$") as caught:
            inspect("x" * 301)
        assert caught.value.reason == "too_large"
        assert caught.value.next_action == "Reduce the input to the documented process-port limits."

    refused()
    assert constructed == []
    assert set(tmp_path.rglob("*")) == observed_paths

    exact = inspect("x" * 300)
    assert exact["transport"] == "received"
    exact_folder, raw = evidence(exact)
    assert len(raw) == limit

    # The compact UTF-8 response fits, although escaping the same reply would overflow.
    label = "é雪🌩" * 31 + "\"\n\\"
    with ThreadPoolExecutor(max_workers=2) as pool:
        rejected = pool.submit(refused)
        accepted = pool.submit(inspect, label)
        rejected.result(timeout=6)
        compact = accepted.result(timeout=6)
    assert compact["transport"] == "received"
    compact_folder, raw = evidence(compact)
    assert len(raw) < limit < len(json.dumps(json.loads(raw), separators=(",", ":")).encode("ascii"))
    assert json.loads(raw)["result"]["source"] == {"label": label}

    oversized = inspect("x" * 300, padding=" ")
    assert oversized["transport"] == "uncertain"
    assert oversized["reason"] == "process bridge output limit exceeded"
    assert oversized["result"] is None and "reconcile possible effects" in oversized["next_action"]
    oversized_folder, raw = evidence(oversized)
    assert len(raw) == limit
    assert exact_folder != compact_folder != oversized_folder
    assert set((tmp_path / "evidence").iterdir()) == {
        Path(baseline["evidence_dir"]), exact_folder, compact_folder, oversized_folder}
    assert len(constructed) == 3
    assert len(list(tmp_path.glob("started-*"))) == 4


@pytest.mark.parametrize("value, echo_token, source_token", [
    (10 ** 18, "1000000000000000000", "1e18"),
    (-1234567, "-1234567", "-1234567"),
    (101.0, "101.0", "101"),
    (-0.0, "-0.0", "0"),
    (1.25, "1.25", "1.25"),
    (1.25e100, "125e98", "125e98"),
    (1e-5, "1e-5", "1e-5"),
], ids=["int", "negative-int", "integral-float", "negative-zero", "fractional-float",
        "large-exponent", "small-exponent"])
@pytest.mark.parametrize("extra_byte", [0, 1], ids=["exact", "one-over"])
def test_provider_inspection_numeric_reply_budget(build, tmp_path, value, echo_token, source_token, extra_byte):
    program = """import json, sys
from pathlib import Path

frame = json.load(sys.stdin)
Path('started').touch()
source = frame['request']['source']
result = dict(qualified=True, mode='fixture', source=dict(source, n='source-token'),
              gates=dict.fromkeys(('source', 'capability', 'lease', 'capacity', 'observer', 'job'), 0),
              reason='')
source['n'] = 'echo-token'
wire = json.dumps(dict(frame, result=result), separators=(',', ':'))
wire = wire.replace('"echo-token"', sys.argv[1]).replace('"source-token"', sys.argv[2])
sys.stdout.buffer.write(wire.encode('ascii'))
"""
    # Escaped quotes leave room in the decoded-tree budget for canonical numeric
    # spellings that take more bytes than the literal tokens on stdout.
    pad = '"' * 16
    actor = "operator"
    sample = {
        "schema": "aegis.fixture-process-call/v1", "call_id": "0" * 32, "method": "inspect",
        "request": {"id": "work-one", "source": {"n": "echo-token", "pad": pad}},
        "request_sha256": HASH, "actor": actor, "generation": 1, "association": None,
        "association_sha256": None, "provider_handle": None, "reason": None,
        "result": {"qualified": True, "mode": "fixture", "source": {"n": "source-token", "pad": pad},
                   "gates": dict.fromkeys(("source", "capability", "lease", "capacity", "observer", "job"), 0),
                   "reason": ""},
    }
    wire = json.dumps(sample, separators=(",", ":"))
    shortest = len(wire.replace('"echo-token"', echo_token).replace('"source-token"', source_token))
    limit = bridge.ProcessBridge.MAX_OUTPUT
    copies, spare = divmod(limit + extra_byte - shortest, 2)
    request = {"id": "work-one", "source": {"n": value, "pad": pad + "x" * copies}}
    spec = descriptor(tmp_path, program)
    spec["argv"].extend((echo_token, source_token))

    def inspect():
        return bridge.process_provider_call(spec, "inspect", request, HASH, actor=actor + "x" * spare,
                                            generation=1, deadline=time.monotonic() + 5, evidence_only=True)

    if extra_byte:
        with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: too_large$") as caught:
            inspect()
        assert caught.value.reason == "too_large"
        assert list(tmp_path.iterdir()) == []
    else:
        result = inspect()
        assert result["transport"] == "received" and result["process"]["reaped"]
        assert (tmp_path / "started").is_file()
        stdout = Path(result["evidence_dir"]) / "stdout"
        assert stdout.stat().st_size == limit


@pytest.mark.parametrize("value, padding", [
    (1234567, 524022),
    (101.0, 524025),
    (1.25, 524024),
    (1000000000000000001, 524015),
    (1234567890123456.0, 524015),
    (0.12345678901234568, 524015),
], ids=["seven-digit-int", "integral-float", "fractional-float", "inexact-int-to-float",
        "wide-integral-float", "wide-fractional-float"])
def test_provider_inspection_numeric_review_inputs(build, tmp_path, value, padding):
    spec = descriptor(tmp_path, "from pathlib import Path; Path('started').touch()")
    request = {"id": "work-one", "source": {"n": value, "pad": "x" * padding}}
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: too_large$") as caught:
        bridge.process_provider_call(spec, "inspect", request, HASH, actor="operator", generation=1,
                                     deadline=time.monotonic() + 4, evidence_only=True)
    assert caught.value.reason == "too_large"
    assert list(tmp_path.iterdir()) == []


def test_launch_failure_never_echoes_exception(build, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("private-untrusted-input")
    monkeypatch.setattr(bridge, "subprocess", SimpleNamespace(**{**vars(bridge.subprocess), "Popen": fail}))
    result = build().continue_request("work-one", HASH, "op")
    assert result["state"] == "refused" and result["effect"] == "none"
    assert result["reason"] == "process bridge launch failed"
    assert "private-untrusted-input" not in json.dumps(result)


@pytest.mark.parametrize("option", ["timeout_seconds", "stop_grace"])
def test_huge_numeric_control_refuses_before_float_conversion(tmp_path, option):
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: invalid_input$"):
        bridge.ProcessBridge([sys.executable], cwd=tmp_path, evidence_dir=tmp_path / "evidence",
                             evidence_only=True, **{option: 10 ** 10000})


def test_control_deadline_and_provider_deadline_refuse_huge_integer(build, tmp_path):
    with pytest.raises(bridge.BridgeRefusal):
        build().with_control(deadline=10 ** 10000, stop_event=None)
    with pytest.raises(bridge.BridgeRefusal):
        bridge.process_provider_call(descriptor(tmp_path), "inspect", {"id": "work-one", "source": {}},
                                     HASH, actor="operator", generation=1, deadline=10 ** 10000,
                                     evidence_only=True)


def test_host_display_canonicalizes_redacts_before_truncation():
    secret = "gh" + "p_" + "a" * 36
    result = bridge.NativeBridge("\x1b[31m" + secret[:8] + "\r" + secret[8:]).capabilities()
    assert secret not in json.dumps(result)
    assert "\x1b" not in result["host"] and "\r" not in result["host"]


def test_request_size_refuses_before_evidence_allocation(tmp_path):
    with pytest.raises(bridge.BridgeRefusal):
        bridge.process_provider_call(descriptor(tmp_path), "inspect",
                                     {"id": "work-one", "source": {"large": "x" * 1048577}},
                                     HASH, actor="operator", generation=1,
                                     deadline=time.monotonic() + 1, evidence_only=True)
    assert list(tmp_path.iterdir()) == []


def test_provider_reply_extra_fields_are_uncertain(build, tmp_path):
    program = "import json,sys;r=json.load(sys.stdin);print(json.dumps(dict(r,result={'extra':1})))"
    result = bridge.process_provider_call(descriptor(tmp_path, program), "inspect", {"id": "work-one", "source": {}},
                                          HASH, actor="operator", generation=1,
                                          deadline=time.monotonic() + 2, evidence_only=True)
    assert result["transport"] == "uncertain" and result["reason"] == "invalid process provider inspection"
    assert result["next_action"]


def test_failed_descriptor_open_closes_previously_opened_fds(build, monkeypatch):
    opened = []
    real_open = os.open

    def fail(path, *args, **kwargs):
        if path == "stdout":
            raise OSError("untrusted-detail")
        fd = real_open(path, *args, **kwargs)
        opened.append(fd)
        return fd

    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "open": fail}))
    result = build().observe("work-one", HASH)
    assert result["reason"] == "process bridge evidence unavailable"
    for fd in opened:
        with pytest.raises(OSError) as caught:
            os.fstat(fd)
        assert caught.value.errno == 9


def test_provider_deadline_reserve_does_not_launch(tmp_path):
    result = bridge.process_provider_call(descriptor(tmp_path), "inspect", {"id": "work-one", "source": {}},
                                          HASH, actor="operator", generation=1,
                                          deadline=time.monotonic() - 1, evidence_only=True)
    assert result["transport"] == "not_sent"
    assert result["next_action"]
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("method", ["submit", "observe", "cancel"])
def test_provider_association_and_handle_roundtrip(build, tmp_path, method):
    program = ("import json,sys;r=json.load(sys.stdin);v={'association_sha256':r['association_sha256'],"
               "'provider_state':'running','provider_handle':{'thread_id':'thread','turn_id':'turn'},"
               "'exit_code':None,'evidence':[{'fixture':True}],'quiescent':False};"
               "print(json.dumps(dict(r,result=v)))")
    association = {"request_id": "work-one", "request_sha256": HASH, "source": {},
                   "provider": "fixture", "endpoint_id": "endpoint", "thread_id": "thread"}
    result = bridge.process_provider_call(descriptor(tmp_path, program), method, {"id": "work-one", "source": {}},
                                          HASH, actor="operator", generation=1, association=association,
                                          provider_handle={"thread_id": "thread", "turn_id": "turn"},
                                          reason="stop" if method == "cancel" else None,
                                          deadline=time.monotonic() + 2, evidence_only=True)
    assert result["transport"] == "received" and result["result"]["provider_state"] == "running"
    assert result["native_qualified"] is False and result["process"]["reaped"]


def test_provider_reuses_outbound_wire_and_independently_checks_echo(build, tmp_path, monkeypatch):
    program = """import json, sys
raw = sys.stdin.buffer.read()
frame = json.loads(raw)
assert raw.endswith(b'\\n') and raw.count(b'\\n') == 1
assert frame['request']['source'] == dict(integer=1, boolean=True, zero=-0.0)
for key, value in json.loads(sys.argv[1]).items():
    frame['request']['source'][key] = value
frame['result'] = dict(association_sha256=frame['association_sha256'], provider_state='running',
                       provider_handle=frame['provider_handle'], exit_code=None, evidence=[{}], quiescent=False)
sys.stdout.write(json.dumps(frame, indent=1))
"""
    encoded = []

    def observe_encoding(value, *args, **kwargs):
        wire = json.dumps(value, *args, **kwargs)
        if isinstance(value, dict) and value.get("schema") == "aegis.fixture-process-call/v1":
            encoded.append((value["call_id"], wire.encode("ascii")))
        return wire

    monkeypatch.setattr(bridge, "json", SimpleNamespace(**{**vars(json), "dumps": observe_encoding}))

    def submit(replacement):
        source = {"integer": 1, "boolean": True, "zero": -0.0}
        request = {"id": "work-one", "source": source}
        spec = descriptor(tmp_path, program)
        spec["argv"].append(json.dumps(replacement))
        association = {"request_id": "work-one", "request_sha256": HASH, "source": dict(source),
                       "provider": "fixture", "endpoint_id": "endpoint", "thread_id": "thread"}
        return bridge.process_provider_call(spec, "submit", request, HASH, actor="operator", generation=1,
                                            association=association, deadline=time.monotonic() + 4,
                                            evidence_only=True)

    # A mismatched echo must not affect a concurrent valid call or a retry.
    cases = ({}, {"integer": 1.0}, {"boolean": 1}, {"zero": 0.0})
    with ThreadPoolExecutor(max_workers=len(cases)) as pool:
        results = list(pool.map(submit, cases))
    results.append(submit({}))
    assert len({result["evidence_dir"] for result in results}) == len(results)
    for result, replacement in zip(results, (*cases, {})):
        folder = Path(result["evidence_dir"])
        raw = (folder / "request.json").read_bytes()
        frame = json.loads(raw)
        echo = json.loads((folder / "stdout").read_bytes())
        echo.pop("result")
        echo_wire = json.dumps(echo, sort_keys=True, separators=(",", ":")).encode("ascii")
        assert raw.endswith(b"\n") and raw.count(b"\n") == 1
        assert result["process"]["reaped"] and json.loads((folder / "result.json").read_bytes()) == result
        if replacement:
            assert echo == frame and echo_wire != raw[:-1]
            assert (result["transport"], result["reason"], result["result"]) == (
                "uncertain", "process bridge response correlation mismatch", None)
        else:
            assert result["transport"] == "received" and echo_wire == raw[:-1]
        assert [wire for call_id, wire in encoded if call_id == frame["call_id"]] == [raw[:-1], echo_wire]


@pytest.mark.parametrize("mutation,reason", [
    ("v['provider_state']=[]", "invalid process provider observation"),
    ("v['extra']=True", "invalid process provider observation"),
    ("v['association_sha256']='bad'", "invalid process provider observation"),
    ("v['provider_handle']={'thread_id':'wrong','turn_id':'turn'}", "process provider handle correlation mismatch"),
    ("v['provider_handle']=[]", "invalid process provider handle"),
], ids=["bad-state", "extra", "hash", "wrong-thread", "bad-handle"])
def test_provider_closed_observation_refuses_without_raw_exceptions(build, tmp_path, mutation, reason):
    program = ("import json,sys;r=json.load(sys.stdin);v={'association_sha256':r['association_sha256'],"
               "'provider_state':'running','provider_handle':None,'exit_code':None,"
               "'evidence':[{}],'quiescent':False};" + mutation + ";print(json.dumps(dict(r,result=v)))")
    association = {"request_id": "work-one", "request_sha256": HASH, "source": {},
                   "provider": "fixture", "endpoint_id": "endpoint", "thread_id": "thread"}
    result = bridge.process_provider_call(descriptor(tmp_path, program), "submit", {"id": "work-one", "source": {}},
                                          HASH, actor="operator", generation=1, association=association,
                                          deadline=time.monotonic() + 2, evidence_only=True)
    assert result["transport"] == "uncertain" and result["reason"] == reason
    assert result["next_action"] and result["process"]["reaped"]


def test_pipe_close_failure_preserves_possible_execution_and_closes_both(build, monkeypatch):
    real_popen = bridge.subprocess.Popen
    streams = []

    class FaultyStream:
        def __init__(self, stream):
            self.stream = stream

        def fileno(self):
            return self.stream.fileno()

        def close(self):
            self.stream.close()
            raise OSError("untrusted-close-detail")

    def start(*args, **kwargs):
        process = real_popen(*args, **kwargs)
        streams.extend((process.stdout, process.stderr))
        process.stdout = FaultyStream(process.stdout)
        return process

    monkeypatch.setattr(bridge, "subprocess", SimpleNamespace(**{**vars(bridge.subprocess), "Popen": start}))
    result = build().continue_request("work-one", HASH, "op")
    assert (result["state"], result["effect"]) == ("unknown", "possible")
    assert result["reason"] == "process bridge observation failed"
    assert result["process"]["reaped"] and all(stream.closed for stream in streams)
    assert "untrusted-close-detail" not in json.dumps(result)


def test_ancestor_swap_during_launch_uses_held_cwd_and_evidence(build, tmp_path, monkeypatch):
    root, saved, outside = (tmp_path / name for name in ("work", "saved", "outside"))
    root.mkdir(mode=0o700)
    outside.mkdir(mode=0o700)
    (root / "marker").write_text("original")
    program = ("import json,sys;r=json.load(sys.stdin);print(json.dumps(dict(r,result="
               "{'state':'eligible','native_qualified':False,'marker':open('marker').read()})))")
    adapter = bridge.ProcessBridge([sys.executable, "-I", "-c", program], cwd=root,
                                   evidence_dir=root / "evidence", timeout_seconds=2,
                                   stop_grace=0.01, evidence_only=True)
    real_popen = bridge.subprocess.Popen

    def swap(*args, **kwargs):
        root.rename(saved)
        symlink_or_skip(outside, root, target_is_directory=True)
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(bridge, "subprocess", SimpleNamespace(**{**vars(bridge.subprocess), "Popen": swap}))
    try:
        result = adapter.observe("work-one", HASH)
        assert result["state"] == "eligible" and result["marker"] == "original"
        assert list(outside.iterdir()) == []
        assert len(list((saved / "evidence").glob("*/result.json"))) == 1
    finally:
        if root.is_symlink():
            root.unlink()
        if saved.exists():
            saved.rename(root)


@pytest.mark.parametrize("phase", ["before-name-check", "before-creation", "after-creation", "during-write"])
@pytest.mark.parametrize("component", ["prefix", "parent", "higher"])
@pytest.mark.parametrize("location", ["inside", "outside"])
@pytest.mark.parametrize("replacement", ["directory", "symlink", "absent"])
def test_evidence_path_is_withheld_after_namespace_change(build, tmp_path, monkeypatch, phase,
                                                        component, location, replacement):
    cwd = tmp_path / "working"
    cwd.mkdir(mode=0o700)
    base = cwd if location == "inside" else tmp_path
    evidence = base / "higher" / "parent" / "prefix"
    evidence.mkdir(parents=True, mode=0o700)
    selected = {"prefix": evidence, "parent": evidence.parent, "higher": evidence.parent.parent}[component]
    saved = selected.with_name("saved")
    program = ("import json,sys;r=json.load(sys.stdin);"
               "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")
    adapter = bridge.ProcessBridge([sys.executable, "-I", "-c", program], cwd=cwd, evidence_dir=evidence,
                                   timeout_seconds=2, stop_grace=0.01, evidence_only=True)
    receipt_fd = []

    def swap():
        selected.rename(saved)
        if replacement == "directory":
            selected.mkdir(mode=0o700)
        if replacement == "symlink":
            symlink_or_skip(saved, selected, target_is_directory=True)

    def open_directory(name, flags, *args, **kwargs):
        fd = os.open(name, flags, *args, **kwargs)
        if phase == "before-name-check" and name == evidence.name and not saved.exists():
            try:
                swap()
            except BaseException:
                os.close(fd)
                raise
        return fd

    def mkdir(name, mode, *, dir_fd):
        if phase == "before-creation" and not saved.exists():
            swap()
        os.mkdir(name, mode, dir_fd=dir_fd)

    def open_result(name, flags, mode, *, dir_fd):
        fd = os.open(name, flags, mode, dir_fd=dir_fd)
        if name == "result.json":
            receipt_fd.append(fd)
            if phase == "after-creation" and not saved.exists():
                try:
                    swap()
                except BaseException:
                    os.close(fd)
                    raise
        return fd

    def write_result(fd, raw):
        written = os.write(fd, raw)
        if phase == "during-write" and receipt_fd and fd == receipt_fd[0] and not saved.exists():
            swap()
        return written

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "open": open_directory}))
    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "mkdir": mkdir, "open": open_result,
                                                       "write": write_result}))
    result = adapter.observe("work-one", HASH)
    monkeypatch.setattr(storage, "os", os)
    monkeypatch.setattr(bridge, "os", os)
    assert saved.is_dir()
    if replacement == "directory":
        assert list(selected.iterdir()) == []
    retained = saved / evidence.relative_to(selected)
    receipts = list(retained.glob("*/result.json"))
    if phase == "before-name-check" and location == "outside":
        assert (result["state"], result["reason"], result["process"], result["evidence_dir"]) == (
            "hold", "process bridge evidence unavailable", None, None)
        assert receipts == []
    else:
        assert result["state"] == "eligible" and result["process"]["reaped"]
        assert result["evidence_dir"] is None
        assert result["evidence_path_status"] == "moved"
        assert result["next_action"] == "Locate the retained evidence before retrying."
        assert len(receipts) == 1 and json.loads(receipts[0].read_bytes()) == result

    if replacement == "directory":
        selected.rmdir()
    if replacement == "symlink":
        selected.unlink()
    saved.rename(selected)
    retry = adapter.observe("work-one", HASH)
    assert retry["state"] == "eligible" and "evidence_path_status" not in retry
    assert json.loads((Path(retry["evidence_dir"]) / "result.json").read_bytes()) == retry


@pytest.mark.parametrize("call_form", ["direct", "provider"])
@pytest.mark.parametrize("problem", ["moved", "unverified", "receipt-io", "during-write"])
def test_evidence_path_verification_preserves_outcome_and_retry(build, tmp_path, monkeypatch, call_form, problem):
    cwd, evidence, call = checked_setup(tmp_path, call_form)
    saved = evidence.with_name("saved")
    publishing = Event()
    receipt_fd = []

    def open_result(name, flags, mode, *, dir_fd):
        if name == "result.json":
            publishing.set()
            if problem in {"moved", "receipt-io"}:
                evidence.rename(saved)
            if problem == "receipt-io":
                raise OSError(errno.ENOSPC, "private receipt detail")
        fd = os.open(name, flags, mode, dir_fd=dir_fd)
        if name == "result.json":
            receipt_fd.append(fd)
        return fd

    def write_result(fd, raw):
        written = os.write(fd, raw)
        if problem == "during-write" and receipt_fd and fd == receipt_fd[0] and not saved.exists():
            evidence.rename(saved)
        return written

    def open_directory(name, *args, **kwargs):
        if publishing.is_set() and name == evidence.name and problem == "unverified":
            raise OSError(errno.EIO, "private verification detail")
        return os.open(name, *args, **kwargs)

    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "open": open_result, "write": write_result}))
    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "open": open_directory}))
    result = call()
    monkeypatch.setattr(bridge, "os", os)
    monkeypatch.setattr(storage, "os", os)
    assert publishing.is_set() and (cwd / "ran").is_file()
    assert result["process"]["reaped"] and result["evidence_dir"] is None
    assert result["next_action"] == "Locate the retained evidence before retrying."
    assert result["evidence_path_status"] == ("unverified" if problem == "unverified" else "moved")
    assert "private " not in json.dumps(result)
    failed = problem == "receipt-io"
    if call_form == "provider":
        assert result["transport"] == ("uncertain" if failed else "received")
        assert result["reason"] == ("process bridge evidence unavailable" if failed else "")
    else:
        assert (result["state"], result["effect"]) == (("unknown", "possible") if failed else ("completed", "confirmed"))
    receipts = list((saved if saved.exists() else evidence).glob("*/result.json"))
    if failed:
        assert receipts == []
    else:
        assert len(receipts) == 1 and json.loads(receipts[0].read_bytes()) == result
    if saved.exists():
        saved.rename(evidence)
    retry = call()
    assert "evidence_path_status" not in retry
    assert json.loads((Path(retry["evidence_dir"]) / "result.json").read_bytes()) == retry


def test_result_wire_limit_is_checked_before_result_file_creation(build):
    program = ("import json,sys;r=json.load(sys.stdin);print(json.dumps(dict(r,result="
               "{'state':'eligible','native_qualified':False,'payload':[chr(233)*4096]*100}),ensure_ascii=False))")
    result = build(program).observe("work-one", HASH)
    assert result["state"] == "hold" and result["process"]["reaped"]
    assert result["reason"] == "process bridge screened result exceeds wire limit"
    folder = Path(result["evidence_dir"])
    receipt = (folder / "result.json").read_bytes()
    assert len(receipt) <= bridge.ProcessBridge.MAX_OUTPUT
    assert json.loads(receipt) == result
    assert (folder / "stdout").stat().st_size <= bridge.ProcessBridge.MAX_OUTPUT
    assert "Reduce the child reply size" in result["next_action"]
    assert "reconcile possible effects" in result["next_action"]
    assert build().observe("work-one", HASH)["state"] == "eligible"


def bound_provider_call(spec, method, *, deadline=None):
    association = {"request_id": "work-one", "request_sha256": HASH, "source": {},
                   "provider": spec["provider"], "endpoint_id": spec["endpoint_id"], "thread_id": "thread"}
    return bridge.process_provider_call(
        spec, method, {"id": "work-one", "source": {}}, HASH, actor="operator", generation=1,
        association=association, provider_handle={"thread_id": "thread", "turn_id": "turn"},
        reason="stop" if method == "cancel" else None,
        deadline=time.monotonic() + 4 if deadline is None else deadline, evidence_only=True,
    )


@pytest.mark.parametrize("method", ["submit", "observe", "cancel"])
def test_provider_unsupported_refusal_supplies_platform_repair(tmp_path, monkeypatch, method):
    monkeypatch.setattr(bridge, "process_supported", lambda: False)
    result = bound_provider_call(descriptor(tmp_path), method)
    assert (result["transport"], result["reason"]) == ("not_sent", "process provider requires POSIX waitid WNOWAIT")
    assert result["next_action"] == (
        "Use a POSIX host with PollSelector, waitid (P_PID, WEXITED, WNOHANG, WNOWAIT), "
        "set_blocking, /dev/fd and descriptor-relative no-follow storage."
    )
    assert result["process"] is None and result["evidence_dir"] is None
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("call_form", ["direct", "provider"])
@pytest.mark.parametrize("component", ["evi\x1b[31mdence", "gh" + "p_" + "a" * 36], ids=["escape", "redaction"])
def test_evidence_path_with_lossy_display_is_refused_before_spawn(build, tmp_path, call_form, component):
    evidence = tmp_path / component
    evidence.mkdir(mode=0o700)
    program = "from pathlib import Path; Path('ran').touch()"
    if call_form == "direct":
        result = build(program, evidence_dir=evidence).continue_request("work-one", HASH, "op")
        assert (result["state"], result["effect"]) == ("refused", "none")
    else:
        spec = descriptor(tmp_path, program)
        spec["evidence_dir"] = evidence.as_posix()
        result = bound_provider_call(spec, "submit")
        assert (result["transport"], result["result"]) == ("not_sent", None)
    assert result["reason"] == "process bridge evidence unavailable"
    assert result["next_action"] == "Choose an evidence directory whose full path is unchanged by display screening."
    assert result["evidence_dir"] is None and result["process"] is None
    assert list(tmp_path.iterdir()) == [evidence] and list(evidence.iterdir()) == []

    # A portable path remains a usable receipt name, even with concurrent retry.
    adapter = build()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: adapter.observe("work-one", HASH), range(2)))
    assert len({item["evidence_dir"] for item in results}) == 2
    for item in results:
        assert item["state"] == "eligible"
        assert json.loads((Path(item["evidence_dir"]) / "result.json").read_bytes()) == item


@pytest.mark.parametrize("stage", ["direct", "provider-constructor", "provider-call"])
def test_working_directory_custody_refusal_keeps_its_public_outcome(build, tmp_path, monkeypatch, stage):
    cwd = tmp_path / "working"
    cwd.mkdir(mode=0o700)
    root = tmp_path / "evidence"
    root.mkdir(mode=0o700)
    program = "from pathlib import Path; Path('ran').touch()"
    spec = descriptor(tmp_path, program)
    spec["cwd"] = cwd.as_posix()
    adapter = bridge.ProcessBridge(spec["argv"], cwd=cwd, evidence_dir=root, evidence_only=True)
    checks = []

    class ChangedCustody(bridge.Store):
        @classmethod
        def from_parent(cls, parent, **options):
            if parent == cwd:
                checks.append(parent)
                if len(checks) == (2 if stage == "provider-constructor" else 3):
                    cwd.chmod(0o770)
            return super().from_parent(parent, **options)

    if stage == "direct":
        cwd.chmod(0o770)
    else:
        monkeypatch.setattr(bridge, "Store", ChangedCustody)
    try:
        if stage == "direct":
            result = adapter.continue_request("work-one", HASH, "op")
            assert (result["state"], result["effect"]) == ("refused", "none")
        else:
            result = bound_provider_call(spec, "submit")
            assert (result["transport"], result["result"]) == ("not_sent", None)
        assert result["reason"] == ("process provider controls unavailable" if stage == "provider-constructor"
                                    else "process bridge evidence unavailable")
        assert result["next_action"] == NEUTRAL_REPAIR
        assert result["evidence_dir"] is None and result["process"] is None
        assert list(cwd.iterdir()) == [] and list(root.iterdir()) == []
    finally:
        cwd.chmod(0o700)
    eligible = ("import json,sys;r=json.load(sys.stdin);"
                "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")
    retried = bridge.ProcessBridge([sys.executable, "-I", "-c", eligible], cwd=cwd,
                                   evidence_dir=root, evidence_only=True)
    assert retried.observe("work-one", HASH)["state"] == "eligible"


@pytest.mark.parametrize("stage", ["dev-fd", "dev-fd-inaccessible", "constructor", "descriptor-open"])
def test_missing_platform_capability_keeps_platform_repair(build, tmp_path, monkeypatch, stage):
    def dev_fd_is_dir():
        if stage == "dev-fd-inaccessible":
            raise OSError(errno.EACCES, "untrusted platform detail")
        return False

    def path_without_dev_fd(value):
        return SimpleNamespace(is_dir=dev_fd_is_dir) if value == "/dev/fd" else Path(value)

    class UnsupportedStore(bridge.Store):
        @classmethod
        def from_parent(cls, parent, **options):
            raise bridge.MailboxRefusal("unsupported_platform")

    if stage in {"dev-fd", "dev-fd-inaccessible"}:
        monkeypatch.setattr(bridge, "Path", path_without_dev_fd)
    elif stage == "constructor":
        probe = iter((True, True, False))
        monkeypatch.setattr(bridge, "process_supported", lambda: next(probe, False))
    else:
        monkeypatch.setattr(bridge, "Store", UnsupportedStore)

    if stage == "descriptor-open":
        with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsafe_path$") as caught:
            bound_provider_call(descriptor(tmp_path), "submit")
        advice = caught.value.next_action
    else:
        result = bound_provider_call(descriptor(tmp_path), "submit")
        reason = ("process provider controls unavailable" if stage == "constructor"
                  else "process provider requires POSIX waitid WNOWAIT")
        assert (result["transport"], result["reason"]) == ("not_sent", reason)
        assert result["evidence_dir"] is None and result["process"] is None
        assert "untrusted platform detail" not in json.dumps(result)
        advice = result["next_action"]
    assert all(name in advice for name in (
        "POSIX", "PollSelector", "waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT",
        "set_blocking", "/dev/fd", "descriptor-relative no-follow storage",
    ))
    assert "untrusted platform detail" not in advice
    assert list(tmp_path.iterdir()) == []


def test_evidence_directory_io_keeps_validation_code(build, tmp_path, monkeypatch):
    evidence = tmp_path / "evidence"

    class UnavailableEvidence(bridge.Store):
        @classmethod
        def from_parent(cls, parent, **options):
            if parent == evidence:
                raise bridge.MailboxRefusal("io")
            return super().from_parent(parent, **options)

    monkeypatch.setattr(bridge, "Store", UnavailableEvidence)
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsafe_path$") as caught:
        build(evidence_dir=evidence)
    assert caught.value.next_action == NEUTRAL_REPAIR
    assert list(tmp_path.iterdir()) == []


PLATFORM_REPAIR = (
    "Use a POSIX host with PollSelector, waitid (P_PID, WEXITED, WNOHANG, WNOWAIT), "
    "set_blocking, /dev/fd and descriptor-relative no-follow storage."
)
NEUTRAL_REPAIR = "Review the process bridge refusal before retrying."


def checked_call(spec, call_form, *, method=None):
    if call_form == "provider":
        if method == "inspect":
            return lambda: bridge.process_provider_call(
                spec, "inspect", {"id": "work-one", "source": {}}, HASH, actor="operator",
                generation=1, deadline=time.monotonic() + 4, evidence_only=True,
            )
        return lambda: bound_provider_call(spec, method or "submit")
    adapter = bridge.ProcessBridge(spec["argv"], cwd=spec["cwd"], evidence_dir=spec["evidence_dir"], evidence_only=True)
    if method == "observe":
        return lambda: adapter.observe("work-one", HASH)
    return lambda: adapter.continue_request("work-one", HASH, "op")


def checked_setup(tmp_path, call_form, *, inside=False, at_cwd=False, defer_construct=False, method=None):
    cwd = tmp_path / "working"
    cwd.mkdir(mode=0o700)
    evidence = cwd if at_cwd else (cwd if inside else tmp_path) / "evidence"
    program = (
        "import json,sys;from pathlib import Path; r=json.load(sys.stdin); Path('ran').touch();"
        "v={'state':'completed','effect':'confirmed','native_qualified':False};"
        "v=({'association_sha256':r['association_sha256'],'provider_state':'running',"
        "'provider_handle':r['provider_handle'],'exit_code':None,'evidence':[{}],'quiescent':False}"
        " if 'association_sha256' in r else v);print(json.dumps(dict(r,result=v)))"
    )
    spec = descriptor(cwd, program)
    spec["evidence_dir"] = evidence.as_posix()
    if defer_construct:
        return cwd, evidence, lambda: checked_call(spec, call_form, method=method)()
    return cwd, evidence, checked_call(spec, call_form, method=method)


def assert_prelaunch_receipt(result, call_form, reason, advice, *, retained=False, method=None):
    if call_form == "direct":
        if method == "observe":
            assert result["state"] == "hold" and "effect" not in result
        else:
            assert (result["state"], result["effect"]) == ("refused", "none")
    else:
        assert (result["transport"], result["result"]) == ("not_sent", None)
    assert (result["reason"], result["next_action"]) == (reason, advice)
    assert result["process"] is None and result["native_qualified"] is False
    if retained:
        receipt = Path(result["evidence_dir"]) / "result.json"
        assert json.loads(receipt.read_bytes()) == result
    else:
        assert result["evidence_dir"] is None


def exercise_prelaunch_advice(tmp_path, monkeypatch, call_form, failed_check, advice):
    validation = failed_check.endswith("-validation")
    if failed_check == "search-at-evidence-validation" and os.geteuid() == 0:
        pytest.skip("real directory search refusal requires an unprivileged owner")
    method = {"evidence-before-binding": "inspect" if call_form == "provider" else None,
              "evidence-after-binding": "cancel" if call_form == "provider" else None,
              "cwd-fd-at-spawn": "observe"}.get(failed_check)
    cwd, evidence, call = checked_setup(tmp_path, call_form, inside=validation or failed_check == "evidence-after-binding",
                                        defer_construct=validation, method=method)
    if failed_check in {"evidence-before-binding", "swap-at-evidence-validation"}:
        evidence.mkdir(mode=0o700)
    checks = {cwd: 0, evidence: 0}
    launch = failed_check.endswith(("-at-launch", "-at-spawn"))
    at_call = 1 if call_form == "direct" else 3
    real_popen = bridge.subprocess.Popen
    real_selectors = bridge.selectors
    saved = tmp_path / "saved-working"

    class CheckedStore(bridge.Store):
        @classmethod
        def from_parent(cls, path, **options):
            if validation and path == evidence:
                if failed_check == "swap-at-evidence-validation":
                    cwd.rename(saved)
                    symlink_or_skip(saved, cwd, target_is_directory=True)
                else:
                    cwd.chmod(0o600 if failed_check == "search-at-evidence-validation" else 0o770)
            if path in checks:
                checks[path] += 1
                if checks[path] == at_call:
                    if path == cwd and failed_check == "working-before-binding":
                        cwd.chmod(0o770)
                    if path == evidence and failed_check == "evidence-before-binding":
                        raise bridge.MailboxRefusal("io")
            return super().from_parent(path, **options)

        def directory(self, path, *args, **kwargs):
            if path == evidence and failed_check == "evidence-after-binding":
                raise bridge.MailboxRefusal("unsafe_path")
            return super().directory(path, *args, **kwargs)

    ready_to_launch = Event()

    class LaunchSelectors:
        def __getattr__(self, name):
            if name == "PollSelector" and ready_to_launch.is_set():
                raise AttributeError(name)
            return getattr(real_selectors, name)

    def fail_polling():
        raise OSError(errno.EIO, "untrusted polling detail")

    def open_evidence(name, *args, **kwargs):
        if name == "stderr":
            if failed_check == "working-at-launch":
                cwd.chmod(0o770)
            ready_to_launch.set()
        return os.open(name, *args, **kwargs)

    def path_probe(value):
        if ready_to_launch.is_set():
            if failed_check == "dev-fd-at-launch" and value == "/dev/fd":
                return SimpleNamespace(is_dir=lambda: False)
            if failed_check == "cwd-fd-at-launch" and value.startswith("/dev/fd/"):
                return SimpleNamespace(stat=missing_alias)
        return Path(value)

    def missing_alias():
        raise FileNotFoundError(errno.ENOENT, "untrusted descriptor detail")

    launches = []

    def start(*args, **kwargs):
        launches.append(True)
        if failed_check == "search-at-spawn":
            raise PermissionError(errno.EACCES, "untrusted descriptor detail", kwargs["cwd"])
        if failed_check == "executable-at-spawn":
            raise FileNotFoundError(errno.ENOENT, "untrusted descriptor detail", args[0][0])
        if failed_check.startswith(("dev-fd-", "cwd-fd-")):
            raise FileNotFoundError(errno.ENOENT, "untrusted descriptor detail", kwargs["cwd"])
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(bridge, "Store", CheckedStore)
    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "open": open_evidence}))
    monkeypatch.setattr(bridge, "Path", path_probe)
    monkeypatch.setattr(bridge, "subprocess", SimpleNamespace(**{**vars(bridge.subprocess), "Popen": start}))
    if failed_check == "poll-at-launch":
        monkeypatch.setattr(bridge, "selectors", LaunchSelectors())
    elif failed_check == "polling-error-at-launch":
        monkeypatch.setattr(bridge, "selectors", SimpleNamespace(PollSelector=fail_polling))
    try:
        if validation:
            with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsafe_path$") as caught:
                call()
            assert caught.value.next_action == advice
            if failed_check == "search-at-evidence-validation":
                cwd.chmod(0o700)
            assert evidence.exists() == (failed_check == "swap-at-evidence-validation")
            assert not (cwd / "ran").exists()
            return
        result = call()
        reason = "process bridge launch failed" if launch else "process bridge evidence unavailable"
        if failed_check == "polling-error-at-launch":
            reason = "process bridge observation failed"
        assert_prelaunch_receipt(result, call_form, reason, advice, retained=launch, method=method)
        assert launches == ([True] if failed_check.endswith("-at-spawn") else [])
        assert not (cwd / "ran").exists()
        assert "untrusted descriptor detail" not in json.dumps(result)
        assert "untrusted polling detail" not in json.dumps(result)
    finally:
        if saved.exists():
            if cwd.is_symlink():
                cwd.unlink()
            saved.rename(cwd)
        cwd.chmod(0o700)


@pytest.mark.parametrize("call_form", ["direct", "provider"])
@pytest.mark.parametrize("failed_check", [
    "working-at-evidence-validation", "search-at-evidence-validation", "swap-at-evidence-validation",
    "working-before-binding", "evidence-before-binding", "evidence-after-binding", "working-at-launch",
    "cwd-fd-at-launch", "cwd-fd-at-spawn", "search-at-spawn", "executable-at-spawn", "polling-error-at-launch",
])
def test_unknown_prelaunch_cause_gets_neutral_advice_matrix(build, tmp_path, monkeypatch, call_form, failed_check):
    exercise_prelaunch_advice(tmp_path, monkeypatch, call_form, failed_check, NEUTRAL_REPAIR)


@pytest.mark.parametrize("call_form", ["direct", "provider"])
@pytest.mark.parametrize("failed_check", ["dev-fd-at-launch", "poll-at-launch"])
def test_proven_prelaunch_causes_keep_specific_advice(build, tmp_path, monkeypatch, call_form, failed_check):
    exercise_prelaunch_advice(tmp_path, monkeypatch, call_form, failed_check, PLATFORM_REPAIR)


@pytest.mark.parametrize("call_form", ["direct", "provider"])
@pytest.mark.parametrize("fault", ["root-mode", "parent-mode", "restored-parent", "restored-exclusive",
                                   "search-parent", "removed"])
def test_custody_failure_after_binding_keeps_neutral_advice(build, tmp_path, monkeypatch, call_form, fault):
    if fault == "search-parent" and os.geteuid() == 0:
        pytest.skip("real directory search refusal requires an unprivileged owner")
    exclusive = fault == "restored-exclusive"
    cwd, evidence, call = checked_setup(tmp_path, call_form, inside=True, at_cwd=exclusive)
    pending = Event()
    pending.set()

    class ChangedCustody(bridge.Store):
        @contextmanager
        def directory(self, path, *args, **kwargs):
            target = evidence if fault in {"parent-mode", "restored-parent", "search-parent"} else cwd
            matches = path.parent == cwd if exclusive else path == target
            inject = matches and pending.is_set()
            if inject:
                pending.clear()
                if fault == "removed":
                    cwd.rmdir()
                else:
                    cwd.chmod(0o600 if fault == "search-parent" else 0o770)
            try:
                with super().directory(path, *args, **kwargs) as fd:
                    yield fd
            finally:
                if inject and fault in {"restored-parent", "restored-exclusive"}:
                    cwd.chmod(0o700)

    monkeypatch.setattr(bridge, "Store", ChangedCustody)
    try:
        result = call()
        assert_prelaunch_receipt(result, call_form, "process bridge evidence unavailable", NEUTRAL_REPAIR)
    finally:
        cwd.mkdir(mode=0o700, exist_ok=True)
        cwd.chmod(0o700)
    assert not (cwd / "ran").exists()
    if exclusive:
        assert not list(evidence.iterdir())
    else:
        assert not evidence.exists()
    with ThreadPoolExecutor(max_workers=2) as pool:
        retried = list(pool.map(lambda _: call(), range(2)))
    assert len({item["evidence_dir"] for item in retried}) == 2
    for item in retried:
        assert item.get("state") == "completed" or item.get("transport") == "received"
        assert json.loads((Path(item["evidence_dir"]) / "result.json").read_bytes()) == item


@pytest.mark.parametrize("boundary,reason,raises", [
    ("direct-platform-probe", "unsupported_platform", True),
    ("direct-validation", "unsafe_path", True),
    ("standalone-validation", "unsafe_path", True),
    ("provider-validation", "unsafe_path", True),
    ("provider-platform-probe", "process provider requires POSIX waitid WNOWAIT", False),
    ("provider-constructor-probe", "process provider controls unavailable", False),
    ("provider-constructor-validation", "process provider controls unavailable", False),
    ("direct-binding", "process bridge evidence unavailable", False),
    ("provider-binding", "process bridge evidence unavailable", False),
])
def test_refusal_codes_match_round_two_matrix(build, tmp_path, monkeypatch, boundary, reason, raises):
    spec = descriptor(tmp_path)
    evidence = Path(spec["evidence_dir"])
    evidence.mkdir(mode=0o700)
    construct = lambda: bridge.ProcessBridge(spec["argv"], cwd=spec["cwd"], evidence_dir=spec["evidence_dir"],
                                             evidence_only=True)
    provider = lambda: bound_provider_call(spec, "submit")
    operation = provider
    if boundary.startswith("direct-"):
        operation = checked_call(spec, "direct") if boundary == "direct-binding" else construct
    elif boundary == "standalone-validation":
        operation = lambda: bridge.validate_process_provider(spec)

    if boundary.endswith("-probe"):
        probes = iter({"direct-platform-probe": (), "provider-platform-probe": (True,),
                       "provider-constructor-probe": (True, True)}[boundary])
        monkeypatch.setattr(bridge, "process_supported", lambda: next(probes, False))
    else:
        opens = []

        class UnsupportedStore(bridge.Store):
            @classmethod
            def from_parent(cls, parent, **options):
                if parent == tmp_path:
                    opens.append(parent)
                    if len(opens) == {"provider-constructor-validation": 2, "provider-binding": 3}.get(boundary, 1):
                        raise bridge.MailboxRefusal("unsupported_platform")
                return super().from_parent(parent, **options)

        monkeypatch.setattr(bridge, "Store", UnsupportedStore)
    if raises:
        with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: " + reason + "$") as caught:
            operation()
        assert type(caught.value) is bridge.BridgeRefusal
        assert (caught.value.reason, caught.value.next_action) == (reason, PLATFORM_REPAIR)
    else:
        call_form = "direct" if boundary == "direct-binding" else "provider"
        assert_prelaunch_receipt(operation(), call_form, reason, PLATFORM_REPAIR)
    assert list(tmp_path.iterdir()) == [evidence] and list(evidence.iterdir()) == []


@pytest.mark.parametrize("method", ["submit", "observe", "cancel"])
@pytest.mark.parametrize("scenario", ["at-reserve", "below-reserve", "failed-spawn", "failed-child"])
def test_provider_refusal_advice_follows_launch_state(build, tmp_path, monkeypatch, method, scenario):
    spec = descriptor(tmp_path, "raise SystemExit(7)")
    real_subprocess = bridge.subprocess
    deadline = None

    def fail_spawn(*args, **kwargs):
        raise OSError(errno.ENOENT, "untrusted spawn detail")

    if scenario in {"at-reserve", "below-reserve"}:
        # A binary-exact reserve makes the equality case independent of wall time.
        spec["stop_grace"] = 0.125
        monkeypatch.setattr(bridge, "time", SimpleNamespace(monotonic=lambda: 100.0))
        deadline = 100.25 if scenario == "at-reserve" else 100.125
    elif scenario == "failed-spawn":
        monkeypatch.setattr(bridge, "subprocess", SimpleNamespace(**{**vars(real_subprocess), "Popen": fail_spawn}))
    result = bound_provider_call(spec, method, deadline=deadline)

    if scenario == "failed-child":
        assert (result["transport"], result["reason"]) == ("uncertain", "process bridge exited unsuccessfully")
        assert result["process"]["reaped"]
        assert "reconcile possible effects" in result["next_action"]
    else:
        assert result["transport"] == "not_sent" and result["process"] is None
        if scenario == "failed-spawn":
            assert result["reason"] == "process bridge launch failed"
            assert result["next_action"] == NEUTRAL_REPAIR
            assert "untrusted spawn detail" not in json.dumps(result)
        else:
            assert result["reason"] == "process provider cleanup reserve exceeds remaining budget"
            assert "deadline" in result["next_action"] and "cleanup reserve" in result["next_action"]
            assert list(tmp_path.iterdir()) == []
        assert "reconcile" not in result["next_action"]

    monkeypatch.setattr(bridge, "time", time)
    monkeypatch.setattr(bridge, "subprocess", real_subprocess)
    program = ("import json,sys;r=json.load(sys.stdin);print(json.dumps(dict(r,result={"
               "'association_sha256':r['association_sha256'],'provider_state':'running',"
               "'provider_handle':r['provider_handle'],'exit_code':None,'evidence':[{}],'quiescent':False})))")
    with ThreadPoolExecutor(max_workers=2) as pool:
        retries = list(pool.map(lambda _: bound_provider_call(descriptor(tmp_path, program), method), range(2)))
    assert all(retry["transport"] == "received" and retry["next_action"] == "" for retry in retries)
    assert len({retry["evidence_dir"] for retry in retries}) == 2


@pytest.mark.parametrize("delta", [-1, 0, 1], ids=["below", "exact", "above"])
@pytest.mark.parametrize("storage_failure", [False, True], ids=["writable", "storage-failure"])
def test_provider_screened_receipt_wire_boundary(build, tmp_path, monkeypatch, delta, storage_failure):
    program = """import json, os, sys
from pathlib import Path

frame = json.load(sys.stdin)
evidence = [chr(233) * 4096] * 42 + ['']
result = dict(association_sha256=frame['association_sha256'], provider_state='running',
              provider_handle=frame['provider_handle'], exit_code=None, evidence=evidence, quiescent=False)
receipt = dict(schema='aegis.fixture-process-call-result/v1', transport='received', reason='', next_action='',
               result=result, process=dict(pid=os.getpid(), returncode=0, reaped=True, group_signalled=False),
               evidence_dir=str(Path(sys.argv[1]) / ('0' * 32)), native_qualified=False)
size = len(json.dumps(receipt, ensure_ascii=True, separators=(',', ':')).encode('ascii'))
escaped, tail = divmod(int(sys.argv[2]) - size, 6)
assert 0 <= escaped + tail <= 4096
evidence[-1] = chr(233) * escaped + 'x' * tail
sys.stdout.buffer.write(json.dumps(dict(frame, result=result), ensure_ascii=False).encode('utf-8'))
"""

    def open_evidence(name, flags, mode, *, dir_fd):
        if storage_failure and name == "result.json":
            raise OSError(errno.ENOSPC, "untrusted storage detail")
        return os.open(name, flags, mode, dir_fd=dir_fd)

    def group_gone(pid, number):
        # This fixture launches a single child and waitid retains it for reaping.
        raise ProcessLookupError

    limit = bridge.ProcessBridge.MAX_OUTPUT
    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "open": open_evidence, "killpg": group_gone}))
    root = tmp_path / "evidence"
    spec = descriptor(tmp_path, program)
    spec["argv"].extend((str(root), str(limit + delta)))
    if delta == 1 and not storage_failure:
        neighbor = {**spec, "argv": [*spec["argv"][:-1], str(limit - 1)]}
        start = Barrier(2)

        def call(call_spec):
            start.wait(timeout=3)
            return bound_provider_call(call_spec, "submit")

        with ThreadPoolExecutor(max_workers=2) as pool:
            result, other = pool.map(call, (spec, neighbor))
        assert other["transport"] == "received" and other["evidence_dir"] != result["evidence_dir"]
        other_receipt = (Path(other["evidence_dir"]) / "result.json").read_bytes()
        assert len(other_receipt) == limit - 1 and json.loads(other_receipt) == other
    else:
        result = bound_provider_call(spec, "submit")
    folder = Path(result["evidence_dir"])
    assert folder.parent == root and result["process"]["reaped"]
    assert 0 < (folder / "stdout").stat().st_size <= limit
    assert result["native_qualified"] is False
    path = folder / "result.json"
    if storage_failure:
        assert (result["transport"], result["reason"]) == ("uncertain", "process bridge evidence unavailable")
        assert "reconcile possible effects" in result["next_action"]
        assert "untrusted storage detail" not in json.dumps(result) and not path.exists()
        return

    raw = path.read_bytes()
    assert json.loads(raw) == result
    if delta == 1:
        assert result["transport"] == "uncertain" and result["result"] is None
        assert result["reason"] == "process bridge screened result exceeds wire limit"
        assert "Reduce the child reply size" in result["next_action"]
        assert "reconcile possible effects" in result["next_action"] and len(raw) < limit
    else:
        assert result["transport"] == "received" and len(raw) == limit + delta


def wait_for_started(directory, count, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if len(list(directory.glob("started-*"))) == count:
            return
        time.sleep(0.01)
    pytest.fail("not all fixture children started before the bounded deadline")


def overlapping_program(count):
    return ("import json,os,sys,time;from pathlib import Path\n"
            "r=json.load(sys.stdin);Path('started-'+str(os.getpid())).touch();limit=time.monotonic()+3\n"
            "while len(list(Path('.').glob('started-*'))) < " + str(count) + ":\n"
            " if time.monotonic()>=limit: raise SystemExit(9)\n"
            " time.sleep(.01)\n"
            "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")


@pytest.mark.parametrize("count", [2, 8])
def test_overlapping_children_all_start_before_any_finishes(build, tmp_path, count):
    adapter = build(overlapping_program(count))
    start = Barrier(count)

    def call(index):
        start.wait(timeout=3)
        return adapter.observe("work-" + str(index), HASH)

    with ThreadPoolExecutor(max_workers=count) as pool:
        results = list(pool.map(call, range(count)))
    assert len(list(tmp_path.glob("started-*"))) == count
    assert all(result["state"] == "eligible" and result["process"]["reaped"] for result in results)
    folders = [Path(result["evidence_dir"]) for result in results]
    assert len(set(folders)) == count
    assert len(list((tmp_path / "evidence").glob("*/result.json"))) == count
    assert all(json.loads((folder / "result.json").read_bytes()) == result for folder, result in zip(folders, results))


@pytest.mark.parametrize("failure", ["EINVAL", "ENOTSUP"])
def test_calls_succeed_when_directory_flock_is_unavailable(build, monkeypatch, failure):
    class UnflockableStore(bridge.Store):
        def owner_lock(self, transaction):
            assert stat.S_ISDIR(os.fstat(self.fd).st_mode)
            raise OSError(getattr(errno, failure), "directory flock unsupported")

    monkeypatch.setattr(bridge, "Store", UnflockableStore)
    result = build().observe("work-one", HASH)
    assert result["state"] == "eligible" and result["process"]["reaped"]
    assert json.loads((Path(result["evidence_dir"]) / "result.json").read_bytes()) == result


def test_creation_collision_deadline_refuses_without_partial_directory(build, monkeypatch):
    deadline = time.monotonic() + 10
    adapter = build().with_control(deadline=deadline, stop_event=None)
    adapter.evidence_dir.mkdir(mode=0o700)
    occupied = adapter.evidence_dir / ("a" * 32)
    occupied.mkdir(mode=0o700)
    elapsed = Event()

    def mkdir(name, mode, *, dir_fd):
        try:
            os.mkdir(name, mode, dir_fd=dir_fd)
        except FileExistsError:
            if name == occupied.name:
                elapsed.set()
            raise

    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "mkdir": mkdir}))
    monkeypatch.setattr(bridge, "uuid", SimpleNamespace(uuid4=lambda: SimpleNamespace(hex=occupied.name)))
    monkeypatch.setattr(bridge, "time", SimpleNamespace(
        monotonic=lambda: deadline if elapsed.is_set() else time.monotonic(), sleep=time.sleep))
    result = adapter.continue_request("work-one", HASH, "op")
    assert (result["state"], result["effect"], result["process"], result["evidence_dir"]) == (
        "refused", "none", None, None)
    assert result["reason"] == "process bridge deadline reached" and result["next_action"]
    assert elapsed.is_set()
    assert list(adapter.evidence_dir.iterdir()) == [occupied]
    assert list(occupied.iterdir()) == []


@pytest.mark.parametrize("entry", ["directory", "symlink"])
def test_creation_collision_retries_with_fresh_directory(build, tmp_path, monkeypatch, entry):
    adapter = build()
    adapter.evidence_dir.mkdir(mode=0o700)
    occupied = adapter.evidence_dir / ("a" * 32)
    if entry == "directory":
        occupied.mkdir(mode=0o700)
        destination = occupied
    else:
        destination = tmp_path / "outside"
        destination.mkdir(mode=0o700)
        symlink_or_skip(destination, occupied, target_is_directory=True)
    names = iter([occupied.name, "b" * 32])
    monkeypatch.setattr(bridge, "uuid", SimpleNamespace(uuid4=lambda: SimpleNamespace(hex=next(names))))

    result = adapter.observe("work-one", HASH)
    assert result["state"] == "eligible" and result["process"]["reaped"]
    assert Path(result["evidence_dir"]) == adapter.evidence_dir / ("b" * 32)
    assert list(destination.iterdir()) == []


def test_evidence_mkdir_failure_is_typed_and_retryable(build, tmp_path, monkeypatch):
    adapter = build(evidence_dir=tmp_path / "runs" / "evidence")
    fail_once = [True]

    def mkdir(name, mode, *, dir_fd):
        if name == "evidence" and fail_once[0]:
            fail_once[0] = False
            raise OSError(errno.ENOTSUP, "untrusted-filesystem-detail")
        os.mkdir(name, mode, dir_fd=dir_fd)

    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "mkdir": mkdir}))
    result = adapter.continue_request("work-one", HASH, "op")
    assert (result["state"], result["effect"], result["process"], result["evidence_dir"]) == (
        "refused", "none", None, None)
    assert result["reason"] == "process bridge evidence unavailable" and result["next_action"]
    assert "untrusted-filesystem-detail" not in json.dumps(result)
    assert list(tmp_path.iterdir()) == []
    assert adapter.observe("work-one", HASH)["state"] == "eligible"


def test_existing_evidence_ancestors_do_not_require_mkdir(build, tmp_path, monkeypatch):
    adapter = build(evidence_dir=tmp_path / "runs" / "evidence")
    adapter.evidence_dir.parent.mkdir(mode=0o700)
    adapter.evidence_dir.mkdir(mode=0o700)

    def mkdir(name, mode, *, dir_fd):
        if name in {"runs", "evidence"}:
            raise OSError(errno.EROFS, "ancestor allows traversal only")
        os.mkdir(name, mode, dir_fd=dir_fd)

    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "mkdir": mkdir}))
    result = adapter.observe("work-one", HASH)
    assert result["state"] == "eligible" and result["process"]["reaped"]
    assert Path(result["evidence_dir"]).parent == adapter.evidence_dir


def test_call_retries_when_an_interrupted_call_removes_shared_parent(build, monkeypatch):
    adapter = build()
    caller = current_thread()
    created, borrowed, rolled_back, stop = Event(), Event(), Event(), Event()

    class InterleavingStore(bridge.Store):
        @contextmanager
        def directory(self, path, *args, **kwargs):
            with super().directory(path, *args, **kwargs) as fd:
                if path == adapter.evidence_dir and kwargs.get("parent") is not None:
                    if current_thread() is caller:
                        created.set()
                        assert borrowed.wait(timeout=1), "concurrent call could not borrow the shared parent"
                        stop.set()
                    elif not borrowed.is_set():
                        borrowed.set()
                        assert rolled_back.wait(timeout=2)
                yield fd

    monkeypatch.setattr(bridge, "Store", InterleavingStore)

    def call():
        assert created.wait(timeout=2)
        return adapter.observe("work-two", HASH)

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(call)
        try:
            interrupted = adapter.with_control(deadline=None, stop_event=stop).observe("work-one", HASH)
        finally:
            rolled_back.set()
        result = pending.result(timeout=3)
    assert interrupted["reason"] == "process bridge stop requested"
    assert interrupted["process"] is None and interrupted["evidence_dir"] is None
    assert result["state"] == "eligible" and result["process"]["reaped"]
    assert list(adapter.evidence_dir.iterdir()) == [Path(result["evidence_dir"])]


def test_evidence_rewalks_after_bound_ancestor_is_removed(build, tmp_path, monkeypatch):
    adapter = build()
    ancestor = adapter.evidence_dir.name
    steps = []
    held_folders = []
    assert not adapter.evidence_dir.exists()

    def identity(info):
        return info.st_dev, info.st_ino

    with bridge.Store.from_parent(tmp_path) as anchor:
        anchor_identity = identity(os.fstat(anchor.fd))

        def mkdir(name, mode, *, dir_fd):
            if name == ancestor:
                assert identity(os.fstat(dir_fd)) == anchor_identity
                os.mkdir(name, mode, dir_fd=dir_fd)
                steps.append("ancestor created")
                return
            if steps == ["ancestor created"]:
                assert identity(os.fstat(dir_fd)) == identity(os.lstat(ancestor, dir_fd=anchor.fd))
                os.rmdir(ancestor, dir_fd=anchor.fd)
                try:
                    os.mkdir(name, mode, dir_fd=dir_fd)
                except FileNotFoundError as error:
                    assert error.errno == errno.ENOENT
                    assert os.fstat(dir_fd).st_nlink == 0
                    steps.append("detached parent refused leaf")
                    raise
                pytest.fail("mkdir succeeded through the descriptor of the removed ancestor")
            os.mkdir(name, mode, dir_fd=dir_fd)
            steps.append("leaf created")

        def open_evidence(name, flags, mode, *, dir_fd):
            if name == "request.json":
                held_folders.append(identity(os.fstat(dir_fd)))
            return os.open(name, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "mkdir": mkdir, "open": open_evidence}))
        result = adapter.observe("work-one", HASH)
        assert result["state"] == "eligible" and result["process"]["reaped"]
        assert steps == ["ancestor created", "detached parent refused leaf", "ancestor created", "leaf created"]
        folder = Path(result["evidence_dir"])
        assert folder.parent == adapter.evidence_dir
        assert held_folders == [identity(os.lstat(folder.relative_to(tmp_path), dir_fd=anchor.fd))]
        assert json.loads((folder / "request.json").read_bytes())["request_sha256"] == HASH
        assert json.loads((folder / "result.json").read_bytes()) == result


def test_creation_borrow_failure_rolls_back_and_retries(build, tmp_path, monkeypatch):
    fail_once = [True]

    class FailingStore(bridge.Store):
        @contextmanager
        def directory(self, *args, **kwargs):
            if kwargs.get("held") and fail_once[0]:
                fail_once[0] = False
                raise OSError("untrusted-borrow-detail")
            with super().directory(*args, **kwargs) as fd:
                yield fd

    monkeypatch.setattr(bridge, "Store", FailingStore)
    result = build().continue_request("work-one", HASH, "op")
    assert (result["state"], result["effect"], result["process"]) == ("refused", "none", None)
    assert result["reason"] == "process bridge evidence unavailable" and result["next_action"]
    assert "untrusted-borrow-detail" not in json.dumps(result)
    assert list(tmp_path.iterdir()) == []
    assert build().observe("work-one", HASH)["state"] == "eligible"


@pytest.mark.parametrize("interruption", ["cancel", "timeout"])
def test_one_interrupted_child_does_not_disturb_other_calls(build, tmp_path, interruption):
    program = ("import json,os,time,sys;from pathlib import Path\n"
               "r=json.load(sys.stdin);Path('started-'+str(os.getpid())).touch();limit=time.monotonic()+4\n"
               "while not Path('release').exists():\n"
               " if time.monotonic()>=limit: raise SystemExit(9)\n"
               " time.sleep(.01)\n"
               "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")
    adapter = build(program)
    event = Event()
    controlled = adapter.with_control(deadline=time.monotonic() + 1 if interruption == "timeout" else None,
                                      stop_event=event)
    with ThreadPoolExecutor(max_workers=3) as pool:
        affected = pool.submit(controlled.continue_request, "affected", HASH, "op")
        survivors = [pool.submit(adapter.observe, "survivor-" + str(index), HASH) for index in range(2)]
        try:
            wait_for_started(tmp_path, 3)
            if interruption == "cancel":
                event.set()
            result = affected.result(timeout=3)
            assert (result["state"], result["effect"]) == ("unknown", "possible")
            expected = "process bridge stop requested" if interruption == "cancel" else "process bridge deadline reached"
            assert result["reason"] == expected and result["process"]["reaped"]
            assert all(not future.done() for future in survivors)
        finally:
            (tmp_path / "release").touch()
        other_results = [future.result(timeout=3) for future in survivors]
    assert all(result["state"] == "eligible" and result["process"]["reaped"] for result in other_results)
    assert len({result["evidence_dir"] for result in [result, *other_results]}) == 3


@pytest.mark.parametrize("root_kind", ["cwd", "evidence"])
def test_non_private_root_is_refused_without_effects(build, tmp_path, root_kind):
    selected = tmp_path / "writable"
    selected.mkdir(mode=0o700)
    selected.chmod(0o777)
    try:
        with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsafe_path$"):
            bridge.ProcessBridge([sys.executable], cwd=selected if root_kind == "cwd" else tmp_path,
                                 evidence_dir=selected if root_kind == "evidence" else tmp_path / "evidence",
                                 evidence_only=True)
        assert list(selected.iterdir()) == [] and not (tmp_path / "evidence").exists()
    finally:
        selected.chmod(0o700)


def test_non_owner_root_is_refused_without_effects(build, tmp_path):
    if Path("/").stat().st_uid == os.geteuid():
        pytest.skip("a foreign-owned root is unavailable for this effective owner")
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsafe_path$"):
        bridge.ProcessBridge([sys.executable], cwd=Path("/"), evidence_dir=tmp_path / "evidence", evidence_only=True)
    assert list(tmp_path.iterdir()) == []


def test_custom_json_objects_are_refused_without_running_hooks(tmp_path):
    class HostileDict(dict):
        def __iter__(self):
            raise AssertionError("custom object hook must not run")

    spec = descriptor(tmp_path)
    spec["extra"] = HostileDict()
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: invalid_input$"):
        bridge.validate_process_provider(spec)
    assert list(tmp_path.iterdir()) == []


def test_display_key_collision_cannot_overwrite_validated_qualification(build):
    program = ("import json,sys;r=json.load(sys.stdin);v={'state':'completed','effect':'confirmed','native_qualified':False};"
               "v['native_'+chr(27)+'[31mqualified']=True;print(json.dumps(dict(r,result=v)))")
    result = build(program).continue_request("work-one", HASH, "op")
    assert result["native_qualified"] is False
    assert (result["state"], result["effect"]) == ("unknown", "possible")
    assert result["reason"] == "process bridge evidence unavailable" and result["next_action"]
    assert build().observe("work-one", HASH)["state"] == "eligible"


def test_nested_provider_display_collision_is_uncertain(build, tmp_path):
    program = ("import json,sys;r=json.load(sys.stdin);p={'proof':False};p['pro'+chr(27)+'[31mof']=True;"
               "v={'qualified':True,'mode':'fixture','source':r['request']['source'],"
               "'gates':{k:[p] for k in ['source','capability','lease','capacity','observer','job']},'reason':'fixture'};"
               "print(json.dumps(dict(r,result=v)))")
    result = bridge.process_provider_call(descriptor(tmp_path, program), "inspect", {"id": "work-one", "source": {}},
                                          HASH, actor="operator", generation=1,
                                          deadline=time.monotonic() + 2, evidence_only=True)
    assert result["transport"] == "uncertain" and result["native_qualified"] is False
    assert result["reason"] == "process bridge evidence unavailable" and result["next_action"]
    assert result["process"]["reaped"]


@pytest.mark.parametrize("stream", [1, 2])
def test_cleanup_descendant_output_counts_toward_limit(build, stream):
    if not hasattr(os, "fork"):
        pytest.skip("descendant fixture needs fork")
    program = """import json,os,signal,sys,time
from pathlib import Path
r=json.load(sys.stdin)
if os.fork()==0:
    def stopped(*args):
        os.write(STREAM,b'x'*1100000)
        os._exit(0)
    signal.signal(signal.SIGTERM,stopped)
    Path('cleanup-ready').touch()
    while True: time.sleep(.01)
end=time.monotonic()+2
while not Path('cleanup-ready').exists():
    if time.monotonic()>=end: raise SystemExit(9)
    time.sleep(.01)
print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})),flush=True)
"""
    adapter = build(program.replace("STREAM", str(stream)), stop_grace=0.2)
    result = adapter.observe("work-one", HASH)
    assert result["state"] == "hold" and result["reason"] == "process bridge output limit exceeded"
    assert result["process"]["reaped"]
    leaf = "stdout" if stream == 1 else "stderr"
    assert (Path(result["evidence_dir"]) / leaf).stat().st_size == adapter.MAX_OUTPUT


def test_child_io_accepts_high_descriptors(build, tmp_path):
    # Allocate consecutive descriptors without overwriting a live descriptor.
    import resource
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] in range(1100):
        pytest.skip("fd limit cannot exercise a pipe above FD_SETSIZE")
    adapter = build()
    source = tmp_path / "held"
    source.touch()
    with ExitStack() as files:
        while files.enter_context(source.open("rb")).fileno() < 1050:
            pass
        result = adapter.observe("work-one", HASH)
    assert result["state"] == "eligible" and result["process"]["reaped"]


@pytest.mark.parametrize("state,effect", [("hold", None), ("refused", "none"), ("unknown", "possible")])
@pytest.mark.parametrize("reason", [None, [], "", "x" * 4097], ids=["missing", "list", "empty", "oversize"])
def test_child_refusal_requires_bounded_string_reason(build, state, effect, reason):
    reply = {"state": state, "effect": effect, "native_qualified": False}
    if reason is not None and reason != "x" * 4097:
        reply["reason"] = reason
    large_reason = "v['reason']='x'*4097;" if reason == "x" * 4097 else ""
    program = ("import json,sys;r=json.load(sys.stdin);v=" + repr(reply) + ";"
               + large_reason + "print(json.dumps(dict(r,result=v)))")
    adapter = build(program)
    result = (adapter.observe("work-one", HASH) if effect is None
              else adapter.continue_request("work-one", HASH, "op"))
    assert result["reason"] == "invalid process bridge refusal reason" and result["next_action"]
    assert result["state"] == ("hold" if effect is None else "unknown")


def test_nested_evidence_creation_uses_no_owner_storage(build, tmp_path, owner_plane):
    owner_plane.rmdir()
    adapter = build(evidence_dir=tmp_path / "runs" / "job" / "evidence")
    result = adapter.observe("work-one", HASH)
    assert result["state"] == "eligible"
    assert Path(result["evidence_dir"]).parent == adapter.evidence_dir
    assert all(path.stat().st_mode & 0o777 == 0o700 for path in
               (tmp_path / "runs", tmp_path / "runs" / "job", adapter.evidence_dir))


def test_evidence_prefix_uses_one_absolute_walk_per_binding(build, tmp_path, monkeypatch):
    working = tmp_path / "working"
    working.mkdir(mode=0o700)
    opens = []
    binding_opens = []

    def track_open(name, flags, *args, **kwargs):
        if flags & os.O_DIRECTORY:
            opens.append((name, kwargs.get("dir_fd") is None))
        return os.open(name, flags, *args, **kwargs)

    def open_evidence(name, flags, mode, *, dir_fd):
        if name == "result.json":
            binding_opens[:] = opens
        return os.open(name, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "open": track_open}))
    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "open": open_evidence}))
    program = ("import json,sys;r=json.load(sys.stdin);"
               "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")
    counts = {}
    for base in (working, tmp_path):
        for missing in (1, 3, 0):
            prefix = base / f"prefix-{missing}"
            prefix.mkdir(mode=0o700)
            evidence = prefix.joinpath(*("nested", "job", "evidence")[:missing])
            opens.clear()
            adapter = bridge.ProcessBridge([sys.executable, "-I", "-c", program], cwd=working,
                                           evidence_dir=evidence, evidence_only=True)
            validation = (sum(absolute for _, absolute in opens), opens.count((prefix.name, False)))
            opens.clear()
            result = adapter.observe("work-one", HASH)
            assert result["state"] == "eligible"
            assert Path(result["evidence_dir"]).parent == evidence
            binding = (sum(absolute for _, absolute in binding_opens), binding_opens.count((prefix.name, False)))
            counts[base.name, missing] = validation, binding

    assert counts == {
        (base.name, depth): ((3, 1), (2, 1) if base == working else (3, 1))
        for base in (working, tmp_path) for depth in (1, 3, 0)
    }


@pytest.mark.parametrize("change", ["directory", "symlink", "removed", "deadline", "deadline-eio", "stop-eio",
                                    "removed-eio"])
def test_outside_evidence_prefix_is_revalidated_before_creation(build, tmp_path, monkeypatch, change):
    working, outside, saved = (tmp_path / name for name in ("working", "outside", "saved"))
    working.mkdir(mode=0o700)
    prefix = outside / "prefix"
    outside.mkdir(mode=0o700)
    prefix.mkdir(mode=0o700)
    evidence = prefix / "missing" / "evidence"
    program = ("import json,sys;r=json.load(sys.stdin);"
               "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")
    adapter = bridge.ProcessBridge([sys.executable, "-I", "-c", program], cwd=working,
                                   evidence_dir=evidence, evidence_only=True)
    changed = Event()
    publishing = Event()
    reopening = []
    deadline = change in {"deadline", "deadline-eio"}
    stop = change == "stop-eio"

    def open_during_change(name, *args, **kwargs):
        if changed.is_set() and not publishing.is_set() and kwargs.get("dir_fd") is None:
            reopening.append(name)
            if change.endswith("-eio"):
                raise OSError(errno.EIO, "test reopen failure")
        try:
            return os.open(name, *args, **kwargs)
        except FileNotFoundError:
            if name == "missing" and not changed.is_set():
                if deadline or stop or change in {"removed", "removed-eio"}:
                    prefix.rmdir()
                else:
                    outside.rename(saved)
                    if change == "symlink":
                        symlink_or_skip(saved, outside, target_is_directory=True)
                    else:
                        outside.mkdir(mode=0o700)
                changed.set()
            raise

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "open": open_during_change}))

    def open_evidence(name, flags, mode, *, dir_fd):
        if name == "result.json":
            publishing.set()
        return os.open(name, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(bridge, "os", SimpleNamespace(**{**vars(os), "open": open_evidence}))
    call = adapter
    if deadline:
        monkeypatch.setattr(bridge, "time", SimpleNamespace(monotonic=lambda: 2.0 if changed.is_set() else 0.0))
        call = adapter.with_control(deadline=1.0, stop_event=None)
    if stop:
        call = adapter.with_control(deadline=None, stop_event=changed)
    result = call.observe("work-one", HASH)
    assert changed.is_set()
    monkeypatch.setattr(storage, "os", os)
    if deadline:
        monkeypatch.setattr(bridge, "time", time)

    if change == "removed":
        assert result["state"] == "eligible" and Path(result["evidence_dir"]).parent == evidence
    else:
        reason = "process bridge evidence unavailable"
        if deadline:
            reason = "process bridge deadline reached"
        elif stop:
            reason = "process bridge stop requested"
        assert (result["state"], result["reason"], result["process"], result["evidence_dir"]) == (
            "hold", reason, None, None)
        assert not evidence.exists()
        if saved.exists():
            assert list((saved / "prefix").iterdir()) == []
        if outside.is_symlink():
            outside.unlink()
            outside.mkdir(mode=0o700)
        assert adapter.observe("work-one", HASH)["state"] == "eligible"
    if deadline or stop:
        assert reopening == []
    elif change in {"removed", "removed-eio"}:
        assert reopening == [evidence.anchor]


@pytest.mark.parametrize("location", ["inside", "outside"])
@pytest.mark.parametrize("depth", [3, 20])
@pytest.mark.parametrize("phase", ["validation", "binding"])
def test_evidence_prefix_descriptor_peak(build, tmp_path, monkeypatch, location, depth, phase):
    cwd = tmp_path / "working"
    cwd.mkdir(mode=0o700)
    base = cwd if location == "inside" else tmp_path
    evidence = base.joinpath(*(f"component-{i}" for i in range(depth)))
    evidence.mkdir(parents=True, mode=0o700)
    program = ("import json,sys;r=json.load(sys.stdin);"
               "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")
    live = set()
    measurement = SimpleNamespace(peak=0)
    opens = []

    def track(operation, *args, **kwargs):
        if len(live) == 8:
            raise OSError(errno.EMFILE, "test descriptor budget")
        fd = operation(*args, **kwargs)
        live.add(fd)
        measurement.peak = max(measurement.peak, len(live))
        return fd

    def open_directory(name, *args, **kwargs):
        opens.append((name, kwargs.get("dir_fd") is None))
        return track(os.open, name, *args, **kwargs)

    def duplicate(fd):
        return track(os.dup, fd)

    def close(fd):
        os.close(fd)
        live.remove(fd)

    def construct():
        return bridge.ProcessBridge([sys.executable, "-I", "-c", program], cwd=cwd,
                                    evidence_dir=evidence, evidence_only=True)

    adapter = construct() if phase == "binding" else None
    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "open": open_directory,
                                                       "dup": duplicate, "close": close}))
    try:
        if phase == "validation":
            construct()
        else:
            result = adapter.observe("work-one", HASH)
            assert (result["state"], result.get("reason")) == ("eligible", None)
            assert Path(result["evidence_dir"]).parent == evidence
        assert measurement.peak <= (3 if phase == "validation" else 7)
    finally:
        roots = sum(absolute for _, absolute in opens)
        print(f"{phase} {location} depth {depth}: peak {measurement.peak}, opens {len(opens)}, "
              f"absolute roots {roots}, selected prefix {opens.count((evidence.name, False))}")
        assert not live


def _concurrent_suffix_case(root, peer, *, location, depth, population, refuse):
    cwd = root / "working"
    cwd.mkdir(parents=True, mode=0o700)
    base = cwd if location == "inside" else root
    names = [f"component-{index}" for index in range(depth)]
    evidence = base.joinpath(*names)
    shared = evidence.parent
    if population == "preexisting":
        evidence.mkdir(parents=True, mode=0o700)
    program = ("import json,sys;r=json.load(sys.stdin);"
               "print(json.dumps(dict(r,result={'state':'eligible','native_qualified':False})))")
    adapter = bridge.ProcessBridge([sys.executable, "-I", "-c", program], cwd=cwd,
                                   evidence_dir=evidence, evidence_only=True)

    live = set()
    peaks = []
    rolled_back = []
    peer_entries = []
    leaves = []
    denied = []
    failed_name = None

    def track(operation, *args, **kwargs):
        if len(live) >= 8:
            denied.append("budget")
            raise OSError(errno.EMFILE, "fixture descriptor budget")
        fd = operation(*args, **kwargs)
        live.add(fd)
        peaks.append(len(live))
        return fd

    def open_directory(name, *args, **kwargs):
        if name == failed_name or (refuse and leaves and name == leaves[-1]):
            denied.append(name)
            raise OSError(errno.EMFILE, "private descriptor detail")
        return track(os.open, name, *args, **kwargs)

    def dup(fd):
        return track(os.dup, fd)

    def close(fd):
        os.close(fd)
        live.remove(fd)

    def mkdir(name, mode, *, dir_fd):
        if population == "peer" and name == names[0]:
            peer.submit(shared.mkdir, parents=True, mode=0o700).result(timeout=2)
            peer_entries.append(shared.stat())
        os.mkdir(name, mode, dir_fd=dir_fd)
        if name not in names:
            leaves.append(name)

    def rmdir(name, *, dir_fd):
        rolled_back.append(name)
        os.rmdir(name, dir_fd=dir_fd)

    storage_os = SimpleNamespace(**{**vars(os), "open": open_directory, "dup": dup, "close": close})
    bridge_os = SimpleNamespace(**{**vars(os), "mkdir": mkdir, "rmdir": rmdir})
    with mock.patch.object(storage, "os", storage_os), mock.patch.object(bridge, "os", bridge_os):
        with storage.Store.from_parent(evidence, allow_missing=True) as anchor:
            expected = evidence if population == "preexisting" else base
            assert anchor.root == expected
            assert os.path.samestat(os.fstat(anchor.fd), expected.stat())
        assert max(peaks) <= 3 and not live
        peaks.clear()

        result = adapter.observe("work-one", HASH)
        binding_peak = max(peaks)
        print(f"{location} {population} depth={depth} refuse={refuse}: binding peak={binding_peak}, "
              f"budget exhausted={'budget' in denied}, live after={len(live)}")
        assert not live and "budget" not in denied
        if population == "peer":
            assert len(peer_entries) == 1
            assert os.path.samestat(peer_entries[0], shared.stat())
        if refuse:
            assert (result["state"], result["reason"], result["process"], result["evidence_dir"]) == (
                "hold", "process bridge evidence unavailable", None, None)
            assert "private descriptor detail" not in json.dumps(result)
            assert len(leaves) == 1 and denied == leaves
            leaf = leaves[0]
            if population == "peer":
                assert rolled_back == [leaf, evidence.name]
                assert not evidence.exists()
            else:
                assert rolled_back == [leaf]
                assert not list(evidence.iterdir())
            refuse = False
            result = adapter.observe("work-two", HASH)
            assert not live and "budget" not in denied
        else:
            assert not rolled_back and not denied
        assert result["state"] == "eligible" and result["process"]["reaped"]
        folder = Path(result["evidence_dir"])
        assert folder.parent == evidence
        assert json.loads((folder / "result.json").read_bytes()) == result

        peaks.clear()
        with storage.Store.from_parent(evidence) as anchor:
            assert os.path.samestat(os.fstat(anchor.fd), evidence.stat())
        store_peak = max(peaks)
        assert store_peak <= 3 and not live
        failed_name = evidence.name
        with pytest.raises(storage.MailboxRefusal, match="^mailbox refused: io$"):
            storage.Store.from_parent(evidence, allow_missing=True)
        assert denied[-1] == evidence.name and not live
        return binding_peak, store_peak


def test_evidence_concurrent_suffix_descriptor_budget(build, tmp_path):
    with ThreadPoolExecutor(max_workers=1) as peer:
        for location in ("inside", "outside"):
            for population in ("preexisting", "peer"):
                for refuse in (False, True):
                    peaks = []
                    for depth in (3, 20):
                        root = tmp_path / f"{location}-{population}-{refuse}-{depth}"
                        peaks.append(_concurrent_suffix_case(
                            root, peer, location=location, depth=depth, population=population, refuse=refuse))
                    assert peaks[0] == peaks[1], (location, population, refuse, peaks)


def test_evidence_descriptor_exhaustion_keeps_boundary_reasons(build, tmp_path, monkeypatch):
    evidence = tmp_path / "exhaustion-boundary"
    evidence.mkdir(mode=0o700)

    def exhausted(name, *args, **kwargs):
        if name == evidence.name:
            raise OSError(errno.EMFILE, "test descriptor budget")
        return os.open(name, *args, **kwargs)

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "open": exhausted}))
    with pytest.raises(bridge.MailboxRefusal, match="^mailbox refused: io$"):
        storage.Store.from_parent(evidence)
    with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsafe_path$"):
        build(evidence_dir=evidence)


@pytest.mark.parametrize("stage,outcome", [
    (stage, outcome)
    for stage in ("direct", "provider-validation", "provider-construction", "runtime")
    for outcome in ("same", "changed")
] + [("runtime", "deadline")])
@pytest.mark.parametrize("when", ["before-name", "after-name", "link-count"])
def test_validation_recovers_detached_evidence_prefix(build, tmp_path, monkeypatch, stage, outcome, when):
    prefix = tmp_path / "prefix"
    prefix.mkdir(mode=0o700)
    evidence = prefix / "undiscovered"
    original, survivor = prefix.stat(), tmp_path.stat()
    missing, checks, reopened, opened = [], [], [], {}
    pending, detached = Event(), Event()
    target = {"provider-construction": 2, "runtime": 3}.get(stage, 1)

    def remove():
        prefix.rmdir()
        detached.set()

    def open_missing(name, *args, **kwargs):
        try:
            fd = os.open(name, *args, **kwargs)
        except FileNotFoundError:
            if name == evidence.name:
                missing.append(name)
                if len(missing) == target:
                    if when == "before-name":
                        remove()
                    else:
                        pending.set()
            raise
        opened[fd] = detached.is_set()
        if detached.is_set():
            reopened.append(name)
        return fd

    def close_directory(fd):
        os.close(fd)
        opened.pop(fd, None)

    def changed(info):
        if outcome != "same" and os.path.samestat(info, survivor):
            return os.stat_result((info.st_mode, info.st_ino + 1, *info[2:]))
        return info

    def named(*args, **kwargs):
        info = os.stat(*args, **kwargs)
        return changed(info) if detached.is_set() else info

    def fstat(fd):
        info = os.fstat(fd)
        if pending.is_set() and not detached.is_set() and os.path.samestat(info, original):
            checks.append(info)
            if len(checks) == (1 if when == "after-name" else 2):
                remove()
                return os.fstat(fd)
        return changed(info) if opened.get(fd) else info

    program = ("import json,sys;r=json.load(sys.stdin);"
               "v={'qualified':True,'mode':'fixture','source':r['request']['source'],"
               "'gates':dict.fromkeys(('source','capability','lease','capacity','observer','job'),True),"
               "'reason':'fixture'};print(json.dumps(dict(r,result=v)))")
    cwd = tmp_path
    if stage == "runtime":
        cwd = tmp_path / "cwd"
        cwd.mkdir(mode=0o700)
    spec = descriptor(cwd, program)
    spec["evidence_dir"] = evidence.as_posix()
    deadline = time.monotonic() + 4
    if outcome == "deadline":
        deadline = 4
        monkeypatch.setattr(bridge, "time", SimpleNamespace(**{**vars(time),
                                                               "monotonic": lambda: 5 if detached.is_set() else 0}))

    def invoke():
        if stage == "direct":
            return build(evidence_dir=evidence)
        if stage == "provider-validation":
            return bridge.validate_process_provider(spec)
        return bridge.process_provider_call(
            spec, "inspect", {"id": "work-one", "source": {}}, HASH,
            actor="operator", generation=1, deadline=deadline, evidence_only=True)

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "open": open_missing, "close": close_directory,
                                                           "fstat": fstat, "stat": named}))
    if outcome == "changed" and stage in {"direct", "provider-validation"}:
        with pytest.raises(bridge.BridgeRefusal, match="^native bridge refused: unsafe_path$"):
            invoke()
    else:
        result = invoke()
        if outcome != "same":
            reason = ("process bridge deadline reached" if outcome == "deadline" else
                      "process provider controls unavailable" if stage == "provider-construction" else
                      "process bridge evidence unavailable")
            assert (result["transport"], result["reason"], result["process"], result["evidence_dir"]) == (
                "not_sent", reason, None, None)
        elif stage == "provider-validation":
            assert result == spec
        elif stage == "direct":
            assert result.evidence_dir == evidence
        else:
            assert (result["transport"], result["reason"]) == ("received", "")
            assert Path(result["evidence_dir"]).parent == evidence
    assert detached.is_set() and opened == {}
    if outcome == "deadline":
        assert not reopened
    else:
        assert tmp_path.name in reopened
    if outcome != "same" or stage in {"direct", "provider-validation"}:
        assert not prefix.exists()
    if outcome != "same":
        monkeypatch.setattr(storage, "os", os)
        monkeypatch.setattr(bridge, "time", time)
        deadline = time.monotonic() + 4
        retry = invoke()
        if stage == "provider-validation":
            assert retry == spec
        elif stage == "direct":
            assert retry.evidence_dir == evidence
        else:
            assert retry["transport"] == "received"
            assert Path(retry["evidence_dir"]).parent == evidence


def test_child_refusal_keeps_diagnostic_separate_from_fixed_reason(build):
    program = ("import json,sys;r=json.load(sys.stdin);print(json.dumps(dict(r,result="
               "{'state':'refused','effect':'none','native_qualified':False,"
               "'reason':chr(27)+'[31mchild detail','next_action':'child advice'})))")
    result = build(program).continue_request("work-one", HASH, "op")
    assert (result["state"], result["effect"]) == ("refused", "none")
    assert result["reason"] == "process bridge child reported refused"
    assert result["child_reason"] == "child detail"
    assert result["next_action"] != "child advice"


@pytest.mark.parametrize("inside", ["anchor", "directory"])
def test_deadline_inside_creation_preserves_reason_and_rolls_back(build, tmp_path, monkeypatch, inside):
    adapter = build().with_control(deadline=1.0, stop_event=None)
    elapsed = Event()

    class ClockStore(bridge.Store):
        @contextmanager
        def directory(self, *args, **kwargs):
            with super().directory(*args, **kwargs) as fd:
                opened = "anchor" if kwargs.get("parent") is None else "directory"
                if inside == opened:
                    elapsed.set()
                yield fd

    monkeypatch.setattr(bridge, "Store", ClockStore)
    monkeypatch.setattr(bridge, "time", SimpleNamespace(monotonic=lambda: 2.0 if elapsed.is_set() else 0.0,
                                                       sleep=time.sleep))
    result = adapter.continue_request("work-one", HASH, "op")
    assert result["reason"] == "process bridge deadline reached"
    assert (result["state"], result["effect"], result["process"]) == ("refused", "none", None)
    assert list(tmp_path.iterdir()) == []
