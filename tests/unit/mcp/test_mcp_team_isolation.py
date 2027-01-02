"""The repository isolation report uses only the server's owner binding."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import sys
from threading import Barrier, Lock, get_ident
from types import SimpleNamespace

import pytest

from aegis_core import config as mcp_config
from aegis_core import storage_confined, team_isolation_report_config as config, team_roles
from aegis_core import team_isolation_capability as capability
from aegis_core.team_isolation_refusal import refusal
from aegis_mcp import server, tools
from tests.helpers_writer_binding import make_home


_TOOL = "aegis_team_isolation_report"
_HOST = "codex-cli"
_DENIED = ["job:run", "mailbox:dispatch", "merge", "publish_release"]
_MARKER = "fixture-private-detail"
_PROFILES = {
    "reviewer": (["mcp:reports/status", "read"], ["Read", "Grep"]),
    "implementer": (["read", "write-scope"], ["Grep", "Edit"]),
}


def _args(role):
    return {"role": role, "host_kind": _HOST}


def _profile(role):
    return {
        "mcp_tools": ["mcp:reports/status"] if role == "reviewer" else [],
        "prohibited_call_tools": {call: ["mcp:denied/" + call] for call in _DENIED},
        "file_tools": _PROFILES[role][1],
    }


def _host():
    return {"file_tools": {"Read": "read", "Glob": "read", "Grep": "read", "Edit": "write-scope",
                           "Write": "write-scope"},
            "reader_shell": False, "writer_shell": False, "session_helpers": False}


def _success(role):
    labels, files = _PROFILES[role]
    return {"status": "resolved", "code": "resolved", "capabilities": labels,
            "file_tools": files, "prohibited_calls": _DENIED, "uncovered_calls": []}


def _refused(body, code, actor):
    assert body.keys() == {"status", "code", "next_action"}
    assert body["status"] == "refused"
    assert body["code"] == code
    assert body["next_action"].keys() == {"actor", "command"}
    assert body["next_action"]["actor"] == actor
    assert body["next_action"]["command"]
    assert _MARKER not in json.dumps(body)


def _request(method, params=None, request_id=1):
    result = {"jsonrpc": "2.0", "method": method, "id": request_id}
    if params is not None:
        result["params"] = params
    return result


def _params(args, foreign):
    return {"name": _TOOL, "arguments": args,
            "_meta": {"x-codex-turn-metadata": {"workspaces": {str(foreign): {}}}}}


def _call(args, foreign):
    reply = server.handle_request(_request("tools/call", _params(args, foreign)))
    assert reply.keys() == {"jsonrpc", "id", "result"}
    assert reply["id"] == 1
    value = reply["result"]
    assert value.keys() == {"content", "isError"}
    assert len(value["content"]) == 1
    item = value["content"][0]
    assert item.keys() == {"type", "text"} and item["type"] == "text"
    body = json.loads(item["text"])
    assert value["isError"] is (body["status"] == "refused")
    return body


def _direct(args, root=None, *, client_arguments=False):
    return tools.execute_tool(_TOOL, args, isolation_workspace=root, client_arguments=client_arguments)


def _effect_guard():
    """Observe external effects even when the adapter handles the exception."""
    state = {"active": False, "seen": []}

    def audit(event, args):
        if not state["active"]:
            return
        if event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            state["seen"].append(event)
        if (event.startswith(("socket.", "subprocess.")) or event in {
                "os.fork", "os.exec", "os.posix_spawn", "os.system", "os.mkdir", "os.remove", "os.rename",
                "os.rmdir", "os.chmod", "os.chown", "os.link", "os.symlink", "os.truncate", "os.utime",
        }):
            state["seen"].append(event)
        if state["seen"]:
            raise AssertionError("isolation report attempted an external side effect")

    sys.addaudithook(audit)

    @contextmanager
    def no_effects():
        state["active"] = True
        try:
            yield
        finally:
            state["active"] = False
            assert state["seen"] == []

    return no_effects


def _owner_boundary_double(reads, overrides):
    def load(workspace, role, host):
        reads.append((workspace, role, host))
        if role in overrides:
            raise overrides[role]
        return _success(role)

    return load


def _unexpected_discovery(*_args, **_kwargs):
    raise AssertionError("report entered generic workspace discovery")


def _portable_matrix(root, foreign, reads, overrides, capsys):
    _check_arguments_and_binding(root, foreign, reads)
    for role in _PROFILES:
        args = _args(role)
        assert _direct(args, str(root)) == _call(args, foreign) == _call(args, foreign) == _success(role)
        assert reads[-3:] == [(str(root), role, _HOST)] * 3
    _check_refusals_and_retry(root, foreign, overrides, capsys)
    assert capsys.readouterr() == ("", "")


def _check_arguments_and_binding(root, foreign, reads):
    reply = server.handle_request(_request("tools/call", {"name": _TOOL}))
    assert "result" in reply, reply
    assert reply["result"]["isError"] is True
    _refused(json.loads(reply["result"]["content"][0]["text"]), "invalid_arguments", "caller")
    for role in _PROFILES:
        args = _args(role)
        malformed = (None, [], {}, {"role": role}, dict(args, host_kind=None), dict(args, role=True),
                     dict(args, role="a" * 65), dict(args, role="é"), dict(args, host_kind=_HOST + "\n"),
                     dict(args, role=role.upper()), dict(args, role="-" + role),
                     dict(args, host_kind="../" + _HOST), dict(args, **{_MARKER: str(foreign)}))
        malformed += tuple(dict(args, **{key: str(foreign)}) for key in sorted(tools.SERVER_INJECTED))
        for bad in malformed:
            answer = _direct(bad, str(root))
            _refused(answer, "invalid_arguments", "caller")
            assert answer == _call(bad, foreign)
        missing = _direct(args)
        _refused(missing, "report_unavailable", "operator")
        assert missing == _direct(args, str(root), client_arguments=True)
    assert reads == []


def _check_refusals_and_retry(root, foreign, overrides, capsys):
    for role in _PROFILES:
        args = _args(role)
        for code in ("pair_not_configured", "invalid_document", "unsafe_config", "unknown_role", "unknown_host",
                     "unqualified_host", "uncovered_prohibited_calls"):
            error = config.ReportConfigRefusal(code)
            overrides[role] = error
            expected = code if code == "uncovered_prohibited_calls" else "report_unavailable"
            answer = _call(args, foreign)
            _refused(answer, expected, "operator")
            assert answer == _direct(args, str(root))
            if expected == code:
                assert answer == refusal(code)
        assert capsys.readouterr() == ("", "")

        overrides[role] = RuntimeError(_MARKER)
        answer = _call(args, foreign)
        _refused(answer, "internal", "operator")
        assert answer == _direct(args, str(root))
        output = capsys.readouterr()
        assert output.out == ""
        assert output.err == "aegis-mcp: isolation report internal failure\n" * 2
        del overrides[role]
        assert _call(args, foreign) == _success(role)


@pytest.fixture
def owner_declaration(tmp_path, monkeypatch):
    if not storage_confined.descriptor_supported():
        return None
    home = make_home(tmp_path)
    monkeypatch.setattr(config, "_owner_home", lambda: home)
    team_roles.registry()
    return home / ".config" / "aegis" / "team-isolation.json"


def _owner_document(root):
    return {"version": 1, "workspaces": {str(root): {
        "hosts": {_HOST: _host()}, "profiles": {role: {_HOST: _profile(role)} for role in _PROFILES},
    }}}


def _owner_roundtrip(root, foreign, source, no_effects):
    if source is None:
        return
    document = _owner_document(root)
    source.write_text(json.dumps(document), encoding="utf-8")
    before = source.read_bytes()
    with no_effects():
        for role in _PROFILES:
            _refused(_call(dict(_args(role), host_kind="claude-code"), foreign), "report_unavailable", "operator")
    source.write_bytes(b'{"workspaces": "fixture-private-detail"')
    with no_effects():
        for role in _PROFILES:
            _refused(_call(_args(role), foreign), "report_unavailable", "operator")
    for role in _PROFILES:
        del document["workspaces"][str(root)]["profiles"][role][_HOST]["prohibited_call_tools"]["merge"]
    source.write_text(json.dumps(document), encoding="utf-8")
    with no_effects():
        for role in _PROFILES:
            args = _args(role)
            assert _call(args, foreign) == _direct(args, str(root)) == refusal("uncovered_prohibited_calls")
    source.write_bytes(before)
    with no_effects():
        for role in _PROFILES:
            assert _call(_args(role), foreign) == _success(role)
        assert source.read_bytes() == before


def _wire_stream(args, foreign):
    frames = [_request("initialize"), _request("tools/list", request_id=2),
              _request("tools/call", _params(args, foreign), request_id=3)]
    return io.StringIO("".join(json.dumps(frame) + "\n" for frame in frames))


def _wire_report(capsys):
    inventory = Path(__file__).resolve().parents[3] / "tests" / "contract" / "mcp_tools.json"
    expected = json.loads(inventory.read_text(encoding="utf-8"))
    text = json.dumps(_success("reviewer"), separators=(",", ":"))
    assert server.run_stdio_server() == 0
    captured = capsys.readouterr()
    replies = captured.out.splitlines()
    assert replies[1:] == [
        json.dumps({"jsonrpc": "2.0", "id": 2, "result": expected}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "result": {
            "content": [{"type": "text", "text": text}], "isError": False,
        }}),
    ]
    assert tools.is_known_tool(_TOOL)
    assert captured.err == ""


@pytest.fixture
def report_server(tmp_path, monkeypatch):
    root, foreign = (tmp_path / "repo").resolve(), (tmp_path / _MARKER).resolve()
    for workspace in (root, foreign):
        (workspace / ".aegis").mkdir(parents=True)
    environ = {"AEGIS_WORKSPACE": str(foreign / ".." / root.name)}
    monkeypatch.setattr(server, "os", SimpleNamespace(environ=environ, getcwd=lambda: str(foreign),
                                                     PathLike=os.PathLike, fspath=os.fspath, path=os.path))
    monkeypatch.setattr(mcp_config, "os", SimpleNamespace(environ=environ))
    monkeypatch.setattr(server, "_bind", _unexpected_discovery)
    monkeypatch.setattr(server, "_attested", _unexpected_discovery)
    try:
        yield root, foreign, environ
    finally:
        server._start({})


def _start_repository(environ=None):
    server._start(environ)
    assert "result" in server.handle_request(_request("initialize"))


def _seed_binding(root, foreign, reads):
    _start_repository({"AEGIS_WORKSPACE": str(root)})
    reads.clear()
    for role in _PROFILES:
        assert _call(_args(role), foreign) == _success(role)
    assert reads == [(str(root), role, _HOST) for role in _PROFILES]
    reads.clear()


def _assert_unbound(root, foreign, reads):
    for role in _PROFILES:
        answer = _call(_args(role), foreign)
        _refused(answer, "report_unavailable", "operator")
        assert answer == _direct(_args(role))
    assert reads == []
    _seed_binding(root, foreign, reads)


def test_repository_isolation_report_boundaries(report_server, monkeypatch, capsys, owner_declaration):
    root, foreign, environ = report_server
    args = _args("reviewer")
    no_effects = _effect_guard()
    reads, overrides = [], {}
    load_report = config.load_resolved_report
    recording_reader = _owner_boundary_double(reads, overrides)
    _start_repository()
    environ["AEGIS_WORKSPACE"] = str(foreign)
    monkeypatch.setattr(config, "load_resolved_report", recording_reader)
    monkeypatch.setattr(server, "_host_roots", (str(foreign),))
    with no_effects():
        _portable_matrix(root, foreign, reads, overrides, capsys)
    monkeypatch.setattr(config, "load_resolved_report", load_report)
    _owner_roundtrip(root, foreign, owner_declaration, no_effects)
    monkeypatch.setattr(config, "load_resolved_report", recording_reader)
    _seed_binding(root, foreign, reads)
    _start_repository({"AEGIS_WORKSPACE": str(root / "missing")})
    capsys.readouterr()
    with no_effects():
        _assert_unbound(root, foreign, reads)
        assert capsys.readouterr() == ("", "")
        _start_repository({})
        _assert_unbound(root, foreign, reads)
    monkeypatch.setattr(server, "sys", SimpleNamespace(stdin=_wire_stream(args, foreign), stderr=sys.stderr))
    monkeypatch.setattr(server, "harden_process", lambda: False)
    environ["AEGIS_WORKSPACE"] = str(root)
    _wire_report(capsys)
    assert reads == [(str(root), "reviewer", _HOST)]
    reads.clear()
    assert server.handle_request(_request("tools/list"))["error"]["code"] == -32002
    server.handle_request(_request("initialize"))
    with no_effects():
        _assert_unbound(root, foreign, reads)


@pytest.mark.parametrize("missing", ["probe", "nofollow-stat"])
def test_repository_isolation_report_unsupported_descriptors(report_server, monkeypatch, capsys, missing):
    root, foreign, _environ = report_server
    lookups = []
    if missing == "probe":
        monkeypatch.setattr(storage_confined, "checked_read_supported", lambda: False)
    else:
        view = SimpleNamespace(**{**vars(os), "supports_follow_symlinks": os.supports_follow_symlinks - {os.stat}})
        monkeypatch.setattr(storage_confined, "os", view)
    monkeypatch.setattr(config, "_owner_home", lambda: lookups.append("home"))
    _start_repository()
    no_effects = _effect_guard()
    with no_effects():
        for role in _PROFILES:
            answer = _call(_args(role), foreign)
            _refused(answer, "report_unavailable", "operator")
            assert answer == _direct(_args(role), str(root))
    assert lookups == []
    assert capsys.readouterr() == ("", "")


def _field_variants():
    denied = _profile("reviewer")["prohibited_call_tools"]
    return {
        "mcp_tools": ([False], ["shell"]),
        "file_tools": ([False], ["Unadmitted"]),
        "prohibited_call_tools": (dict(denied, merge=[False]), dict(denied, merge=["invalid label"])),
    }


@pytest.mark.parametrize("role", _PROFILES)
def test_repository_isolation_report_refusal_parity(report_server, owner_declaration, capsys, role):
    if owner_declaration is None:
        pytest.skip("requires descriptor-relative no-follow storage")
    root, foreign, _environ = report_server
    _start_repository()
    document = _owner_document(root)
    original = json.dumps(document).encode("utf-8")
    profile = document["workspaces"][str(root)]["profiles"][role][_HOST]
    args = _args(role)
    no_effects = _effect_guard()
    for field, variants in _field_variants().items():
        repair = []
        replies = []
        code = "invalid_" + field
        for value in variants:
            profile[field] = value
            owner_declaration.write_text(json.dumps(document), encoding="utf-8")
            with no_effects():
                with pytest.raises(config.ReportConfigRefusal, match="^" + code + "$") as error:
                    config.load_report_config(str(root), role, _HOST)
                repair.append(error.value.next_action)
                replies.extend((_direct(args, str(root)), _call(args, foreign)))
        assert repair[0] != repair[1]
        assert replies == [refusal(code)] * 4
        assert capsys.readouterr() == ("", "")
        profile[field] = _profile(role)[field]
        owner_declaration.write_bytes(original)
        with no_effects():
            assert _direct(args, str(root)) == _call(args, foreign) == _success(role)
        assert capsys.readouterr() == ("", "")


def test_repository_isolation_report_resolves_once(report_server, owner_declaration, monkeypatch, capsys):
    if owner_declaration is None:
        pytest.skip("requires descriptor-relative no-follow storage")
    root, foreign, _environ = report_server
    _start_repository()
    owner_declaration.write_text(json.dumps(_owner_document(root)), encoding="utf-8")
    resolve = capability.capability_report
    calls, lock = [], Lock()

    def record(document, *, vocabulary, hosts):
        with lock:
            calls.append(get_ident())
        return resolve(document, vocabulary=vocabulary, hosts=hosts)

    monkeypatch.setattr(capability, "capability_report", record)
    no_effects = _effect_guard()
    entries = (lambda role: _direct(_args(role), str(root)), lambda role: _call(_args(role), foreign))
    with no_effects():
        for entry in entries:
            for role in _PROFILES:
                for _ in range(2):
                    calls.clear()
                    assert entry(role) == _success(role)
                    assert calls == [get_ident()]
    for roles in (_PROFILES, reversed(_PROFILES)):
        calls.clear()
        together = Barrier(2, timeout=5)

        def parallel(entry, role):
            together.wait()
            return entry(role)

        with ThreadPoolExecutor(max_workers=2) as pool, no_effects():
            futures = [(role, pool.submit(parallel, entry, role)) for entry, role in zip(entries, roles)]
            for role, result in futures:
                assert result.result(timeout=10) == _success(role)
        assert len(calls) == len(set(calls)) == 2
    assert capsys.readouterr() == ("", "")
