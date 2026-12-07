"""The owner declaration is the only input authority for report configuration."""
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_core import team_isolation_capability as capability
from aegis_core import team_isolation_report_config as config
from tests.conftest import symlink_or_skip
from tests.helpers_writer_binding import make_home, make_store


_READER = "reviewer"
_WRITER = "implementer"
_HOST = "codex-cli"
_MARKER = "private-fixture-marker"


def _declaration(workspace):
    files = {"Read": "read", "Glob": "read", "Grep": "read", "Edit": "write-scope", "Write": "write-scope"}
    calls = ["mailbox:dispatch", "job:run", "merge", "publish_release"]
    prohibited = {call: ["mcp:denied/" + call] for call in calls}
    return {"version": 1, "workspaces": {str(workspace): {
        "hosts": {"codex-cli": {"file_tools": files, "reader_shell": True, "writer_shell": True,
                                "session_helpers": False}},
        "profiles": {
            "reviewer": {"codex-cli": {"mcp_tools": ["mcp:public/status"],
                                      "prohibited_call_tools": prohibited, "file_tools": None}},
            "implementer": {"codex-cli": {"mcp_tools": [], "prohibited_call_tools": prohibited,
                                         "file_tools": ["Grep", "Edit"]}},
        },
    }}}


def _assert_reports(workspace):
    reader = config.load_report_config(str(workspace), _READER, _HOST)
    result = capability.capability_report(reader.document, vocabulary=reader.vocabulary, hosts=reader.hosts)
    assert result == {
        "code": "resolved", "status": "resolved", "capabilities": ["mcp:public/status", "read", "shell"],
        "file_tools": ["Read", "Glob", "Grep"],
        "prohibited_calls": ["job:run", "mailbox:dispatch", "merge", "publish_release"], "uncovered_calls": [],
    }
    writer = config.load_report_config(str(workspace), _WRITER, _HOST)
    result = capability.capability_report(writer.document, vocabulary=writer.vocabulary, hosts=writer.hosts)
    assert result == {
        "code": "resolved", "status": "resolved", "capabilities": ["read", "shell", "write-scope"],
        "file_tools": ["Grep", "Edit"],
        "prohibited_calls": ["job:run", "mailbox:dispatch", "merge", "publish_release"], "uncovered_calls": [],
    }
    body = json.loads(reader.document)
    declared = _declaration(workspace)["workspaces"][str(workspace)]["profiles"][_READER][_HOST]
    assert body["mcp_tools"] == declared["mcp_tools"]
    assert body["prohibited_call_tools"] == declared["prohibited_call_tools"]
    assert body["file_tools"] is None


def _refuses(code, workspace, role=_READER, host=_HOST):
    with pytest.raises(config.ReportConfigRefusal, match="^" + code + "$") as error:
        config.load_report_config(str(workspace), role, host)
    assert error.value.code == code
    assert error.value.next_action["actor"] == "operator"
    assert error.value.next_action["command"]
    assert _MARKER not in str(error.value.next_action)
    assert _MARKER not in str(error.value)


def _unexpected(*_args, **_kwargs):
    raise AssertionError("operation must refuse before this boundary")


def _assert_unsupported_platform(monkeypatch):
    monkeypatch.setattr(config, "descriptor_supported", lambda: False)
    monkeypatch.setattr(config, "_owner_home", _unexpected)
    _refuses("unsupported_platform", "/pinned-workspace")
    _refuses("unsupported_platform", r"C:\pinned-workspace")


def test_refuses_unsupported_platform_before_looking_up_home(monkeypatch):
    _assert_unsupported_platform(monkeypatch)


def _parse_refusals(source, workspace, monkeypatch):
    for raw, code in (
        (b"\xff", "invalid_document"),
        (b'{"version": NaN}', "invalid_document"),
        (b'{"version": true, "workspaces": {}}', "invalid_document"),
        (b'{"version": 1, "workspaces": { "' + _MARKER.encode() + b'":0,"' +
         _MARKER.encode() + b'":1}}', "ambiguous"),
    ):
        source.write_bytes(raw)
        _refuses(code, workspace)

    loads = config.strict_loads
    monkeypatch.setattr(config, "strict_loads", _unexpected)
    many_nodes = b"[" + (b"[" + b"0," * 255 + b"0],") * 32 + b"[]]"
    for raw in (b" " * 131073, b"[" * 9, b"0" * 65, b'"' + b"x" * 4097 + b'"',
                b"[" + b"0," * 256 + b"0]", many_nodes):
        source.write_bytes(raw)
        _refuses("oversized", workspace)
    monkeypatch.setattr(config, "strict_loads", loads)


def _pair_refusals(source, workspace):
    body = _declaration(workspace)
    selected = body["workspaces"][str(workspace)]
    profile = selected["profiles"][_READER][_HOST]
    raw = json.dumps(body)
    source.write_text(raw, encoding="utf-8")
    _refuses("invalid_workspace", str(workspace) + "/.")
    _refuses("workspace_not_configured", workspace / _MARKER)
    _refuses("unknown_role", workspace, role=_MARKER)
    _refuses("ineligible_role", workspace, role="owner")
    _refuses("unknown_host", workspace, host=_MARKER)
    _refuses("unqualified_host", workspace, host="codex")
    _refuses("pair_not_configured", workspace, host="claude-code")
    _refuses("pair_not_configured", workspace, role="decider")

    for key, value, code in (
        ("mcp_tools", ["mcp:public/" + _MARKER + "\nextra"], "invalid_mcp_tools"),
        ("mcp_tools", ["shell"], "invalid_mcp_tools"),
        ("mcp_tools", ["mcp:denied/merge"], "prohibited_capability"),
        ("file_tools", ["Read", "Write"], "invalid_file_tools"),
        ("prohibited_call_tools", {"merge": ["private tool argument"]}, "invalid_prohibited_call_tools"),
        ("prohibited_call_tools", {}, "uncovered_prohibited_calls"),
        (_MARKER, {}, "invalid_document"),
    ):
        original = dict(profile)
        profile[key] = value
        source.write_text(json.dumps(body), encoding="utf-8")
        _refuses(code, workspace)
        profile.clear()
        profile.update(original)
    selected["hosts"][_HOST]["reader_shell"] = 1
    source.write_text(json.dumps(body), encoding="utf-8")
    _refuses("invalid_host_mapping", workspace)
    source.write_text(raw, encoding="utf-8")


def _storage_refusals(source, workspace, home, monkeypatch):
    raw = source.read_bytes()
    source.unlink()
    _refuses("missing_config", workspace)
    source.mkdir()
    _refuses("unsafe_config", workspace)
    source.rmdir()
    os.mkfifo(source)
    _refuses("unsafe_config", workspace)
    source.unlink()
    source.write_bytes(raw)

    for path in (source, source.parent, home / ".config", home):
        permitted = path.stat().st_mode & 0o777
        for mode in (0o020, 0o002):
            path.chmod(permitted | mode)
            try:
                _refuses("unsafe_config", workspace)
            finally:
                path.chmod(permitted)
    monkeypatch.setattr(config, "os", SimpleNamespace(getuid=lambda: source.stat().st_uid + 1))
    _refuses("unsafe_config", workspace)
    monkeypatch.setattr(config, "os", os)

    confined_file = config.ConfinedFile

    class ForeignLeaf(confined_file):
        def read_checked(self, limit, *, policy):
            def changed_owner(info):
                policy(SimpleNamespace(st_uid=info.st_uid + 1, st_mode=info.st_mode))
            return super().read_checked(limit, policy=changed_owner)

    monkeypatch.setattr(config, "ConfinedFile", ForeignLeaf)
    _refuses("unsafe_config", workspace)
    monkeypatch.setattr(config, "ConfinedFile", confined_file)
    monkeypatch.setattr(config, "_owner_home", lambda: home / "missing")
    _refuses("missing_config", workspace)
    monkeypatch.setattr(config, "_owner_home", lambda: home)


def _swapped_paths(source, workspace, home, monkeypatch):
    original_open = config.open_directory
    seen = []
    for path in (source, source.parent, home / ".config", home):
        displaced = path.with_name(path.name + ".displaced")

        def swap(opener, root, **kwargs):
            anchor = original_open(opener, root, **kwargs)
            try:
                path.rename(displaced)
                symlink_or_skip(displaced, path, target_is_directory=displaced.is_dir())
            except BaseException:
                anchor.close()
                raise
            seen.append(anchor.fd)
            return anchor

        try:
            monkeypatch.setattr(config, "open_directory", swap)
            _refuses("unsafe_config", workspace)
            monkeypatch.setattr(config, "open_directory", original_open)
            with pytest.raises(OSError) as error:
                os.fstat(seen[-1])
            assert error.value.errno == errno.EBADF
            _refuses("unsafe_config", workspace)
        finally:
            if path.is_symlink():
                path.unlink()
            if displaced.exists():
                displaced.rename(path)
        _assert_reports(workspace)


def _check_concurrency(workspace):
    def read():
        return config.load_report_config(str(workspace), _READER, _HOST)

    baseline = read()
    with ThreadPoolExecutor(max_workers=4) as pool:
        readings = [pool.submit(read) for _ in range(8)]
        mutable = read()
        mutable.vocabulary["read_tools"].append("Private")
        mutable.vocabulary["decision_reads"]["team_status"].clear()
        mutable.hosts[_HOST]["file_tools"].clear()
        for result in readings:
            assert result.result(timeout=10) == baseline
    assert read() == baseline


def _source_hidden(tmp_path, home, workspace):
    site = tmp_path / "installed"
    package = Path(config.__file__).resolve().parent
    shutil.copytree(package, site / package.name, ignore=shutil.ignore_patterns("__pycache__"))
    program = """
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import pwd
import sys

site, home, pin = sys.argv[1:]
sys.path.insert(0, site)
sys.modules["pwd"] = SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=home))
from aegis_core import team_isolation_report_config as config
from aegis_core import team_isolation_capability as core

assert Path(config.__file__).is_relative_to(Path(site))
assert importlib.util.find_spec("tools") is None
loaded = config.load_report_config(pin, "reviewer", "codex-cli")
report = core.capability_report(loaded.document, vocabulary=loaded.vocabulary, hosts=loaded.hosts)
assert report["status"] == "resolved", report
assert report["file_tools"] == ["Read", "Glob", "Grep"]
"""
    env = dict(os.environ, HOME=str(workspace))
    run = subprocess.run([sys.executable, "-I", "-B", "-c", program, str(site), str(home), str(workspace)],
                         cwd=site, env=env, capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr


def test_owner_report_inputs(tmp_path, monkeypatch):
    workspace = make_store(tmp_path)
    home = make_home(tmp_path)
    source = home / ".config" / "aegis" / "team-isolation.json"
    raw = json.dumps(_declaration(workspace))
    source.write_text(raw, encoding="utf-8")
    probe = config.descriptor_supported
    _assert_unsupported_platform(monkeypatch)
    monkeypatch.setattr(config, "descriptor_supported", probe)
    monkeypatch.setattr(config, "_owner_home", lambda: home)
    local = workspace / ".config" / "aegis"
    local.mkdir(parents=True)
    (local / source.name).write_text(raw, encoding="utf-8")
    _assert_reports(workspace)
    _storage_refusals(source, workspace, home, monkeypatch)
    _swapped_paths(source, workspace, home, monkeypatch)
    _parse_refusals(source, workspace, monkeypatch)
    _pair_refusals(source, workspace)
    _check_concurrency(workspace)
    _source_hidden(tmp_path, home, workspace)


def test_owner_report_screens_each_public_label_once_per_load(tmp_path, monkeypatch):
    workspace = make_store(tmp_path)
    home = make_home(tmp_path)
    source = home / ".config" / "aegis" / "team-isolation.json"
    monkeypatch.setattr(config, "_owner_home", lambda: home)
    body = _declaration(workspace)
    profile = body["workspaces"][str(workspace)]["profiles"][_READER][_HOST]
    denied = profile["prohibited_call_tools"]
    inventory = profile["mcp_tools"][0]
    shared = "mcp:denied/shared"
    distinct = "mcp:denied/merge"
    for call in denied:
        denied[call] = [shared]
    denied["merge"].append(distinct)

    screened = []
    overlap = None
    receipt_value = config.receipt_value

    def screen(label, *, limit):
        if overlap is not None and label == inventory:
            overlap.wait()
        screened.append(label)
        return receipt_value(label, limit=limit)

    def read():
        return config.load_report_config(str(workspace), _READER, _HOST)

    monkeypatch.setattr(config, "receipt_value", screen)
    source.write_text(json.dumps(body), encoding="utf-8")
    original = read()
    assert json.loads(original.document)["prohibited_call_tools"] == denied
    assert screened == [inventory, shared, distinct]

    unsafe_inventory = "mcp:/home/" + _MARKER + "/inventory"
    unsafe_denied = "mcp:/home/" + _MARKER + "/denied"
    denied["merge"][-1] = unsafe_denied
    for label, code, command, order in (
        (unsafe_inventory, "invalid_mcp_tools", "provisioned MCP tools are malformed", [unsafe_inventory]),
        (inventory, "invalid_prohibited_call_tools", "prohibited-call mapping is malformed",
         [inventory, shared, unsafe_denied]),
    ):
        profile["mcp_tools"] = [label]
        source.write_text(json.dumps(body), encoding="utf-8")
        screened.clear()
        with pytest.raises(config.ReportConfigRefusal, match="^" + code + "$") as error:
            read()
        assert error.value.code == code
        assert error.value.next_action == {"actor": "operator", "command": command}
        assert screened == order

    denied["merge"][-1] = distinct
    source.write_text(json.dumps(body), encoding="utf-8")
    screened.clear()
    overlap = Barrier(2, timeout=10)
    with ThreadPoolExecutor(max_workers=2) as pool:
        readings = [pool.submit(read) for _ in range(2)]
        assert [result.result(timeout=15) for result in readings] == [original, original]
    assert sorted(screened) == sorted([inventory, shared, distinct] * 2)
