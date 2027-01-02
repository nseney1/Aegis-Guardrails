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

from aegis_core import storage_confined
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
    monkeypatch.setattr(storage_confined, "checked_read_supported", lambda: False)
    monkeypatch.setattr(config, "_owner_home", _unexpected)
    _refuses("unsupported_platform", "/pinned-workspace")
    _refuses("unsupported_platform", r"C:\pinned-workspace")


def test_refuses_unsupported_platform_before_looking_up_home(monkeypatch):
    _assert_unsupported_platform(monkeypatch)


@pytest.mark.parametrize("raw,code", [
    pytest.param(b"\xff", "invalid_document", id="utf8"),
    pytest.param(b'{"version": NaN}', "invalid_document", id="nonfinite"),
    pytest.param(b'{"version": true, "workspaces": {}}', "invalid_document", id="version"),
    pytest.param(b'{"version": 1, "workspaces": { "' + _MARKER.encode() + b'":0,"' +
                 _MARKER.encode() + b'":1}}', "ambiguous", id="duplicate-workspace"),
])
def test_owner_report_retries_after_parse_refusal(owner_config, raw, code):
    source, workspace, _home = owner_config
    original = source.read_bytes()
    source.write_bytes(raw)
    _refuses(code, workspace)
    source.write_bytes(original)
    _assert_reports(workspace)


@pytest.mark.parametrize("raw", [
    pytest.param(b" " * 131073, id="bytes"),
    pytest.param(b"[" * 9, id="depth"),
    pytest.param(b"0" * 65, id="number"),
    pytest.param(b'"' + b"x" * 4097 + b'"', id="string"),
    pytest.param(b"[" + b"0," * 256 + b"0]", id="items"),
    pytest.param(b"[" + (b"[" + b"0," * 255 + b"0],") * 32 + b"[]]", id="nodes"),
])
def test_owner_report_refuses_limits_before_parsing(owner_config, raw, monkeypatch):
    source, workspace, _home = owner_config
    original = source.read_bytes()
    source.write_bytes(raw)
    loads = config.strict_loads
    monkeypatch.setattr(config, "strict_loads", _unexpected)
    _refuses("oversized", workspace)
    monkeypatch.setattr(config, "strict_loads", loads)
    source.write_bytes(original)
    _assert_reports(workspace)


@pytest.mark.parametrize("case,code", [
    ("invalid-workspace", "invalid_workspace"),
    ("missing-workspace", "workspace_not_configured"),
    ("unknown-role", "unknown_role"),
    ("ineligible-role", "ineligible_role"),
    ("unknown-host", "unknown_host"),
    ("unqualified-host", "unqualified_host"),
    ("unconfigured-host", "pair_not_configured"),
    ("unconfigured-role", "pair_not_configured"),
])
def test_owner_report_retries_after_pair_refusal(owner_config, case, code):
    _source, workspace, _home = owner_config
    selected, role, host = {
        "invalid-workspace": (str(workspace) + "/.", _READER, _HOST),
        "missing-workspace": (workspace / _MARKER, _READER, _HOST),
        "unknown-role": (workspace, _MARKER, _HOST),
        "ineligible-role": (workspace, "owner", _HOST),
        "unknown-host": (workspace, _READER, _MARKER),
        "unqualified-host": (workspace, _READER, "codex"),
        "unconfigured-host": (workspace, _READER, "claude-code"),
        "unconfigured-role": (workspace, "decider", _HOST),
    }[case]
    _refuses(code, selected, role, host)
    _assert_reports(workspace)


@pytest.mark.parametrize("key,value,code", [
    ("mcp_tools", ["mcp:public/" + _MARKER + "\nextra"], "invalid_mcp_tools"),
    ("mcp_tools", ["shell"], "invalid_mcp_tools"),
    ("mcp_tools", ["mcp:denied/merge"], "prohibited_capability"),
    ("file_tools", ["Read", "Write"], "invalid_file_tools"),
    ("prohibited_call_tools", {"merge": ["private tool argument"]}, "invalid_prohibited_call_tools"),
    ("prohibited_call_tools", {}, "uncovered_prohibited_calls"),
    (_MARKER, {}, "invalid_document"),
], ids=["multiline-tool", "invalid-tool", "prohibited-tool", "file-tools",
        "invalid-call-tool", "uncovered-call", "unknown-field"])
def test_owner_report_retries_after_profile_refusal(owner_config, key, value, code):
    source, workspace, _home = owner_config
    original = source.read_bytes()
    body = _declaration(workspace)
    body["workspaces"][str(workspace)]["profiles"][_READER][_HOST][key] = value
    source.write_text(json.dumps(body), encoding="utf-8")
    _refuses(code, workspace)
    source.write_bytes(original)
    _assert_reports(workspace)


def test_owner_report_retries_after_invalid_host_mapping(owner_config):
    source, workspace, _home = owner_config
    original = source.read_bytes()
    body = _declaration(workspace)
    body["workspaces"][str(workspace)]["hosts"][_HOST]["reader_shell"] = 1
    source.write_text(json.dumps(body), encoding="utf-8")
    _refuses("invalid_host_mapping", workspace)
    source.write_bytes(original)
    _assert_reports(workspace)


@pytest.mark.parametrize("kind,code", [
    ("missing", "missing_config"), ("directory", "unsafe_config"), ("fifo", "unsafe_config"),
])
def test_owner_report_retries_after_invalid_config_entry(owner_config, kind, code):
    source, workspace, _home = owner_config
    if kind == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("requires FIFO support")
    raw = source.read_bytes()
    source.unlink()
    if kind == "directory":
        source.mkdir()
    elif kind == "fifo":
        os.mkfifo(source)
    _refuses(code, workspace)
    if kind == "directory":
        source.rmdir()
    elif kind == "fifo":
        source.unlink()
    source.write_bytes(raw)
    _assert_reports(workspace)


@pytest.fixture(params=["source", "aegis", "config", "home"])
def config_component(request, owner_config):
    source, workspace, home = owner_config
    paths = {"source": source, "aegis": source.parent, "config": home / ".config", "home": home}
    return paths[request.param], workspace


@pytest.mark.parametrize("mode", [0o020, 0o002], ids=["group-write", "other-write"])
def test_owner_report_retries_after_unsafe_permissions(config_component, mode):
    path, workspace = config_component
    permitted = path.stat().st_mode & 0o777
    path.chmod(permitted | mode)
    try:
        _refuses("unsafe_config", workspace)
    finally:
        path.chmod(permitted)
    _assert_reports(workspace)


@pytest.mark.parametrize("location", ["home", "source"])
def test_owner_report_retries_after_foreign_owner(owner_config, monkeypatch, location):
    source, workspace, _home = owner_config
    confined_file = config.ConfinedFile

    class ForeignLeaf(confined_file):
        def read_checked(self, limit, *, policy):
            def changed_owner(info):
                policy(SimpleNamespace(st_uid=info.st_uid + 1, st_mode=info.st_mode))
            return super().read_checked(limit, policy=changed_owner)

    if location == "home":
        monkeypatch.setattr(config, "os", SimpleNamespace(getuid=lambda: source.stat().st_uid + 1))
    else:
        monkeypatch.setattr(config, "ConfinedFile", ForeignLeaf)
    _refuses("unsafe_config", workspace)
    monkeypatch.setattr(config, "os", os)
    monkeypatch.setattr(config, "ConfinedFile", confined_file)
    _assert_reports(workspace)


def test_owner_report_retries_after_missing_home(owner_config, monkeypatch):
    _source, workspace, home = owner_config
    monkeypatch.setattr(config, "_owner_home", lambda: home / "missing")
    _refuses("missing_config", workspace)
    monkeypatch.setattr(config, "_owner_home", lambda: home)
    _assert_reports(workspace)


def test_owner_report_retries_after_config_component_swap(config_component, monkeypatch):
    path, workspace = config_component
    original_open = config.open_directory
    seen = []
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


def test_concurrent_owner_reports_are_independent(owner_config, monkeypatch):
    _source, workspace, _home = owner_config
    def read():
        return config.load_report_config(str(workspace), _READER, _HOST)

    baseline = read()
    mutable = read()
    validating = Barrier(2, timeout=2)

    def validate(document, *, vocabulary, hosts):
        validating.wait()
        return capability.capability_report(document, vocabulary=vocabulary, hosts=hosts)

    monkeypatch.setattr(config, "team_isolation_capability",
                        SimpleNamespace(capability_report=validate, REFUSALS=capability.REFUSALS))
    with ThreadPoolExecutor(max_workers=4) as pool:
        readings = [pool.submit(read) for _ in range(8)]
        mutable.vocabulary["read_tools"].append("Private")
        mutable.vocabulary["decision_reads"]["team_status"].clear()
        mutable.hosts[_HOST]["file_tools"].clear()
        for result in readings:
            assert result.result(timeout=2) == baseline
    monkeypatch.setattr(config, "team_isolation_capability", capability)
    assert read() == baseline


def test_owner_report_loads_without_source_tree(tmp_path, owner_config):
    _source, workspace, home = owner_config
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


@pytest.fixture
def owner_config(tmp_path, monkeypatch):
    workspace = make_store(tmp_path)
    home = make_home(tmp_path)
    source = home / ".config" / "aegis" / "team-isolation.json"
    raw = json.dumps(_declaration(workspace))
    source.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(config, "_owner_home", lambda: home)
    return source, workspace, home


def test_owner_reports_need_read_support_only(owner_config, monkeypatch):
    source, workspace, _home = owner_config
    pin = str(workspace)
    expected = config.load_report_config(pin, _READER, _HOST)
    report = config.load_resolved_report(pin, _READER, _HOST)
    view = SimpleNamespace(**{**vars(os), "supports_dir_fd": os.supports_dir_fd - {os.link}})
    monkeypatch.setattr(storage_confined, "os", view)
    assert config.load_report_config(pin, _READER, _HOST) == expected
    assert config.load_resolved_report(pin, _READER, _HOST) == report
    assert report["status"] == "resolved"
    assert storage_confined.checked_read_supported() and not storage_confined.descriptor_supported()
    with pytest.raises(storage_confined.ConfinedFileError) as caught:
        with storage_confined.confined_file(source.parent, (source.name,)):
            pytest.fail("publication must remain unavailable")
    assert caught.value.reason == "unsupported"


def test_owner_reports_refuse_before_access_without_nofollow_stat(monkeypatch):
    view = SimpleNamespace(**{**vars(os), "supports_follow_symlinks": os.supports_follow_symlinks - {os.stat},
                              "open": _unexpected, "stat": _unexpected})
    monkeypatch.setattr(storage_confined, "os", view)
    monkeypatch.setattr(config, "_owner_home", _unexpected)
    monkeypatch.setattr(config, "os", SimpleNamespace(getuid=_unexpected))
    for load in (config.load_report_config, config.load_resolved_report):
        for pin in ("/pinned-workspace", "invalid"):
            with pytest.raises(config.ReportConfigRefusal, match="^unsupported_platform$") as refused:
                load(pin, _READER, _HOST)
            assert refused.value.code == "unsupported_platform"
    assert not storage_confined.checked_read_supported()


def test_owner_reports_recheck_access_after_repair(owner_config, monkeypatch):
    source, workspace, _home = owner_config
    pin = str(workspace)
    supported = storage_confined.checked_read_supported
    monkeypatch.setattr(storage_confined, "checked_read_supported", lambda: False)
    _refuses("unsupported_platform", pin)
    monkeypatch.setattr(storage_confined, "checked_read_supported", supported)
    for path in (source, source.parent):
        mode = path.stat().st_mode & 0o777
        path.chmod(mode | 0o020)
        try:
            _refuses("unsafe_config", pin)
            with pytest.raises(config.ReportConfigRefusal, match="^unsafe_config$"):
                config.load_resolved_report(pin, _READER, _HOST)
        finally:
            path.chmod(mode)

    barrier = Barrier(2, timeout=5)

    def home():
        barrier.wait()
        return _home

    monkeypatch.setattr(config, "_owner_home", home)
    with ThreadPoolExecutor(max_workers=2) as pool:
        loaded = pool.submit(config.load_report_config, pin, _READER, _HOST)
        resolved = pool.submit(config.load_resolved_report, pin, _READER, _HOST)
        record = loaded.result(timeout=10)
        report = resolved.result(timeout=10)
    assert report["status"] == "resolved"
    assert report == capability.capability_report(record.document, vocabulary=record.vocabulary, hosts=record.hosts)


def test_owner_declaration_refusals_offer_fixed_repairs(owner_config, monkeypatch):
    source, workspace, home = owner_config
    corrected = source.read_bytes()
    version_action = (
        "Repair the selected owner declaration using the documented v1 JSON object with "
        "integer version 1 and a workspaces object."
    )
    denied_action = (
        "In the selected role-host profile, add a capability list to prohibited_call_tools "
        "for every call the role denies."
    )

    cases = [
        (b'{"version":', "invalid_document", version_action),
        (b'{"version": 2, "workspaces": {}}', "invalid_document", version_action),
        (b'{"' + _MARKER.encode() + b'": 1, "' + _MARKER.encode() + b'": 2}', "ambiguous",
         "Remove the duplicate key from the selected owner declaration."),
        (b" " * 131073, "oversized", "Reduce the owner declaration file to at most 128 KiB."),
        (b"[" * 9, "oversized", "Limit JSON nesting in the owner declaration to 8 levels."),
        (b"0" * 65, "oversized", "Limit unquoted JSON tokens in the owner declaration to 64 characters."),
        (b'"' + b"x" * 4097 + b'"', "oversized",
         "Limit JSON strings in the owner declaration to 4096 units (each escape counts as one)."),
        (b"[" + b"0," * 256 + b"0]", "oversized",
         "Limit each JSON array or object in the owner declaration to 256 entries."),
        (b"[" + (b"[" + b"0," * 255 + b"0],") * 32 + b"[]]", "oversized",
         "Reduce the number of JSON nodes in the owner declaration to at most 8192."),
    ]

    def check_refusal(code, command):
        with pytest.raises(config.ReportConfigRefusal, match="^" + code + "$") as error:
            config.load_report_config(str(workspace), _READER, _HOST)
        assert error.value.code == code
        assert error.value.next_action == {"actor": "operator", "command": command}
        for private in (_MARKER, str(home), str(workspace)):
            assert private not in repr(error.value.next_action)

    for raw, code, command in cases:
        source.write_bytes(raw)
        check_refusal(code, command)

    declaration = json.loads(corrected)
    profiles = declaration["workspaces"][str(workspace)]["profiles"]
    denied = profiles[_READER][_HOST]["prohibited_call_tools"]
    del denied["merge"]
    denied["job:run"] = ["mcp:denied/" + _MARKER]
    source.write_text(json.dumps(declaration), encoding="utf-8")
    validating = Barrier(2, timeout=2)

    def validate(document, *, vocabulary, hosts):
        validating.wait()
        return capability.capability_report(document, vocabulary=vocabulary, hosts=hosts)

    def read_reviewer():
        check_refusal("uncovered_prohibited_calls", denied_action)

    monkeypatch.setattr(config, "team_isolation_capability",
                        SimpleNamespace(capability_report=validate, REFUSALS=capability.REFUSALS))
    with ThreadPoolExecutor(max_workers=2) as pool:
        reviewer = pool.submit(read_reviewer)
        writer = config.load_report_config(str(workspace), _WRITER, _HOST)
        reviewer.result(timeout=2)
    monkeypatch.setattr(config, "team_isolation_capability", capability)

    source.write_bytes(corrected)
    _assert_reports(workspace)
    assert config.load_report_config(str(workspace), _WRITER, _HOST) == writer


_MISSING = object()
_DENIED_FIELD_ACTION = "Set prohibited_call_tools in the selected role-host profile to an object."


@pytest.mark.parametrize("path,value,command", [
    pytest.param(("profiles", _READER, _HOST, "prohibited_call_tools"), _MISSING, _DENIED_FIELD_ACTION,
                 id="missing-denied-field"),
    pytest.param(("profiles", _READER, _HOST, "prohibited_call_tools"), None, _DENIED_FIELD_ACTION,
                 id="null-denied-field"),
    pytest.param(("profiles", _READER, _HOST, "prohibited_call_tools"), [_MARKER], _DENIED_FIELD_ACTION,
                 id="wrong-denied-field-type"),
    pytest.param((), _MARKER, "Set the selected workspace record to an object with only hosts and profiles.",
                 id="workspace-record"),
    pytest.param((_MARKER,), True, "Set the selected workspace record to an object with only hosts and profiles.",
                 id="workspace-extra-field"),
    pytest.param(("hosts",), _MARKER, "Set hosts in the selected workspace record to an object.", id="hosts"),
    pytest.param(("profiles",), _MARKER, "Set profiles in the selected workspace record to an object.", id="profiles"),
    pytest.param(("profiles", _READER), _MARKER, "Set the selected role entry in profiles to an object keyed by host.",
                 id="role-entry"),
    pytest.param(("profiles", _READER, _HOST), _MARKER,
                 "Set the selected role-host profile to an object with only mcp_tools, prohibited_call_tools, and file_tools.",
                 id="profile-record"),
    pytest.param(("profiles", _READER, _HOST, "mcp_tools"), _MARKER,
                 "Set mcp_tools in the selected role-host profile to an array.", id="mcp-field"),
    pytest.param(("profiles", _READER, _HOST, "file_tools"), _MARKER,
                 "Set file_tools in the selected role-host profile to an array or null.", id="file-field"),
])
def test_owner_declaration_nested_refusals_point_to_the_failed_boundary(owner_config, path, value, command):
    source, workspace, home = owner_config
    corrected = source.read_bytes()
    declaration = json.loads(corrected)
    record = declaration["workspaces"]
    keys = (str(workspace), *path)
    for key in keys[:-1]:
        record = record[key]
    if value is _MISSING:
        del record[keys[-1]]
    else:
        record[keys[-1]] = value
    source.write_text(json.dumps(declaration), encoding="utf-8")

    with pytest.raises(config.ReportConfigRefusal, match="^invalid_document$") as error:
        config.load_report_config(str(workspace), _READER, _HOST)
    assert error.value.code == "invalid_document"
    assert error.value.next_action == {"actor": "operator", "command": command}
    for private in (_MARKER, str(home), str(workspace)):
        assert private not in repr(error.value.next_action)

    source.write_bytes(corrected)
    _assert_reports(workspace)


_PROJECTED_FIELDS = ("mcp_tools", "prohibited_call_tools", "file_tools")
_UNICODE_FIELDS = {
    "mcp-item": "mcp_tools",
    "denied-key": "prohibited_call_tools",
    "denied-value": "prohibited_call_tools",
    "file-item": "file_tools",
}
_TOP_LEVEL_ACTIONS = {
    "mcp_tools": "Set mcp_tools in the selected role-host profile to an array.",
    "prohibited_call_tools": _DENIED_FIELD_ACTION,
    "file_tools": "Set file_tools in the selected role-host profile to an array or null.",
}
_ELEMENT_ACTIONS = {
    "mcp_tools": "Use strings for the tool labels in mcp_tools in the selected role-host profile.",
    "prohibited_call_tools": (
        "Set each prohibited_call_tools entry in the selected role-host profile to an array of capability strings."
    ),
    "file_tools": "Use strings for the tool names in file_tools in the selected role-host profile.",
}


def _invalid_profile_value(field, stage):
    if stage == "type":
        return _MARKER
    if field == "prohibited_call_tools":
        return {"merge": [False]}
    return [False]


def _assert_projected_repair(owner_config, changes, code, command, *, invalid_text=""):
    source, workspace, home = owner_config
    corrected = source.read_bytes()
    declaration = json.loads(corrected)
    profiles = declaration["workspaces"][str(workspace)]["profiles"][_READER]
    original = profiles[_HOST]
    profiles[_HOST] = {**changes, **{key: value for key, value in original.items() if key not in changes}}
    source.write_text(json.dumps(declaration), encoding="utf-8")

    with pytest.raises(config.ReportConfigRefusal, match="^" + code + "$") as error:
        config.load_report_config(str(workspace), _READER, _HOST)
    assert error.value.code == code
    assert error.value.next_action == {"actor": "operator", "command": command}
    for private in (_MARKER, str(home), str(workspace), invalid_text):
        if private:
            assert private not in error.value.next_action["command"]

    source.write_bytes(corrected)
    _assert_reports(workspace)


@pytest.mark.parametrize("text", [
    pytest.param("\ud800", id="high"),
    pytest.param("\udfff", id="low"),
    pytest.param("\udfff\ud800", id="low-before-high"),
])
@pytest.mark.parametrize("location,sibling,stage", [
    pytest.param(location, sibling, stage, id=f"{location}-{sibling}-{stage}")
    for location, field in _UNICODE_FIELDS.items()
    for sibling, stage in [("none", "none"), *(
        (other, kind) for other in _PROJECTED_FIELDS if other != field for kind in ("type", "elements")
    )]
])
def test_invalid_unicode_advice_names_its_field(owner_config, location, text, sibling, stage):
    field = _UNICODE_FIELDS[location]
    invalid = _MARKER + text
    if location == "denied-key":
        value = {invalid: ["read"]}
    elif location == "denied-value":
        value = {"merge": [invalid]}
    else:
        value = [invalid]
    changes = {sibling: _invalid_profile_value(sibling, stage)} if stage != "none" else {}
    changes[field] = value
    command = f"Replace the invalid Unicode character in {field} in the selected role-host profile."
    _assert_projected_repair(owner_config, changes, "invalid_document", command, invalid_text=text)


@pytest.mark.parametrize("field", _PROJECTED_FIELDS)
@pytest.mark.parametrize("stage", ["type", "elements"])
def test_no_projected_refusal_gets_generic_advice(owner_config, field, stage):
    changes = {field: _invalid_profile_value(field, stage)}
    if stage == "type":
        code, command = "invalid_document", _TOP_LEVEL_ACTIONS[field]
    else:
        code, command = f"invalid_{field}", _ELEMENT_ACTIONS[field]
    _assert_projected_repair(owner_config, changes, code, command)


@pytest.mark.parametrize("first_field,changes", [
    pytest.param("mcp_tools", {"file_tools": True, "mcp_tools": ["\ud800"]}, id="unicode-before-sibling-type"),
    pytest.param("file_tools", {"file_tools": ["\udfff"], "mcp_tools": ["\ud800"]}, id="projected-field-order"),
    pytest.param("mcp_tools", {"mcp_tools": {_MARKER: ["\ud800"]}}, id="unicode-under-wrong-type"),
])
def test_projected_refusal_advice_follows_validator_stage_order(owner_config, first_field, changes):
    command = f"Replace the invalid Unicode character in {first_field} in the selected role-host profile."
    _assert_projected_repair(owner_config, changes, "invalid_document", command)


def test_owner_report_ignores_workspace_config(owner_config):
    source, workspace, _home = owner_config
    local = workspace / ".config" / "aegis"
    local.mkdir(parents=True)
    (local / source.name).write_bytes(source.read_bytes())
    _assert_reports(workspace)


@pytest.fixture
def public_labels(owner_config, monkeypatch):
    source, workspace, _home = owner_config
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
    receipt_value = config.receipt_value

    def observe(overlap=None):
        def screen(label, *, limit):
            if overlap is not None and label == inventory:
                overlap.wait()
            screened.append(label)
            return receipt_value(label, limit=limit)

        monkeypatch.setattr(config, "receipt_value", screen)

    def write():
        source.write_text(json.dumps(body), encoding="utf-8")

    def read():
        return config.load_report_config(str(workspace), _READER, _HOST)

    write()
    return SimpleNamespace(profile=profile, denied=denied, inventory=inventory, shared=shared,
                           distinct=distinct, screened=screened, observe=observe, write=write, read=read)


def test_owner_report_screens_each_public_label_once_per_load(public_labels):
    labels = public_labels
    labels.observe()
    original = labels.read()
    assert json.loads(original.document)["prohibited_call_tools"] == labels.denied
    assert labels.screened == [labels.inventory, labels.shared, labels.distinct]


@pytest.mark.parametrize("case", ["inventory", "denied"])
def test_owner_report_retries_after_unsafe_public_label(public_labels, case):
    labels = public_labels
    labels.observe()
    unsafe_inventory = "mcp:/home/" + _MARKER + "/inventory"
    unsafe_denied = "mcp:/home/" + _MARKER + "/denied"
    labels.denied["merge"][-1] = unsafe_denied
    if case == "inventory":
        labels.profile["mcp_tools"] = [unsafe_inventory]
        code, command = "invalid_mcp_tools", "provisioned MCP tools are malformed"
        order = [unsafe_inventory]
    else:
        code, command = "invalid_prohibited_call_tools", "prohibited-call mapping is malformed"
        order = [labels.inventory, labels.shared, unsafe_denied]
    labels.write()
    with pytest.raises(config.ReportConfigRefusal, match="^" + code + "$") as error:
        labels.read()
    assert error.value.code == code
    assert error.value.next_action == {"actor": "operator", "command": command}
    assert labels.screened == order
    labels.profile["mcp_tools"] = [labels.inventory]
    labels.denied["merge"][-1] = labels.distinct
    labels.screened.clear()
    labels.write()
    assert json.loads(labels.read().document)["prohibited_call_tools"] == labels.denied
    assert labels.screened == [labels.inventory, labels.shared, labels.distinct]


def test_concurrent_owner_reports_screen_labels_independently(public_labels):
    labels = public_labels
    original = labels.read()
    labels.observe(Barrier(2, timeout=10))
    with ThreadPoolExecutor(max_workers=2) as pool:
        readings = [pool.submit(labels.read) for _ in range(2)]
        assert [result.result(timeout=15) for result in readings] == [original, original]
    assert sorted(labels.screened) == sorted([labels.inventory, labels.shared, labels.distinct] * 2)


def test_documented_owner_declaration(owner_config):
    source, workspace, _home = owner_config
    guide = Path(__file__).resolve().parents[3] / "docs" / "teams-container-isolation.md"
    _, heading, section = guide.read_text(encoding="utf-8").partition("\n### Example owner declaration\n")
    assert heading, "The guide must include an owner declaration example"
    _, opening, block = section.partition("\n```json\n")
    raw, closing, _ = block.partition("\n```\n")
    assert opening and closing, "The owner declaration example must be a complete JSON block"
    example_pin = '"/srv/aegis-workspaces/demo"'
    assert raw.count(example_pin) == 1
    raw = raw.replace(example_pin, json.dumps(str(workspace)))
    source.write_text(raw, encoding="utf-8")

    def report(role):
        loaded = config.load_report_config(str(workspace), role, _HOST)
        return capability.capability_report(loaded.document, vocabulary=loaded.vocabulary, hosts=loaded.hosts)

    with ThreadPoolExecutor(max_workers=2) as pool:
        reading = pool.submit(report, _READER)
        writing = pool.submit(report, _WRITER)
        reader = reading.result(timeout=10)
        writer = writing.result(timeout=10)
    assert reader["status"] == writer["status"] == "resolved"
    assert reader["file_tools"] == ["Read", "Glob", "Grep"]
    assert reader["capabilities"] == ["mcp:board/status", "read", "shell"]
    assert writer["file_tools"] == ["Grep", "Edit"]
    assert writer["capabilities"] == ["read", "shell", "write-scope"]

    declaration = json.loads(raw)
    profile = declaration["workspaces"][str(workspace)]["profiles"][_READER][_HOST]
    assert profile["file_tools"] is None
    denied = profile["prohibited_call_tools"]
    merge_tools = denied.pop("merge")
    source.write_text(json.dumps(declaration), encoding="utf-8")
    _refuses("uncovered_prohibited_calls", workspace)
    denied["merge"] = merge_tools
    source.write_text(json.dumps(declaration), encoding="utf-8")
    assert report(_READER) == reader

    profile["file_tools"] = []
    source.write_text(json.dumps(declaration), encoding="utf-8")
    assert report(_READER) == {**reader, "file_tools": []}
    _refuses("pair_not_configured", workspace, role="decider")
    source.write_text(raw, encoding="utf-8")
    assert report(_READER) == reader
