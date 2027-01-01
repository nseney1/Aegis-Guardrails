from pathlib import Path, PureWindowsPath
"""Release-integrity regression tests (v0.89 audit fixes).

v0.89.0 reused one build artifact but (a) ran every test from the checkout,
where ``pythonpath = ["."]`` lets source modules shadow the installed wheel,
(b) installed only ``ls dist/*.whl | head -n 1``, and (c) published
``dist/*`` — including an sdist that was never tested — with no digest check.
"""
import os
import ast
import base64
import binascii
import contextlib
from copy import deepcopy
import cProfile
from functools import partial
import gzip
import hashlib
import importlib.util
import io
import json
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import threading
import unicodedata
import zipfile
import zlib
import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from tests.unit.test_licensing_layers import ASAL, EXPRESSION, LICENCE_FILES

yaml = pytest.importorskip("yaml")

REPO_ROOT = str(next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").exists()))
WORKFLOWS = os.path.join(REPO_ROOT, ".github", "workflows")
VERIFY_DIST = os.path.join(REPO_ROOT, ".github", "scripts", "verify_dist.py")
SMOKE = os.path.join(REPO_ROOT, ".github", "scripts", "wheel_smoke.py")


def _load(name):
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as f:
        return yaml.safe_load(f)


def _runs(job):
    return "\n".join(step.get("run", "") for step in job.get("steps", []))


_ROOT = "aegis_guardrails-0.0.0"
_VERSION = b'__version__ = "0.0.0"\n'
_MIRROR_LOCK = threading.Lock()


def _checkout_script(checkout):
    script = checkout / ".github/scripts/verify_dist.py"
    if not script.exists():
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_bytes(Path(VERIFY_DIST).read_bytes())
    return script


def _mirror_file(checkout, name, data, *, wheel=False):
    # These older fixtures exercise archive admission, including names that
    # cannot be materialized. Never extract a link, device or non-relative path.
    if wheel and name.startswith(("aegis_core/_data/rules/", "aegis_core/_data/skills/")):
        name = name.removeprefix("aegis_core/_data/")
    if (len(name) >= 4000 or "\\" in name or ":" in name or "\0" in name
            or any(part in ("", ".", "..") or part.endswith((" ", "."))
                   or part.lower() == ".github" or PureWindowsPath(part).is_reserved()
                   for part in name.split("/"))):
        return
    target = checkout
    try:
        for part in name.split("/"):
            if target.is_dir():
                folded = unicodedata.normalize("NFC", part).casefold()
                if any(entry != part and unicodedata.normalize("NFC", entry).casefold() == folded
                       for entry in os.listdir(target)):
                    return
            target = target / part
        if target.exists() and target.read_bytes() == data:
            return  # Concurrent calls for the same dist must not truncate a file in use.
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    except (OSError, UnicodeError):
        pass  # A malformed fixture or host path limit. Admission still sees the archive.


def _mirror(checkout, dist):
    def archive_order(path):
        # The wheel supplies the canonical spelling of shared package paths.
        return (not path.name.lower().endswith(".whl"), path.name)

    with _MIRROR_LOCK:
        script = _checkout_script(checkout)
        (checkout / "aegis_core").mkdir(exist_ok=True)
        if dist.is_dir():
            for path in sorted(dist.iterdir(), key=archive_order):
                if path.is_symlink() or not path.is_file():
                    continue
                try:
                    if path.name.lower().endswith(".whl"):
                        with zipfile.ZipFile(path) as wheel:
                            for item in wheel.infolist():
                                if not item.is_dir() and item.file_size <= 4 << 20:
                                    _mirror_file(checkout, item.orig_filename, wheel.read(item), wheel=True)
                    elif path.name.lower().endswith(".tar.gz"):
                        with tarfile.open(path) as source:
                            for item in source:
                                if (item.isfile() and item.size <= 4 << 20
                                        and item.name.startswith(_ROOT + "/")):
                                    with source.extractfile(item) as stream:
                                        _mirror_file(checkout, item.name.partition("/")[2], stream.read())
                except (OSError, ValueError, EOFError, zipfile.BadZipFile, tarfile.TarError,
                        RuntimeError, zlib.error):
                    continue  # Damaged archives are inputs to the refusal tests.
        _mirror_file(checkout, "aegis_core/_version.py", _VERSION)
        return script


_NEW_REFUSALS = tuple(f"verify_dist: {rule}:" for rule in ("P1", "P2", "P3", "P4", "P5", "P6", "version"))


def _verify(command, directory, *, new_rule=None):
    dist = Path(directory)
    script = (_mirror(dist.with_name(dist.name + "-checkout"), dist)
              if command in ("record", "verify") else _checkout_script(dist / "checkout"))
    result = subprocess.run([sys.executable, str(script), command, directory],
                            capture_output=True, text=True, timeout=60)
    # A later checkout refusal must never satisfy an archive admission test.
    if new_rule is None:
        assert not result.stderr.startswith(_NEW_REFUSALS), result.stderr
    elif result.returncode:
        assert result.stderr.startswith(f"verify_dist: {new_rule}:"), result.stderr
    return result


_INFO = "aegis_guardrails-0.0.0.dist-info/"
_LICENSE_VALUE = f"License: {EXPRESSION}\n"
_LICENSE_FILES = "".join(f"License-File: {name}\n" for name in LICENCE_FILES)


def _licence_payloads():
    return {name: (Path(REPO_ROOT) / name).read_bytes() for name in LICENCE_FILES}


def _wheel_licence_entries(files, nested=False):
    return [(_INFO + ("licenses/" + name if nested else Path(name).name), stat.S_IFREG, data)
            for name, data in files.items()]


def _add_source_licences(archive, files=None, pkg_info=_LICENSE_VALUE, *, include_project=True):
    payloads = _licence_payloads() if files is None else dict(files)
    if include_project:
        payloads["pyproject.toml"] = (Path(REPO_ROOT) / "pyproject.toml").read_bytes()
    if pkg_info is not None:
        payloads["PKG-INFO"] = pkg_info.encode()
    for name, data in payloads.items():
        member = tarfile.TarInfo(f"{_ROOT}/" + name)
        member.size = len(data)
        if "path" in archive.pax_headers:
            member.pax_headers["path"] = member.name
        archive.addfile(member, io.BytesIO(data))


def _dist(tmp_path, extra=(), metadata="", *, typed=(), sdist=None, licences=None):
    if licences is None:
        licences = _wheel_licence_entries(_licence_payloads())
        metadata += _LICENSE_VALUE + _LICENSE_FILES
    d = tmp_path / "dist"
    d.mkdir()
    with zipfile.ZipFile(d / "aegis_governance-0.0.0-py3-none-any.whl", "w") as wheel:
        wheel.writestr("aegis_core/_version.py", _VERSION)
        for name in ("__init__.py", "go_ast.go", "go.mod"):
            wheel.writestr("aegis_core/ast/drivers/templates/" + name, "")
        wheel.writestr("aegis_guardrails-0.0.0.dist-info/METADATA",
                       "Metadata-Version: 2.1\nName: aegis-guardrails\nVersion: 0.0.0\n"
                       "Provides-Extra: dev\nRequires-Dist: pytest ; extra == 'dev'\n" + metadata)
        for name in extra:
            member = zipfile.ZipInfo(name)
            # Preserve malformed archive bytes: ZipInfo otherwise normalizes
            # backslashes on Windows and truncates names at NUL on every OS.
            member.filename = name
            wheel.writestr(member, "injected")
        for name, mode, payload in (*typed, *licences):
            member = zipfile.ZipInfo(name)
            member.filename = name
            # Unix type bits live in the archive metadata, not the member name.
            member.create_system = 3
            member.external_attr = (int(mode) & 0xFFFF) << 16
            if isinstance(payload, str):
                payload = payload.encode("utf-8")
            wheel.writestr(member, payload)
    (d / "aegis_governance-0.0.0.tar.gz").write_bytes(_archive_bytes("sdist", []) if sdist is None else sdist)
    return d


def _write_sums(dist):
    rows = []
    for path in sorted(dist.iterdir()):
        if path.name == "SHA256SUMS":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append(digest + "  " + path.name + "\n")
    (dist / "SHA256SUMS").write_bytes("".join(rows).encode("ascii"))


def _hardlink_sdist():
    """In-memory sdist whose team-templates member is a tar hard link."""
    payload = b"{}\n"
    regular = tarfile.TarInfo(f"{_ROOT}/aegis_core/team_templates/role-registry.json")
    regular.size = len(payload)
    link = tarfile.TarInfo(f"{_ROOT}/aegis_core/team_templates/link.json")
    link.type = tarfile.LNKTYPE
    link.linkname = "aegis_core/team_templates/role-registry.json"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        _add_source_licences(archive)
        archive.addfile(regular, io.BytesIO(payload))
        archive.addfile(link)
    return buf.getvalue()


def test_publish_never_rebuilds_and_verifies_digests():
    publish = _load("publish.yml")["jobs"]["publish"]
    runs = _runs(publish)
    assert "python -m build" not in runs, "publish must not rebuild the artifact"
    assert "verify_dist.py verify dist" in runs
    assert "twine upload dist/*" not in runs, "publish must upload only verified files"
    assert "needs" in publish and "validate" in str(publish["needs"])


def test_digest_verification_failure_cannot_be_masked_by_a_pipe():
    """`verify ... | tee` exits 0 when verify fails (no pipefail by default)."""
    for workflow, job in (("publish.yml", "publish"), ("validate.yml", "validate"),
                          ("validate.yml", "build-wheel")):
        for step in _load(workflow)["jobs"][job]["steps"]:
            run = step.get("run", "")
            if "verify_dist.py" not in run:
                continue
            for line in run.splitlines():
                if "verify_dist.py" in line:
                    assert "|" not in line, f"{workflow}:{job} pipes verify_dist output: {line}"


def test_build_records_digests_and_smoke_tests_sdist():
    build = _load("validate.yml")["jobs"]["build-wheel"]
    runs = _runs(build)
    assert "verify_dist.py record dist" in runs
    assert "wheel_smoke.py" in runs and "-I" in runs, "sdist must be smoke-tested"


def test_validate_matrix_smoke_tests_wheel_source_hidden():
    validate = _load("validate.yml")["jobs"]["validate"]
    runs = _runs(validate)
    assert "verify_dist.py verify dist" in runs
    assert "head -n 1" not in runs, "must install the single verified wheel, not the first match"
    smoke = [s.get("run", "") for s in validate["steps"] if "wheel_smoke.py" in s.get("run", "")]
    assert smoke, "matrix must smoke-test the installed wheel"
    assert "env -u PYTHONPATH" in smoke[0] and "python -I" in smoke[0]
    assert 'cd "$RUNNER_TEMP"' in smoke[0], "smoke must run outside the checkout"


def test_wheel_smoke_expected_tools_match_the_shipped_registry():
    from aegis_mcp.registry import TOOL_DEFINITIONS

    tree = ast.parse(Path(SMOKE).read_text(encoding="utf-8"))
    expectations = [ast.literal_eval(node.value) for node in tree.body
                    if isinstance(node, ast.Assign) and any(
                        isinstance(target, ast.Name) and target.id == "EXPECTED_MCP_TOOLS"
                        for target in node.targets)]
    assert expectations == [tuple(sorted(tool["name"] for tool in TOOL_DEFINITIONS))]


def test_wheel_smoke_queue_registry_and_modules(wheel_smoke):
    from aegis_mcp.registry import QUEUE_TOOL_DEFINITIONS

    assert wheel_smoke.EXPECTED_QUEUE_MCP_TOOLS == tuple(sorted(t["name"] for t in QUEUE_TOOL_DEFINITIONS))
    wheel_smoke.check_queue_tools(QUEUE_TOOL_DEFINITIONS)
    assert {"aegis_mcp.queue_role", "aegis_mcp.queue_owner"} <= set(wheel_smoke.EXPECTED_MODULES)


@pytest.mark.parametrize("tools", [None, [], [{"name": "token=private-value"}]])
def test_wheel_smoke_queue_registry_refuses_fixed(wheel_smoke, tools, capsys):
    with pytest.raises(SystemExit) as exc:
        wheel_smoke.check_queue_tools(tools)
    assert exc.value.code == 1
    output = capsys.readouterr()
    assert "queue MCP tools mismatch" in output.err
    assert "private-value" not in output.err + output.out


@pytest.fixture
def wheel_smoke():
    spec = importlib.util.spec_from_file_location("wheel_smoke", SMOKE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _expected_facts(channel, value):
    raw = value if isinstance(value, bytes) else (value if isinstance(value, str) else json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))).encode("utf-8", "surrogatepass")
    lines = raw.count(b"\n") + int(bool(raw) and not raw.endswith(b"\n"))
    result = f"{channel} bytes={len(raw)} lines={lines} sha256={hashlib.sha256(raw).hexdigest()[:12]}"
    if len(raw) > 1024 * 1024:
        return result + " json=unparsed"
    try:
        decoded = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        return result + " json=invalid"
    types = {str: "string", dict: "object", list: "array", bool: "boolean", int: "number", float: "number", type(None): "null"}
    result += " json=" + types[type(decoded)]
    if isinstance(decoded, dict):
        expected = {"aegis_capture_insight", "aegis_create_rule", "aegis_list_rules", "aegis_msg_read", "aegis_msg_write",
            "aegis_report_outcome", "aegis_scan", "aegis_team_config", "aegis_team_model", "aegis_team_queue",
            "result", "error", "tools", "name", "content", "text", "rules", "_name", "schema", "lanes", "check",
            "status", "tip", "hosts", "source", "dry_run", "aegis_version", "checked_at", "scope", "actions",
            "rule", "type", "triggers", "tp", "fp", "score"}
        known = sorted(set(decoded) & expected)
        result += f" keys={len(decoded)} known-keys=[{','.join(known)}] other-keys={len(decoded) - len(known)}"
    return result


def _expected_identifier(value, expected, label=None, schema=False):
    raw = value.encode("utf-8", "surrogatepass")
    difference = next((i for i, pair in enumerate(zip(value, expected)) if pair[0] != pair[1]), min(len(value), len(expected)))
    result = (f"expected={expected if label is None else label!r} actual-type=str length={len(value)} "
              f"sha256={hashlib.sha256(raw).hexdigest()[:12]} first-difference={difference}")
    if schema and re.fullmatch(r"aegis(\.[a-z]{1,24}){1,4}/v[0-9]{1,3}", value):
        result += " actual-schema=" + value
    return result


@pytest.mark.parametrize("change", ["same", "missing", "unexpected", "substituted", "duplicate",
    "non-dict", "nameless", "non-string", "whitespace-name", "zero-width-name", "fullwidth-name", "empty-name", "long-name",
    "queue-duplicate", "queue-fact-key"])
def test_wheel_smoke_checks_mcp_names(wheel_smoke, monkeypatch, tmp_path, capsys, change):
    from aegis_mcp.registry import TOOL_DEFINITIONS

    names = sorted(tool["name"] for tool in TOOL_DEFINITIONS)
    missing = [names.pop()] if change in ("missing", "substituted") else []
    unexpected = ["aegis_unexpected"] if change in ("unexpected", "substituted") else []
    duplicates = (["aegis_scan"] if change == "duplicate" else
                  ["aegis_team_queue"] if change == "queue-duplicate" else [])
    tools = [{"name": name} for name in reversed(names + unexpected)] + [{"name": name} for name in duplicates]
    invalid = {"non-dict": None, "nameless": {}, "non-string": {"name": 7}}
    invalid_names = {"whitespace-name": "aegis_scan ", "zero-width-name": "aegis_scan\u200b",
                     "fullwidth-name": "\uff41egis_scan", "empty-name": "", "long-name": "a" * 129}
    if change in invalid:
        tools.append(invalid[change])
    if change in invalid_names:
        tools.append({"name": invalid_names[change]})
    queue_error = {"aegis_team_queue": "private-value", "private-field": "private-value"}
    frame = {"error": queue_error} if change == "queue-fact-key" else {"result": {"tools": tools}}
    frames = [{}, frame,
              {"result": {"content": [{"text": json.dumps({"rules": [{"_name": "trap-smoke"}]})}]}}]
    proc = subprocess.CompletedProcess([], 0, "\n".join(map(json.dumps, frames)), "")
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=lambda *a, **kw: proc))
    if change == "same":
        wheel_smoke.check_mcp(str(tmp_path))
        assert "ok  aegis_mcp" in capsys.readouterr().out
        return
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    if change == "queue-fact-key":
        reason = ("returned no result: " + _expected_facts("error", queue_error) +
                  "; " + _expected_facts("stderr", proc.stderr))
    elif change in invalid:
        reason = f"invalid tool entry at index {len(names)}: expected a dict with a string name"
    elif change in invalid_names:
        actual = invalid_names[change]
        expected = max(sorted(tool["name"] for tool in TOOL_DEFINITIONS), key=lambda item: next(
            (i for i, pair in enumerate(zip(actual, item)) if pair[0] != pair[1]), min(len(actual), len(item))))
        reason = (f"invalid tool name at index {len(names)}: expected [A-Za-z0-9_.-]{{1,128}}; " +
                  _expected_identifier(actual, expected))
    else:
        def identifiers(values):
            rows = []
            for actual in values:
                expected = max(sorted(tool["name"] for tool in TOOL_DEFINITIONS), key=lambda item: next(
                    (i for i, pair in enumerate(zip(actual, item)) if pair[0] != pair[1]), min(len(actual), len(item))))
                rows.append(_expected_identifier(actual, expected))
            return f"count={len(values)} [" + "; ".join(rows) + "]"
        reason = f"tools mismatch: missing={missing!r}, unexpected={identifiers(unexpected)}, duplicates={identifiers(duplicates)}"
    captured = capsys.readouterr()
    assert captured.err == f"wheel smoke FAILED: MCP tools/list {reason}\n"
    if change in ("queue-duplicate", "queue-fact-key"):
        assert captured.out == ""
        assert "private-value" not in captured.err and "private-field" not in captured.err
        assert all(FACT_LINE.fullmatch(line) for line in captured.err.splitlines())
        if change == "queue-fact-key":
            assert "known-keys=[aegis_team_queue]" in captured.err


@pytest.mark.parametrize("response", ["error", "no-result", "null-result", "bad-json", "wrong-tools"])
def test_wheel_smoke_mcp_response_refusals(wheel_smoke, monkeypatch, tmp_path, capsys, response):
    error_value = {"code": -32603, "message": "server failed"}
    frame = {"error": error_value} if response == "error" else {}
    if response == "null-result":
        frame["result"] = None
    if response == "wrong-tools":
        frame["result"] = {"tools": None}
    stdout = "not-json" if response == "bad-json" else "\n".join(map(json.dumps, [{}, frame, {}]))
    proc = subprocess.CompletedProcess([], 1, stdout, "server stderr")
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=lambda *a, **kw: proc))
    if response == "bad-json":
        reason = f"returned invalid JSON: exception=omitted; {_expected_facts('stdout', stdout)}; {_expected_facts('stderr', proc.stderr)}"
    elif response == "wrong-tools":
        reason = "tools/list tools must be a list"
    else:
        reason = f"tools/list returned no result: {_expected_facts('error', error_value if response == 'error' else None)}; {_expected_facts('stderr', proc.stderr)}"
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == f"wheel smoke FAILED: MCP {reason}\n"


@pytest.fixture
def launcher_commands(wheel_smoke, monkeypatch, tmp_path):
    from aegis_cli import install_hosts

    commands = {"registered": ["registered-mcp"], "fallback": [sys.executable, "-I", "-c", "pass"]}
    monkeypatch.setattr(install_hosts, "mcp_command", lambda **kw: commands["fallback" if kw else "registered"])
    monkeypatch.setattr(install_hosts, "launch_risk", lambda command: None)
    monkeypatch.setattr(wheel_smoke, "tempfile", SimpleNamespace(mkdtemp=lambda **kw: tempfile.mkdtemp(dir=tmp_path, **kw)))
    return commands


@pytest.mark.parametrize("kind", ["registered", "fallback"])
@pytest.mark.parametrize("response", ["one-line", "error", "bad-json"])
def test_wheel_smoke_launcher_refusals(wheel_smoke, launcher_commands, monkeypatch, capsys, kind, response):
    from aegis_mcp.registry import TOOL_DEFINITIONS

    value = {"code": -32603, "message": "server failed"}
    stdout = json.dumps({"result": {}})
    if response == "error":
        stdout += "\n" + json.dumps({"error": value})
    if response == "bad-json":
        stdout = "not-json"
    good = "\n".join(map(json.dumps, [{}, {"result": {"tools": TOOL_DEFINITIONS}}]))
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 1, stdout, "launcher stderr") if command == launcher_commands[kind] else subprocess.CompletedProcess(command, 0, good, "")
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=run))
    context = f"the {kind} MCP launcher {_expected_facts('command', launcher_commands[kind])}"
    if response == "error":
        reason = f"tools/list returned no result: {_expected_facts('error', value)}; {_expected_facts('stderr', 'launcher stderr')}"
    elif response == "bad-json":
        reason = f"returned invalid JSON: exception=omitted; {_expected_facts('stdout', stdout)}; {_expected_facts('stderr', 'launcher stderr')}"
    else:
        reason = f"did not return 2 responses: {_expected_facts('stdout', stdout)}; {_expected_facts('stderr', 'launcher stderr')}"
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp_launcher()
    assert error.value.code == 1
    assert calls == ([launcher_commands["registered"]] if kind == "registered" else list(launcher_commands.values()))
    assert capsys.readouterr().err == f"wheel smoke FAILED: {context} {reason}\n"


@pytest.mark.parametrize("response", ["error", "missing-content", "bad-json", "no-rules", "missing-rule"])
def test_wheel_smoke_rules_response_refusals(wheel_smoke, monkeypatch, tmp_path, capsys, response):
    from aegis_mcp.registry import TOOL_DEFINITIONS

    error_value = {"code": -32603, "message": "server failed"}
    payload = {"rules": None if response == "no-rules" else []}
    frame = {"result": {"content": [{"text": "not-json" if response == "bad-json" else json.dumps(payload)}]}}
    if response == "error":
        frame = {"error": error_value}
    if response == "missing-content":
        frame = {"result": {}}
    stdout = "\n".join(map(json.dumps, [{}, {"result": {"tools": TOOL_DEFINITIONS}}, frame]))
    proc = subprocess.CompletedProcess([], 0, stdout, "server stderr")
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=lambda *a, **kw: proc))
    reasons = {
        "error": f"returned no result: {_expected_facts('error', error_value)}; {_expected_facts('stderr', proc.stderr)}",
        "missing-content": f"returned invalid content; {_expected_facts('stderr', proc.stderr)}",
        "bad-json": f"returned invalid JSON; exception=omitted; {_expected_facts('stderr', proc.stderr)}",
        "no-rules": f"returned no rules list: {_expected_facts('rules', payload)}",
        "missing-rule": "did not see the workspace rule: count=0 []"}
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == f"wheel smoke FAILED: MCP aegis_list_rules {reasons[response]}\n"


@pytest.mark.parametrize("rule", [{"_name": []}, {"_name": {}}, {"_name": 7}, {}, None],
                         ids=["list-name", "dict-name", "number-name", "missing-name", "non-object"])
def test_wheel_smoke_invalid_rule_names(wheel_smoke, monkeypatch, tmp_path, capsys, rule):
    from aegis_mcp.registry import TOOL_DEFINITIONS
    frames = [{}, {"result": {"tools": TOOL_DEFINITIONS}},
              {"result": {"content": [{"text": json.dumps({"rules": [rule]})}]}}]
    proc = subprocess.CompletedProcess([], 0, "\n".join(map(json.dumps, frames)), "")
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=lambda *a, **kw: proc))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == "wheel smoke FAILED: MCP aegis_list_rules invalid rule entry at index 0: expected a dict with a string _name\n"


@pytest.mark.parametrize("name", ["trap-smoke ", "trap-smoke\r", "trap-smoke\u200b", "\uff54rap-smoke"])
def test_wheel_smoke_refuses_ambiguous_rule_names(wheel_smoke, monkeypatch, tmp_path, capsys, name):
    from aegis_mcp.registry import TOOL_DEFINITIONS
    frames = [{}, {"result": {"tools": TOOL_DEFINITIONS}},
              {"result": {"content": [{"text": json.dumps({"rules": [{"_name": name}]})}]}}]
    proc = subprocess.CompletedProcess([], 0, "\n".join(map(json.dumps, frames)), "")
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=lambda *a, **kw: proc))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == ("wheel smoke FAILED: MCP aegis_list_rules invalid rule name at index 0: expected [A-Za-z0-9_.-]{1,128}; " +
                                     _expected_identifier(name, "trap-smoke") + "\n")


@pytest.mark.parametrize("field", ["claim-schema", "status-schema", "check-status", "tip", "doctor-schema", "init-source", "init-status"])
@pytest.mark.parametrize("value", ["wrong", "wrong ", "wrong\r", "wrong\u200b", "\uff57rong"])
def test_wheel_smoke_names_mismatched_identifier_fields(wheel_smoke, monkeypatch, tmp_path, capsys, field, value):
    from aegis_core import gitsafe
    tips = []
    def run(command, **kwargs):
        if "claim" in command:
            payload = {"schema": value if field == "claim-schema" else "aegis.team.claim/v1"}
        elif "status" in command:
            tips.append(gitsafe.head_commit(kwargs["cwd"]))
            payload = {"schema": value if field == "status-schema" else "aegis.team.status/v1", "lanes": [
                {"check": {"status": value if field == "check-status" else "pass"}, "tip": value if field == "tip" else tips[-1]}]}
        elif "doctor" in command:
            payload = {"schema": value, "hosts": []}
        elif "--dry-run" in command:
            payload = {"source": value if field == "init-source" else "aegis init", "status": value if field == "init-status" else "ok", "dry_run": True}
        else:
            return subprocess.run(command, **kwargs)
        return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")
    monkeypatch.setattr(wheel_smoke, "tempfile", SimpleNamespace(
        TemporaryDirectory=lambda **kw: tempfile.TemporaryDirectory(dir=tmp_path, **kw),
        mkdtemp=lambda **kw: tempfile.mkdtemp(dir=tmp_path, **kw)))
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=run))
    contexts = {"claim-schema": ("installed team claim schema", "aegis.team.claim/v1"),
                "status-schema": ("installed team status schema", "aegis.team.status/v1"),
                "check-status": ("installed team status check.status", "pass"), "tip": ("installed team status tip", "workspace-tip"),
                "doctor-schema": ("aegis doctor --json schema", "aegis.doctor/v1"),
                "init-source": ("aegis init --dry-run source", "aegis init"), "init-status": ("aegis init --dry-run status", "ok")}
    with pytest.raises(SystemExit) as error:
        if field.startswith("init-"):
            wheel_smoke.check_init_dry_run(str(tmp_path))
        elif field == "doctor-schema":
            wheel_smoke.check_doctor(str(tmp_path))
        else:
            wheel_smoke.check_team_status()
    assert error.value.code == 1
    context, expected = contexts[field]
    identity = _expected_identifier(value, tips[-1], "workspace-tip") if field == "tip" else _expected_identifier(value, expected)
    assert capsys.readouterr().err == f"wheel smoke FAILED: {context} mismatch: {identity}\n"


@pytest.mark.parametrize("result", [None, [], [None], [{"rule": "other"}],
    [{"rule": "trap-smoke", "type": "trap", "triggers": 0, "tp": 0, "fp": 0, "score": 1.0}]],
    ids=["not-list", "empty", "invalid-row", "missing-rule", "bad-score"])
def test_wheel_smoke_governance_validates_landscape(wheel_smoke, monkeypatch, tmp_path, capsys, result):
    from aegis_sdk import governance
    monkeypatch.setattr(governance, "Governance", lambda **kw: SimpleNamespace(fitness_landscape=lambda: result))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_governance_fitness(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == f"wheel smoke FAILED: governance fitness_landscape invalid workspace fitness: {_expected_facts('result', result)}\n"


def test_wheel_smoke_governance_real_landscape(wheel_smoke, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(wheel_smoke, "tempfile", SimpleNamespace(mkdtemp=lambda **kw: tempfile.mkdtemp(dir=tmp_path, **kw)))
    wheel_smoke.check_governance_fitness(wheel_smoke.make_workspace())
    assert capsys.readouterr().out == "ok  governance (Governance.fitness_landscape)\n"


def test_wheel_smoke_governance_inventory_refusal(wheel_smoke, monkeypatch, tmp_path, capsys):
    from aegis_sdk import governance
    def landscape():
        raise RuntimeError("rules inventory unavailable")
    monkeypatch.setattr(governance, "Governance", lambda **kw: SimpleNamespace(fitness_landscape=landscape))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_governance_fitness(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == "wheel smoke FAILED: governance fitness_landscape failed: exception=RuntimeError\n"


FACT_CHANNELS = ("stdout-json", "stderr-json", "non-json", "mapping", "scalar", "json-key",
                 "timeout-stdout", "timeout-stderr", "identifier", "rule-name", "dry-run", "seeded", "active", "exception")
LEAK_CASES = [
    (f"{key}-{index}", f'{key}={escape}"opaque-auth-value99"{escape}', "opaque-auth-value99")
    for key in ("token", "pwd", "auth")
    for index, escape in enumerate((r'\"', r'\t', r'\b', r'\f', r'\n', r'\r', r"\'", r'\u0009'))
] + [
    ("quoted-token", 'token="opaque-credential-value"', "opaque-credential-value"),
    ("quoted-api-key", 'api_key="abcdEFGH12345678secret"', "abcdEFGH12345678secret"),
    ("old-pwd", r'pwd=\"opaque-value-1234\"', "opaque-value-1234"),
    ("prose-pwd", r'my pwd is \"opaque-auth-value99\"', "opaque-auth-value99"),
    ("encoded-key", r'\u0074oken=\"opaque-auth-value99\"', "opaque-auth-value99"),
    ("long-unicode", r'\U00000074oken=\"opaque-auth-value99\"', "opaque-auth-value99"),
    ("hex-key", r'\x74oken=\"opaque-auth-value99\"', "opaque-auth-value99"),
    ("encoded-prefix", r'\u0067hp_1234567890abcdefghijklmnopqrstuv', "1234567890abcdefghij"),
    ("encoded-middle-prefix", r'gh\u0070_1234567890abcdefghijklmnopqrstuv', "1234567890abcdefghij"),
    ("zero-width", 'to\u200bken=opaque-auth-value99', "opaque-auth-value99"),
    ("repr-zero-width", r'to\u200bken=opaque-auth-value99', "opaque-auth-value99"),
    ("combining", 'to\u0301ken=opaque-auth-value99', "opaque-auth-value99"),
    ("encoded-combining", r'to\u0301ken=opaque-auth-value99', "opaque-auth-value99"),
    ("fullwidth", '\uff54\uff4f\uff4b\uff45\uff4e\uff1dopaque-auth-value99', "opaque-auth-value99"),
    ("fullwidth-backslash", "token=\uff3c'opaque-auth-value99\uff3c'", "opaque-auth-value99"),
    ("nested-quotes", r'{"token":"\"opaque-auth-value99\""}', "opaque-auth-value99"),
    ("python-repr", r'''token=\'opaque-auth-value99\' "x"''', "opaque-auth-value99"),
    ("separator", "tok-en=opaque-auth-value99", "opaque-auth-value99"),
    ("yaml-block", "token: >-\n  opaque-auth-value99", "opaque-auth-value99"),
    ("windows", r"FileNotFoundError: 'C:\opaque-auth-value99\rules'", "opaque-auth-value99"),
    ("boundary-tail", "x" * 290 + " token=" + "s" * 40, "s" * 40),
    ("argon-comma", 'token=aaaa, "opaque-auth-value99"', "opaque-auth-value99"),
    ("argon-json-corruption", r'{"result":{"a":"token=abcd\"","b":"\u0067hp_1234567890abcdefghijklmnopqrstuv"}}', "1234567890abcdefghij"),
    ("argon-fullwidth-quote", '{"result":{"a":"token=abcd\uff02","b":"\\u0067hp_1234567890abcdefghijklmnopqrstuv"}}', "1234567890abcdefghij"),
] + [(f"pem-{index}", f"-----BEGIN {label}-----\nYWJjZGVmZ2hpamts\nbW5vcHFyc3R1dnd4\n-----END {label}-----", "YWJjZGVmZ2hpamts")
     for index, label in enumerate(("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "CERTIFICATE"))
] + [(f"prefix-{index}", "err\\n" + prefix + "1234567890abcdefghijklmnopqrstuv", "1234567890abcdefghij")
     for index, prefix in enumerate(("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-",
        "sk-proj-", "sk-ant-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_",
        "AIza", "xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-", "npm_", "pypi-"))]

# Independent output alphabet: words are fixed messages, channels, type labels,
# or expected keys/constants. No child-derived word is accepted by this grammar.
_FACT_WORDS = """wheel smoke FAILED MCP returned invalid JSON did not return responses tools/list aegis_list_rules
tools mismatch missing unexpected duplicates invalid tool name rule entry at index expected a dict with string
no result error stdout stderr timeout-stdout timeout-stderr command bytes lines sha256 json object array number
boolean null str list tuple int float unsupported unparsed keys known-keys other-keys count length first-difference
actual-type actual-schema none true false source status schema rules content text name _name result tools hosts
lanes check tip dry_run aegis_version checked_at scope actions type triggers tp fp score rule path command
timed out after seconds could not run exception FileNotFoundError Exception omitted wrote entries seeded active
aegis init --dry-run --json --help read the repository's own rules/ planted code ran
seeded the active starters no-eval expected valid-tool-name trap-smoke registered fallback launcher
is unsafe this interpreter in isolated mode ignores packages imported from its start directory
installed team claim schema check.status workspace-tip TOOL_DEFINITIONS
returned invalid content rules list see workspace must be exceeds characters invalid identifier
stdout-json non-json mapping scalar json-key identifier rule-name dry-run seeded active
""".split()
_EXPECTED_FACT_WORDS = ("aegis.team.claim/v1", "aegis.team.status/v1", "aegis.doctor/v1", "aegis init", "ok", "pass",
    "aegis_capture_insight", "aegis_create_rule", "aegis_list_rules", "aegis_msg_read", "aegis_msg_write",
    "aegis_report_outcome", "aegis_scan", "aegis_team_config", "aegis_team_model", "aegis_team_queue",
    "[A-Za-z0-9_.-]{1,128}", "True", "False")
_FACT_TOKEN = "(?:" + "|".join(re.escape(word) for word in sorted(set(_FACT_WORDS + list(_EXPECTED_FACT_WORDS)), key=len, reverse=True)) + r"|[0-9a-f]{12}|[0-9]+|aegis(?:\.[a-z]{1,24}){1,4}/v[0-9]{1,3})"
FACT_LINE = re.compile(_FACT_TOKEN + r"(?:[ ,;:=\[\]'().-]+" + _FACT_TOKEN + r")*[ ,;:=\[\]'().-]*", re.ASCII)


@pytest.fixture
def smoke_failure(wheel_smoke, monkeypatch, tmp_path):
    from aegis_mcp.registry import TOOL_DEFINITIONS

    original_os = os

    def invoke(channel, payload):
        def names(path):
            if channel == "seeded":
                return [payload]
            if channel == "active":
                return [f"rule-{index}.md" for index in range(wheel_smoke.FULL_PRESET_RULES)] if str(path).endswith("personas") else [payload]
            return [payload] if channel == "dry-run" else []

        @contextlib.contextmanager
        def scan(path):
            yield iter(SimpleNamespace(name=name) for name in names(path))

        local_os = SimpleNamespace(**vars(original_os))
        local_os.scandir = scan
        local_os.listdir = names
        monkeypatch.setattr(wheel_smoke, "os", local_os)
        monkeypatch.setattr(wheel_smoke, "tempfile", SimpleNamespace(
            mkdtemp=lambda **kw: tempfile.mkdtemp(dir=tmp_path, **kw),
            TemporaryDirectory=lambda **kw: tempfile.TemporaryDirectory(dir=tmp_path, **kw)))

        def run(command, **kwargs):
            if channel.startswith("timeout-"):
                raise subprocess.TimeoutExpired(command, kwargs["timeout"],
                    output=payload.encode("utf-8", "surrogatepass") if channel == "timeout-stdout" else b"",
                    stderr=payload.encode("utf-8", "surrogatepass") if channel == "timeout-stderr" else b"")
            if channel == "exception":
                raise FileNotFoundError(payload)
            if channel in ("dry-run", "seeded", "active"):
                value = dict(source="aegis init", status="ok", dry_run=True, aegis_version="fixture", checked_at="fixture", scope={}, actions=[])
                return subprocess.CompletedProcess(command, 0, json.dumps(value).encode(), b"")
            stdout, stderr = "not-json", ""
            if channel == "stdout-json":
                stdout = json.dumps({"result": {"message": payload}})
            elif channel == "stderr-json":
                stderr = json.dumps({"message": payload})
            elif channel == "non-json":
                stdout = "broken JSON " + payload
            elif channel == "json-key":
                stdout = json.dumps({payload: None})
            elif channel in ("mapping", "scalar"):
                stdout = "\n".join(map(json.dumps, [{}, {"error": {"message": payload} if channel == "mapping" else payload}, {}]))
            else:
                tools = [{"name": payload}] if channel == "identifier" else TOOL_DEFINITIONS
                rule_name = payload if channel == "rule-name" else "trap-smoke"
                stdout = "\n".join(map(json.dumps, [{}, {"result": {"tools": tools}},
                    {"result": {"content": [{"text": json.dumps({"rules": [{"_name": rule_name}]})}]}}]))
            return subprocess.CompletedProcess(command, 0, stdout.encode("utf-8", "surrogatepass"), stderr.encode("utf-8", "surrogatepass"))

        monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=run))
        if channel == "dry-run":
            wheel_smoke.check_init_dry_run(str(tmp_path))
        elif channel in ("seeded", "active"):
            wheel_smoke.check_init_ignores_a_repository_rules_package()
        else:
            wheel_smoke.check_mcp(str(tmp_path))
    return invoke


@pytest.mark.parametrize("channel", FACT_CHANNELS)
@pytest.mark.parametrize(("case", "payload", "secret"), LEAK_CASES, ids=[row[0] for row in LEAK_CASES])
def test_wheel_smoke_facts_negative_control(smoke_failure, capsys, channel, case, payload, secret):
    with pytest.raises(SystemExit) as error:
        smoke_failure(channel, payload)
    assert error.value.code == 1
    output = capsys.readouterr()
    combined = output.out + output.err
    for form in (secret, json.dumps(secret)[1:-1], repr(secret)[1:-1]):
        assert form not in combined
    assert output.err
    assert all(line.isascii() and FACT_LINE.fullmatch(line) for line in combined.splitlines()), combined


@pytest.mark.parametrize("channel", FACT_CHANNELS)
@settings(max_examples=10, deadline=None, derandomize=True, database=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(payload=st.text(max_size=160))
def test_wheel_smoke_facts_output_property(smoke_failure, capsys, channel, payload):
    # invoke resets every patched boundary; tmp_path is only a sandbox for the
    # script's own generated fixtures, never the generated child text.
    with pytest.raises(SystemExit) as error:
        smoke_failure(channel, payload)
    assert error.value.code == 1
    output = capsys.readouterr()
    assert all(line.isascii() and FACT_LINE.fullmatch(line) for line in (output.out + output.err).splitlines())


def test_wheel_smoke_facts_exact_line(wheel_smoke):
    data = b'{"result":{},"opaque-auth-value99":"opaque-auth-value99"}\n'
    assert wheel_smoke._facts("stdout", data) == (
        f"stdout bytes={len(data)} lines=1 sha256={hashlib.sha256(data).hexdigest()[:12]} "
        "json=object keys=2 known-keys=[result] other-keys=1")


@pytest.mark.parametrize("actual", ["ghp_1234567890abcdefghijklmnopqrstuv", "aegis.doctor/v2", "aegis.doctor/v2\nsecret"])
def test_wheel_smoke_facts_exact_identifier(wheel_smoke, monkeypatch, tmp_path, capsys, actual):
    proc = subprocess.CompletedProcess([], 0, json.dumps({"schema": actual, "hosts": []}), "")
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=lambda *a, **kw: proc))
    monkeypatch.setattr(wheel_smoke, "tempfile", SimpleNamespace(mkdtemp=lambda **kw: tempfile.mkdtemp(dir=tmp_path, **kw)))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_doctor(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == ("wheel smoke FAILED: aegis doctor --json schema mismatch: " +
        _expected_identifier(actual, "aegis.doctor/v1", schema=True) + "\n")


@pytest.mark.parametrize("custom", [False, True])
def test_wheel_smoke_facts_exact_exception(wheel_smoke, monkeypatch, tmp_path, capsys, custom):
    commands = []
    exception = type("pwd=opaque-auth-value99", (FileNotFoundError,), {}) if custom else FileNotFoundError
    def run(command, **kwargs):
        commands.append(command)
        raise exception("pwd=opaque-auth-value99")
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=run))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == (
        f"wheel smoke FAILED: command {_expected_facts('command', commands[-1])} could not run: exception={'omitted' if custom else 'FileNotFoundError'}\n")


def test_wheel_smoke_facts_exact_filename(smoke_failure, capsys):
    payload = "pwd=opaque-auth-value99"
    with pytest.raises(SystemExit) as error:
        smoke_failure("dry-run", payload)
    assert error.value.code == 1
    assert capsys.readouterr().err == f"wheel smoke FAILED: aegis init --dry-run wrote count=1 [{_expected_facts('name', payload)}]\n"


def test_wheel_smoke_facts_preserve_child_raw_bytes(wheel_smoke, monkeypatch, tmp_path, capsys):
    calls = []
    def run(command, **kwargs):
        calls.append(kwargs)
        # Model a non-UTF-8 host decoding byte e9 in text mode.
        stdout, stderr = ("not-json", "\u00e9") if kwargs.get("text") else (b"not-json", b"\xe9")
        return subprocess.CompletedProcess(command, 0, stdout, stderr)
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=run))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    assert calls[0]["text"] is False
    assert isinstance(calls[0]["input"], bytes)
    assert capsys.readouterr().err == (
        "wheel smoke FAILED: MCP returned invalid JSON: exception=omitted; " +
        _expected_facts("stdout", b"not-json") + "; " + _expected_facts("stderr", b"\xe9") + "\n")


def test_wheel_smoke_facts_empty_timeout(wheel_smoke, monkeypatch, tmp_path, capsys):
    commands = []
    def run(command, **kwargs):
        commands.append(command)
        raise subprocess.TimeoutExpired(command, 60)
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=run))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == (
        f"wheel smoke FAILED: command {_expected_facts('command', commands[-1])} timed out after 60 seconds; " +
        _expected_facts("timeout-stdout", b"") + "; " + _expected_facts("timeout-stderr", b"") + "\n")


@pytest.mark.parametrize("mode", ["byte-limit", "character-limit"])
def test_wheel_smoke_limits_output_before_json_parsing(wheel_smoke, monkeypatch, tmp_path, capsys, mode):
    stdout = "\u00e9" * 600000 if mode == "byte-limit" else " " * (1024 * 1024 + 1)
    proc = subprocess.CompletedProcess([], 0, stdout, "")
    def parse(data):
        assert data != stdout, "oversized field reached JSON parsing"
        return json.loads(data)
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=lambda *a, **kw: proc))
    monkeypatch.setattr(wheel_smoke, "json", SimpleNamespace(loads=parse, dumps=json.dumps))
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_mcp(str(tmp_path))
    assert error.value.code == 1
    unit = "bytes" if mode == "byte-limit" else "characters"
    assert capsys.readouterr().err == (
        f"wheel smoke FAILED: MCP stdout exceeds 1048576 {unit}; {_expected_facts('stdout', stdout)}; {_expected_facts('stderr', '')}\n")


@pytest.mark.parametrize("value", [["x" * 1000000], object()], ids=["oversized", "unsupported"])
def test_wheel_smoke_limits_structured_facts_before_serializing(wheel_smoke, monkeypatch, capsys, value):
    def serialize(*args, **kwargs):
        pytest.fail("refused structure reached serialization")
    monkeypatch.setattr(wheel_smoke, "json", SimpleNamespace(dumps=serialize))
    with pytest.raises(SystemExit) as error:
        wheel_smoke._facts("error", value)
    assert error.value.code == 1
    expected = "exceeds limits" if isinstance(value, list) else "unsupported"
    assert capsys.readouterr().err == f"wheel smoke FAILED: diagnostic data {expected}\n"


def test_wheel_smoke_facts_missing_installation_refuses_without_traceback(tmp_path):
    env = dict(os.environ, HOME=str(tmp_path), USERPROFILE=str(tmp_path))
    env.pop("PYTHONPATH", None)
    proc = subprocess.run([sys.executable, "-I", "-S", SMOKE], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 1
    assert proc.stdout == ""
    assert proc.stderr == "wheel smoke FAILED: smoke check raised exception=ModuleNotFoundError\n"


def test_wheel_smoke_packaged_registry_refusal(wheel_smoke, monkeypatch, tmp_path, capsys):
    from aegis_mcp import registry

    tools = [dict(tool) for tool in registry.TOOL_DEFINITIONS]
    missing = tools[-1]["name"]
    tools[-1]["name"] = "aegis_unexpected"
    monkeypatch.setattr(registry, "TOOL_DEFINITIONS", tools)
    with pytest.raises(SystemExit) as error:
        wheel_smoke.check_packaged_rules_and_skills(str(tmp_path))
    assert error.value.code == 1
    assert capsys.readouterr().err == (
        f"wheel smoke FAILED: TOOL_DEFINITIONS tools mismatch: missing={[missing]!r}, unexpected=count=1 [" +
        _expected_identifier("aegis_unexpected", "aegis_capture_insight") + "], duplicates=count=0 []\n")


@pytest.mark.parametrize("entry", ["claim", "status", "doctor", "dry-run"])
@pytest.mark.parametrize("output", ["not-json", "[]", "oversized"])
def test_wheel_smoke_cli_json_refusals(wheel_smoke, monkeypatch, tmp_path, capsys, entry, output):
    stdout = "\u00e9" * 600000 if output == "oversized" else output
    commands = []
    def run(command, **kwargs):
        if (entry in command or (entry == "dry-run" and "--dry-run" in command)):
            commands.append(command)
            return subprocess.CompletedProcess(command, 0, stdout, "server stderr")
        if "claim" in command:
            return subprocess.CompletedProcess(command, 0, '{"schema":"aegis.team.claim/v1"}', "")
        return subprocess.run(command, **kwargs)
    monkeypatch.setattr(wheel_smoke, "tempfile", SimpleNamespace(
        TemporaryDirectory=lambda **kw: tempfile.TemporaryDirectory(dir=tmp_path, **kw),
        mkdtemp=lambda **kw: tempfile.mkdtemp(dir=tmp_path, **kw)))
    monkeypatch.setattr(wheel_smoke, "subprocess", SimpleNamespace(run=run))
    with pytest.raises(SystemExit) as error:
        if entry == "dry-run":
            wheel_smoke.check_init_dry_run(str(tmp_path))
        elif entry == "doctor":
            wheel_smoke.check_doctor(str(tmp_path))
        else:
            wheel_smoke.check_team_status()
    assert error.value.code == 1
    if output == "oversized":
        reason = "stdout exceeds 1048576 bytes; "
    elif output == "[]":
        reason = "returned a non-object JSON response; "
    else:
        reason = "returned invalid JSON; exception=omitted; "
    assert capsys.readouterr().err == (
        f"wheel smoke FAILED: command {_expected_facts('command', commands[-1])} {reason}" +
        _expected_facts("stdout", stdout) + "; " + _expected_facts("stderr", "server stderr") + "\n")


def test_verify_dist_accepts_recorded_artifacts(tmp_path):
    d = _dist(tmp_path)
    assert _verify("record", str(d)).returncode == 0
    proc = _verify("verify", str(d))
    assert proc.returncode == 0, proc.stderr
    assert len(proc.stdout.split()) == 2


def test_record_accepts_the_exact_first_party_ast_corpus(tmp_path):
    d = _dist(tmp_path, extra=("aegis_core/benchmark_corpus/ast.json",))
    proc = _verify("record", str(d))
    assert proc.returncode == 0, proc.stderr
    proc = _verify("verify", str(d))
    assert proc.returncode == 0 and len(proc.stdout.split()) == 2, proc.stderr


def _licence_dist(tmp_path, layout, files, value=_LICENSE_VALUE):
    if layout == "sdist":
        return _dist(tmp_path, sdist=_archive_bytes("sdist", [], files=files, pkg_info=value))
    return _dist(tmp_path, metadata=value + _LICENSE_FILES,
                 licences=_wheel_licence_entries(files, nested=layout == "nested"))


def _licence_refusals(dist):
    recorded = _verify("record", str(dist))
    written = (dist / "SHA256SUMS").exists()
    _write_sums(dist)
    original = (dist / "SHA256SUMS").read_bytes()
    verified = _verify("verify", str(dist))
    assert (dist / "SHA256SUMS").read_bytes() == original
    for result in (recorded, verified):
        assert result.returncode == 1, result.stderr
        assert result.stderr.startswith("verify_dist: ") and result.stderr.count("\n") == 1
        assert "Traceback" not in result.stderr
    assert not written
    assert recorded.stderr == verified.stderr
    return recorded.stderr


@pytest.mark.parametrize("layout", ["flat", "nested", "sdist"])
@pytest.mark.parametrize("value", [
    "", "License: Apache-2.0\n", f"License-Expression: {Path(ASAL).stem}\n",
    _LICENSE_VALUE * 2, _LICENSE_VALUE + f"License-Expression: {EXPRESSION}\n",
    f"License-Expression: {EXPRESSION} OR MIT\n", _LICENSE_VALUE + " continued\n",
], ids=["none", "apache", "asal", "duplicate", "both", "extra", "folded"])
def test_record_refuses_wrong_licence_value(tmp_path, layout, value):
    dist = _licence_dist(tmp_path, layout, _licence_payloads(), value)
    error = _licence_refusals(dist)
    filename = "PKG-INFO" if layout == "sdist" else "METADATA"
    assert error == f"verify_dist: expected one approved licence value in {filename}\n"


@pytest.mark.parametrize("layout", ["flat", "nested", "sdist"])
@pytest.mark.parametrize("name", LICENCE_FILES, ids=lambda name: Path(name).name)
@pytest.mark.parametrize("defect", ["missing", "letter", "changed", "damaged", "oversize"])
def test_record_refuses_changed_licence_content(tmp_path, layout, name, defect):
    files = _licence_payloads()
    if defect == "missing":
        del files[name]
    elif defect == "letter":
        files[name] = b"x"
    elif defect == "changed":
        files[name] = bytes([files[name][0] ^ 1]) + files[name][1:]
    elif defect == "oversize":
        files[name] = b"x" * ((1 << 20) + 1)
    dist = _licence_dist(tmp_path, layout, files)
    if defect == "damaged":
        _damage_licence_member(dist, layout, name)
    error = _licence_refusals(dist)
    assert "License-File" in error and name in error
    if defect == "oversize":
        assert "oversized" in error
    if defect == "damaged" and layout != "sdist":
        assert "unreadable" in error


def _damage_licence_member(dist, layout, name):
    """Flip the last byte of this member alone, preserving the original CRC."""
    if layout == "sdist":
        path, = dist.glob("*.tar.gz")
        original = path.read_bytes()
        data = bytearray(gzip.decompress(original))
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            member = archive.getmember(f"{_ROOT}/" + name)
            data[member.offset_data + member.size - 1] ^= 1
        path.write_bytes(gzip.compress(bytes(data))[:-8] + original[-8:])
    else:
        path, = dist.glob("*.whl")
        data = bytearray(path.read_bytes())
        with zipfile.ZipFile(path) as wheel:
            member = wheel.getinfo(_INFO + ("licenses/" + name if layout == "nested" else Path(name).name))
            assert member.compress_type == zipfile.ZIP_STORED
            offset = member.header_offset
            length, extra = struct.unpack_from("<HH", data, offset + 26)
            data[offset + 30 + length + extra + member.file_size - 1] ^= 1
        path.write_bytes(data)


@pytest.mark.parametrize("pkg_info", [None, "", "License: Apache-2.0\n", "x" * ((1 << 20) + 1)],
                         ids=["missing", "empty", "wrong", "oversize"])
def test_record_refuses_source_package_without_approved_licences(tmp_path, pkg_info):
    error = _licence_refusals(_licence_dist(tmp_path, "sdist", _licence_payloads(), pkg_info))
    assert "PKG-INFO" in error
    if pkg_info and len(pkg_info) > 1 << 20:
        assert "oversized" in error


@pytest.mark.parametrize("declarations", [
    "License-File: LICENSE\n", _LICENSE_FILES + "License-File: NOTICE\n",
    _LICENSE_FILES + "License-File: unknown.txt\n",
], ids=["partial", "doubled", "unknown"])
def test_source_package_refuses_conflicting_licence_list(tmp_path, declarations):
    source = _archive_bytes("sdist", [], pkg_info=_LICENSE_VALUE + declarations)
    assert "License-File" in _licence_refusals(_dist(tmp_path, sdist=source))


_INNER_INFO = "aegis_guardrails.egg-info/PKG-INFO"
_TABLE = b"[project]\n"
_STRING = f'license = "{EXPRESSION}"\n'.encode()
_OLD_PROJECT = _TABLE + f'license = {{text = "{EXPRESSION}"}}\n'.encode()
_FILE_LIST = b"license-files = [\n" + b"".join(f'    "{name}",\n'.encode() for name in LICENCE_FILES) + b"]\n"
_PROJECT = _TABLE + _STRING + _FILE_LIST
_BLOCK_ERROR = "expected approved project licence in pyproject.toml"
_EGG_INFO = b"[egg_info]\ntag_build = \ntag_date = 0\n\n"


def _source_dist(tmp_path, members, *, project=True):
    entries = [(f"{_ROOT}/" + name, tarfile.REGTYPE, data) for name, data in members.items()]
    return _dist(tmp_path, sdist=_archive_bytes("sdist", entries, include_project=project))


def test_concurrent_project_licences(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    good = _source_dist(tmp_path, {"pyproject.toml": _PROJECT.rstrip()}, project=False)
    other = tmp_path / "other"
    other.mkdir()
    bad = _source_dist(other, {"pyproject.toml": _OLD_PROJECT}, project=False)
    with ThreadPoolExecutor(max_workers=2) as pool:
        admitted = pool.submit(_assert_both_admission_commands, good, True)
        refused = pool.submit(_licence_refusals, bad)
        admitted.result(timeout=150)
        assert refused.result(timeout=150) == f"verify_dist: {_BLOCK_ERROR}\n"


@pytest.mark.parametrize("place", ["flat", "nested", "PKG-INFO", _INNER_INFO, "another/deep/PKG-INFO"])
@pytest.mark.parametrize("headers,reason", [
    ("License: MIT\n", "expected one approved licence value"),
    (_LICENSE_VALUE + "License-Expression: MIT\n", "expected one approved licence value"),
    (_LICENSE_VALUE + "License-File: unknown.txt\n", "unknown License-File"),
    (_LICENSE_VALUE + "Classifier: License :: OSI Approved :: MIT License\n", "licence classifier"),
    (_LICENSE_VALUE + "cLassifier:\t LiCENse  : : Apache\n", "licence classifier"),
    (_LICENSE_VALUE + "Classifier: Topic :: Software\nClassifier:\n License :: MIT\n", "licence classifier"),
    (_LICENSE_VALUE + "Classifier: =?utf-8?q?License_=3A=3A_MIT?=\n", "licence classifier"),
    (_LICENSE_VALUE + "Classifier : License :: MIT\n", "malformed metadata"),
], ids=["foreign", "combined", "unknown", "classifier", "case", "folded", "encoded", "malformed"])
def test_record_refuses_foreign_licence_statement(tmp_path, place, headers, reason):
    if place in ("flat", "nested"):
        members = _wheel_licence_entries(_licence_payloads(), nested=place == "nested")
        dist = _dist(tmp_path, licences=members, metadata=_LICENSE_FILES + headers)
        filename = "METADATA"
    elif place == "PKG-INFO":
        dist = _dist(tmp_path, sdist=_archive_bytes("sdist", [], pkg_info=headers))
        filename = place
    else:
        dist = _source_dist(tmp_path, {place: headers.encode()})
        filename = place
    error = _licence_refusals(dist)
    assert reason in error and "MIT" not in error
    if reason != "unknown License-File" or "/" in place:
        assert filename in error


@pytest.mark.parametrize("field,files", [("License", ""), ("License-Expression", _LICENSE_FILES)])
def test_record_accepts_agreeing_metadata(tmp_path, field, files):
    headers = f"{field}: {EXPRESSION}\n{files}Classifier: Topic :: Security\n"
    headers = headers.replace("\n", "\r\n")
    entries = [(f"{_ROOT}/{_INNER_INFO}", tarfile.REGTYPE, headers.encode()),
               (f"{_ROOT}/setup.cfg", tarfile.REGTYPE, _EGG_INFO)]
    dist = _dist(tmp_path, sdist=_archive_bytes("sdist", entries, pkg_info=headers))
    _assert_both_admission_commands(dist, True)


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("project", [
    None, b"", _PROJECT.replace(EXPRESSION.encode(), b"MIT"),
    _PROJECT.replace(b"[project]", b"[tool.other]"), _PROJECT * 2,
    _PROJECT + b' "license" = "MIT"\n', _PROJECT + b'[project.license]\ntext = "MIT"\n',
    b'description = """\n' + _PROJECT + b'"""\n',
    _PROJECT + b'classifiers = [\n "  licENSE :: MIT",\n]\n',
    _PROJECT + b'classifiers = ["L\\u0069cense :: MIT"]\n',
    _PROJECT + b'license-files = ["MIT.txt"]\n', _PROJECT + b"\xff",
    _PROJECT + b'[tool.setuptools]\nlicense_files = ["MIT.txt"]\n',
    _PROJECT + b'dynamic = ["classifiers"]\n[tool.setuptools.dynamic]\nclassifiers = {file = "trove.txt"}\n',
], ids=["absent", "empty", "foreign", "table", "duplicate", "quoted", "dotted", "literal",
        "classifier", "escaped", "unknown", "encoding", "alias", "dynamic"])
def test_record_checks_project_licence(tmp_path, project, eol):
    members = {} if project is None else {"pyproject.toml": project.replace(b"\n", eol)}
    error = _licence_refusals(_source_dist(tmp_path, members, project=False))
    expected = _BLOCK_ERROR
    if project is None:
        expected = "missing sdist pyproject.toml"
    elif b"\xff" in project:
        expected = "unreadable pyproject.toml"
    assert error == f"verify_dist: {expected}\n"


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("project", [
    _OLD_PROJECT, _OLD_PROJECT + _FILE_LIST, _OLD_PROJECT + b"[tool.setuptools]\n" + _FILE_LIST,
    _TABLE + _STRING, _STRING + _FILE_LIST, b"[project.urls]\n" + _STRING + _FILE_LIST,
    _TABLE + _STRING + b"[tool.setuptools]\n" + _FILE_LIST,
    _PROJECT + _FILE_LIST, _PROJECT + b"[tool.setuptools]\n" + _FILE_LIST,
    _PROJECT + _STRING, _PROJECT + _STRING + _FILE_LIST,
    _PROJECT.replace(b'"LICENSE",\n    "NOTICE"', b'"NOTICE",\n    "LICENSE"'),
    _PROJECT.replace(b'    "NOTICE",\n', b""), _PROJECT[:-2] + b'    "extra",\n]\n',
    _TABLE + _STRING + b"# gap\n" + _FILE_LIST,
    _PROJECT + b'dynamic = ["license"]\n', _PROJECT + b'dynamic = ["license-files"]\n',
    _PROJECT + b"# \x00\n", b'# "' + _STRING + _FILE_LIST, _PROJECT.rstrip() + b" # tail\n",
], ids=["old", "old-list", "old-tool", "string", "headerless", "subtable", "elsewhere",
        "two-lists", "tool-copy", "second", "two-blocks", "order", "missing", "extra",
        "gap", "dynamic-license", "dynamic-files", "nul", "prefix", "suffix"])
def test_project_block_refusals(tmp_path, project, eol):
    dist = _source_dist(tmp_path, {"pyproject.toml": project.replace(b"\n", eol)}, project=False)
    assert _licence_refusals(dist) == f"verify_dist: {_BLOCK_ERROR}\n"


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("project", [_PROJECT, (Path(REPO_ROOT) / "pyproject.toml").read_bytes()],
                         ids=["minimal", "checkout"])
def test_record_accepts_project_licence(tmp_path, project, eol):
    data = project.replace(b"\r\n", b"\n").replace(b"\n", eol)
    dist = _source_dist(tmp_path, {"pyproject.toml": data}, project=False)
    _assert_both_admission_commands(dist, True)


@pytest.mark.parametrize("extra", [
    b"[metadata]\nlicense = MIT\n", b"[metadata]\n" + _LICENSE_VALUE.encode(),
    b"[other]\n", b"classifiers = License :: MIT\n", b"license_files = MIT.txt\n",
    b"tag_build = MIT\n", b"\xff",
], ids=["foreign", "approved", "section", "classifier", "unknown", "tag", "encoding"])
def test_record_checks_setup_cfg(tmp_path, extra):
    error = _licence_refusals(_source_dist(tmp_path, {"setup.cfg": _EGG_INFO + extra}))
    assert "setup.cfg" in error and "MIT" not in error


@pytest.mark.parametrize("name", ["setup.py", "src/SetUp.py", "src/setup.py", "SETUP.cfg",
                                  "PyProject.toml", "src/setup.cfg", "src/pyproject.toml",
                                  "src/pkg-Info", "src/METADATA", "foreign.egg-info",
                                  "COPYING", "LICENSE-MIT", "LICENSES/MIT.txt", "docs/NOTICE.txt",
                                  "foreign.dist-info/licenses/LICENSE", _INFO + "licenses/LICENSE",
                                  _INFO + "NOTICE", "more/LICENCE.rst", "licenses-extra/MIT.license",
                                  "LICENCES/MIT.txt", "other/licensing.md", "extra/" + Path(ASAL).name,
                                  "extra/Apache-2.0.txt", "foreign.dist-info/metadata.json",
                                  ".license", "docs/absent.json.license", "payload.exe.license",
                                  "LICENSE.license", "NOTICE.license", "LICENSES/Apache-2.0.txt.license",
                                  "docs/licensing.md.license", "PKG-INFO.license", "pyproject.toml.license"])
def test_record_refuses_other_licence_locations(tmp_path, name):
    dist = _source_dist(tmp_path, {name: b"License: MIT\n"}, project=name.casefold() != "pyproject.toml")
    assert name in _licence_refusals(dist)


@pytest.mark.parametrize("payload", [
    b"", b'setup(license="MIT")', f'setup(license="{EXPRESSION}")'.encode(),
    f'setup(license="{EXPRESSION}", classifiers=["License :: MIT"])'.encode(),
    b'setup(license_files=["MIT.txt"])',
], ids=["empty", "foreign", "approved", "combined", "unknown"])
def test_record_refuses_setup_script_regardless_of_contents(tmp_path, payload):
    error = _licence_refusals(_source_dist(tmp_path, {"setup.py": payload}))
    assert "setup.py" in error and "MIT" not in error


@pytest.mark.parametrize("name", ["aegis_core/setup.py", "aegis_cli/deep/SETUP.py",
                                  "aegis_core/team_templates/LICENSE.md",
                                  "aegis_core/team_templates/LICENSING.md"])
def test_record_refuses_wheel_licence_locations(tmp_path, name):
    assert name in _licence_refusals(_dist(tmp_path, extra=[name]))


@pytest.mark.parametrize("name", ["pyproject.toml", "setup.cfg", _INNER_INFO])
def test_record_bounds_additional_metadata(tmp_path, name):
    dist = _source_dist(tmp_path, {name: b"x" * ((1 << 20) + 1)}, project=name != "pyproject.toml")
    assert _licence_refusals(dist) == f"verify_dist: oversized {name}\n"


@pytest.mark.parametrize("declaration", ["", "License-File: NOTICE\n", _LICENSE_FILES + "License-File: NOTICE\n"],
                         ids=["missing", "partial", "duplicate"])
def test_record_checks_inner_licence_declarations(tmp_path, declaration):
    headers = _LICENSE_VALUE + declaration if declaration else ""
    error = _licence_refusals(_source_dist(tmp_path, {_INNER_INFO: headers.encode()}))
    assert _INNER_INFO in error


def test_record_rechecks_repaired_source_alongside_good_package(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    valid = _dist(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    bad = _source_dist(other, {_INNER_INFO: b"License: MIT\n"})
    with ThreadPoolExecutor(max_workers=2) as pool:
        for command in ("record", "verify"):
            if command == "verify":
                _write_sums(bad)
            good, refused = pool.map(lambda d: _verify(command, str(d)), (valid, bad))
            assert good.returncode == 0, good.stderr
            assert refused.returncode == 1 and _INNER_INFO in refused.stderr
    source, = bad.glob("*.tar.gz")
    source.write_bytes(_archive_bytes("sdist", []))
    _assert_both_admission_commands(bad, True)


def test_licence_checks_isolate_simultaneous_archives(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    good, bad = tmp_path / "good", tmp_path / "bad"
    good.mkdir()
    bad.mkdir()
    valid = _dist(good)
    missing = _dist(bad, sdist=_archive_bytes("sdist", [], files={}))
    with ThreadPoolExecutor(max_workers=2) as pool:
        for command in ("record", "verify"):
            if command == "verify":
                _write_sums(missing)
            accepted, refused = pool.map(lambda dist: _verify(command, str(dist)), (valid, missing))
            assert accepted.returncode == 0, accepted.stderr
            assert refused.returncode == 1
            assert refused.stderr == "verify_dist: missing sdist License-File: LICENSE\n"


@pytest.mark.parametrize("nested,field", [(False, "License"), (True, "License-Expression")])
def test_record_accepts_both_licence_layouts(tmp_path, nested, field):
    files = _licence_payloads()
    crlf = {name: data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n") for name, data in files.items()}
    members = _wheel_licence_entries(crlf if nested else files, nested=nested)
    metadata = f"{field}: {EXPRESSION}\n" + _LICENSE_FILES
    source = _archive_bytes("sdist", [], files=crlf, pkg_info=metadata.replace("\n", "\r\n"))
    dist = _dist(tmp_path, licences=members, metadata=metadata, sdist=source)
    for command in ("record", "verify"):
        result = _verify(command, str(dist))
        assert result.returncode == 0, result.stderr
    assert len(result.stdout.splitlines()) == 2


@pytest.mark.parametrize("defect,value", [
    ("missing", "NOTICE"), ("duplicate", "NOTICE"), ("unknown", "unknown.txt"),
    ("both", "LICENSE"), ("none", "LICENSE"),
    ("empty", ASAL), ("changed", ASAL), ("oversize", ASAL),
    ("License", "docs/licensing.md"), ("License-Expression", "docs/licensing.md"),
    ("empty", "NOTICE"), ("folded", "member-sha256="), ("sensitive", "[REDACTED]"),
])
def test_record_refuses_inconsistent_licence_files(tmp_path, defect, value):
    prefix = "aegis_guardrails-0.0.0.dist-info/"
    payloads = {Path(name).name: (Path(REPO_ROOT) / name).read_bytes() for name in LICENCE_FILES}
    declarations = list(LICENCE_FILES)
    field = "License"
    if defect == "missing":
        del payloads[value]
    elif defect == "none":
        declarations.clear()
    elif defect in ("unknown", "duplicate"):
        declarations.append(value)
    elif defect == "both":
        payloads["licenses/" + value] = payloads[value]
    elif defect == "empty":
        payloads[Path(value).name] = b""
    elif defect == "changed":
        payloads[Path(value).name] += b"!"
    elif defect == "oversize":
        payloads[Path(value).name] = b"x" * ((1 << 20) + 1)
    elif defect == "folded":
        declarations.append("LICENSE\n continuation")
    elif defect == "sensitive":
        declarations.append("token=" + "x" * 32)
    else:
        field = defect
        declarations.remove(value)
    metadata = f"{field}: {EXPRESSION}\n" + "".join(f"License-File: {name}\n" for name in declarations)
    members = [(prefix + name, stat.S_IFREG, data) for name, data in payloads.items()]
    dist = _dist(tmp_path, licences=members, metadata=metadata)
    result = _verify("record", str(dist))
    assert result.returncode == 1
    assert "License-File" in result.stderr and value in result.stderr
    assert "continuation" not in result.stderr and "x" * 32 not in result.stderr
    assert "Traceback" not in result.stderr and not (dist / "SHA256SUMS").exists()
    _write_sums(dist)
    verified = _verify("verify", str(dist))
    assert verified.returncode == 1 and verified.stderr == result.stderr


def test_record_refuses_damaged_long_licence_member(tmp_path):
    dist = _dist(tmp_path)
    assert (Path(REPO_ROOT) / "LICENSE").stat().st_size > 9000
    _damage_licence_member(dist, "flat", "LICENSE")
    assert _licence_refusals(dist) == "verify_dist: unreadable License-File: LICENSE\n"
    repaired = _archive_bytes("wheel", [])
    next(dist.glob("*.whl")).write_bytes(repaired)
    assert _verify("record", str(dist)).returncode == 0
    assert _verify("verify", str(dist)).returncode == 0


def test_record_refuses_unreadable_licence_member(tmp_path):
    files = _licence_payloads()
    files["NOTICE"] = b"original-notice"
    dist = _licence_dist(tmp_path, "flat", files)
    wheel, = dist.glob("*.whl")
    wheel.write_bytes(wheel.read_bytes().replace(b"original-notice", b"tampered-notice"))
    result = _verify("record", str(dist))
    assert result.returncode == 1
    assert result.stderr == "verify_dist: unreadable License-File: NOTICE\n"
    assert not (dist / "SHA256SUMS").exists()
    _write_sums(dist)
    verified = _verify("verify", str(dist))
    assert verified.returncode == 1 and verified.stderr == result.stderr


def test_verify_dist_rejects_tampered_artifact(tmp_path):
    d = _dist(tmp_path)
    assert _verify("record", str(d)).returncode == 0
    with open(d / "aegis_governance-0.0.0-py3-none-any.whl", "ab") as f:
        f.write(b"tampered")
    proc = _verify("verify", str(d))
    assert proc.returncode == 1 and "sha256" in proc.stderr


def test_verify_dist_rejects_unlisted_artifact(tmp_path):
    d = _dist(tmp_path)
    assert _verify("record", str(d)).returncode == 0
    (d / "aegis_governance-0.0.1-py3-none-any.whl").write_bytes(b"other")
    assert _verify("verify", str(d)).returncode == 1


@pytest.mark.parametrize("name", [
    "aegis_core/node_modules/x.py", "aegis_core/vendor/x.py", "aegis_core/third_party/x.py",
    "aegis_core/.git/x.py", "aegis_core/.GIT/x.py",
    "aegis_core/x.so", "aegis_core/x.pyd", "aegis_core/x.dll", "aegis_core/x.dylib",
    "aegis_core/x.wasm", "aegis_core/x.node", "aegis_core/x.jar", "aegis_core/x.js",
    "aegis_core/ast/drivers/templates/extra.py", "aegis_core/ast/drivers/templates/nested/x.go",
    "aegis_core/ast/drivers/templates/ts_ast.js",
    "aegis_core/ast/drivers/templates/rust_ast.py",
    "aegis_core/unexpected.json", "aegis_core/benchmark_corpus/adjacent.json",
    "foreign/__init__.py", "../aegis_core/x.py",
    "aegis_core/../x.py", "aegis_core\\x.py", "aegis_core/_data/rules/injected.md",
    "aegis_guardrails-0.0.0.dist-info/vendor.py",
    "aegis_core//x.py", "aegis_guardrails-9.9.9.dist-info/WHEEL",
    "aegis_core/x.py\x00hidden.py",
])
def test_record_rejects_injected_wheel_members_before_signing(tmp_path, name):
    d = _dist(tmp_path, extra=[name])
    proc = _verify("record", str(d))
    assert proc.returncode == 1 and "wheel member" in proc.stderr, proc.stderr
    assert not (d / "SHA256SUMS").exists()


@pytest.mark.parametrize("metadata", [
    "Requires-Dist: requests\n", "Provides-Extra: parser\n",
    "Requires-Dist: requests; extra == 'dev' or python_version > '3'\n",
    "Requires-Dist: requests; extra == 'parser'\n",
])
def test_record_rejects_runtime_dependencies_and_foreign_extras(tmp_path, metadata):
    proc = _verify("record", str(_dist(tmp_path, metadata=metadata)))
    assert proc.returncode == 1 and "wheel metadata" in proc.stderr, proc.stderr


def test_verify_rechecks_contents_even_with_matching_digests(tmp_path):
    import hashlib

    d = _dist(tmp_path, extra=["aegis_core/vendor/x.py"])
    (d / "SHA256SUMS").write_text("".join(
        hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in sorted(d.iterdir())),
        encoding="utf-8")
    proc = _verify("verify", str(d))
    assert proc.returncode == 1 and "wheel member" in proc.stderr, proc.stderr


def test_record_rejects_a_missing_phase_template(tmp_path):
    d = _dist(tmp_path)
    path = next(d.glob("*.whl"))
    with zipfile.ZipFile(path) as wheel:
        members = {name: wheel.read(name) for name in wheel.namelist() if not name.endswith("/go_ast.go")}
    with zipfile.ZipFile(path, "w") as wheel:
        for name, content in members.items():
            wheel.writestr(name, content)
    proc = _verify("record", str(d))
    assert proc.returncode == 1 and "template allowlist" in proc.stderr, proc.stderr


def test_record_rejects_a_corrupt_wheel(tmp_path):
    d = _dist(tmp_path)
    next(d.glob("*.whl")).write_bytes(b"not a zip")
    proc = _verify("record", str(d))
    assert proc.returncode == 1 and "invalid wheel" in proc.stderr, proc.stderr


# Display cap in .github/scripts/verify_dist.py. The boundary case below straddles it
# so truncation cannot run before the value is masked and still hide it.
_MEMBER_TEXT_LIMIT = 240
_TEAM_TEMPLATE_ASSETS = (
    "aegis_core/team_templates/role-registry.json",
    "aegis_core/team_templates/__init__.py",
    "aegis_core/team_templates/model-bindings.json",
    "aegis_core/team_templates/roles/builder.md",
    "aegis_core/team_templates/hosts/assistants-builder.json",
    "aegis_core/team_templates/native-probe-attempt.py",
    "aegis_core/team_templates/caf\u00e9.json",
)
_REJECTED_TEAM_TEMPLATE_MEMBERS = (
    "aegis_core/team_templates/payload.exe",
    "aegis_core/team_templates/payload.so",
    "aegis_core/team_templates/__pycache__/x.py",
    "aegis_core/team_templates/__PYCACHE__/x.py",
    "aegis_core/team_templates/roles/__pycache__/x.pyc",
    "aegis_core/team_templates/../x.json",
    "aegis_core/team_templates/roles/../../team_templatez/x.json",
    "aegis_core/team_templatez/x.json",
)
_NEIGHBOUR_PAIRS = (
    ("aegis_core/team_templates/new.json", "aegis_core/team_templates/new.json"),
    ("aegis_core/manager_starter.json", "aegis_core/manager_starter.json"),
    ("aegis_core/__init__.py", "aegis_core/__init__.py"),
    ("aegis_core/ast/drivers/templates/go.mod", "aegis_core/ast/drivers/templates/go.mod"),
    ("rules/META.md", "aegis_core/_data/rules/META.md"),
    ("docs/a.json", None), (".gitignore", None), (".gitattributes", None),
    ("aegis_core/unlisted.json", None), (_INFO + "extra.txt", None),
)


@pytest.mark.parametrize("neighbour_first", [True, False])
def test_licence_neighbours_follow_their_files(package, capsys, neighbour_first):
    for source, wheel in _NEIGHBOUR_PAIRS:
        target = package.root / source
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"{}\n")
        data = b"Licence statement\n"
        (package.root / (source + ".license")).write_bytes(data)
        for files, name in ((package.source, source), (package.wheel, wheel)):
            if name is None:
                continue
            # Reinsert existing files too, including the mandatory driver template.
            files.pop(name, None)
            pair = [(name, target.read_bytes()), (name + ".license", data)]
            files.update(reversed(pair) if neighbour_first else pair)
    _lists(package)
    _check_pair(package, capsys)


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("owner,neighbour", [
    ("module.py", "Module.py.license"),
    ("module.py", "module.py.licence"),
    ("module.py", "module.py.LICENSE"),
    ("module.py", "module.py.license.license"),
    ("setup.py", "setup.py.license"),
    ("NOTICE.py", "NOTICE.py.license"),
])
def test_invalid_licence_pairs(tmp_path, kind, owner, neighbour):
    name = "aegis_core/" + neighbour
    rows = [(name, "file"), ("aegis_core/" + owner, "file")]
    if neighbour.endswith(".license.license"):
        rows.append((name.removesuffix(".license"), "file"))
    dist = _admission_dist(tmp_path, kind, _namespace_entries(kind, rows))
    if kind == "wheel" and not name.endswith(".py.license"):
        _assert_namespace_message(dist, "unexpected wheel member: " + name)
    else:
        _assert_namespace_message(dist, "unexpected licence member: " + name)


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_licence_neighbour_requires_a_regular_file(tmp_path, kind):
    name = "aegis_core/module.py"
    rows = [(name, "directory"), (name + "/child.py", "file"), (name + ".license", "file")]
    dist = _admission_dist(tmp_path, kind, _namespace_entries(kind, rows))
    _assert_namespace_message(dist, "unexpected licence member: " + name + ".license")


@pytest.mark.parametrize("name", [_INFO + "METADATA", _INFO + "LICENSE", "aegis_core/unlisted.json"])
def test_wheel_neighbour_cannot_extend_the_allowlist(tmp_path, name):
    # The standard wheel already includes METADATA and LICENSE.
    entries = [name + ".license"]
    if not name.startswith(_INFO):
        entries.append(name)
    _assert_namespace_message(_dist(tmp_path, extra=entries), "unexpected wheel member: " + entries[0])


@pytest.mark.parametrize("name,rule", [
    ("setup.cfg.license", "unexpected licence member: setup.cfg.license"),
    ("aegis_guardrails.egg-info/requires.txt.license", "P3"),
])
def test_source_setup_and_generated_neighbours_are_refused(package, capsys, name, rule):
    package.source[name] = b"statement"
    _lists(package)
    _check_pair(package, capsys, rule)
    del package.source[name]
    _lists(package)
    _check_pair(package, capsys)


@pytest.mark.parametrize("name", _TEAM_TEMPLATE_ASSETS)
def test_record_accepts_declared_team_template_assets(tmp_path, name):
    """Suffix allowlist under one prefix, not one hard-coded filename."""
    d = _dist(tmp_path, extra=(name,))
    proc = _verify("record", str(d))
    assert proc.returncode == 0, proc.stderr
    proc = _verify("verify", str(d))
    assert proc.returncode == 0 and len(proc.stdout.split()) == 2, proc.stderr


def test_record_accepts_nested_team_templates_together(tmp_path):
    d = _dist(tmp_path, extra=_TEAM_TEMPLATE_ASSETS)
    proc = _verify("record", str(d))
    assert proc.returncode == 0, proc.stderr
    proc = _verify("verify", str(d))
    assert proc.returncode == 0 and len(proc.stdout.split()) == 2, proc.stderr


@pytest.mark.parametrize("name", _REJECTED_TEAM_TEMPLATE_MEMBERS)
def test_record_rejects_undeclared_team_template_members(tmp_path, name):
    d = _dist(tmp_path, extra=(name,))
    proc = _verify("record", str(d))
    assert proc.returncode == 1, proc.stderr
    assert "wheel member" in proc.stderr
    assert name in proc.stderr
    assert not (d / "SHA256SUMS").exists()


def test_verify_rejects_a_sibling_template_member_with_matching_digests(tmp_path):
    name = "aegis_core/team_templatez/x.json"
    d = _dist(tmp_path, extra=(name,))
    (d / "SHA256SUMS").write_text("".join(
        hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name + "\n"
        for path in sorted(d.iterdir())), encoding="utf-8")
    proc = _verify("verify", str(d))
    assert proc.returncode == 1 and name in proc.stderr, proc.stderr


def test_rejected_team_template_member_is_canonicalized_redacted_then_truncated(tmp_path):
    """The secret straddles the display cap: redact the whole value, then cut."""
    secret = "supersecretvalue12345678"
    prefix = "aegis_core/team_templates/"
    # The hyphen keeps the key matchable; token= starts on the display-cap boundary.
    name = prefix + ("a" * (219 - len(prefix))) + "-token=" + secret + ".exe"
    assert name.index("token=") == 220
    assert 220 < _MEMBER_TEXT_LIMIT < len(name)
    d = _dist(tmp_path, extra=(name,))
    proc = _verify("record", str(d))
    assert proc.returncode == 1, proc.stderr
    assert secret not in proc.stderr and "token=super" not in proc.stderr
    assert "[REDACTED]" in proc.stderr
    assert prefix in proc.stderr
    assert proc.stderr.count("\n") == 1
    assert not (d / "SHA256SUMS").exists()


def test_record_refuses_a_multiline_wheel_member_without_joining(tmp_path):
    name = "aegis_core/team_templates/role-registry.json\ninjected-line"
    d = _dist(tmp_path, extra=(name,))
    proc = _verify("record", str(d))
    assert proc.returncode == 1, proc.stderr
    assert "injected-line" not in proc.stderr
    assert "\n" not in proc.stderr.rstrip("\n")
    assert "wheel member" in proc.stderr
    assert not (d / "SHA256SUMS").exists()


def test_record_rejects_a_non_normalized_team_template_name(tmp_path):
    name = "aegis_core/team_templates/cafe\u0301.json"
    d = _dist(tmp_path, extra=(name,))
    proc = _verify("record", str(d))
    assert proc.returncode == 1, proc.stderr
    assert "\u0301" not in proc.stderr
    assert "caf\u00e9.json" in proc.stderr
    assert not (d / "SHA256SUMS").exists()


def test_rejected_team_template_leaves_digests_unwritten_for_retry(tmp_path):
    rejected_root = tmp_path / "rejected"
    accepted_root = tmp_path / "accepted"
    rejected_root.mkdir()
    accepted_root.mkdir()
    rejected = _dist(rejected_root, extra=("aegis_core/team_templates/payload.exe",))
    proc = _verify("record", str(rejected))
    assert proc.returncode == 1 and "payload.exe" in proc.stderr, proc.stderr
    assert not (rejected / "SHA256SUMS").exists()
    accepted = _dist(accepted_root, extra=("aegis_core/team_templates/roles/builder.md",))
    proc = _verify("record", str(accepted))
    assert proc.returncode == 0, proc.stderr
    assert (accepted / "SHA256SUMS").is_file()
    proc = _verify("verify", str(accepted))
    assert proc.returncode == 0 and len(proc.stdout.split()) == 2, proc.stderr


def test_record_refuses_an_overlong_team_template_member_before_echoing_its_tail(tmp_path):
    """The limit is applied before the untrusted tail is encoded into the message."""
    secret = "supersecretvalue12345678"
    name = "aegis_core/team_templates/" + ("a" * 5000) + secret + ".json"
    assert len(name) > 4096
    d = _dist(tmp_path, extra=(name,))
    proc = _verify("record", str(d))
    assert proc.returncode == 1, proc.stderr
    assert secret not in proc.stderr and "supersecret" not in proc.stderr
    assert "member-sha256=" in proc.stderr and "wheel member" in proc.stderr
    assert "Traceback" not in proc.stderr
    assert proc.stderr.count("\n") == 1
    assert not (d / "SHA256SUMS").exists()


def test_verify_refuses_an_escaping_digest_name_then_record_retries(tmp_path):
    d = _dist(tmp_path, extra=("aegis_core/team_templates/role-registry.json",))
    wheel = next(d.glob("*.whl")).name
    outside = tmp_path / "outside-secret"
    (d / "SHA256SUMS").write_text(
        ("a" * 64) + "  " + wheel + "\n" + ("b" * 64) + "  ../outside-secret\n",
        encoding="utf-8")
    proc = _verify("verify", str(d))
    assert proc.returncode == 1, proc.stderr
    assert "Traceback" not in proc.stderr and "refused dist name" in proc.stderr
    assert not outside.exists()
    assert not outside.is_file()
    proc = _verify("record", str(d))
    assert proc.returncode == 0, proc.stderr
    lines = (d / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert all("/" not in line and "\\" not in line for line in lines)
    proc = _verify("verify", str(d))
    assert proc.returncode == 0 and len(proc.stdout.split()) == 2, proc.stderr


def test_verify_refuses_an_overlong_digest_line_without_its_tail(tmp_path):
    d = _dist(tmp_path)
    secret = "supersecretvalue12345678"
    blob = (b"a" * 64) + b"  " + (b"n" * 5000) + secret.encode("ascii") + b"\n"
    (d / "SHA256SUMS").write_bytes(blob)
    proc = _verify("verify", str(d))
    assert proc.returncode == 1, proc.stderr
    assert secret not in proc.stderr and "member-sha256=overlong" in proc.stderr
    assert "Traceback" not in proc.stderr
    assert proc.stderr.count("\n") == 1


def test_verify_bounds_unexpected_manifest_rows_and_checks_the_last_line(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    dist = _dist(tmp_path)
    _write_sums(dist)
    sums = dist / "SHA256SUMS"
    original = sums.read_bytes()
    sdist, wheel = original.splitlines(keepends=True)
    missing = sdist.decode("ascii").strip().split("  ", 1)[1]
    prefix = "x" * 219 + "-"
    name = prefix + "token=" + "s" * 24
    extra_names = [name] + [f"extra-{index:04d}" for index in range(1024)] + [name, name]
    extras = b"".join(("a" * 64 + "  " + extra + "\n").encode("ascii") for extra in extra_names)
    manifest = wheel + extras
    malformed = manifest + b"\xff\n"
    sums.write_bytes(malformed)
    refused = _verify("verify", str(dist))
    assert (refused.returncode, refused.stdout, refused.stderr) == (
        1, "", "verify_dist: refused dist name: member-sha256=unavailable\n")
    assert sums.read_bytes() == malformed

    sums.write_bytes(manifest)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: _verify("verify", str(dist)), range(2)))
    expected = (
        ' do not match SHA256SUMS: missing=["' + missing + '"], '
        f'unexpected={len(extra_names)}, sample=["{prefix}[REDACTED]", '
        '"extra-0000", "extra-0001", "extra-0002", "extra-0003"], '
        f'omitted={len(extra_names) - 5}\n'
    )
    for refused in results:
        assert (refused.returncode, refused.stdout) == (1, "")
        assert len(refused.stderr) < 512
        assert refused.stderr.endswith(expected)
    assert sums.read_bytes() == manifest

    sums.write_bytes(original)
    accepted = _verify("verify", str(dist))
    assert (accepted.returncode, accepted.stderr) == (0, "")
    assert accepted.stdout.splitlines() == sorted(str(path) for path in dist.iterdir() if path != sums)


def test_verify_uses_last_digest_for_each_expected_name(tmp_path):
    dist = _dist(tmp_path)
    _write_sums(dist)
    sums = dist / "SHA256SUMS"
    original = sums.read_bytes()
    incorrect = b"".join(b"0" * 64 + row[64:] for row in original.splitlines(keepends=True))
    sums.write_bytes(original + incorrect)
    refused = _verify("verify", str(dist))
    assert (refused.returncode, refused.stdout) == (1, "")
    assert refused.stderr.endswith(" != recorded " + "0" * 64 + "\n")

    sums.write_bytes(incorrect + original)
    accepted = _verify("verify", str(dist))
    assert (accepted.returncode, accepted.stderr) == (0, "")
    assert accepted.stdout.splitlines() == sorted(str(path) for path in dist.iterdir() if path != sums)


def test_verify_checksum_name_refusals_preserve_manifest_precedence(tmp_path):
    dist = _dist(tmp_path)
    next(dist.glob("*.whl")).rename(dist / "aegis release+1.whl")
    _write_sums(dist)
    sums = dist / "SHA256SUMS"
    original = sums.read_bytes()
    row = b"0" * 64 + b"  "
    good = row + b"aegis release+1.whl\n" + original.rstrip(b"\n")
    unavailable = "member-sha256=unavailable"
    overlong = "member-sha256=overlong"
    refusals = [
        (row + b"nested/name\n", "nested/name"),
        (row + b"nested\\name", "nested\\name"),
        (row + b"nested\nname", "name"),
        (row + b"nested\rname\xff", unavailable),
        (row + b"nested\x00name\xff", unavailable),
        (row + b"\n", ""),
        (row + b".\n", "."),
        (row + b"..", ".."),
        (b"malformed tail", "malformed tail"),
        (row + b"\xff", unavailable),
        (row + b"\x00" + b"x" * 4096 + b"\n", overlong),
    ]
    for char in "\v\f\x1c\x1d\x1e\x85\u2028\u2029":
        name = f"nested{char}name".encode("utf-8")
        fingerprint = hashlib.sha256(name).hexdigest()[:16]
        refusals.append((row + name, "member-sha256=" + fingerprint))

    # An unlisted name and a wrong digest must both wait for the reader to reach EOF.
    prefix = row + b"unexpected\n" + row + b"aegis release+1.whl\n"
    for tail, detail in refusals:
        manifest = prefix + tail
        sums.write_bytes(manifest)
        refused = _verify("verify", str(dist))
        assert (refused.returncode, refused.stdout, refused.stderr) == (
            1, "", f"verify_dist: refused dist name: {detail}\n")
        assert sums.read_bytes() == manifest

    sums.write_bytes(good)
    accepted = _verify("verify", str(dist))
    assert (accepted.returncode, accepted.stderr) == (0, "")
    assert accepted.stdout.splitlines() == sorted(str(path) for path in dist.iterdir() if path != sums)


def test_concurrent_team_template_records_do_not_cross_wires(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    good_root = tmp_path / "good"
    bad_root = tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _dist(good_root, extra=("aegis_core/team_templates/role-registry.json",))
    bad = _dist(bad_root, extra=("aegis_core/team_templatez/x.json",))
    with ThreadPoolExecutor(max_workers=2) as pool:
        good_proc, bad_proc = pool.map(lambda dist: _verify("record", str(dist)), (good, bad))
    assert good_proc.returncode == 0, good_proc.stderr
    assert bad_proc.returncode == 1 and "aegis_core/team_templatez/x.json" in bad_proc.stderr, bad_proc.stderr
    assert (good / "SHA256SUMS").is_file()
    assert not (bad / "SHA256SUMS").exists()


_SPECIAL_TEAM_TEMPLATE_MEMBERS = (
    ("aegis_core/team_templates/escape.json", stat.S_IFLNK | 0o777, "../../../outside"),
    ("aegis_core/team_templates/inside.json", stat.S_IFLNK | 0o777, "role-registry.json"),
    ("aegis_core/team_templates/device.json", stat.S_IFCHR | 0o666, ""),
    ("aegis_core/team_templates/fifo.json", stat.S_IFIFO | 0o666, ""),
    ("aegis_core/team_templates/socket.json", stat.S_IFSOCK | 0o666, ""),
)
_DATA_TEAM_TEMPLATE_MEMBERS = (
    "aegis_core/team_templates/_data/payload.py",
    "aegis_core/team_templates/_data/payload.json",
    "aegis_core/team_templates/roles/_data/payload.py",
    "aegis_core/team_templates/roles/_data/payload.json",
)


@pytest.mark.parametrize("command", ["record", "verify"])
@pytest.mark.parametrize(
    ("name", "mode", "payload"),
    _SPECIAL_TEAM_TEMPLATE_MEMBERS,
    ids=["escape-symlink", "inside-symlink", "device", "fifo", "socket"],
)
def test_special_team_template_members_are_refused(tmp_path, command, name, mode, payload):
    """Archive type comes from metadata. The stored target is not a path we open."""
    d = _dist(tmp_path, typed=((name, mode, payload),))
    if command == "verify":
        _write_sums(d)
    proc = _verify(command, str(d))
    assert proc.returncode == 1, proc.stderr
    assert "unexpected wheel member" in proc.stderr
    assert name in proc.stderr
    assert "Traceback" not in proc.stderr
    if command == "record":
        assert not (d / "SHA256SUMS").exists()


@pytest.mark.parametrize("command", ["record", "verify"])
def test_sdist_hardlink_team_template_member_is_refused(tmp_path, command):
    name = "aegis_core/team_templates/link.json"
    d = _dist(tmp_path, sdist=_hardlink_sdist())
    _complete_fixture_wheel(d)
    if command == "verify":
        _write_sums(d)
    proc = _verify(command, str(d))
    assert proc.returncode == 1, proc.stderr
    assert "unexpected" in proc.stderr and "member" in proc.stderr
    assert name in proc.stderr
    assert "Traceback" not in proc.stderr
    if command == "record":
        assert not (d / "SHA256SUMS").exists()


@pytest.mark.parametrize("command", ["record", "verify"])
@pytest.mark.parametrize("name", _DATA_TEAM_TEMPLATE_MEMBERS, ids=[
    "data-py", "data-json", "nested-data-py", "nested-data-json"])
def test_team_template_data_components_are_refused(tmp_path, command, name):
    d = _dist(tmp_path, extra=(name,))
    if command == "verify":
        _write_sums(d)
    proc = _verify(command, str(d))
    assert proc.returncode == 1, proc.stderr
    assert "unexpected wheel member" in proc.stderr
    assert name in proc.stderr
    if command == "record":
        assert not (d / "SHA256SUMS").exists()


@pytest.mark.parametrize("command", ["record", "verify"])
def test_exact_data_asset_is_still_accepted(tmp_path, command):
    d = _dist(tmp_path, extra=("aegis_core/_data/rules/META.md",))
    if command == "verify":
        _write_sums(d)
    proc = _verify(command, str(d))
    assert proc.returncode == 0, proc.stderr
    if command == "verify":
        assert len(proc.stdout.split()) == 2


def test_record_writes_sha256sums_with_lf_only(tmp_path):
    d = _dist(tmp_path, extra=("aegis_core/team_templates/role-registry.json",))
    proc = _verify("record", str(d))
    assert proc.returncode == 0, proc.stderr
    data = (d / "SHA256SUMS").read_bytes()
    assert b"\r" not in data
    assert data.endswith(b"\n")
    assert all(not line.endswith(b"\r") for line in data.splitlines(keepends=True))


def test_verify_refuses_crlf_digest_lines(tmp_path):
    d = _dist(tmp_path, extra=("aegis_core/team_templates/role-registry.json",))
    rows = []
    for path in sorted(d.iterdir()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append(digest + "  " + path.name)
    (d / "SHA256SUMS").write_bytes(("\r\n".join(rows) + "\r\n").encode("ascii"))
    proc = _verify("verify", str(d))
    assert proc.returncode == 1, proc.stderr
    assert b"\r" in (d / "SHA256SUMS").read_bytes()
    assert "Traceback" not in proc.stderr


def test_special_member_refusal_leaves_digests_unwritten_for_retry(tmp_path):
    rejected_root = tmp_path / "rejected"
    accepted_root = tmp_path / "accepted"
    rejected_root.mkdir()
    accepted_root.mkdir()
    rejected = _dist(rejected_root, typed=((
        "aegis_core/team_templates/escape.json", stat.S_IFLNK | 0o777, "../../../outside"),))
    proc = _verify("record", str(rejected))
    assert proc.returncode == 1 and "escape.json" in proc.stderr, proc.stderr
    assert not (rejected / "SHA256SUMS").exists()
    accepted = _dist(accepted_root, extra=("aegis_core/team_templates/role-registry.json",))
    proc = _verify("record", str(accepted))
    assert proc.returncode == 0, proc.stderr
    assert b"\r" not in (accepted / "SHA256SUMS").read_bytes()
    proc = _verify("verify", str(accepted))
    assert proc.returncode == 0 and len(proc.stdout.split()) == 2, proc.stderr


def test_concurrent_special_member_records_do_not_cross_wires(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    good_root = tmp_path / "good"
    bad_root = tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _dist(good_root, extra=("aegis_core/team_templates/role-registry.json",))
    bad = _dist(bad_root, typed=((
        "aegis_core/team_templates/inside.json", stat.S_IFLNK | 0o777, "role-registry.json"),))
    with ThreadPoolExecutor(max_workers=2) as pool:
        good_proc, bad_proc = pool.map(lambda dist: _verify("record", str(dist)), (good, bad))
    assert good_proc.returncode == 0, good_proc.stderr
    assert bad_proc.returncode == 1 and "inside.json" in bad_proc.stderr, bad_proc.stderr
    assert (good / "SHA256SUMS").is_file()
    assert not (bad / "SHA256SUMS").exists()
    assert b"\r" not in (good / "SHA256SUMS").read_bytes()


# Independent admission table from the round-1c contract. The sdist has no
# whole-tree allowlist, so ordinary source outside a package is permitted.
_ADMISSION_LOCATIONS = {
    "module": ("aegis_core/probe.py", "aegis_core/probe", "child.py"),
    "template": ("aegis_core/team_templates/roles/probe.json", "aegis_core/team_templates/roles", "child.json"),
    "template_suffix": ("aegis_core/team_templates/payload.exe", "aegis_core/team_templates/payload.exe", "child.json"),
    "template_data": ("aegis_core/team_templates/_data/probe.py", "aegis_core/team_templates/_data", "child.py"),
    "nested_data": ("aegis_core/team_templates/roles/_data/probe.json", "aegis_core/team_templates/roles/_data", "child.json"),
    "dist_info": ("aegis_guardrails-0.0.0.dist-info/NOTICE", "aegis_guardrails-0.0.0.dist-info/licenses", "LICENSE"),
    "unknown_info": ("aegis_guardrails-0.0.0.dist-info/extra.txt", "aegis_guardrails-0.0.0.dist-info/extra", "child.py"),
    "outside": ("foreign/probe.py", "foreign/probe", "child.py"),
}
_ADMISSION_TABLE = {
    "wheel": {"module": True, "template": True, "template_suffix": False,
              "template_data": False, "nested_data": False, "dist_info": True,
              "unknown_info": False, "outside": False},
    "sdist": {"module": True, "template": True, "template_suffix": False,
              "template_data": False, "nested_data": False, "dist_info": True,
              "outside": True},
}
_ADMISSION_SHAPES = ("file", "directory", "directory_bytes_no_slash",
                     "regular_with_slash", "directory_bytes", "symlink", "device", "fifo")
_ADMISSION_FORMS = ("plain", "parent", "absolute", "backslash")
_ORPHAN_DIRECTORY_ADVICE = (
    "directory has no admitted file descendant. "
    "Remove the directory entry or include an allowed file beneath it."
)
_ADMISSION_MATRIX = tuple(
    (kind, location, shape, form)
    for kind, locations in _ADMISSION_TABLE.items()
    for location in locations
    for shape in _ADMISSION_SHAPES + (("hardlink",) if kind == "sdist" else ())
    for form in _ADMISSION_FORMS + (("unicode_path",) if kind == "wheel" else ())
)


def _archive_bytes(kind, entries, *, files=None, pkg_info=_LICENSE_VALUE, include_project=True):
    """Construct metadata in memory; no host symlink or POSIX capability needed."""
    buf = io.BytesIO()
    if kind == "wheel":
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("aegis_core/_version.py", _VERSION)
            for name in ("__init__.py", "go_ast.go", "go.mod"):
                archive.writestr("aegis_core/ast/drivers/templates/" + name, "")
            archive.writestr("aegis_guardrails-0.0.0.dist-info/METADATA",
                             "Metadata-Version: 2.1\nName: aegis-guardrails\nVersion: 0.0.0\n"
                             "Provides-Extra: dev\n" + _LICENSE_VALUE + _LICENSE_FILES)
            # Admission probes may already supply NOTICE or a nested LICENSE.
            supplied = {row[0] for row in entries}
            for path, _, data in _wheel_licence_entries(_licence_payloads()):
                if path not in supplied and _INFO + "licenses/" + Path(path).name not in supplied:
                    archive.writestr(path, data)
            for entry in entries:
                name, mode, payload = entry[:3]
                member = zipfile.ZipInfo(name)
                member.filename = name
                member.create_system = 3
                member.external_attr = mode << 16
                if len(entry) == 4:
                    member.extra = entry[3]
                archive.writestr(member, payload)
    else:
        with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
            _add_source_licences(archive, files, pkg_info, include_project=include_project)
            for name, mode, payload in [(f"{_ROOT}/README.md", tarfile.REGTYPE, b"source"), *entries]:
                member = tarfile.TarInfo(name)
                member.type = mode
                member.size = len(payload)
                if mode in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    member.linkname = "../../../outside"
                archive.addfile(member, io.BytesIO(payload))
    return buf.getvalue()


def test_mirror_keeps_the_first_spelling(tmp_path):
    lower = "aegis_core/ast/a.json"
    upper = "aegis_core/AST/b.json"
    for folder, first, second in (("lower", lower, upper), ("upper", upper, lower)):
        checkout = tmp_path / folder
        checkout.mkdir()
        _mirror_file(checkout, first, b"first")
        _mirror_file(checkout, second, b"second")
        _, parent, leaf = first.split("/")
        core = checkout / "aegis_core"
        assert os.listdir(core) == [parent]
        assert os.listdir(core / parent) == [leaf]

    # Check aliases of the leaf as well as aliases of a directory.
    _mirror_file(tmp_path, "cafe\u0301.json", b"first")
    _mirror_file(tmp_path, "CAF\u00c9.json", b"second")
    assert "CAF\u00c9.json" not in os.listdir(tmp_path)
    assert (tmp_path / "cafe\u0301.json").read_bytes() == b"first"

    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "a.tar.gz").write_bytes(_archive_bytes(
        "sdist", [(f"{_ROOT}/{upper}", tarfile.REGTYPE, b"second")]))
    with zipfile.ZipFile(dist / "b.whl", "w") as wheel:
        wheel.writestr(lower, b"first")
    checkout = tmp_path / "paired"
    _mirror(checkout, dist)
    core = checkout / "aegis_core"
    assert "ast" in os.listdir(core) and "AST" not in os.listdir(core)
    assert os.listdir(core / "ast") == ["a.json"]

    single = tmp_path / "single"
    single.mkdir()
    with zipfile.ZipFile(single / "only.whl", "w") as wheel:
        wheel.writestr("AEGIS_CORE/x.json", b"alias")
    checkout = tmp_path / "reserved"
    _mirror(checkout, single)
    assert "aegis_core" in os.listdir(checkout) and "AEGIS_CORE" not in os.listdir(checkout)
    assert os.listdir(checkout / "aegis_core") == ["_version.py"]


def _complete_fixture_wheel(dist):
    """Build the wheel side of an sdist admission probe from its mirrored checkout."""
    checkout = dist.with_name(dist.name + "-checkout")
    verifier = _load_verifier(_mirror(checkout, dist))
    with zipfile.ZipFile(next(dist.glob("*.whl")), "a") as wheel:
        present = set(wheel.namelist())
        for name, path in verifier._required_wheel_files():
            if name not in present:
                wheel.writestr(name, (checkout / path).read_bytes())


def _copy_archive_pair(good, bad):
    for pattern in ("*.whl", "*.tar.gz"):
        next(bad.glob(pattern)).write_bytes(next(good.glob(pattern)).read_bytes())


def _admission_dist(tmp_path, kind, entries):
    d = tmp_path / "dist"
    d.mkdir()
    (d / "aegis_governance-0.0.0-py3-none-any.whl").write_bytes(
        _archive_bytes("wheel", entries if kind == "wheel" else []))
    (d / "aegis_governance-0.0.0.tar.gz").write_bytes(
        _archive_bytes("sdist", entries if kind == "sdist" else []))
    if kind == "sdist":
        _complete_fixture_wheel(d)
    return d


def _assert_both_admission_commands(dist, admitted, member=None, *, new_rule=None):
    recorded = _verify("record", str(dist), new_rule=new_rule)
    if not admitted:
        assert not (dist / "SHA256SUMS").exists(), recorded.stderr
    _write_sums(dist)
    verified = _verify("verify", str(dist), new_rule=new_rule)
    assert recorded.returncode == verified.returncode, (recorded.stderr, verified.stderr)
    for proc in (recorded, verified):
        assert proc.returncode == (0 if admitted else 1), proc.stderr
        if not admitted:
            assert "member" in proc.stderr and "Traceback" not in proc.stderr, proc.stderr
            assert proc.stderr.count("\n") == 1
            if member is not None:
                assert member in proc.stderr
    return recorded, verified


def _assert_checkout_refusal(result):
    assert result.returncode == 1, result.stderr
    assert result.stderr.count("\n") == 1, result.stderr
    assert result.stderr.endswith("\n") and "Traceback" not in result.stderr
    assert "checkout" in result.stderr, result.stderr


def _admission_entries(kind, location, shape, form):
    file_name, directory, child = _ADMISSION_LOCATIONS[location]
    prefix = f"{_ROOT}/" if kind == "sdist" else ""
    directory_shape = shape in ("directory", "directory_bytes_no_slash", "regular_with_slash", "directory_bytes")
    name = prefix + (directory if directory_shape else file_name)
    if shape in ("directory", "regular_with_slash", "directory_bytes"):
        name += "/"
    if form == "parent":
        name = prefix + "../" + name[len(prefix):]
    elif form == "absolute":
        name = "/" + name
    elif form == "backslash":
        name = name.replace("/", "\\", 1)
    zip_types = {"file": stat.S_IFREG, "directory": stat.S_IFDIR,
                 "directory_bytes_no_slash": stat.S_IFDIR, "regular_with_slash": stat.S_IFREG,
                 "directory_bytes": stat.S_IFDIR, "symlink": stat.S_IFLNK,
                 "device": stat.S_IFCHR, "fifo": stat.S_IFIFO}
    tar_types = {"file": tarfile.REGTYPE, "directory": tarfile.DIRTYPE,
                 "directory_bytes_no_slash": tarfile.DIRTYPE, "regular_with_slash": tarfile.REGTYPE,
                 "directory_bytes": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE,
                 "device": tarfile.CHRTYPE, "fifo": tarfile.FIFOTYPE, "hardlink": tarfile.LNKTYPE}
    mode = zip_types[shape] if kind == "wheel" else tar_types[shape]
    payload = b"" if shape in ("directory", "regular_with_slash") else b"payload"
    if location == "dist_info" and shape == "file" and form == "plain":
        payload = (Path(REPO_ROOT) / "NOTICE").read_bytes()
    entries = [(name, mode, payload)]
    if form == "unicode_path":
        entries = [(name, mode, payload, _unicode_path_extra(name, name + ".alternate"))]
    if shape == "directory" and form == "plain" and _ADMISSION_TABLE[kind][location]:
        child_type = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
        data = (Path(REPO_ROOT) / "LICENSE").read_bytes() if location == "dist_info" else b"child"
        entries.append((name + child, child_type, data))
    return entries


@pytest.mark.parametrize("kind,location,shape,form", _ADMISSION_MATRIX,
                         ids=["-".join(row) for row in _ADMISSION_MATRIX])
def test_archive_admission_matrix(tmp_path, kind, location, shape, form):
    admitted = (_ADMISSION_TABLE[kind][location] and form == "plain" and
                shape in ("file", "directory"))
    d = _admission_dist(tmp_path, kind, _admission_entries(kind, location, shape, form))
    _assert_both_admission_commands(d, admitted)


_ADMISSION_REVIEW_CASES = (
    ("wheel", "aegis_core/team_templates/payload.exe", stat.S_IFDIR, b"payload"),
    ("sdist", f"{_ROOT}/aegis_core/team_templates/../../../../outside.py", tarfile.REGTYPE, b"x"),
    ("sdist", f"{_ROOT}/aegis_core/team_templates/payload.exe", tarfile.REGTYPE, b"x"),
    ("wheel", "aegis_core/team_templates/_data/payload.py", stat.S_IFDIR, b"x"),
    ("sdist", f"{_ROOT}/aegis_core/team_templates/_data/payload.py", tarfile.REGTYPE, b"x"),
    ("sdist", f"{_ROOT}/aegis_core/team_templates/roles/_data/payload.json", tarfile.REGTYPE, b"x"),
    ("sdist", "../../outside", tarfile.DIRTYPE, b""),
    ("sdist", "../../payload.so", tarfile.REGTYPE, b"x"),
    ("sdist", "/tmp/payload.so", tarfile.REGTYPE, b"x"),
    ("sdist", "C:/Windows/payload.exe", tarfile.REGTYPE, b"x"),
    ("sdist", "aegis_core/team_templates/payload.exe", tarfile.REGTYPE, b"x"),
    ("sdist", "aegis_core/team_templates/roles/__pycache__/x.pyc", tarfile.REGTYPE, b"x"),
    ("sdist", f"{_ROOT}/.git/config", tarfile.REGTYPE, b"x"),
    ("sdist", f"{_ROOT}/nested/.git/HEAD", tarfile.REGTYPE, b"x"),
    ("sdist", f"{_ROOT}/.GIT/config", tarfile.REGTYPE, b"x"),
    ("sdist", f"{_ROOT}/.git", tarfile.REGTYPE, b"x"),
)


@pytest.mark.parametrize("kind,name,mode,payload", _ADMISSION_REVIEW_CASES,
                         ids=["finding-" + str(i + 1) for i in range(len(_ADMISSION_REVIEW_CASES))])
def test_archive_admission_review_negative_controls(tmp_path, kind, name, mode, payload):
    d = _admission_dist(tmp_path, kind, [(name, mode, payload)])
    _assert_both_admission_commands(d, False, name)


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_archive_admission_refuses_stray_directory(tmp_path, kind):
    name = (f"{_ROOT}/" if kind == "sdist" else "") + "aegis_core/team_templates/empty/"
    mode = stat.S_IFDIR if kind == "wheel" else tarfile.DIRTYPE
    d = _admission_dist(tmp_path, kind, [(name, mode, b"")])
    _assert_namespace_message(d, f"unexpected {kind} member: {_ORPHAN_DIRECTORY_ADVICE}")


def test_archive_orphan_advice_preserves_checksums_and_allows_retry(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    for kind in ("wheel", "sdist"):
        good_root, bad_root = tmp_path / (kind + "-good"), tmp_path / (kind + "-bad")
        good_root.mkdir()
        bad_root.mkdir()
        directory = "aegis_core/team_templates/roles"
        good_entries = _namespace_entries(kind, [
            (directory, "directory"), (directory + "/sub/builder.md", "file"),
        ])
        good = _admission_dist(good_root, kind, good_entries)
        malformed = directory + "/../empty"
        refusals = (
            (malformed, "forbidden " + kind + " member: " + _namespace_shown(kind, malformed, "directory")),
            (directory, f"unexpected {kind} member: {_ORPHAN_DIRECTORY_ADVICE}"),
        )
        recorded = _verify("record", str(good))
        assert recorded.returncode == 0, recorded.stderr
        for index, (member, message) in enumerate(refusals):
            root = bad_root / str(index)
            root.mkdir()
            entries = _namespace_entries(kind, [(member, "directory")])
            bad = _admission_dist(root, kind, entries)
            _write_sums(bad)
            sums = bad / "SHA256SUMS"
            preserved = sums.read_bytes()
            with ThreadPoolExecutor(max_workers=2) as pool:
                for command in ("record", "verify"):
                    accepted, refused = pool.map(
                        lambda dist: _verify(command, str(dist)), (good, bad))
                    assert accepted.returncode == 0, accepted.stderr
                    assert refused.returncode == 1, refused.stderr
                    assert refused.stderr == "verify_dist: " + message + "\n"
                    assert sums.read_bytes() == preserved
            _copy_archive_pair(good, bad)
            recorded = _verify("record", str(bad))
            verified = _verify("verify", str(bad))
            assert recorded.returncode == 0, recorded.stderr
            assert verified.returncode == 0, verified.stderr
            assert sums.read_bytes() == recorded.stdout.encode("ascii") != preserved


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("fragment", ["./probe.json", "roles//probe.json", "cafe\u0301.json",
                                     "bad\nname.json", "bad\rname.json", "bad\u2028name.json",
                                     "bad\u0085name.json", "x" * 4097 + ".json"],
                         ids=["dot", "empty", "nfc", "lf", "cr", "unicode-line", "unicode-next-line", "overlong"])
def test_archive_admission_name_boundaries(tmp_path, kind, fragment):
    name = (f"{_ROOT}/" if kind == "sdist" else "") + "aegis_core/team_templates/" + fragment
    mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    d = _admission_dist(tmp_path, kind, [(name, mode, b"{}")])
    _assert_both_admission_commands(d, False)


@pytest.mark.parametrize("name", ["second_root/source.py", "source.py", _ROOT,
                                  "aegis_core/team_templates/role-registry.json",
                                  "team_templates/role-registry.json"])
def test_archive_admission_sdist_requires_one_root(tmp_path, name):
    d = _admission_dist(tmp_path, "sdist", [(name, tarfile.REGTYPE, b"source")])
    _assert_both_admission_commands(d, False, name)


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("directory_first", [False, True])
def test_archive_admission_directory_order_and_root(tmp_path, kind, directory_first):
    prefix = f"{_ROOT}/" if kind == "sdist" else ""
    parent = prefix + "aegis_core/team_templates/roles"
    file_mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    dir_mode = stat.S_IFDIR if kind == "wheel" else tarfile.DIRTYPE
    entries = [(parent + "/", dir_mode, b""), (parent + "/builder.md", file_mode, b"role")]
    # Include the root itself: tar writers ordinarily omit a directory slash.
    entries.append(("aegis_core/" if kind == "wheel" else _ROOT, dir_mode, b""))
    if not directory_first:
        entries.reverse()
    d = _admission_dist(tmp_path, kind, entries)
    _assert_both_admission_commands(d, True)


@pytest.mark.parametrize("mode", [0, stat.S_IFREG])
def test_archive_admission_zip_file_type_can_be_absent(tmp_path, mode):
    d = _admission_dist(tmp_path, "wheel", [("aegis_core/team_templates/probe.json", mode, b"{}")])
    _assert_both_admission_commands(d, True)


def test_archive_admission_zip_directory_type_can_be_absent(tmp_path):
    d = _admission_dist(tmp_path, "wheel", [
        ("aegis_core/team_templates/roles/", 0, b""),
        ("aegis_core/team_templates/roles/builder.md", stat.S_IFREG, b"role")])
    _assert_both_admission_commands(d, True)


def test_archive_admission_zip_compressed_directory_is_refused(tmp_path):
    d = _admission_dist(tmp_path, "wheel", [
        ("aegis_core/team_templates/roles/builder.md", stat.S_IFREG, b"role")])
    path = next(d.glob("*.whl"))
    with zipfile.ZipFile(path, "a", compression=zipfile.ZIP_DEFLATED) as archive:
        member = zipfile.ZipInfo("aegis_core/team_templates/roles/")
        member.external_attr = stat.S_IFDIR << 16
        member.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(member, b"")
        assert archive.getinfo(member.filename).file_size == 0
        assert archive.getinfo(member.filename).compress_size > 0
    _assert_both_admission_commands(d, False, "aegis_core/team_templates/roles/")


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("directory", [False, True])
def test_archive_admission_exact_asset_exception_requires_a_file(tmp_path, kind, directory):
    name = (f"{_ROOT}/" if kind == "sdist" else "") + "aegis_core/_data/rules/META.md"
    mode = (stat.S_IFDIR if directory else stat.S_IFREG) if kind == "wheel" else (
        tarfile.DIRTYPE if directory else tarfile.REGTYPE)
    entries = [(name + ("/" if directory else ""), mode, b"" if directory else b"rules")]
    if directory:
        child_mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
        entries.append((name + "/child.py", child_mode, b"child"))
    d = _admission_dist(tmp_path, kind, entries)
    _assert_both_admission_commands(d, not directory)


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_archive_admission_refusal_preserves_existing_sums_then_retries(tmp_path, kind):
    prefix = f"{_ROOT}/" if kind == "sdist" else ""
    mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    d = _admission_dist(tmp_path, kind, [(prefix + "aegis_core/team_templates/roles/_data/x.py", mode, b"x")])
    sums = d / "SHA256SUMS"
    sums.write_bytes(b"previous digests\n")
    proc = _verify("record", str(d))
    assert proc.returncode == 1 and "member" in proc.stderr, proc.stderr
    assert sums.read_bytes() == b"previous digests\n"
    path = next(d.glob("*.whl" if kind == "wheel" else "*.tar.gz"))
    path.write_bytes(_archive_bytes(kind, [(prefix + "aegis_core/team_templates/roles/builder.md", mode, b"role")]))
    if kind == "sdist":
        _complete_fixture_wheel(d)
    recorded = _verify("record", str(d))
    assert recorded.returncode == 0, recorded.stderr
    verified = _verify("verify", str(d))
    assert verified.returncode == 0, verified.stderr
    assert b"\r" not in sums.read_bytes()


def test_archive_admission_concurrent_sdist_records_do_not_share_ancestry(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    parent = f"{_ROOT}/aegis_core/team_templates/roles/"
    good = _admission_dist(good_root, "sdist", [(parent, tarfile.DIRTYPE, b""),
                                              (parent + "builder.md", tarfile.REGTYPE, b"role")])
    bad = _admission_dist(bad_root, "sdist", [(parent, tarfile.DIRTYPE, b"")])
    with ThreadPoolExecutor(max_workers=2) as pool:
        recorded = list(pool.map(lambda dist: _verify("record", str(dist)), (good, bad)))
    assert recorded[0].returncode == 0, recorded[0].stderr
    assert recorded[1].returncode == 1 and "member" in recorded[1].stderr, recorded[1].stderr
    assert not (bad / "SHA256SUMS").exists()
    _write_sums(bad)
    with ThreadPoolExecutor(max_workers=2) as pool:
        verified = list(pool.map(lambda dist: _verify("verify", str(dist)), (good, bad)))
    assert verified[0].returncode == 0, verified[0].stderr
    assert verified[1].returncode == 1 and "member" in verified[1].stderr, verified[1].stderr


def test_archive_admission_bounds_metadata_before_parsing(tmp_path):
    name = "aegis_guardrails-0.0.0.dist-info/METADATA"
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(_archive_bytes("wheel", []))) as source:
        with zipfile.ZipFile(buf, "w") as target:
            for member in source.infolist():
                target.writestr(member, b"x" * ((1 << 20) + 1) if member.filename == name else source.read(member))
    d = _admission_dist(tmp_path, "wheel", [])
    next(d.glob("*.whl")).write_bytes(buf.getvalue())
    _assert_both_admission_commands(d, False, name)


def test_archive_admission_rejects_corrupt_sdist(tmp_path):
    d = _admission_dist(tmp_path, "sdist", [])
    next(d.glob("*.tar.gz")).write_bytes(b"not a tar archive")
    for command in ("record", "verify"):
        if command == "verify":
            _write_sums(d)
        proc = _verify(command, str(d))
        assert proc.returncode == 1, proc.stderr
        assert "invalid sdist" in proc.stderr and "Traceback" not in proc.stderr
        if command == "record":
            assert not (d / "SHA256SUMS").exists()


def test_archive_admission_rejects_duplicate_sdist_members(tmp_path):
    name = f"{_ROOT}/aegis_core/team_templates/roles/builder.md"
    d = _admission_dist(tmp_path, "sdist", [(name, tarfile.REGTYPE, b"one"),
                                          (name, tarfile.REGTYPE, b"two")])
    _assert_both_admission_commands(d, False, name)


@pytest.mark.parametrize("name", [f"{_ROOT}/README.rst", f"{_ROOT}/pyproject.toml",
                                  f"{_ROOT}/aegis_guardrails-0.0.0.dist-info/source.txt"])
def test_archive_admission_sdist_other_source_has_no_tree_allowlist(tmp_path, name):
    # The default project file is already present with the checkout licence.
    entries = [] if name == f"{_ROOT}/pyproject.toml" else [(name, tarfile.REGTYPE, b"source")]
    d = _admission_dist(tmp_path, "sdist", entries)
    with tarfile.open(next(d.glob("*.tar.gz"))) as archive:
        assert archive.getmember(name).isfile()
    _assert_both_admission_commands(d, True)


def test_archive_admission_zip_directory_type_needs_a_slash_even_when_empty(tmp_path):
    name = "aegis_core/team_templates/probe.json"
    d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFDIR, b"")])
    _assert_both_admission_commands(d, False, name)


def _unicode_path_extra(name, alternate, *, version=1, checksum=None):
    encoded = alternate.encode("utf-8")
    checksum = binascii.crc32(name.encode("utf-8")) if checksum is None else checksum
    return struct.pack("<HHBI", 0x7075, 5 + len(encoded), version, checksum) + encoded


def _assert_name_refusal_commands(dist, message):
    """Run both commands even when record unexpectedly accepts the archive."""
    recorded = _verify("record", str(dist))
    written = (dist / "SHA256SUMS").exists()
    _write_sums(dist)
    verified = _verify("verify", str(dist))
    for proc in (recorded, verified):
        assert proc.returncode == 1, proc.stderr
        assert message in proc.stderr, proc.stderr
        assert "Traceback" not in proc.stderr
        assert proc.stderr.count("\n") == 1
    assert not written, recorded.stderr


_ZIP_NAME_ALTERNATES = (
    ("aegis_core/team_templates/probe.json", "aegis_core/team_templates/payload.exe"),
    ("aegis_core/team_templates/probe.json", "aegis_core/team_templates/_data/payload.json"),
    ("aegis_core/team_templates/probe.json", "aegis_core/team_templates/roles/_data/payload.py"),
    ("aegis_core/native.py", "aegis_core/native.so"),
    ("aegis_core/team_templates/probe.json", "../outside.json"),
    ("aegis_core/team_templates/probe.json", "aegis_core/ast/drivers/templates/__init__.py"),
    ("aegis_core/team_templates/probe.json", "aegis_core/team_templates/roles/"),
    ("aegis_core/team_templates/probe.json", "aegis_core/team_templates/probe.json"),
)


@pytest.mark.parametrize("name,alternate", _ZIP_NAME_ALTERNATES,
                         ids=["executable", "data", "nested-data", "native-module", "escape",
                              "duplicate", "directory-shape", "same-name"])
def test_zip_name_unicode_path_records_are_refused(tmp_path, name, alternate):
    d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFREG, b"{}", _unicode_path_extra(name, alternate))])
    _assert_name_refusal_commands(d, "forbidden wheel member")


@pytest.mark.parametrize("version,checksum", [(0, None), (1, 0)], ids=["ignored-version", "ignored-crc"])
def test_zip_name_ignored_unicode_path_records_are_still_refused(tmp_path, version, checksum):
    name = "aegis_core/team_templates/probe.json"
    extra = _unicode_path_extra(name, name, version=version, checksum=checksum)
    d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFREG, b"{}", extra)])
    _assert_name_refusal_commands(d, "forbidden wheel member")


@pytest.mark.parametrize("extra", [b"\x75", b"\x75\x70", b"\x75\x70\x00"])
def test_zip_name_truncated_extra_framing_is_refused(tmp_path, extra):
    d = _admission_dist(tmp_path, "wheel", [("aegis_core/probe.py", stat.S_IFREG, b"", extra)])
    _assert_name_refusal_commands(d, "forbidden wheel member")


def test_zip_name_oversized_extra_record_is_invalid(tmp_path):
    extra = struct.pack("<HH", 0xCAFE, 2) + b"x"
    d = _admission_dist(tmp_path, "wheel", [("aegis_core/probe.py", stat.S_IFREG, b"", extra)])
    _assert_name_refusal_commands(d, "invalid wheel")


def test_zip_name_well_formed_unknown_extra_is_allowed(tmp_path):
    extra = struct.pack("<HH", 0xCAFE, 3) + b"xyz"
    d = _admission_dist(tmp_path, "wheel", [("aegis_core/probe.py", stat.S_IFREG, b"", extra)])
    _assert_both_admission_commands(d, True)


def _zip_header_name_bytes(blob, name, replacement, *, local_only=False, flags=None, header_offset=None):
    """Change controlled ZIP header fields without rewriting their spelling."""
    encoded = name.encode("ascii")
    assert len(encoded) == len(replacement)
    data = bytearray(blob)
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        offset = archive.getinfo(name).header_offset
    assert data[offset:offset + 4] == b"PK\x03\x04"
    data[offset + 30:offset + 30 + len(encoded)] = replacement
    if flags is not None:
        struct.pack_into("<H", data, offset + 6, flags)
    if not local_only:
        end = data.rfind(b"PK\x05\x06")
        central = struct.unpack_from("<I", data, end + 16)[0]
        while data[central:central + 4] == b"PK\x01\x02":
            length, extra, comment = struct.unpack_from("<HHH", data, central + 28)
            if data[central + 46:central + 46 + length] == encoded:
                data[central + 46:central + 46 + length] = replacement
                if flags is not None:
                    struct.pack_into("<H", data, central + 8, flags)
                if header_offset is not None:
                    struct.pack_into("<I", data, central + 42, header_offset)
            central += 46 + length + extra + comment
    return bytes(data)


@pytest.mark.parametrize("name", ["aegis_core/native.py", "aegis_core/team_templates/probe.json",
                                  "aegis_guardrails-0.0.0.dist-info/NOTICE"],
                         ids=["module", "template", "dist-info-not-metadata"])
def test_zip_local_header_name_must_match_every_member(tmp_path, name):
    d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFREG, b"payload")])
    path = next(d.glob("*.whl"))
    raw = name.encode("ascii")
    replacement = raw[:-1] + (b"X" if raw[-1:] != b"X" else b"Y")
    path.write_bytes(_zip_header_name_bytes(path.read_bytes(), name, replacement, local_only=True))
    _assert_name_refusal_commands(d, "invalid wheel")


def test_zip_name_zip64_header_offset_overflow_is_a_refusal(tmp_path):
    name = "aegis_core/probe.py"
    extra = struct.pack("<HHQ", 1, 8, 1 << 63)
    d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFREG, b"module", extra)])
    path = next(d.glob("*.whl"))
    path.write_bytes(_zip_header_name_bytes(path.read_bytes(), name, name.encode("ascii"), header_offset=0xFFFFFFFF))
    _assert_name_refusal_commands(d, "invalid wheel")


def test_zip_name_memory_backed_zip64_offset_is_a_refusal(distribution_verifier, capsys):
    name = "aegis_core/probe.py"
    extra = struct.pack("<HHQ", 1, 8, 1 << 63)
    blob = _archive_bytes("wheel", [(name, stat.S_IFREG, b"module", extra)])
    malformed = _zip_header_name_bytes(blob, name, name.encode("ascii"), header_offset=0xFFFFFFFF)
    with pytest.raises(SystemExit) as error:
        distribution_verifier.check_wheel(io.BytesIO(malformed))
    assert error.value.code == 1
    assert capsys.readouterr().err.startswith("verify_dist: invalid wheel: ")


@pytest.mark.parametrize("name", ["aegis_core\\probe.py", "aegis_core/probe.py\x00hidden.py"],
                         ids=["backslash", "nul"])
def test_tip_archive_spelling_refusal_survives(tmp_path, name):
    d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFREG, b"module")])
    _assert_name_refusal_commands(d, "forbidden wheel member")


@pytest.mark.parametrize("encoding", ["utf8", "cp437"])
def test_zip_name_decoding_checks_the_installed_spelling(tmp_path, encoding):
    name = "aegis_core/team_templates/caf\u00e9.json"
    if encoding == "utf8":
        d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFREG, b"{}")])
    else:
        stored = name.replace("\u00e9", "X")
        d = _admission_dist(tmp_path, "wheel", [(stored, stat.S_IFREG, b"{}")])
        path = next(d.glob("*.whl"))
        path.write_bytes(_zip_header_name_bytes(path.read_bytes(), stored, name.encode("cp437"), flags=0))
    with zipfile.ZipFile(next(d.glob("*.whl"))) as archive:
        member = archive.getinfo(name)
        assert member.orig_filename == member.filename == name
    _assert_both_admission_commands(d, True)


def _load_verifier(script):
    spec = importlib.util.spec_from_file_location("release_distribution_verifier", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def distribution_verifier(tmp_path):
    return _load_verifier(_checkout_script(tmp_path / "checkout"))


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("populated", [False, True], ids=["empty", "populated"])
def test_member_admission_requires_one_name(distribution_verifier, capsys, kind, populated):
    prefix = f"{_ROOT}/" if kind == "sdist" else ""
    name = prefix + "aegis_core/team_templates/probe.json"
    other = prefix + "aegis_core/team_templates/other.json"
    state = distribution_verifier._admission_state()
    mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    if populated:
        assert distribution_verifier.admit_member(kind, other, other, mode, 0, state) == "admitted"
    snapshot = deepcopy(state)
    with pytest.raises(SystemExit) as error:
        distribution_verifier.admit_member(kind, name, other, mode, 0, state)
    assert error.value.code == 1
    assert capsys.readouterr().err == "verify_dist: forbidden " + kind + " member: " + name + "\n"
    assert state == snapshot
    assert distribution_verifier.admit_member(kind, name, name, mode, 0, state) == "admitted"


def test_tip_duplicate_wheel_refusal_survives(tmp_path):
    name = "aegis_core/probe.py"
    with pytest.warns(UserWarning, match="Duplicate name"):
        d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFREG, b"one"), (name, stat.S_IFREG, b"two")])
    _assert_name_refusal_commands(d, "duplicate wheel member")


def _wheel_metadata_payload(dist, payload):
    path = next(dist.glob("*.whl"))
    buf = io.BytesIO()
    with zipfile.ZipFile(path) as source:
        with zipfile.ZipFile(buf, "w") as target:
            for member in source.infolist():
                if member.filename.endswith(".dist-info/METADATA"):
                    if payload is not None:
                        target.writestr(member, payload)
                else:
                    target.writestr(member, source.read(member))
    path.write_bytes(buf.getvalue())


@pytest.mark.parametrize("payload", [None, "Name: other\nProvides-Extra: dev\n",
                                     "Name: aegis-guardrails\nProvides-Extra: other\n",
                                     "Name: aegis-guardrails\nProvides-Extra: dev\nRequires-Dist: requests\n"],
                         ids=["missing", "name", "extra", "runtime"])
def test_tip_metadata_refusals_survive(tmp_path, payload):
    d = _admission_dist(tmp_path, "wheel", [("aegis_guardrails-0.0.0.dist-info/NOTICE", stat.S_IFREG, b"license")])
    _wheel_metadata_payload(d, payload)
    _assert_name_refusal_commands(d, "wheel metadata")


def test_tip_invalid_wheel_runtime_error_refusal_survives(tmp_path):
    d = _admission_dist(tmp_path, "wheel", [])
    path = next(d.glob("*.whl"))
    name = "aegis_guardrails-0.0.0.dist-info/METADATA"
    path.write_bytes(_zip_header_name_bytes(path.read_bytes(), name, name.encode("ascii"), flags=1))
    _assert_name_refusal_commands(d, "invalid wheel")


def test_tip_invalid_wheel_oserror_refusal_survives(distribution_verifier, tmp_path, capsys):
    with pytest.raises(SystemExit) as error:
        distribution_verifier.check_wheel(tmp_path / "absent.whl")
    assert error.value.code == 1
    assert capsys.readouterr().err.startswith("verify_dist: invalid wheel: ")


def test_tip_missing_digest_refusal_survives(tmp_path):
    d = _admission_dist(tmp_path, "wheel", [])
    proc = _verify("verify", str(d))
    assert proc.returncode == 1
    assert "SHA256SUMS is missing" in proc.stderr and "Traceback" not in proc.stderr


def test_tip_digest_membership_refusal_survives(tmp_path):
    d = _admission_dist(tmp_path, "wheel", [])
    _write_sums(d)
    sums = d / "SHA256SUMS"
    sums.write_bytes(sums.read_bytes().splitlines(keepends=True)[0])
    proc = _verify("verify", str(d))
    assert proc.returncode == 1
    assert "do not match SHA256SUMS" in proc.stderr and "Traceback" not in proc.stderr


def test_tip_multiple_dist_info_roots_refusal_survives(tmp_path):
    d = _admission_dist(tmp_path, "wheel", [("aegis_guardrails-9.9.9.dist-info/WHEEL", stat.S_IFREG, b"wheel")])
    _assert_name_refusal_commands(d, "unexpected wheel member: multiple dist-info directories")


@pytest.mark.parametrize("selection", ["missing-wheel", "missing-sdist", "extra-wheel", "extra-sdist"])
def test_tip_distribution_count_refusal_survives(tmp_path, selection):
    d = _admission_dist(tmp_path, "wheel", [])
    path = next(d.glob("*.whl" if selection.endswith("wheel") else "*.tar.gz"))
    if selection.startswith("missing"):
        path.unlink()
    else:
        (d / ("extra.whl" if selection.endswith("wheel") else "extra.tar.gz")).write_bytes(path.read_bytes())
    _assert_name_refusal_commands(d, "expected exactly one wheel and one sdist")


def test_tip_usage_refusal_survives(tmp_path):
    proc = _verify("unsupported", str(tmp_path))
    assert proc.returncode == 1
    assert proc.stderr == "verify_dist: usage: verify_dist.py record|verify DIST_DIR\n"


_TAR_NAME_STYLES = (
    "pax-path", "pax-global-path", "pax-path-slash", "pax-sparse-name", "gnu-longname",
    "ustar-prefix", "nul-terminated", "utf8", "binary-pax", "surrogateescape",
    "pax-symlink", "pax-hardlink", "gnu-longlink", "old-directory", "directory-slashes",
)


def _tar_name_archive(style, forbidden):
    """Use public tar writers to exercise every reader name-override family."""
    leaf = "payload.exe" if forbidden else "probe.json"
    name = f"{_ROOT}/aegis_core/team_templates/" + leaf
    raw = f"{_ROOT}/aegis_core/team_templates/raw.json"
    if style in ("gnu-longname", "ustar-prefix"):
        length = 95 if style == "ustar-prefix" else 110
        name = f"{_ROOT}/aegis_core/team_templates/" + "r" * length + "/" + leaf
    if style == "utf8":
        name = f"{_ROOT}/aegis_core/team_templates/caf\u00e9/" + leaf
    if style in ("binary-pax", "surrogateescape"):
        name = f"{_ROOT}/aegis_core/team_templates/raw\udcff/" + leaf
    member = tarfile.TarInfo(name)
    if style.startswith("pax-") or style == "binary-pax":
        member.name = raw
        if style == "pax-sparse-name":
            member.pax_headers = {"GNU.sparse.name": name}
        elif style != "pax-global-path":
            member.pax_headers = {"path": name + ("/" if style == "pax-path-slash" else "")}
    if style == "nul-terminated":
        member.name = name + "\x00ignored.exe"
    linked = style in ("pax-symlink", "pax-hardlink", "gnu-longlink")
    if linked:
        member.name = raw
        member.type = tarfile.LNKTYPE if style == "pax-hardlink" else tarfile.SYMTYPE
        member.linkname = "../" * 40 + "outside" if forbidden else "roles/" + "r" * 110 + ".json"
        if style != "gnu-longlink":
            member.pax_headers = {"linkpath": member.linkname}
    directory = style in ("old-directory", "directory-slashes")
    if directory:
        member.name = f"{_ROOT}/aegis_core/team_templates/roles/" + ("/" if style == "directory-slashes" else "")
        member.type = tarfile.AREGTYPE if style == "old-directory" else tarfile.DIRTYPE
    payload = b"" if directory or linked else b"{}"
    member.size = len(payload)
    archive_format = tarfile.GNU_FORMAT if style.startswith("gnu-") else (
        tarfile.USTAR_FORMAT if style in ("ustar-prefix", "nul-terminated", "surrogateescape", "old-directory", "directory-slashes")
        else tarfile.PAX_FORMAT)
    kwargs = {"pax_headers": {"path": name}} if style == "pax-global-path" else {}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=archive_format,
                      encoding="utf-8", errors="surrogateescape", **kwargs) as archive:
        _add_source_licences(archive)
        archive.addfile(member, io.BytesIO(payload))
        if directory:
            child = tarfile.TarInfo(f"{_ROOT}/aegis_core/team_templates/roles/" + leaf)
            child.size = 2
            archive.addfile(child, io.BytesIO(b"{}"))
    return buf.getvalue()


@pytest.mark.parametrize("style", _TAR_NAME_STYLES)
@pytest.mark.parametrize("forbidden", [False, True], ids=["allowed-name", "forbidden-name"])
def test_tar_name_normalizations_use_the_installed_name(tmp_path, style, forbidden, distribution_verifier):
    d = _admission_dist(tmp_path, "sdist", [])
    next(d.glob("*.tar.gz")).write_bytes(_tar_name_archive(style, forbidden))
    _complete_fixture_wheel(d)
    # binary-pax and surrogateescape install a lone surrogate in one component.
    # The portable grammar refuses that component. The other styles keep the
    # previous outcome: the installed name is admitted only for a regular member.
    surrogate = style in ("binary-pax", "surrogateescape")
    admitted = (not forbidden and not surrogate and
                style not in ("pax-symlink", "pax-hardlink", "gnu-longlink"))
    # stderr encodes a lone surrogate with backslashreplace, so the installed
    # component is the ASCII escape. That escape is absent from the ustar name.
    if sys.platform == "win32" and admitted and style in ("gnu-longname", "ustar-prefix"):
        with tarfile.open(next(d.glob("*.tar.gz"))) as archive:
            item = archive.getmembers()[-1]
            assert len(item.name) > 100
            assert distribution_verifier.admit_member(
                "sdist", item.name, item.name, item.type, item.size,
                distribution_verifier._admission_state(), mode=item.mode) == "admitted"
        result = _verify("record", str(d), new_rule="P4")
        assert result.returncode in (0, 1) and "Traceback" not in result.stderr
        assert len((result.stdout if result.returncode else result.stderr).splitlines()) == 0
        if result.returncode:
            _assert_checkout_refusal(result)
    elif surrogate:
        _assert_both_admission_commands(d, False, "\\udcff")
    else:
        _assert_both_admission_commands(d, admitted)


def test_zip_name_refusal_preserves_digests_then_retry_succeeds(tmp_path):
    name = "aegis_core/team_templates/probe.json"
    d = _admission_dist(tmp_path, "wheel", [(name, stat.S_IFREG, b"{}", _unicode_path_extra(name, name))])
    sums = d / "SHA256SUMS"
    sums.write_bytes(b"previous digests\n")
    proc = _verify("record", str(d))
    assert proc.returncode == 1 and "forbidden wheel member" in proc.stderr, proc.stderr
    assert sums.read_bytes() == b"previous digests\n"
    next(d.glob("*.whl")).write_bytes(_archive_bytes("wheel", [(name, stat.S_IFREG, b"{}")]))
    proc = _verify("record", str(d))
    assert proc.returncode == 0, proc.stderr
    proc = _verify("verify", str(d))
    assert proc.returncode == 0, proc.stderr


def test_zip_name_concurrent_records_do_not_share_validation(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    name = "aegis_core/team_templates/probe.json"
    good = _admission_dist(good_root, "wheel", [(name, stat.S_IFREG, b"{}")])
    bad = _admission_dist(bad_root, "wheel", [(name, stat.S_IFREG, b"{}", _unicode_path_extra(name, name))])
    with ThreadPoolExecutor(max_workers=2) as pool:
        recorded = list(pool.map(lambda dist: _verify("record", str(dist)), (good, bad)))
    assert recorded[0].returncode == 0, recorded[0].stderr
    assert recorded[1].returncode == 1 and "forbidden wheel member" in recorded[1].stderr, recorded[1].stderr
    assert not (bad / "SHA256SUMS").exists()
    _write_sums(bad)
    with ThreadPoolExecutor(max_workers=2) as pool:
        verified = list(pool.map(lambda dist: _verify("verify", str(dist)), (good, bad)))
    assert verified[0].returncode == 0, verified[0].stderr
    assert verified[1].returncode == 1 and "forbidden wheel member" in verified[1].stderr, verified[1].stderr


@pytest.mark.parametrize("kind,name", [
    ("wheel", "aegis_core/team_templates/.. /.. /probe.py"),
    ("sdist", f"{_ROOT}/payload.exe."),
    ("sdist", f"{_ROOT}/payload.exe "),
], ids=["wheel-parent-spaces", "sdist-executable-dot", "sdist-executable-space"])
def test_member_admission_refuses_windows_component_aliases(distribution_verifier, capsys, tmp_path, kind, name):
    state = distribution_verifier._admission_state()
    mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    prefix = f"{_ROOT}/" if kind == "sdist" else ""
    valid = prefix + "aegis_core/probe.py"
    assert distribution_verifier.admit_member(kind, valid, valid, mode, 0, state) == "admitted"
    snapshot = deepcopy(state)
    with pytest.raises(SystemExit) as error:
        distribution_verifier.admit_member(kind, name, name, mode, 0, state)
    assert error.value.code == 1
    assert capsys.readouterr().err == "verify_dist: forbidden " + kind + " member: " + name + "\n"
    assert state == snapshot
    retry = prefix + "aegis_core/other.py"
    assert distribution_verifier.admit_member(kind, retry, retry, mode, 0, state) == "admitted"
    _assert_both_admission_commands(
        _admission_dist(tmp_path, kind, [(name, mode, b"x")]), False, name)


@pytest.mark.parametrize("kind,good_name,bad_name,mode,pattern", [
    ("wheel", "aegis_core/team_templates/roles/probe.json", "aegis_core/team_templates/roles./probe.json",
     stat.S_IFREG, "*.whl"),
    ("sdist", f"{_ROOT}/notes.txt", f"{_ROOT}/notes.txt ", tarfile.REGTYPE, "*.tar.gz"),
], ids=["wheel-directory-dot", "sdist-leaf-space"])
def test_dist_component_refusal_isolated_and_retryable(tmp_path, kind, good_name, bad_name, mode, pattern):
    from concurrent.futures import ThreadPoolExecutor

    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _admission_dist(good_root, kind, [(good_name, mode, b"notes")])
    bad = _admission_dist(bad_root, kind, [(bad_name, mode, b"notes")])
    assert _verify("record", str(good)).returncode == 0
    _write_sums(bad)
    previous_sums = (bad / "SHA256SUMS").read_bytes()
    with ThreadPoolExecutor(max_workers=2) as pool:
        for command in ("record", "verify"):
            accepted, refused = pool.map(lambda dist: _verify(command, str(dist)), (good, bad))
            assert accepted.returncode == 0, accepted.stderr
            assert refused.returncode == 1, refused.stderr
            assert refused.stderr.startswith("verify_dist: forbidden " + kind + " member: ")
            assert (bad / "SHA256SUMS").read_bytes() == previous_sums
    next(bad.glob(pattern)).write_bytes(next(good.glob(pattern)).read_bytes())
    for command in ("record", "verify"):
        retried = _verify(command, str(bad))
        assert retried.returncode == 0, retried.stderr


@pytest.mark.parametrize("kind,filename", [("wheel", "pkg.WHL"), ("sdist", "pkg.TAR.GZ")])
def test_verify_checks_discovered_uppercase_artifacts(tmp_path, kind, filename):
    from concurrent.futures import ThreadPoolExecutor

    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _admission_dist(good_root, "wheel", [])
    bad = _admission_dist(bad_root, "wheel", [])
    for dist in (good, bad):
        next(dist.glob("*.whl")).rename(dist / "pkg.WHL")
        next(dist.glob("*.tar.gz")).rename(dist / "pkg.TAR.GZ")
    (bad / filename).write_bytes(b"not an archive")
    for dist in (good, bad):
        _write_sums(dist)
    preserved = (bad / "SHA256SUMS").read_bytes()

    with ThreadPoolExecutor(max_workers=2) as pool:
        accepted, refused = pool.map(lambda dist: _verify("verify", str(dist)), (good, bad))
    assert accepted.returncode == 0, accepted.stderr
    assert refused.returncode == 1, refused.stderr
    assert refused.stderr.startswith("verify_dist: invalid " + kind + ": ")
    assert "Traceback" not in refused.stderr
    assert {str(good / "pkg.WHL"), str(good / "pkg.TAR.GZ")} <= set(accepted.stdout.splitlines())
    assert (bad / "SHA256SUMS").read_bytes() == preserved

    (bad / filename).write_bytes((good / filename).read_bytes())
    recorded = _verify("record", str(bad))
    assert recorded.returncode == 0, recorded.stderr
    verified = _verify("verify", str(bad))
    assert verified.returncode == 0, verified.stderr
    assert set(verified.stdout.splitlines()) == {str(bad / "pkg.WHL"), str(bad / "pkg.TAR.GZ")}


def _tar_bytes(entries):
    """Sdist bytes with an explicit permission mode on each added member."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
        _add_source_licences(archive)
        for name, typ, payload, perm in [(f"{_ROOT}/README.md", tarfile.REGTYPE, b"source", 0o644), *entries]:
            member = tarfile.TarInfo(name)
            member.type = typ
            member.size = len(payload)
            member.mode = perm
            archive.addfile(member, io.BytesIO(payload))
    return buf.getvalue()


_PORTABLE_REVIEW_MEMBERS = (
    ("sdist", f"{_ROOT}/probe.exe::$DATA", tarfile.REGTYPE, b"x"),
    ("wheel", "aegis_core/probe.exe::$DATA", stat.S_IFREG, b"x"),
    ("sdist", f"{_ROOT}/aegis_core/TEAM_TEMPLATES/probe.cmd", tarfile.REGTYPE, b"x"),
    ("wheel", "aegis_core/TEAM_TEMPLATES/probe.cmd", stat.S_IFREG, b"x"),
    ("sdist", f"{_ROOT}/aegis_core/_DATA/payload.py", tarfile.REGTYPE, b"x"),
    ("wheel", "aegis_core/_DATA/payload.py", stat.S_IFREG, b"x"),
    ("wheel", "aegis_core/_DATA/rules/META.md", stat.S_IFREG, b"x"),
    ("sdist", f"{_ROOT}/CON", tarfile.REGTYPE, b"x"),
    ("wheel", "aegis_core/team_templates/NUL.json", stat.S_IFREG, b"x"),
    ("sdist", f"{_ROOT}/AUX.txt", tarfile.REGTYPE, b"x"),
    ("wheel", "aegis_core/PRN.py", stat.S_IFREG, b"x"),
    ("sdist", f"{_ROOT}/COM1.json", tarfile.REGTYPE, b"x"),
    ("wheel", "aegis_core/LPT9.py", stat.S_IFREG, b"x"),
    ("sdist", f"{_ROOT}/con.txt", tarfile.REGTYPE, b"x"),
)


def _portable_case_id(name):
    """Node ids stay free of slash and colon so a host rerun can select them."""
    return "".join(char if char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
                   else "-" for char in name)


@pytest.mark.parametrize("kind,name,mode,payload", _PORTABLE_REVIEW_MEMBERS,
                         ids=[_portable_case_id(row[1]) for row in _PORTABLE_REVIEW_MEMBERS])
def test_portable_member_grammar_refuses_review_spellings(tmp_path, kind, name, mode, payload):
    d = _admission_dist(tmp_path, kind, [(name, mode, payload)])
    _assert_both_admission_commands(d, False, name)


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_casefolded_destination_collision_is_refused(tmp_path, kind):
    from concurrent.futures import ThreadPoolExecutor

    prefix = f"{_ROOT}/" if kind == "sdist" else ""
    mode = tarfile.REGTYPE if kind == "sdist" else stat.S_IFREG
    first = prefix + "aegis_core/team_templates/roles/probe.json"
    second = prefix + "aegis_core/team_templates/ROLES/probe.json"
    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _admission_dist(good_root, kind, [(first, mode, b"{}")])
    bad = _admission_dist(bad_root, kind, [(first, mode, b"{}"), (second, mode, b"{}")])
    assert _verify("record", str(good)).returncode == 0
    _write_sums(bad)
    preserved = (bad / "SHA256SUMS").read_bytes()
    with ThreadPoolExecutor(max_workers=2) as pool:
        for command in ("record", "verify"):
            accepted, refused = pool.map(lambda dist: _verify(command, str(dist)), (good, bad))
            assert accepted.returncode == 0, accepted.stderr
            assert refused.returncode == 1, refused.stderr
            assert "duplicate " + kind + " member" in refused.stderr
            assert second in refused.stderr and "Traceback" not in refused.stderr
            assert (bad / "SHA256SUMS").read_bytes() == preserved
    _copy_archive_pair(good, bad)
    for command in ("record", "verify"):
        retried = _verify(command, str(bad))
        assert retried.returncode == 0, retried.stderr


def test_neighbour_and_git_refusals_preserve_checksums_and_allow_retry(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    template = "aegis_core/team_templates/new.json"
    neighbour = template + ".license"
    for kind in ("wheel", "sdist"):
        prefix = f"{_ROOT}/" if kind == "sdist" else ""
        root = tmp_path / kind
        root.mkdir()
        pair = _namespace_entries(kind, [(neighbour, "file"), (template, "file")])
        good = _admission_dist(root, kind, pair)
        git = "aegis_core/.GiT/x.py"
        for subdir in ("git", "orphan", "executable"):
            (root / subdir).mkdir()
        forbidden = _admission_dist(root / "git", kind, _namespace_entries(kind, [(git, "file")]))
        orphan = _admission_dist(root / "orphan", kind, pair[:1])
        if kind == "wheel":
            executable = _admission_dist(root / "executable", kind, [
                (neighbour, stat.S_IFREG | 0o755, b"payload"), pair[1]])
        else:
            executable = _dist(root / "executable", sdist=_tar_bytes([(*pair[0], 0o755), (*pair[1], 0o644)]))
            _complete_fixture_wheel(executable)
        for bad, message in (
            (forbidden, f"forbidden {kind} member: " + prefix + git),
            (orphan, "unexpected licence member: " + neighbour),
            (executable, f"unexpected {kind} member: " + prefix + neighbour),
        ):
            sums = bad / "SHA256SUMS"
            with ThreadPoolExecutor(max_workers=2) as pool:
                accepted, refused = pool.map(lambda dist: _verify("record", str(dist)), (good, bad))
                assert (accepted.returncode, refused.returncode) == (0, 1), (accepted.stderr, refused.stderr)
                assert refused.stderr == "verify_dist: " + message + "\n"
                assert not sums.exists()
                _write_sums(bad)
                preserved = sums.read_bytes()
                for command in ("record", "verify"):
                    accepted, refused = pool.map(lambda dist: _verify(command, str(dist)), (good, bad))
                    assert accepted.returncode == 0, accepted.stderr
                    assert refused.returncode == 1 and refused.stderr == "verify_dist: " + message + "\n"
                    assert sums.read_bytes() == preserved
            _copy_archive_pair(good, bad)
            for command in ("record", "verify"):
                result = _verify(command, str(bad))
                assert result.returncode == 0, result.stderr
            assert sums.read_bytes() != preserved


def test_team_template_execute_bit_is_refused_then_retries(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    wheel_name = "aegis_core/team_templates/probe.json"
    tar_name = f"{_ROOT}/aegis_core/team_templates/probe.json"
    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _admission_dist(good_root, "wheel", [(wheel_name, stat.S_IFREG | 0o644, b"{}")])
    good_tar = _tar_bytes([(tar_name, tarfile.REGTYPE, b"{}", 0o644)])
    next(good.glob("*.tar.gz")).write_bytes(good_tar)
    bad = _admission_dist(bad_root, "wheel", [(wheel_name, stat.S_IFREG | 0o755, b"{}")])
    bad_tar = _tar_bytes([(tar_name, tarfile.REGTYPE, b"{}", 0o755)])
    next(bad.glob("*.tar.gz")).write_bytes(bad_tar)
    accepted_record = _verify("record", str(good))
    assert accepted_record.returncode == 0, accepted_record.stderr
    # A second record of the same bytes must stay clean.
    assert _verify("record", str(good)).returncode == 0
    refused = _verify("record", str(bad))
    assert refused.returncode == 1 and "unexpected" in refused.stderr and wheel_name in refused.stderr
    assert "Traceback" not in refused.stderr
    assert not (bad / "SHA256SUMS").exists()
    _write_sums(bad)
    preserved = (bad / "SHA256SUMS").read_bytes()
    with ThreadPoolExecutor(max_workers=2) as pool:
        accepted, denied = pool.map(lambda dist: _verify("verify", str(dist)), (good, bad))
    assert accepted.returncode == 0, accepted.stderr
    assert denied.returncode == 1 and (tar_name in denied.stderr or wheel_name in denied.stderr)
    assert "Traceback" not in denied.stderr
    assert (bad / "SHA256SUMS").read_bytes() == preserved
    next(bad.glob("*.whl")).write_bytes(next(good.glob("*.whl")).read_bytes())
    next(bad.glob("*.tar.gz")).write_bytes(next(good.glob("*.tar.gz")).read_bytes())
    assert _verify("record", str(bad)).returncode == 0
    assert _verify("verify", str(bad)).returncode == 0


def _plant_dist_decoy(dist, kind):
    if kind == "wheel-dir":
        nested = dist / "extra.whl"
        nested.mkdir()
        (nested / "unchecked.whl").write_bytes(b"unchecked")
    elif kind == "sdist-dir":
        (dist / "extra.tar.gz").mkdir()
    elif kind == "wheel-dot":
        (dist / ".hidden.whl").write_bytes(b"hidden wheel")
    elif kind == "sdist-dot":
        (dist / ".hidden.tar.gz").write_bytes(b"hidden sdist")
    else:
        raise AssertionError(kind)


@pytest.mark.parametrize("state,detail", [
    ("missing", "distribution directory is missing"),
    ("not-directory", "distribution directory is unreadable"),
    ("empty", "expected exactly one wheel and one sdist, found wheels=0, sdists=0, "
              "irregular=0, sample=[], omitted=0"),
], ids=["missing", "not-directory", "empty"])
def test_dist_inventory_distinguishes_missing_unreadable_and_empty(tmp_path, state, detail):
    dist = tmp_path / "dist"
    if state == "not-directory":
        dist.write_bytes(b"not a directory")
    elif state == "empty":
        dist.mkdir()
        (dist / "unrelated.txt").write_bytes(b"ignored")
    for command in ("record", "verify"):
        refused = _verify(command, str(dist))
        assert (refused.returncode, refused.stdout, refused.stderr) == (
            1, "", "verify_dist: " + detail + "\n")


def test_dist_inventory_caps_sample_and_preserves_release_stdout(tmp_path):
    dist = _dist(tmp_path)
    recorded = _verify("record", str(dist))
    assert recorded.returncode == 0 and recorded.stderr == ""
    sums = dist / "SHA256SUMS"
    original = sums.read_bytes()
    assert recorded.stdout.encode("utf-8") == original
    paths = sorted(str(path) for path in dist.iterdir() if path != sums)

    secret = "supersecretvalue12345678"
    decoys = [dist / ("00-cafe\u0301-token=" + secret + ".WHL"), dist / "01-decoy.tar.gz"]
    decoys.extend(dist / ("02-%02d.WHL" % index) for index in range(10))
    for path in reversed(decoys):
        if path == decoys[1]:
            path.mkdir()
        else:
            path.touch()
    expected = (
        "verify_dist: expected exactly one wheel and one sdist, found wheels=12, sdists=1, "
        'irregular=1, sample=[wheel file "00-caf\u00e9-[REDACTED]", sdist directory "01-decoy.tar.gz", '
        'wheel file "02-00.WHL", wheel file "02-01.WHL", wheel file "02-02.WHL"], omitted=9\n'
    )
    for command in ("record", "verify"):
        refused = _verify(command, str(dist))
        assert (refused.returncode, refused.stdout, refused.stderr) == (1, "", expected)
        assert sums.read_bytes() == original

    for path in decoys:
        if path == decoys[1]:
            path.rmdir()
        else:
            path.unlink()
    verified = _verify("verify", str(dist))
    assert verified.returncode == 0 and verified.stderr == ""
    assert verified.stdout.splitlines() == paths


def test_dist_inventory_reserves_a_slot_for_the_first_irregular_name(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    dist = _dist(tmp_path)
    _write_sums(dist)
    sums = dist / "SHA256SUMS"
    original = sums.read_bytes()
    paths = sorted(str(path) for path in dist.iterdir() if path != sums)
    later = dist / "zz-extra.whl"
    first = dist / ("z-token=" + "s" * 24 + ".tar.gz")
    later.mkdir()
    decoys = [dist / f"{index:02d}-extra.whl" for index in range(6)]
    for decoy in reversed(decoys):
        decoy.touch()
    first.mkdir()
    sample = ", ".join(f'wheel file "{decoy.name}"' for decoy in decoys[:4])
    prefix = "verify_dist: expected exactly one wheel and one sdist, found wheels=7, sdists=1, "
    for irregular, shown, removed in (
        (2, 'sdist directory "z-[REDACTED]"', first),
        (1, 'wheel directory "zz-extra.whl"', later),
    ):
        expected = prefix + f"irregular={irregular}, sample=[{sample}, {shown}], omitted={3 + irregular}\n"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda command: _verify(command, str(dist)), ("record", "verify")))
        for refused in results:
            assert (refused.returncode, refused.stdout, refused.stderr) == (1, "", expected)
        assert sums.read_bytes() == original
        removed.rmdir()

    for decoy in decoys:
        decoy.unlink()
    accepted = _verify("verify", str(dist))
    assert (accepted.returncode, accepted.stderr, accepted.stdout.splitlines()) == (0, "", paths)


def test_dist_inventory_quotes_a_delimiter_bearing_filename(tmp_path):
    dist = _dist(tmp_path)
    assert _verify("record", str(dist)).returncode == 0
    sums = dist / "SHA256SUMS"
    original = sums.read_bytes()
    name = "00-one.whl, sdist symlink two].tar.gz.whl"
    (dist / name).touch()
    for command in ("record", "verify"):
        refused = _verify(command, str(dist))
        assert refused.returncode == 1 and refused.stdout == ""
        assert 'sample=[wheel file "' + name + '", ' in refused.stderr
        assert refused.stderr.endswith("omitted=0\n")
        assert sums.read_bytes() == original


@pytest.mark.parametrize("command", ["record", "verify"])
@pytest.mark.parametrize("winerror,entry_type,detail", [
    (2, "directory", "expected exactly one wheel and one sdist, found wheels=0, sdists=0, "
                     "irregular=0, sample=[], omitted=0"),
    (2, "file", "distribution directory is unreadable"),
    (2, "absent", "distribution directory is missing"),
    (2, "denied", "distribution directory is unreadable"),
    (2, "network-probe", "distribution directory is unreadable"),
    (3, "directory", "distribution directory is unreadable"),
    (3, "file", "distribution directory is unreadable"),
    (3, "absent", "distribution directory is missing"),
    (3, "denied", "distribution directory is unreadable"),
    (3, "network-probe", "distribution directory is unreadable"),
    (53, "absent", "distribution directory is unreadable"),
], ids=["no-match-directory", "no-match-file", "no-match-absent", "no-match-denied", "no-match-network",
        "path-error-directory", "path-error-file", "path-error-absent", "path-error-denied", "path-error-network",
        "bad-network-path"])
def test_dist_inventory_classifies_windows_scan_open_errors(
        distribution_verifier, tmp_path, capsys, command, winerror, entry_type, detail):
    dist = tmp_path / "dist"
    if entry_type == "directory":
        dist.mkdir()
    elif entry_type == "file":
        dist.touch()

    def scan_directory(directory):
        error = FileNotFoundError("private native scan detail")
        error.winerror = winerror
        raise error

    probed = []

    def stat_directory(directory):
        probed.append(directory)
        if entry_type == "denied":
            raise PermissionError("private type probe detail")
        if entry_type == "network-probe":
            error = FileNotFoundError("private network type probe detail")
            error.winerror = 53
            raise error
        return os.stat(directory)

    _mirror(Path(distribution_verifier.__file__).parents[2], dist)
    invoke = distribution_verifier.record if command == "record" else distribution_verifier.verify
    discover = partial(distribution_verifier.dists, scan_directory=scan_directory, stat_directory=stat_directory)
    with pytest.raises(SystemExit) as error:
        invoke(str(dist), discover=discover)
    assert error.value.code == 1
    assert capsys.readouterr() == ("", "verify_dist: " + detail + "\n")
    assert probed == ([str(dist)] if winerror in (2, 3) else [])


@pytest.mark.parametrize("failed_probe", ["is_symlink", "is_file", "is_dir"])
def test_dist_inventory_refuses_entry_metadata_errors(distribution_verifier, tmp_path, capsys, failed_probe):
    dist = _dist(tmp_path)
    probes = []
    closed = []

    def inspect(probe):
        probes.append(probe)
        if probe == failed_probe:
            raise PermissionError("private metadata detail")
        return False

    entry = SimpleNamespace(name="metadata.whl", is_symlink=lambda: inspect("is_symlink"),
                            is_file=lambda *, follow_symlinks: inspect("is_file"),
                            is_dir=lambda *, follow_symlinks: inspect("is_dir"))

    @contextlib.contextmanager
    def scan_directory(directory):
        with os.scandir(directory) as scan:
            wheel = next(item for item in scan if item.name.endswith(".whl"))
            try:
                yield iter((wheel, entry))
            finally:
                closed.append(True)

    with pytest.raises(SystemExit) as error:
        distribution_verifier.dists(str(dist), scan_directory=scan_directory)
    assert error.value.code == 1
    assert capsys.readouterr() == ("", "verify_dist: distribution directory is unreadable\n")
    assert closed == [True] and probes[-1] == failed_probe
    assert len(distribution_verifier.dists(str(dist))) == 2


@pytest.mark.parametrize("command", ["record", "verify"])
@pytest.mark.parametrize("suffix,kind", [(".whl", "wheel"), (".tar.gz", "sdist")], ids=["wheel", "sdist"])
@pytest.mark.parametrize("mode,shape", [
    (None, None), (stat.S_IFIFO, "other"), (stat.S_IFREG, "file"),
    (stat.S_IFDIR, "directory"), (stat.S_IFLNK, "symlink"),
], ids=["vanished", "special", "regular", "directory", "symlink"])
def test_dist_inventory_confirms_all_negative_entry_types(
        distribution_verifier, tmp_path, capsys, command, suffix, kind, mode, shape):
    dist = _dist(tmp_path)
    _write_sums(dist)
    sums = dist / "SHA256SUMS"
    original = sums.read_bytes()
    regular_names = sorted(path.name for path in dist.iterdir() if path != sums)
    name = "00-inspected" + suffix
    events = []

    def negative_type(*, follow_symlinks):
        assert follow_symlinks is False
        return False

    def stat_entry(*, follow_symlinks):
        assert follow_symlinks is False
        events.append("stat")
        if mode is None:
            raise FileNotFoundError("private detail for a vanished entry")
        return SimpleNamespace(st_mode=mode | 0o644)

    entry = SimpleNamespace(name=name, is_symlink=lambda: False, is_file=negative_type,
                            is_dir=negative_type, stat=stat_entry)

    def entries(scan):
        yield from scan
        yield entry

    @contextlib.contextmanager
    def scan_directory(directory):
        try:
            with os.scandir(directory) as scan:
                yield entries(scan)
        finally:
            events.append("closed")

    _mirror(Path(distribution_verifier.__file__).parents[2], dist)
    invoke = distribution_verifier.record if command == "record" else distribution_verifier.verify
    discover = partial(distribution_verifier.dists, scan_directory=scan_directory)
    with pytest.raises(SystemExit) as error:
        invoke(str(dist), discover=discover)
    assert error.value.code == 1
    if mode is None:
        detail = "distribution directory is unreadable"
    else:
        wheels = 2 if kind == "wheel" and shape == "file" else 1
        sdists = 2 if kind == "sdist" and shape == "file" else 1
        irregular = 0 if shape == "file" else 1
        wheel, sdist = regular_names
        detail = (f"expected exactly one wheel and one sdist, found wheels={wheels}, sdists={sdists}, "
                  f'irregular={irregular}, sample=[{kind} {shape} "{name}", wheel file "{wheel}", '
                  f'sdist file "{sdist}"], omitted=0')
    assert capsys.readouterr() == ("", "verify_dist: " + detail + "\n")
    assert events == ["stat", "closed"]
    assert sums.read_bytes() == original

    _mirror(Path(distribution_verifier.__file__).parents[2], dist)
    invoke(str(dist))
    captured = capsys.readouterr()
    assert captured.err == ""
    if command == "record":
        assert captured.out.encode("utf-8") == sums.read_bytes()
    else:
        assert captured.out.splitlines() == [str(dist / name) for name in regular_names]


def test_dist_inventory_escapes_quotes_and_backslashes(distribution_verifier, tmp_path, capsys):
    name = 'item"\\, sdist symlink other.tar.gz.whl'
    entry = SimpleNamespace(name=name, is_symlink=lambda: True)

    def scan_directory(directory):
        return contextlib.nullcontext(iter([entry]))

    with pytest.raises(SystemExit) as error:
        distribution_verifier.dists(str(tmp_path), scan_directory=scan_directory)
    assert error.value.code == 1
    assert capsys.readouterr() == (
        "", "verify_dist: expected exactly one wheel and one sdist, found wheels=0, sdists=0, "
        'irregular=1, sample=[wheel symlink "item\\\"\\\\, sdist symlink other.tar.gz.whl"], omitted=0\n')


def test_dist_inventory_screens_control_characters(distribution_verifier, tmp_path, capsys):
    name = "control\x1b[2J.whl"
    entry = SimpleNamespace(name=name, is_symlink=lambda: True)

    def scan_directory(directory):
        return contextlib.nullcontext(iter([entry]))

    with pytest.raises(SystemExit) as error:
        distribution_verifier.dists(str(tmp_path), scan_directory=scan_directory)
    assert error.value.code == 1
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "", "verify_dist: expected exactly one wheel and one sdist, found wheels=0, sdists=0, "
        'irregular=1, sample=[wheel symlink "member-sha256=' + digest + '"], omitted=0\n')


@pytest.mark.parametrize("stage", ["open", "iterate"])
def test_dist_inventory_refuses_scan_errors_and_retries(distribution_verifier, tmp_path, capsys, stage):
    dist = _dist(tmp_path)
    events = []

    def entries(scan):
        for entry in scan:
            if entry.name.endswith(".whl"):
                yield entry
                break
        raise FileNotFoundError("private diagnostic from an interrupted scan")

    @contextlib.contextmanager
    def interrupted_scan(directory):
        with os.scandir(directory) as scan:
            try:
                yield entries(scan)
            finally:
                events.append("closed")

    def denied_scan(directory):
        raise PermissionError("private diagnostic from a denied scan")

    scan_directory = denied_scan if stage == "open" else interrupted_scan
    with pytest.raises(SystemExit) as error:
        distribution_verifier.dists(str(dist), scan_directory=scan_directory)
    assert error.value.code == 1
    assert events == (["closed"] if stage == "iterate" else [])
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "verify_dist: distribution directory is unreadable\n")
    assert distribution_verifier.dists(str(dist)) == [str(next(dist.glob(pattern)))
                                                    for pattern in ("*.whl", "*.tar.gz")]
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("kind", ["wheel-dir", "sdist-dir", "wheel-dot", "sdist-dot"])
def test_dist_discovery_refuses_extra_archive_entries(tmp_path, kind):
    from concurrent.futures import ThreadPoolExecutor

    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _admission_dist(good_root, "wheel", [])
    bad = _admission_dist(bad_root, "wheel", [])
    marker = ".hidden" if "dot" in kind else "extra"
    assert _verify("record", str(good)).returncode == 0
    # Sums describe the valid pair. The decoy arrives afterwards, as a
    # directory or dotfile planted beside an already recorded dist/.
    _write_sums(bad)
    _plant_dist_decoy(bad, kind)
    preserved = (bad / "SHA256SUMS").read_bytes()
    with ThreadPoolExecutor(max_workers=2) as pool:
        for command in ("record", "verify"):
            accepted, refused = pool.map(lambda dist: _verify(command, str(dist)), (good, bad))
            assert accepted.returncode == 0, accepted.stderr
            assert refused.returncode == 1, refused.stderr
            assert "expected exactly one wheel and one sdist" in refused.stderr
            assert marker in refused.stderr and "Traceback" not in refused.stderr
            assert (bad / "SHA256SUMS").read_bytes() == preserved
    if kind == "wheel-dir":
        (bad / "extra.whl").joinpath("unchecked.whl").unlink()
        (bad / "extra.whl").rmdir()
    elif kind == "sdist-dir":
        (bad / "extra.tar.gz").rmdir()
    elif kind == "wheel-dot":
        (bad / ".hidden.whl").unlink()
    else:
        (bad / ".hidden.tar.gz").unlink()
    for command in ("record", "verify"):
        retried = _verify(command, str(bad))
        assert retried.returncode == 0, retried.stderr


def test_dist_discovery_refuses_archive_symlinks(tmp_path):
    from conftest import symlink_or_skip

    dist = _admission_dist(tmp_path, "wheel", [])
    _write_sums(dist)
    payload = tmp_path / "payload"
    payload.mkdir()
    symlink_or_skip(payload, dist / "extra.whl", target_is_directory=True)
    symlink_or_skip(payload, dist / "extra.tar.gz", target_is_directory=True)
    preserved = (dist / "SHA256SUMS").read_bytes()
    for command in ("record", "verify"):
        refused = _verify(command, str(dist))
        assert refused.returncode == 1, refused.stderr
        assert "extra.whl" in refused.stderr and "extra.tar.gz" in refused.stderr
        assert "Traceback" not in refused.stderr
        assert (dist / "SHA256SUMS").read_bytes() == preserved


def test_archive_entry_probe_counts_a_symlink_without_following(distribution_verifier):
    class _Symlink:
        def is_symlink(self):
            return True

        def is_file(self, follow_symlinks=True):
            return True

    class _Other:
        def is_symlink(self):
            return False

        def is_file(self, follow_symlinks=True):
            assert not follow_symlinks
            return False

        def is_dir(self, follow_symlinks=True):
            assert not follow_symlinks
            return False

        def stat(self, *, follow_symlinks):
            assert follow_symlinks is False
            return SimpleNamespace(st_mode=stat.S_IFIFO)

    assert distribution_verifier._entry_kind(_Symlink()) == "symlink"
    assert distribution_verifier._entry_kind(_Other()) == "other"


def test_record_step_precedes_attestation_without_continue_on_error():
    steps = _load("validate.yml")["jobs"]["build-wheel"]["steps"]
    record = next(i for i, step in enumerate(steps) if "verify_dist.py record" in step.get("run", ""))
    attest = next(i for i, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/attest"))
    assert record < attest
    assert "continue-on-error" not in steps[record]


# Each component of aegis_core/ast/drivers/templates, and every combination.
_AST_TEMPLATE_CASE_VARIANTS = (
    ("AST", "drivers", "templates"),
    ("ast", "DRIVERS", "templates"),
    ("ast", "drivers", "TEMPLATES"),
    ("AST", "DRIVERS", "templates"),
    ("AST", "drivers", "TEMPLATES"),
    ("ast", "DRIVERS", "TEMPLATES"),
    ("AST", "DRIVERS", "TEMPLATES"),
)


def _ast_case_member(kind, ast_name, drivers_name, templates_name):
    logical = "aegis_core/" + "/".join((ast_name, drivers_name, templates_name)) + "/extra.py"
    if kind == "sdist":
        return f"{_ROOT}/" + logical
    return logical


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("ast_name,drivers_name,templates_name", _AST_TEMPLATE_CASE_VARIANTS,
                         ids=["-".join(row) for row in _AST_TEMPLATE_CASE_VARIANTS])
def test_protected_prefix_refuses_noncanonical_ast_template_spellings(
        tmp_path, kind, ast_name, drivers_name, templates_name):
    name = _ast_case_member(kind, ast_name, drivers_name, templates_name)
    mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    d = _admission_dist(tmp_path, kind, [(name, mode, b"code")])
    _assert_both_admission_commands(d, False, name)


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_protected_prefix_refusal_retries_and_stays_isolated(tmp_path, kind):
    from concurrent.futures import ThreadPoolExecutor

    name = _ast_case_member(kind, "AST", "DRIVERS", "TEMPLATES")
    mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _admission_dist(good_root, kind, [])
    bad = _admission_dist(bad_root, kind, [(name, mode, b"code")])
    accepted_record = _verify("record", str(good))
    assert accepted_record.returncode == 0, accepted_record.stderr
    _write_sums(bad)
    preserved = (bad / "SHA256SUMS").read_bytes()
    with ThreadPoolExecutor(max_workers=2) as pool:
        for command in ("record", "verify"):
            accepted, refused = pool.map(
                lambda dist, command=command: _verify(command, str(dist)), (good, bad))
            assert accepted.returncode == 0, accepted.stderr
            assert refused.returncode == 1, refused.stderr
            assert "forbidden" in refused.stderr and name in refused.stderr
            assert "Traceback" not in refused.stderr
            assert (bad / "SHA256SUMS").read_bytes() == preserved
    pattern = "*.whl" if kind == "wheel" else "*.tar.gz"
    next(bad.glob(pattern)).write_bytes(next(good.glob(pattern)).read_bytes())
    for command in ("record", "verify"):
        retried = _verify(command, str(bad))
        assert retried.returncode == 0, retried.stderr


def test_build_runs_the_source_and_offline_go_gate_before_building():
    steps = _load("validate.yml")["jobs"]["build-wheel"]["steps"]
    gate = [i for i, step in enumerate(steps) if "check_zero_dependencies.py" in step.get("run", "")]
    assert len(gate) == 1
    assert gate[0] < next(i for i, step in enumerate(steps) if "python -m build" in step.get("run", ""))
    run = steps[gate[0]]["run"]
    assert "check_zero_dependencies.py source ." in run and "check_zero_dependencies.py go ." in run
    assert "continue-on-error" not in steps[gate[0]] and "||" not in run


def test_wheel_smoke_refuses_when_source_can_shadow_site_packages():
    env = dict(os.environ, PYTHONPATH=REPO_ROOT)
    proc = subprocess.run([sys.executable, "-I", SMOKE], capture_output=True,
                          text=True, timeout=60, env=env)
    assert proc.returncode == 1 and "PYTHONPATH" in proc.stderr
    env.pop("PYTHONPATH")
    proc = subprocess.run([sys.executable, SMOKE], capture_output=True,
                          text=True, timeout=60, env=env, cwd=REPO_ROOT)
    assert proc.returncode == 1 and "-I" in proc.stderr


def _namespace_entries(kind, rows):
    """Archive members for one per-parent namespace case. No host symlinks."""
    prefix = f"{_ROOT}/" if kind == "sdist" else ""
    file_mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    dir_mode = stat.S_IFDIR if kind == "wheel" else tarfile.DIRTYPE
    entries = []
    for path, shape in rows:
        directory = shape == "directory"
        name = prefix + path
        if directory and not name.endswith("/"):
            name += "/"
        payload = b"" if directory else b"payload"
        entries.append((name, dir_mode if directory else file_mode, payload))
    return entries


def _namespace_shown(kind, path, shape):
    """The name verify_dist echoes. Zip keeps one directory slash; tar does not."""
    name = (f"{_ROOT}/" if kind == "sdist" else "") + path
    if shape == "directory" and kind == "wheel" and not name.endswith("/"):
        name += "/"
    return name


def _assert_namespace_message(dist, message):
    """Both release commands refuse with one canonical line and do not write sums."""
    recorded = _verify("record", str(dist))
    assert not (dist / "SHA256SUMS").exists(), recorded.stderr
    _write_sums(dist)
    verified = _verify("verify", str(dist))
    expected = "verify_dist: " + message + "\n"
    assert recorded.returncode == 1 and recorded.stderr == expected, recorded.stderr
    assert verified.returncode == 1 and verified.stderr == expected, verified.stderr
    assert "Traceback" not in recorded.stderr


def _namespace_conflict_message(kind, member, incoming, existing):
    prefix, shape = incoming
    previous, previous_shape = existing
    reason = "spelling conflict" if shape == previous_shape else "file/directory conflict"
    part, previous_part = prefix.rsplit("/", 1)[-1], previous.rsplit("/", 1)[-1]
    return (f"duplicate {kind} member: {member[:_MEMBER_TEXT_LIMIT]} ({reason}: "
            f"component {part[:_MEMBER_TEXT_LIMIT]} [{shape}], "
            f"existing component {previous_part[:_MEMBER_TEXT_LIMIT]} [{previous_shape}], "
            f"conflicting prefix: {prefix[:_MEMBER_TEXT_LIMIT]}, "
            f"existing prefix: {previous[:_MEMBER_TEXT_LIMIT]})")


def _component_file_conflict_cases():
    """Pairs whose full folded paths differ. The collision is one component."""
    rows = (
        ("spelling", "aegis_core/Foo", "/a.py", "aegis_core/foo", "/b.py", ("wheel", "sdist")),
        ("kind", "aegis_core/foo.py", "", "aegis_core/foo.py", "/bar.py", ("wheel", "sdist")),
        ("kind-case", "aegis_core/Foo.py", "", "aegis_core/foo.py", "/bar.py", ("wheel", "sdist")),
        ("deep", "aegis_core/foo/Bar", "/a.py", "aegis_core/foo/bar", "/b.py", ("wheel", "sdist")),
        ("template", "aegis_core/team_templates/Roles", "/a.json",
         "aegis_core/team_templates/roles", "/b.json", ("wheel", "sdist")),
        ("sdist-tree", "guide/Foo", "/a.txt", "guide/foo", "/b.txt", ("sdist",)),
    )
    cases = []
    ids = []
    for label, left, left_suffix, right, right_suffix, kinds in rows:
        for kind in kinds:
            cases.append((kind, (left, left_suffix), (right, right_suffix)))
            ids.append(kind + "-" + label)
    return tuple(cases), tuple(ids)


_COMPONENT_FILE_CONFLICTS, _COMPONENT_FILE_CONFLICT_IDS = _component_file_conflict_cases()


@pytest.mark.parametrize("kind,left,right", _COMPONENT_FILE_CONFLICTS, ids=_COMPONENT_FILE_CONFLICT_IDS)
def test_per_parent_namespace_refuses_conflicting_files(tmp_path, kind, left, right):
    """Each parent has one spelling and one kind, in either member order."""
    for index, (first, second) in enumerate(((left, right), (right, left))):
        root = tmp_path / str(index)
        root.mkdir()
        rows = ((first[0] + first[1], "file"), (second[0] + second[1], "file"))
        shown = _namespace_shown(kind, rows[1][0], "file")
        incoming = (_namespace_shown(kind, second[0], "file"), "directory" if second[1] else "file")
        existing = (_namespace_shown(kind, first[0], "file"), "directory" if first[1] else "file")
        dist = _admission_dist(root, kind, _namespace_entries(kind, rows))
        _assert_namespace_message(dist, _namespace_conflict_message(kind, shown, incoming, existing))


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("order", ["file-first", "directory-first"])
def test_per_parent_namespace_refuses_explicit_directory_spelling(tmp_path, kind, order):
    file_row = ("aegis_core/team_templates/roles/probe.json", "file")
    dir_row = ("aegis_core/team_templates/Roles", "directory")
    rows = (file_row, dir_row) if order == "file-first" else (dir_row, file_row)
    shown = _namespace_shown(kind, dir_row[0], "directory")
    incoming = (_namespace_shown(kind, dir_row[0], "file"), "directory")
    existing = (_namespace_shown(kind, "aegis_core/team_templates/roles", "file"), "directory")
    dist = _admission_dist(tmp_path, kind, _namespace_entries(kind, rows))
    _assert_namespace_message(dist, _namespace_conflict_message(kind, shown, incoming, existing))


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("order", ["parent-first", "child-first"])
def test_per_parent_namespace_requires_directory_descendant(tmp_path, kind, order):
    parent = ("aegis_core/team_templates/roles", "directory")
    child = ("aegis_core/team_templates/roles/sub", "directory")
    rows = (parent, child) if order == "parent-first" else (child, parent)
    dist = _admission_dist(tmp_path, kind, _namespace_entries(kind, rows))
    _assert_namespace_message(dist, f"unexpected {kind} member: {_ORPHAN_DIRECTORY_ADVICE}")


def _component_accept_cases():
    rows = (
        ("siblings", (
            ("aegis_core/foo/a.py", "file"),
            ("aegis_core/foo/b.py", "file"),
        ), ("wheel", "sdist")),
        ("explicit-dir", (
            ("aegis_core/foo/a.py", "file"),
            ("aegis_core/foo", "directory"),
        ), ("wheel", "sdist")),
        ("template-dir", (
            ("aegis_core/team_templates/roles/probe.json", "file"),
            ("aegis_core/team_templates/roles", "directory"),
        ), ("wheel", "sdist")),
        ("nested", (
            ("aegis_core/team_templates/roles/sub/probe.json", "file"),
            ("aegis_core/team_templates/roles", "directory"),
            ("aegis_core/team_templates/roles/sub", "directory"),
        ), ("wheel", "sdist")),
        ("sdist-siblings", (
            ("guide/foo/a.txt", "file"),
            ("guide/foo/b.txt", "file"),
        ), ("sdist",)),
    )
    cases = []
    ids = []
    for label, tree, kinds in rows:
        for kind in kinds:
            cases.append((kind, tree))
            ids.append(kind + "-" + label)
    return tuple(cases), tuple(ids)


_COMPONENT_ACCEPT_CASES, _COMPONENT_ACCEPT_IDS = _component_accept_cases()


@pytest.mark.parametrize("kind,tree", _COMPONENT_ACCEPT_CASES, ids=_COMPONENT_ACCEPT_IDS)
def test_per_parent_namespace_accepts_consistent_members(tmp_path, kind, tree):
    """Implicit parents, explicit directories and every member order both install."""
    import itertools

    for index, ordered in enumerate(itertools.permutations(tree)):
        root = tmp_path / str(index)
        root.mkdir()
        dist = _admission_dist(root, kind, _namespace_entries(kind, ordered))
        _assert_both_admission_commands(dist, True)


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_per_parent_namespace_retries_and_stays_isolated(tmp_path, kind):
    from concurrent.futures import ThreadPoolExecutor

    good_root, bad_root = tmp_path / "good", tmp_path / "bad"
    good_root.mkdir()
    bad_root.mkdir()
    good = _admission_dist(good_root, kind, _namespace_entries(kind, (
        ("aegis_core/foo/a.py", "file"),)))
    bad = _admission_dist(bad_root, kind, _namespace_entries(kind, (
        ("aegis_core/foo/a.py", "file"),
        ("aegis_core/Foo/b.py", "file"),
    )))
    shown = _namespace_shown(kind, "aegis_core/Foo/b.py", "file")
    incoming = (_namespace_shown(kind, "aegis_core/Foo", "file"), "directory")
    existing = (_namespace_shown(kind, "aegis_core/foo", "file"), "directory")
    expected = "verify_dist: " + _namespace_conflict_message(kind, shown, incoming, existing) + "\n"
    assert _verify("record", str(good)).returncode == 0
    assert _verify("record", str(good)).returncode == 0
    _write_sums(bad)
    preserved = (bad / "SHA256SUMS").read_bytes()
    with ThreadPoolExecutor(max_workers=2) as pool:
        for command in ("record", "verify"):
            accepted, refused = pool.map(
                lambda dist, command=command: _verify(command, str(dist)), (good, bad))
            assert accepted.returncode == 0, accepted.stderr
            assert refused.returncode == 1 and refused.stderr == expected, refused.stderr
            assert "Traceback" not in refused.stderr
            assert (bad / "SHA256SUMS").read_bytes() == preserved
    _copy_archive_pair(good, bad)
    for command in ("record", "verify"):
        retried = _verify(command, str(bad))
        assert retried.returncode == 0, retried.stderr


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_component_index_records_spelling_kind_and_explicit_state(distribution_verifier, kind):
    prefix = f"{_ROOT}/" if kind == "sdist" else ""
    file_type = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    dir_type = stat.S_IFDIR if kind == "wheel" else tarfile.DIRTYPE
    file_name = prefix + "aegis_core/team_templates/roles/probe.json"
    other_name = prefix + "aegis_core/team_templates/roles/other.json"
    dir_name = prefix + "aegis_core/team_templates/roles" + ("/" if kind == "wheel" else "")
    state = distribution_verifier._admission_state()
    assert distribution_verifier.admit_member(
        kind, file_name, file_name, file_type, 2, state, mode=0o644) == "admitted"
    packages = state["components"]
    if kind == "sdist":
        root = packages[_ROOT]
        assert (root.spelling, root.kind, root.explicit) == (_ROOT, "directory", False)
        packages = root.children
    parent = packages["aegis_core"].children["team_templates"].children
    roles = parent["roles"]
    assert (roles.spelling, roles.kind, roles.explicit) == ("roles", "directory", False)
    assert distribution_verifier.admit_member(
        kind, other_name, other_name, file_type, 2, state, mode=0o644) == "admitted"
    assert not parent["roles"].explicit
    assert distribution_verifier.admit_member(
        kind, dir_name, dir_name, dir_type, 0, state, mode=0) == "admitted"
    roles = parent["roles"]
    assert (roles.spelling, roles.kind, roles.explicit) == ("roles", "directory", True)
    assert set(roles.children) == {"probe.json", "other.json"}
    probe = roles.children["probe.json"]
    assert (probe.spelling, probe.kind, probe.explicit) == ("probe.json", "file", False)


@pytest.mark.parametrize("first,second,incoming,existing", [
    ("aegis_core/foo.py", "aegis_core/foo.py/bar.py",
     ("aegis_core/foo.py", "directory"), ("aegis_core/foo.py", "file")),
    ("aegis_core/Foo/a.py", "aegis_core/foo/b.py",
     ("aegis_core/foo", "directory"), ("aegis_core/Foo", "directory")),
], ids=["kind-conflict", "spelling-conflict"])
def test_component_conflict_does_not_mutate_admission_state(
        distribution_verifier, capsys, first, second, incoming, existing):
    state = distribution_verifier._admission_state()
    assert distribution_verifier.admit_member(
        "wheel", first, first, stat.S_IFREG, 1, state, mode=0o644) == "admitted"
    snapshot = deepcopy(state)
    with pytest.raises(SystemExit) as error:
        distribution_verifier.admit_member(
            "wheel", second, second, stat.S_IFREG, 1, state, mode=0o644)
    assert error.value.code == 1
    assert state == snapshot
    expected = _namespace_conflict_message("wheel", second, incoming, existing)
    assert capsys.readouterr().err == "verify_dist: " + expected + "\n"


def test_wheel_allowlist_refusal_does_not_publish_staged_components(distribution_verifier, capsys):
    state = distribution_verifier._admission_state()
    snapshot = deepcopy(state)
    rejected = "aegis_core/Upper/child/probe.txt"
    with pytest.raises(SystemExit) as error:
        distribution_verifier.admit_member("wheel", rejected, rejected, stat.S_IFREG, 0, state)
    assert error.value.code == 1
    assert capsys.readouterr() == ("", "verify_dist: unexpected wheel member: " + rejected + "\n")
    assert state == snapshot
    corrected = "aegis_core/upper/child/probe.py"
    assert distribution_verifier.admit_member(
        "wheel", corrected, corrected, stat.S_IFREG, 0, state) == "admitted"


@pytest.mark.parametrize("name,member_type", [
    ("rejected/child", tarfile.SYMTYPE),
    ("rejected/orphan", tarfile.DIRTYPE),
], ids=["invalid-shape", "orphan-directory"])
def test_refused_first_sdist_member_leaves_root_available_for_retry(
        distribution_verifier, capsys, name, member_type):
    state = distribution_verifier._admission_state()
    snapshot = deepcopy(state)
    with pytest.raises(SystemExit) as error:
        distribution_verifier.admit_member("sdist", name, name, member_type, 0, state)
    assert error.value.code == 1
    detail = _ORPHAN_DIRECTORY_ADVICE if member_type == tarfile.DIRTYPE else name
    assert capsys.readouterr() == ("", "verify_dist: unexpected sdist member: " + detail + "\n")
    assert state == snapshot
    corrected = f"{_ROOT}/child.py"
    assert distribution_verifier.admit_member(
        "sdist", corrected, corrected, tarfile.REGTYPE, 0, state) == "admitted"


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_deep_member_folds_each_component_once(distribution_verifier, kind):
    state = distribution_verifier._admission_state()
    file_type = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    parent = "aegis_core/" + "child/" * 128
    for leaf in ("first.py", "second.py"):
        name = _namespace_shown(kind, parent + leaf, "file")
        profile = cProfile.Profile()
        assert profile.runcall(
            distribution_verifier.admit_member, kind, name, name, file_type, 0, state) == "admitted"
        fold_code = distribution_verifier._fold_part.__code__
        folds = sum(entry.callcount for entry in profile.getstats() if entry.code is fold_code)
        assert folds == len(name.split("/"))


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_deep_namespace_works_at_name_limit(tmp_path, kind, distribution_verifier):
    parent = "aegis_core/top/"
    tail = "file.py"
    remaining = 4096 - len(_namespace_shown(kind, parent + tail, "file"))
    name = parent + "d/" * (remaining // 2) + "x" * (remaining % 2) + tail
    assert len(_namespace_shown(kind, name, "file")) == 4096
    entries = _namespace_entries(kind, [(parent, "directory"), (name, "file")])
    dist = _admission_dist(tmp_path, kind, entries)
    full = _namespace_shown(kind, name, "file")
    mode = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    assert distribution_verifier.admit_member(
        kind, full, full, mode, 0, distribution_verifier._admission_state()) == "admitted"
    results = _assert_both_admission_commands(dist, False, "checkout", new_rule="P4")
    for result in results:
        _assert_checkout_refusal(result)


def test_component_index_threads_do_not_share_state(distribution_verifier):
    from concurrent.futures import ThreadPoolExecutor

    def walk(pair):
        first, second = pair
        state = distribution_verifier._admission_state()
        admitted = distribution_verifier.admit_member(
            "wheel", first, first, stat.S_IFREG, 1, state, mode=0o644)
        try:
            distribution_verifier.admit_member(
                "wheel", second, second, stat.S_IFREG, 1, state, mode=0o644)
        except SystemExit as error:
            return admitted, error.code, set(state["names"])
        return admitted, 0, set(state["names"])

    with ThreadPoolExecutor(max_workers=2) as pool:
        good, bad = pool.map(walk, (
            ("aegis_core/foo/a.py", "aegis_core/foo/b.py"),
            ("aegis_core/Foo/a.py", "aegis_core/foo/b.py"),
        ))
    assert good == ("admitted", 0, {"aegis_core/foo/a.py", "aegis_core/foo/b.py"})
    assert bad[0] == "admitted" and bad[1] == 1
    assert bad[2] == {"aegis_core/Foo/a.py"}


def test_explicit_directory_missing_descendant_is_refused(distribution_verifier, capsys):
    state = distribution_verifier._admission_state()
    name = "aegis_core/roles/probe.py"
    assert distribution_verifier.admit_member("wheel", name, name, stat.S_IFREG, 0, state) == "admitted"
    directory = "aegis_core/roles/"
    assert distribution_verifier.admit_member(
        "wheel", directory, directory, stat.S_IFDIR, 0, state) == "admitted"
    distribution_verifier._refuse_orphan_directories("wheel", state)
    # Exercise the final consistency check by removing the already-admitted child.
    state["components"]["aegis_core"].children["roles"].children.clear()
    with pytest.raises(SystemExit) as error:
        distribution_verifier._refuse_orphan_directories("wheel", state)
    assert error.value.code == 1
    assert capsys.readouterr().err == f"verify_dist: unexpected wheel member: {_ORPHAN_DIRECTORY_ADVICE}\n"
    distribution_verifier._refuse_orphan_directories("wheel", distribution_verifier._admission_state())


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize("same_leaf", [False, True], ids=["component", "folded-alias"])
def test_namespace_conflict_screens_each_prefix(tmp_path, kind, reverse, same_leaf):
    base = "aegis_core/" + "a" * 130 + "/" + "b" * 130 + "/"
    assert len(base) > _MEMBER_TEXT_LIMIT
    early = (base + "Upper", "first.py")
    late = (base + "upper", "first.py" if same_leaf else "second.py")
    first, second = (late, early) if reverse else (early, late)
    rows = [(prefix + "/" + leaf, "file") for prefix, leaf in (first, second)]
    dist = _admission_dist(tmp_path, kind, _namespace_entries(kind, rows))
    shown = _namespace_shown(kind, rows[1][0], "file")
    incoming = _namespace_shown(kind, second[0], "file")
    previous = _namespace_shown(kind, first[0], "file")
    _assert_namespace_message(
        dist, _namespace_conflict_message(kind, shown, (incoming, "directory"), (previous, "directory")))


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize("left_leaf,right_leaf,left_shape,right_shape,reason", [
    ("/First.py", "/second.py", "directory", "directory", "spelling conflict"),
    ("/First.py", "/first.py", "directory", "directory", "spelling conflict"),
    ("", "/first.py", "file", "directory", "file/directory conflict"),
], ids=["component", "folded-alias", "mixed-kind"])
def test_namespace_conflict_excerpts_include_the_first_spelling_difference(
        tmp_path, kind, reverse, left_leaf, right_leaf, left_shape, right_shape, reason):
    before, after = "x" * _MEMBER_TEXT_LIMIT, "y" * _MEMBER_TEXT_LIMIT
    left = (before + "A" + after + ".py", left_leaf, left_shape, "A")
    right = (before + "a" + after + ".py", right_leaf, right_shape, "a")
    existing, incoming = (right, left) if reverse else (left, right)
    rows = [("aegis_core/" + part + leaf, "file") for part, leaf, _, _ in (existing, incoming)]
    dist = _admission_dist(tmp_path, kind, _namespace_entries(kind, rows))
    _write_sums(dist)
    sums = dist / "SHA256SUMS"
    original = sums.read_bytes()

    for command in ("record", "verify"):
        result = _verify(command, str(dist))
        # Verify emits each checked path before validating the next archive.
        stdout = str(next(dist.glob("*.whl"))) + "\n" if command == "verify" and kind == "sdist" else ""
        assert (result.returncode, result.stdout) == (1, stdout)
        match = re.fullmatch(
            rf"verify_dist: duplicate {kind} member: (.+) \({re.escape(reason)}: "
            r"component (.+) \[(file|directory)\], existing component (.+) \[(file|directory)\], "
            r"conflicting prefix: (.+), existing prefix: (.+)\)\n", result.stderr)
        assert match, result.stderr
        member, part, shape, old_part, old_shape, prefix, old_prefix = match.groups()
        for excerpt, actual_kind, relative, expected in (
                (part, shape, prefix, incoming), (old_part, old_shape, old_prefix, existing)):
            component, _, expected_kind, letter = expected
            assert actual_kind == expected_kind
            assert len(excerpt) <= _MEMBER_TEXT_LIMIT
            assert re.fullmatch(r"\.{3}x+" + letter + r"y+\.{3}", excerpt), excerpt
            shown = _namespace_shown(kind, "aegis_core/" + component, "file")
            assert relative == shown[:_MEMBER_TEXT_LIMIT]
        assert member == _namespace_shown(kind, rows[1][0], "file")[:_MEMBER_TEXT_LIMIT]
        assert sums.read_bytes() == original


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
@pytest.mark.parametrize("first,second", [
    ("file", "file"), ("file", "directory"), ("directory", "file"), ("directory", "directory"),
], ids=["file-duplicate", "file-first", "directory-first", "directory-duplicate"])
def test_namespace_exact_name_refusal_consults_only_leaf(distribution_verifier, capsys, kind, first, second):
    lookups = []

    class CountedIndex(dict):
        def get(self, key, default=None):
            lookups.append(key)
            return super().get(key, default)

        def __getitem__(self, key):
            lookups.append(key)
            return super().__getitem__(key)

    state = distribution_verifier._admission_state()
    path = "aegis_core/" + "parent/" * 64 + "probe.py"
    file_type = stat.S_IFREG if kind == "wheel" else tarfile.REGTYPE
    dir_type = stat.S_IFDIR if kind == "wheel" else tarfile.DIRTYPE

    def admit(path, shape):
        name = _namespace_shown(kind, path, shape)
        mode = file_type if shape == "file" else dir_type
        return distribution_verifier.admit_member(kind, name, name, mode, 0, state)

    if first == "directory":
        assert admit(path + "/child.py", "file") == "admitted"
    assert admit(path, first) == "admitted"
    state["components"] = CountedIndex(state["components"])
    with pytest.raises(SystemExit) as error:
        admit(path, second)
    assert error.value.code == 1
    assert lookups == []
    name = _namespace_shown(kind, path, second)
    prefix = _namespace_shown(kind, path, "file")
    if first == second:
        message = "duplicate " + kind + " member: " + name[:_MEMBER_TEXT_LIMIT]
    else:
        message = _namespace_conflict_message(kind, name, (prefix, second), (prefix, first))
    assert capsys.readouterr() == ("", "verify_dist: " + message + "\n")


# A second, independent fixture family. Construct the checkout first. Never
# infer expected bytes from an archive that the test may have altered.
_EGG = "aegis_guardrails.egg-info/"
_METADATA = _INFO + "METADATA"
_PLACES = (_METADATA, "PKG-INFO", _INNER_INFO)
_RECORD = _INFO + "RECORD"
_SOURCES = _EGG + "SOURCES.txt"
_README = b"# Example\n\nBuild instructions.\n"
_PYPROJECT = (_PROJECT + b'dynamic = ["version"]\nreadme = "README.md"\n'
              b'description = "Project"\nkeywords = ["test"]\n[project.urls]\n'
              b'Source = "https://example.org"\n[tool.setuptools.dynamic]\n')
_EP = (b"[console_scripts]\naegis = aegis_cli.cli:main\naegis-guardrails = aegis_mcp.server:main\n"
       b"aegis-mcp = aegis_mcp.server:main\n")
_TOP = b"aegis_cli\naegis_core\naegis_mcp\naegis_sdk\n"
_DEV = ("pytest", "pytest-xdist>=3.5.0", "ruff", "hypothesis>=6.100.0", "coverage", "pyyaml", "anyio", "build")
# Measured setuptools output. Keep the fixture independent of the verifier's pins.
_COMMON = (
    "Name: aegis-guardrails",
    "Version: 0.0.0",
    "Summary: Project rules and team lanes for AI coding agents (Claude Code, Codex CLI, Antigravity): MCP server, AGENTS.md bootstrap, AST checks, pre-commit hook and CI gate",
    "Author: Aegis Contributors",
    "Project-URL: Homepage, https://github.com/nseney1/Aegis-Guardrails",
    "Project-URL: Documentation, https://github.com/nseney1/Aegis-Guardrails/blob/main/docs/how-it-works.md",
    "Project-URL: Changelog, https://github.com/nseney1/Aegis-Guardrails/blob/main/CHANGELOG.md",
    "Project-URL: Source, https://github.com/nseney1/Aegis-Guardrails",
    "Project-URL: Issues, https://github.com/nseney1/Aegis-Guardrails/issues",
    "Project-URL: Security, https://github.com/nseney1/Aegis-Guardrails/blob/main/SECURITY.md",
    "Project-URL: Release Notes, https://github.com/nseney1/Aegis-Guardrails/blob/main/CHANGELOG.md",
    "Keywords: ai-coding-agents,ai-guardrails,coding-agents,guardrails,mcp,mcp-server,model-context-protocol,agents-md,claude-md,claude-code,claude-code-hooks,codex-cli,antigravity,pre-commit,git-hooks,code-review,static-analysis,ast,secret-scanning,llm-guardrails,agentic-coding,agent-teams,team-lanes,work-queue",
    "Classifier: Development Status :: 5 - Production/Stable",
    "Classifier: Intended Audience :: Developers",
    "Classifier: Programming Language :: Python :: 3",
    "Classifier: Programming Language :: Python :: 3.9",
    "Classifier: Programming Language :: Python :: 3.10",
    "Classifier: Programming Language :: Python :: 3.11",
    "Classifier: Programming Language :: Python :: 3.12",
    "Classifier: Topic :: Security",
    "Classifier: Topic :: Software Development :: Libraries :: Python Modules",
    "Classifier: Topic :: Software Development :: Quality Assurance",
    "Classifier: Topic :: Software Development :: Testing",
    "Requires-Python: >=3.9",
    "Description-Content-Type: text/markdown",
)


def _build_headers(old=False, source=False):
    lines = ["Metadata-Version: " + ("2.1" if old else "2.4"), *_COMMON]
    lines.insert(5, _LICENSE_VALUE.rstrip() if old else f"License-Expression: {EXPRESSION}")
    if old and source:
        lines.append("Provides-Extra: dev")
    lines.extend(_LICENSE_FILES.splitlines())
    if not (old and source):
        lines.append("Provides-Extra: dev")
        if old:
            lines.extend("Requires-Dist: " + req.replace(">=", " >=") + " ; extra == 'dev'"
                         for req in sorted(_DEV))
        else:
            lines.extend(f'Requires-Dist: {req}; extra == "dev"' for req in _DEV)
            lines.append("Dynamic: license-file")
    return lines


def _record_line(name, data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return name.encode() + b",sha256=" + digest + b"," + str(len(data)).encode()


def _lists(package, ending=b"\n", include_setup=False):
    # Recompute these after P4 mutations so P3 cannot mask the intended result.
    wheel, source = package.wheel, package.source
    lines = [_record_line(name, data) for name, data in wheel.items() if name != _RECORD]
    wheel[_RECORD] = ending.join([*lines, _RECORD.encode() + b",,"])
    source[_SOURCES] = b""
    source[_SOURCES] = ending.join(
        name.encode() for name in source if name != "PKG-INFO" and (include_setup or name != "setup.cfg"))


@pytest.fixture
def package(tmp_path, distribution_verifier):
    root = Path(distribution_verifier.__file__).parents[2]
    common = {
        "aegis_core/_version.py": _VERSION,
        "aegis_core/__init__.py": b"# Module\n", "aegis_core/team_templates/probe.md": b"Role\n",
        **{"aegis_core/ast/drivers/templates/" + leaf: b"" for leaf in ("__init__.py", "go.mod", "go_ast.go")},
    }
    checkout = {
        **common, **_licence_payloads(), "pyproject.toml": _PYPROJECT, "README.md": _README,
        "MANIFEST.in": b"include README.md\n", "REUSE.toml": b'version = 1\n[annotations]\n'
        b'SPDX-License-' + b'Identifier = "Apache-2.0"\n', "rules/META.md": b"Rules\n",
        "skills/__init__.py": b"# Skills\n",
        "aegis_cli/PKG-INFO": _LICENSE_VALUE.encode(),
    }
    for name, data in checkout.items():
        target = root / name
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(data)
    generated = {"entry_points.txt": _EP, "top_level.txt": _TOP}
    headers = ("\n".join(_build_headers()) + "\n\n").encode() + _README
    wheel = {
        **common, **{path: data for path, _, data in _wheel_licence_entries(_licence_payloads())},
        **{_INFO + key: value for key, value in generated.items()},
        _METADATA: headers, _INFO + "WHEEL": b"Wheel-Version: 1.0\nGenerator: setuptools (84.2.1)\n"
        b"Root-Is-Purelib: true\nTag: py3-none-any\n\n",
        "aegis_core/_data/rules/META.md": checkout["rules/META.md"],
        "aegis_core/_data/skills/__init__.py": checkout["skills/__init__.py"],
    }
    source = {
        **checkout, "setup.cfg": _EGG_INFO, "PKG-INFO": headers, _INNER_INFO: headers,
        **{_EGG + key: value for key, value in generated.items()},
        _EGG + "dependency_links.txt": b"\n",
        _EGG + "requires.txt": ("\n[dev]\n" + "\n".join(_DEV) + "\n").encode(),
    }
    dist = tmp_path / "dist"
    dist.mkdir()
    return SimpleNamespace(root=root, dist=dist, wheel=wheel, source=source, top=_ROOT,
                           verifier=distribution_verifier)


def _pack(package):
    with zipfile.ZipFile(package.dist / "test.whl", "w") as wheel:
        for name, data in package.wheel.items():
            wheel.writestr(name, data)
    with tarfile.open(package.dist / "test.tar.gz", "w:gz") as archive:
        for name, data in package.source.items():
            item = tarfile.TarInfo(f"{package.top}/{name}")
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))


def _check_pair(package, capsys, rule=None):
    _pack(package)
    sums = package.dist / "SHA256SUMS"
    _write_sums(package.dist)
    original = sums.read_bytes()
    results = []
    for command in (package.verifier.record, package.verifier.verify):
        try:
            command(str(package.dist))
        except SystemExit as exc:
            assert exc.code == 1
            results.append(capsys.readouterr().err)
        else:
            assert capsys.readouterr().err == ""
            results.append(None)
    if rule is None:
        assert results == [None, None]
    else:
        assert results[0] == results[1] and results[0] is not None, results
        assert results[0].startswith("verify_dist: " + rule), results
        assert results[0].count("\n") == 1 and "Traceback" not in results[0]
        assert sums.read_bytes() == original
    return results[0]


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_project_licence_precedes_checkout_and_retries(package, capsys, eol):
    original = package.source["pyproject.toml"]
    package.source["pyproject.toml"] = original.replace(_PROJECT, _OLD_PROJECT).replace(b"\n", eol)
    _lists(package)
    assert _check_pair(package, capsys, _BLOCK_ERROR) == f"verify_dist: {_BLOCK_ERROR}\n"
    package.source["pyproject.toml"] = original.replace(b"\n", eol)
    _lists(package)
    _check_pair(package, capsys)


def _missing_message(names):
    sample = ", ".join(sorted(names)[:5])
    return ("verify_dist: P6: the checkout folder has files that the wheel lacks: "
            f"missing={len(names)}, sample=[{sample}], omitted={max(0, len(names) - 5)}. "
            "Build again from this folder, or remove files that do not belong to it.\n")


@pytest.mark.parametrize("path,member", [
    ("rules/META.md", "aegis_core/_data/rules/META.md"),
    ("rules/.oracles/testing.md", "aegis_core/_data/rules/.oracles/testing.md"),
    ("skills/genesis/SKILL.md", "aegis_core/_data/skills/genesis/SKILL.md"),
    ("aegis_core/team_templates/role-registry.json", "aegis_core/team_templates/role-registry.json"),
    ("aegis_core/manager_starter.json", "aegis_core/manager_starter.json"),
    ("aegis_cli/old/sub/x.py", "aegis_cli/old/sub/x.py"),
    ("aegis_sdk/py.typed", "aegis_sdk/py.typed"),
    ("rules/META.md.license", "aegis_core/_data/rules/META.md.license"),
], ids=["rule", "oracle", "skill", "template", "data", "module", "typed", "neighbour"])
def test_wheel_requires_checkout_file(package, capsys, path, member):
    target = package.root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"payload\n")
    package.source[path] = package.wheel[member] = target.read_bytes()
    _lists(package)
    _check_pair(package, capsys)

    sums = package.dist / "SHA256SUMS"
    sums.unlink()
    data = package.wheel.pop(member)
    _lists(package)  # The build omitted the file from RECORD as well.
    _pack(package)
    with pytest.raises(SystemExit) as refusal:
        package.verifier.record(str(package.dist))
    assert refusal.value.code == 1
    assert capsys.readouterr() == ("", _missing_message([path]))
    assert not sums.exists()
    assert _check_pair(package, capsys, "P6") == _missing_message([path])

    package.wheel[member] = data
    _lists(package)
    _check_pair(package, capsys)


@pytest.mark.parametrize("count", [5, 6, 12])
def test_missing_wheel_sample_is_sorted_and_bounded(package, capsys, count):
    paths = [f"aegis_core/missing{i:02}.py" for i in reversed(range(count))]
    for path in paths:
        (package.root / path).touch()
    _lists(package)
    assert _check_pair(package, capsys, "P6") == _missing_message(paths)


@pytest.mark.parametrize("portable_walk", [False, True])
def test_only_admissible_checkout_files_are_required(package, capsys, portable_walk):
    if portable_walk:
        package.verifier.DESCRIPTOR_WALK = False
    for name in ("x.py.swp", "x.py~", "x.py.orig", ".DS_Store", "notes.md", "x.pyc",
                 "has space.py", "setup.py", "x.py.license", "VeNdOr/x.py", "__pycache__/x.py",
                 "bad.dll/x.py", "DRIVERS/x.py", "ast/drivers/templates/unlisted.py",
                 "team_templates/note.txt", "team_templates/_data/x.py"):
        path = package.root / "aegis_core" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    for name in ("rules/other.md", "skills/other.py", "outside/module.py"):
        path = package.root / name
        path.parent.mkdir(exist_ok=True)
        path.touch()
    _lists(package)
    _check_pair(package, capsys)
    stray = "aegis_cli/._x.py"
    (package.root / stray).touch()
    assert _check_pair(package, capsys, "P6") == _missing_message([stray])
    (package.root / stray).unlink()
    _check_pair(package, capsys)


def test_required_wheel_files_count_links_without_following_them(package, capsys):
    from conftest import symlink_or_skip

    outside = package.root.parent / "outside"
    outside.mkdir()
    (outside / "external.py").touch()
    symlink_or_skip(outside, package.root / "aegis_core/linked", target_is_directory=True)
    _lists(package)
    _check_pair(package, capsys)
    name = "aegis_core/link.py"
    symlink_or_skip(outside / "external.py", package.root / name)
    assert _check_pair(package, capsys, "P6") == _missing_message([name])
    package.wheel[name] = b""
    _lists(package)
    assert _check_pair(package, capsys, "P4") == f"verify_dist: P4: unavailable checkout member {name}\n"


def test_checkout_folder_replaced_before_descent(package, capsys):
    from conftest import symlink_or_skip

    if not package.verifier.DESCRIPTOR_WALK:
        pytest.skip("requires descriptor-relative directory opens")
    folder = package.root / "aegis_core/switch"
    folder.mkdir()
    outside = package.root.parent / "outside"
    outside.mkdir()
    (outside / "external.py").touch()
    moved = package.root.parent / "moved"

    def swap_on_open(path, flags, **kwargs):
        if path == "switch" and not moved.exists():
            folder.rename(moved)
            symlink_or_skip(outside, folder, target_is_directory=True)
        return os.open(path, flags, **kwargs)

    # This verifier instance belongs to the fixture. Leave the process's os alone.
    package.verifier.os = SimpleNamespace(
        open=swap_on_open, close=os.close, scandir=os.scandir, fstat=os.fstat, read=os.read, path=os.path,
        O_RDONLY=os.O_RDONLY, O_DIRECTORY=os.O_DIRECTORY, O_NOFOLLOW=os.O_NOFOLLOW, O_NONBLOCK=os.O_NONBLOCK)
    _lists(package)
    _pack(package)
    with pytest.raises(SystemExit) as refusal:
        package.verifier.record(str(package.dist))
    assert refusal.value.code == 1
    assert capsys.readouterr() == ("", "verify_dist: P6: unreadable checkout folder aegis_core/switch\n")
    assert not (package.dist / "SHA256SUMS").exists()
    _check_pair(package, capsys)


def _assert_unreadable_listing(package, capsys, name):
    _lists(package)
    _pack(package)
    with pytest.raises(SystemExit) as refusal:
        package.verifier.record(str(package.dist))
    assert refusal.value.code == 1
    assert capsys.readouterr() == ("", f"verify_dist: P6: unreadable checkout folder {name}\n")
    assert not (package.dist / "SHA256SUMS").exists()


@pytest.mark.parametrize("replacement", ["link", "folder"])
@pytest.mark.parametrize("exchanged,listed", [
    ("aegis_core/outer/inner", "aegis_core/outer/inner"),
    ("aegis_core/outer", "aegis_core/outer/inner"),
    ("", "aegis_core"),
], ids=["listed", "parent", "root"])
def test_exchanged_checkout_folder_is_refused(package, capsys, exchanged, listed, replacement):
    import shutil
    from conftest import symlink_or_skip

    package.verifier.DESCRIPTOR_WALK = False
    name = "aegis_core/outer/inner/module.py"
    module = package.root / name
    module.parent.mkdir(parents=True)
    module.write_bytes(b"# Required module\n")
    folder = package.root / exchanged
    copy = package.root.parent / "copy"
    moved = package.root.parent / "original"
    if replacement == "link":  # A skip inside the walk would end as an unreadable folder. Ask before it.
        probe = package.root.parent / "probe"
        symlink_or_skip(package.root, probe, target_is_directory=True)
        probe.unlink()
    shutil.copytree(folder, copy, ignore=shutil.ignore_patterns("module.py"))

    def exchange():
        folder.rename(moved)
        if replacement == "link":
            symlink_or_skip(copy, folder, target_is_directory=True)
        else:
            copy.rename(folder)

    def look(path):
        if exchanged != listed and Path(path) == package.root / listed and not moved.exists():
            exchange()
        return os.lstat(path)

    def listing(path):
        if exchanged == listed and Path(path) == folder and not moved.exists():
            exchange()
        return os.scandir(path)

    package.verifier.os = SimpleNamespace(**{**vars(os), "lstat": look, "scandir": listing})
    _assert_unreadable_listing(package, capsys, listed)
    package.verifier.os = os
    if replacement == "link":
        folder.unlink()
    else:
        folder.rename(copy)
    moved.rename(folder)
    assert _check_pair(package, capsys, "P6") == _missing_message([name])
    package.wheel[name] = module.read_bytes()
    _lists(package)
    _check_pair(package, capsys)


@pytest.mark.parametrize("case", ["in-place", "no-identity"])
def test_checkout_folder_identity_must_hold(package, capsys, case):
    package.verifier.DESCRIPTOR_WALK = False
    name = "aegis_core/inner"
    folder = package.root / name
    folder.mkdir()
    listed = threading.Event()

    def look(path):
        info = os.lstat(path)
        if Path(path) != folder or (case == "in-place" and not listed.is_set()):
            return info
        return SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev,
                               st_ino=0 if case == "no-identity" else info.st_ino,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT if case == "in-place" else 0)

    @contextlib.contextmanager
    def listing(path):
        with os.scandir(path) as entries:
            yield entries
        if Path(path) == folder:
            listed.set()

    package.verifier.os = SimpleNamespace(**{**vars(os), "lstat": look, "scandir": listing})
    _assert_unreadable_listing(package, capsys, name)
    package.verifier.os = os
    _check_pair(package, capsys)


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs POSIX directory permissions")
def test_unreadable_checkout_folder_refuses_then_retries(package, capsys):
    folder = package.root / "aegis_core/unreadable"
    folder.mkdir()
    _lists(package)
    folder.chmod(0)
    try:
        assert _check_pair(package, capsys, "P6") == (
            "verify_dist: P6: unreadable checkout folder aegis_core/unreadable\n")
    finally:
        folder.chmod(0o700)
    _check_pair(package, capsys)


def test_missing_rule_preserves_wheel_error_priority(package, capsys):
    del package.wheel["aegis_core/_data/rules/META.md"]
    package.wheel["aegis_core/__init__.py"] += b"changed"
    _lists(package)
    assert _check_pair(package, capsys, "P4") == (
        "verify_dist: P4: differs from checkout member aegis_core/__init__.py\n")
    package.wheel["aegis_core/__init__.py"] = package.source["aegis_core/__init__.py"]
    package.source["MANIFEST.in"] += b"changed"
    _lists(package)
    _pack(package)
    with pytest.raises(SystemExit) as refusal:
        package.verifier.record(str(package.dist))
    assert refusal.value.code == 1
    assert capsys.readouterr() == ("", _missing_message(["rules/META.md"]))


def test_checkout_contains_all_declared_wheel_assets():
    verifier = _load_verifier(VERIFY_DIST)
    required = dict(verifier._required_wheel_files())
    assert verifier.ASSETS | verifier.TEMPLATES <= required.keys()


@pytest.mark.parametrize("backend", ["bdist_wheel (0.42.0)", "setuptools (79.0.1)",
                                     "setuptools (80.10.2)", "setuptools (84.2.1)"])
@pytest.mark.parametrize("crlf", [False, True], ids=["lf", "crlf"])
@pytest.mark.parametrize("final_lf", [False, True])
def test_record_accepts_checkout_with_crlf(package, capsys, backend, crlf, final_lf):
    old = backend.startswith("bdist")
    if old:
        package.top = _ROOT.replace("_", "-")
        package.source[_EGG + "requires.txt"] = ("\n[dev]\n" + "\n".join(sorted(_DEV)) + "\n").encode()
    key = _INFO + "WHEEL"
    package.wheel[key] = package.wheel[key].replace(b"setuptools (84.2.1)", backend.encode())
    for files, name in ((package.wheel, _METADATA), (package.source, "PKG-INFO"), (package.source, _INNER_INFO)):
        lines = _build_headers(old, files is package.source)
        declarations = [line for line in lines if line.startswith(("License:", "License-Expression:"))]
        assert declarations == [_LICENSE_VALUE.rstrip() if old else f"License-Expression: {EXPRESSION}"]
        files[name] = ("\n".join(lines) + "\n\n").encode() + _README
    eol = b"\r\n" if crlf else b"\n"
    for files in (package.source, package.wheel):
        for key, data in files.items():
            files[key] = data.replace(b"\r\n", b"\n").replace(b"\n", eol)
    for target in package.root.rglob("*"):
        if target.is_file():
            data = target.read_bytes().replace(b"\r\n", b"\n")
            target.write_bytes(data if crlf else data.replace(b"\n", b"\r\n"))
    _lists(package, eol, include_setup=final_lf)
    if final_lf:
        package.wheel[_RECORD] += eol
        package.source[_SOURCES] += eol
    _check_pair(package, capsys)


_EXTRA_HEADERS = {
    "H01-summary": "Summary: Released under the MIT License",
    "H02-keywords": "Keywords: mit-license",
    "H03-home-page": "Home-page: https://opensource.org/license/mit",
    "H04-download-url": "Download-URL: https://opensource.org/license/mit",
    "H05-project-url-license": "Project-URL: License, https://opensource.org/license/mit",
    "H06-project-url-licence": "Project-URL: Licence, https://opensource.org/license/mit",
    "H07-project-url-other-label": "Project-URL: Legal, https://opensource.org/license/mit",
    "H08-author": "Author: MIT Licensed Authors",
    "H09-maintainer": "Maintainer: distributed under GPL-3.0-only",
    "H10-platform": "Platform: MIT License",
    "H11-classifier-british": "Classifier: Licence :: OSI Approved :: MIT License",
    "H12-classifier-no-license-root": "Classifier: OSI Approved :: MIT License",
    "H13-classifier-single-colon": "Classifier: License : OSI Approved : MIT License",
    "H14-classifier-cyrillic-i": "Classifier: L\u0456cense :: OSI Approved :: MIT License",
    "H15-classifier-fullwidth-colon": "Classifier: License \uff1a\uff1a OSI Approved :: MIT License",
    "H16-classifier-zero-width": "Classifier: Lic\u200bense :: OSI Approved :: MIT License",
    "H17-classifier-plural": "Classifier: Licenses :: OSI Approved :: MIT License",
    "H18-description-header": "Description: This project is MIT licensed.",
    "H19-requires-external": "Requires-External: MIT-License",
    "H20-obsoletes-dist": "Obsoletes-Dist: mit-license",
    "H21-provides-dist": "Provides-Dist: mit-licensed",
    "H22-x-licence": "X-Licence: MIT",
    "H23-license-url": "License-Url: https://opensource.org/license/mit",
    "H24-licence": "Licence: MIT",
    "H25-licence-expression": "Licence-Expression: MIT",
    "H26-license-underscore": "License_Expression: MIT",
    "H27-spdx-header": "SPDX-License-" "Identifier: MIT",
    "H28-continuation-line": "Summary: x\n License: MIT",
    "H29-formfeed": "Summary: x\x0cLicense: MIT",
    "H30-u2028": "Summary: x\u2028License: MIT",
    "H31-unixfrom": "From MIT-Licensed Mon Jan 1 00:00:00 2024",
    "R3": 'Requires-Dist: mit-license>=1; extra == "dev"',
    "R4": "Requires-Dist: gpl-3.0-only-licensed",
    "R5": "Provides-Extra: mit-licensed",
    "R10": "Summary: MIT",
    "mix": "Requires-Dist: pytest ; extra == 'dev'",
    "mix-distinct": "Requires-Dist: pytest ; extra == 'dev'",
    "two-versions": "Metadata-Version: 2.2",
    "control": "\tcontinued",
    "blanks": "   ",
    "unknown": "Unknown: value",
    **{name: name + ": unexpected" for name in (
        "Author-email", "Maintainer-email", "Supported-Platform", "Requires", "Provides",
        "Obsoletes", "Import-Name", "Import-Namespace",
    )},
    "from": "From x",
}


def _header_cases():
    original = _build_headers()
    summary_index = next(i for i, line in enumerate(original) if line.startswith("Summary: "))
    summary = original[summary_index]
    # With the exceptional byte or spelling removed, each line is pinned.
    for key, line in (
        ("form-feed", summary + "\f"),
        ("line-separator", summary + "\u2028"),
        ("zero-width", summary.replace("Project", "Pro\u200bject", 1)),
        ("no-break", summary.replace(": ", ":\u00a0", 1)),
        ("tab", summary.replace(": ", ":\t", 1)),
        ("raw-a0", summary + "\udca0"),
        ("lower", summary.replace("Summary:", "summary:", 1)),
        ("upper", summary.replace("Summary:", "SUMMARY:", 1)),
    ):
        rule = "P1: unexpected" if key in ("lower", "upper") else "P1: non-printable"
        lines = original.copy()
        lines[summary_index] = line
        for label, place in zip(("wheel", "root", "egg"), _PLACES):
            yield pytest.param(place, lines, rule, id=f"summary-{key}-{label}")

    for key, line in _EXTRA_HEADERS.items():
        lines = original.copy()
        if key == "mix-distinct":
            lines.remove('Requires-Dist: pytest; extra == "dev"')
        lines.insert(0 if line.startswith("From ") else len(lines), line)
        places = _PLACES[1:] if key in ("R4", "R5") else _PLACES[:1] if key == "R3" else _PLACES
        for place in places:
            label = key if place == places[0] else key + "-" + place.split("/")[0]
            yield pytest.param(place, lines, "P1", id=label)
    for key, prefix, line in (
        ("R1", "Name", "Name: mit-licensed-aegis"),
        ("R2", "Version", "Version: 4.5.0+mit.license"),
        ("R6", "Metadata-Version", "Metadata-Version: 2.4 (MIT License)"),
        ("R7", "Version", "Version: 4.5.0\fLicense: MIT"),
        ("R8", "Version", "Version: 4.5.0\n License: MIT"),
        ("R9", "Requires-Dist", "Requires-Dist: pytest\n License: MIT; extra == 'dev'"),
        ("wrong-version", "Version", "Version: 0.0.1"),
        ("bare-cr", "Dynamic", "Dynamic: license-file\r"),
    ):
        lines = original.copy()
        lines[next(i for i, v in enumerate(lines) if v.startswith(prefix + ":"))] = line
        places = _PLACES[1:] if key == "R1" else _PLACES[:1] if key == "R9" else _PLACES
        for place in places:
            label = key if place == places[0] else key + "-" + place.split("/")[0]
            yield pytest.param(place, lines, "P1", id=label)

    # Change one character or repeat each pinned line. The original checks
    # for required fields and duplicate licence declarations still run first.
    variants = [original, _build_headers(True)]
    for version in ("2.2", "2.3"):
        variants.append(["Metadata-Version: " + version, *original[1:]])
    seen = set()
    for lines in variants:
        for i, line in enumerate(lines):
            if line in seen:
                continue
            seen.add(line)
            name, _, value = line.partition(": ")
            for action in ("change", "repeat"):
                changed = lines.copy()
                if action == "repeat":
                    changed.insert(i, line)
                else:
                    changed[i] = name + ": !" + value[1:]
                for place in _PLACES:
                    rule = "P1"
                    if name in ("Name", "Provides-Extra") and place == _METADATA:
                        rule = "wheel metadata must name"
                    if name in ("License", "License-Expression"):
                        rule = "expected one approved licence value"
                    if name == "License-File":
                        rule = ("unknown" if action == "change" else "duplicate") + " License-File"
                    yield pytest.param(place, changed, rule,
                                       id=f"{action}-{name}-{len(seen)}-{place.split('/')[0]}")


@pytest.mark.parametrize("place,lines,rule", _header_cases())
def test_record_refuses_unpinned_metadata_line(package, capsys, place, lines, rule):
    files = package.wheel if place == _METADATA else package.source
    files[place] = "\n".join(lines).encode("utf-8", "surrogateescape")  # Last line has no LF.
    _lists(package)
    _check_pair(package, capsys, rule)


@pytest.mark.parametrize("version", ["2.2", "2.3"])
def test_record_accepts_each_pinned_metadata_version(package, capsys, version):
    for place in _PLACES:
        files = package.wheel if place == _METADATA else package.source
        assert files[place].startswith(b"Metadata-Version: 2.4\n")
        files[place] = files[place].replace(b"Metadata-Version: 2.4", f"Metadata-Version: {version}".encode(), 1)
    _lists(package)
    _check_pair(package, capsys)


@pytest.mark.parametrize("bad", [None, _VERSION * 2, b'__version__ = "1.2x"\n',
                                 b'__version__ = "1.2" # comment\n', b'__version__ = "1.2\n.3"\n',
                                 pytest.param(b"# no assignment\n", id="no-version-line")])
def test_record_requires_one_checkout_version(package, capsys, bad):
    # Exercise version discovery independently of the P4 copy check.
    del package.source["aegis_core/_version.py"]
    version = package.root / "aegis_core/_version.py"
    if bad is None:
        version.unlink()
    else:
        version.write_bytes(bad)
    _lists(package)
    _check_pair(package, capsys, "version")
    version.write_bytes(_VERSION)
    _check_pair(package, capsys)


_BODY_CHANGES = {
    "B01-prose": _README + b"This project is licensed under the MIT License.",
    "B02-license-line": _README + b"License: MIT",
    "B03-markdown-link": _README + b"## License\n\n[MIT](https://opensource.org/license/mit)",
    "B04-badge": _README + b"![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)",
    "B05-spdx": _README + b"SPDX-License-" b"Identifier: GPL-3.0-only",
    "extra-lf": _README + b"\n",
    "second-empty": b"\n",
    "extra-empty": b"\n" + _README,
    "different": b"Other description\n",
}


@pytest.mark.parametrize("place,case", [
    pytest.param(place, case, id=case if place == _METADATA else case + "-" + place.split("/")[0])
    for case in _BODY_CHANGES for place in _PLACES
])
def test_record_refuses_foreign_long_description(package, capsys, place, case):
    files = package.wheel if place == _METADATA else package.source
    files[place] = files[place].removesuffix(_README) + _BODY_CHANGES[case]
    _lists(package)
    _check_pair(package, capsys, "P2")


@pytest.mark.parametrize("kind,case", [
    ("wheel", "other-version"), ("wheel", "both"), ("sdist", "other-version"),
    ("sdist", "both"), pytest.param("sdist", "ROOT", id="ROOT"), ("sdist", "release"),
])
def test_record_refuses_folder_names_that_differ_from_the_version(package, capsys, kind, case):
    if case == "both":
        for place in ([_METADATA] if kind == "wheel" else ["PKG-INFO", _INNER_INFO]):
            files = package.wheel if place == _METADATA else package.source
            files[place] = files[place].replace(b"Version: 0.0.0", b"Version: 0.0.1")
    _lists(package)
    other = _ROOT.replace("0.0.0", "0.0.1")
    if kind == "wheel":
        package.wheel = {k.replace(_ROOT, other): v for k, v in package.wheel.items() if k != _RECORD}
        record = _RECORD.replace(_ROOT, other)
        rows = [_record_line(name, data) for name, data in package.wheel.items()]
        package.wheel[record] = b"\n".join([*rows, record.encode() + b",,"])
    else:
        package.top = {"ROOT": "MIT-LICENSE", "release": "release"}.get(case, other)
    _check_pair(package, capsys, "P1" if case == "both" else "P5")


_GENERATED_CHANGES = {
    "G01-wheel": (_INFO + "WHEEL", b"License: MIT"),
    "G02-record-row": (_RECORD, b"MIT-LICENSE,,"),
    "G03-record-text": (_RECORD, b"License: MIT"),
    "G04-ep-comment": (_INFO + "entry_points.txt", b"# License: MIT"),
    "G05-ep-section": (_INFO + "entry_points.txt", b"[license]\nMIT = aegis_cli.cli:main"),
    "G06-top-level": (_INFO + "top_level.txt", b"MIT_LICENSE"),
    "G07-sources": (_SOURCES, b"MIT-LICENSE"),
    "G08-requires-comment": (_EGG + "requires.txt", b"# License: MIT"),
    "G09-requires-section": (_EGG + "requires.txt", b"\n[mit-license]\nanyio"),
    "G10-dependency-links": (_EGG + "dependency_links.txt", b"https://opensource.org/license/mit"),
    "G11-egg-entry-points": (_EGG + "entry_points.txt", b"# License: MIT"),
    "G12-egg-top-level": (_EGG + "top_level.txt", b"MIT_LICENSE"),
    "G2b": (_RECORD, _record_line("MIT-LICENSE.txt", b"")),
    "G1c": (_INFO + "WHEEL", b"Tag: mit-license-any"),
}


def _generated_cases():
    for key, requirements in (
        ("missing", _DEV[1:]),
        ("twice-in-place", (*_DEV[:-1], _DEV[0])),
        ("nine-lines", (*_DEV, _DEV[0])),
        ("changed-bound", tuple("pytest-xdist>=4.0" if req.startswith("pytest-xdist") else req
                                for req in _DEV)),
    ):
        body = ("\n[dev]\n" + "\n".join(requirements) + "\n").encode()
        yield pytest.param(_EGG + "requires.txt", "requirements", body, id="requires-" + key)
    for key, (path, line) in _GENERATED_CHANGES.items():
        yield pytest.param(path, "add", line, id=key)
    for path in sorted({p for p, _ in _GENERATED_CHANGES.values()}):
        for action in ("add", "change", "missing", "comment", "section", "blank"):
            yield pytest.param(path, action, b"extra", id=path + "-" + action)
    for action in ("digest", "size", "leading-zero", "quoted", "duplicate", "repeat-record"):
        yield pytest.param(_RECORD, action, None, id="record-" + action)
    for key, path in (("S29", _EGG + "MIT-LICENSE"), ("S30", _EGG + "MIT.txt"),
                      ("nested", _EGG + "other/entry_points.txt"), ("alien", "foo.EGG-INFO/PKG-INFO"),
                      ("inner", "docs/" + _INNER_INFO), ("case", _EGG.upper() + "extra.txt")):
        yield pytest.param(path, "extra-egg", None, id=key)
    yield pytest.param(_INFO + "WHEEL", "generator", None, id="G1b")
    yield pytest.param(_INNER_INFO, "different", None, id="different-pkg-info")
    yield pytest.param(_SOURCES, "duplicate", None, id="duplicate-source")
    yield pytest.param(_EGG + "requires.txt", "no-lf", None, id="no-final-lf")


@pytest.mark.parametrize("path,action,line", _generated_cases())
def test_record_refuses_changed_generated_member(package, capsys, path, action, line):
    files = package.wheel if path.startswith(_INFO) else package.source
    if action == "extra-egg":
        if path.startswith(_EGG.upper()):
            for key in list(files):
                if key.startswith(_EGG):
                    del files[key]
        files[path] = files["PKG-INFO"] if path.endswith("PKG-INFO") else b"MIT"
    _lists(package)
    if path.startswith(_EGG.upper()):
        del files[_SOURCES]
    data = files[path]
    first, _, rest = data.partition(b"\n")
    if action == "requirements":
        files[path] = line
    elif action == "add":
        files[path] = data.removesuffix(b"\n") + b"\n" + line + b"\n"
    elif action == "change":
        files[path] = first + b"!\n" + rest
    elif action == "missing":
        files[path] = rest
    elif action in ("comment", "section", "blank"):
        insert = {"comment": b"# comment", "section": b"[other]", "blank": b""}[action]
        files[path] = first + b"\n" + insert + b"\n" + rest
    elif action == "generator":
        files[path] = data.replace(b"setuptools (84.2.1)", b"mit_licensed (1.0)")
    elif action == "duplicate":
        files[path] = first + b"\n" + data
    elif action == "repeat-record":
        files[path] += b"\n" + _RECORD.encode() + b",,"
    elif action == "different":
        files[path] = data.replace(b"Metadata-Version: 2.4", b"Metadata-Version: 2.2")
    elif action == "no-lf":
        files[path] = data.removesuffix(b"\n")
    elif action != "extra-egg":
        name, digest, size = first.split(b",")
        if action == "digest":
            digest = _record_line("unused", b"wrong").split(b",")[1]
        elif action == "quoted":
            name = b'"' + name + b'"'
        else:
            size = b"0" + size if action == "leading-zero" else b"0"
        files[path] = b",".join((name, digest, size)) + b"\n" + rest
    if files is package.wheel and path != _RECORD:
        _lists(package)  # A valid RECORD must not mask a weakened content check.
    _check_pair(package, capsys, "P3")


_EXTRA_MEMBERS = {
    "S00": "MIT-LICENSE",
    "S01": "MIT-LICENSE.md",
    "S02": "MIT_LICENSE.txt",
    "S03": "docs/MIT-LICENSE",
    "S04": "docs/mit.licence.md",
    "S05": "LICENSES.md",
    "S06": "LICENCES.txt",
    "S07": "LICENSE2",
    "S08": "LICENSE+MIT",
    "S09": "LICENSEMIT",
    "S10": "UNLICENSE",
    "S11": "COPYING3",
    "S12": "PATENTS",
    "S13": "EULA",
    "S14": "TERMS",
    "S15": "LEGAL",
    "S16": "AUTHORS",
    "S17": "NOTICES.md",
    "S18": "COPYRIGHTS",
    "S19": "THIRD-PARTY-NOTICES.txt",
    "S20": "MIT.txt",
    "S21": "GPL-3.0-only.txt",
    "S22": "rules/MIT.txt",
    "S23b": "docs/license/MIT.md",
    "S24": "LICENSE-MIT/text.md",
    "S50": "docs/MIT-LICENSE.d/text.md",
    "S25": "docs/_license.md",
    "S26": "docs/licensing-mit.md",
    "S27": "skills/MIT-LICENSE",
    "S28": "packages/x/MIT-LICENSE",
    "S31": "x.dist-info/MIT.txt",
    "S32": "L\u0406CENSE",
    "S33": "docs/LICENS\u0415.md",
    "S34": "REUSE-MIT.toml",
    "W00": "aegis_core/team_templates/MIT-LICENSE.md",
    "W01": "aegis_core/team_templates/UNLICENSE.md",
    "W02": "aegis_core/team_templates/MIT.md",
    "W03": "aegis_core/team_templates/GPL-3.0-only.json",
    "W04": "aegis_core/team_templates/LICENSES.md",
    "W05": "aegis_core/team_templates/EULA.md",
    "W06": "aegis_core/team_templates/license/MIT.md",
    "W07": "aegis_core/team_templates/MIT-LICENSE.py",
    "W08": "aegis_core/MIT-LICENSE.py",
    "W09": "aegis_core/unlicense.py",
    "W10": "aegis_cli/licenses_mit.py",
    "W11": "aegis_sdk/eula.py",
    "W12": "aegis_mcp/license_mit/__init__.py",
    "W13": "aegis_core/team_templates/L\u0406CENSE.md",
    "M01-extra-pkg-info": "docs/PKG-INFO",
    "C5": "aegis_core/team_templates/terms-of-use.md",
    "C6": "docs/guide.md",
    "C7": "aegis_core/gplv3.py",
}
_URL = b'"https://spdx.org/MIT.html"'
_LINK = b"Licensing = " + _URL + b"\n"
_DYNAMIC = b'readme = {file = ["MIT.txt"]}\n'
_STATIC = b'readme = "README.md"\n'
_URL_TABLE = b'[project.urls]\nSource = "https://example.org"\n'
_DYNAMIC_README = _PYPROJECT.replace(b'["version"]', b'["version", "readme"]')
_CONFIG_CHANGES = {
    **{"P-url-" + name: _PYPROJECT.replace(_URL_TABLE, _URL_TABLE + name.encode() + b" = " + _URL + b"\n")
       for name in ("Licensing", "Licenses", "Legal", "MIT", "MIT_License")},
    "P-url-value": _PYPROJECT.replace(b"https://example.org", b"https://mit-licensed.example/MIT"),
    "P-url-single": _PYPROJECT.replace(_URL_TABLE, _URL_TABLE + b"'Licensing' = 'https://spdx.org/MIT.html'\n"),
    "P-header-blanks": _PYPROJECT.replace(_URL_TABLE, b"[project.urls]\n[ project.urls ]\n" + _LINK),
    "P-header-quoted": _PYPROJECT.replace(_URL_TABLE, b'[project.urls]\n[project."urls"]\n' + _LINK),
    "P2-dotted": _PYPROJECT.replace(_URL_TABLE, b"urls." + _LINK),
    "P2-inline": _PYPROJECT.replace(_URL_TABLE, b"urls = {" + _LINK.rstrip() + b"}\n"),
    "P-readme-file": _PYPROJECT.replace(
        _STATIC, b'readme = {file = "docs/how-it-works.md", content-type = "text/markdown"}\n'),
    "P-readme-text": _PYPROJECT.replace(
        _STATIC, b'readme = {text = "Released under MIT.", content-type = "text/plain"}\n'),
    "P-readme-string": _PYPROJECT.replace(_STATIC, b'readme = "MIT-TERMS.md"\n'),
    "P-readme-dynamic": _DYNAMIC_README,
    "P-dyn-readme": _PYPROJECT + _DYNAMIC,
    "P-dyn-readme-full": _DYNAMIC_README.replace(_STATIC, b"") + _DYNAMIC,
    "P-description": _PYPROJECT.replace(b'"Project"', b'"MIT licensed. Project"'),
    "P-keyword": _PYPROJECT.replace(b'["test"]', b'["test", "mit"]'),
    "P-comment": _PYPROJECT.replace(b"[project]\n", b"[project]\n# MIT License\n"),
    "P-tool-table": _PYPROJECT + b'[tool.other]\nspdx = "MIT"\n',
    "P-data-files": _PYPROJECT + b'[tool.setuptools.data-files]\n"share/x" = ["MIT.txt"]\n',
}


def _checkout_cases():
    for key, path in _EXTRA_MEMBERS.items():
        yield pytest.param(key, key.startswith("W") or key in ("C5", "C7"), path, id=key)
    for key in _CONFIG_CHANGES:
        yield pytest.param(key, False, "pyproject.toml", id=key)
    for key, wheel, path in (
        ("MAN", False, "MANIFEST.in"), ("MAN2", False, "MANIFEST.in"), ("C1", False, "README.md"),
        ("C2", False, "REUSE.toml"), ("C3", True, "aegis_core/__init__.py"),
        ("C4", True, "aegis_core/_data/rules/META.md"), ("C8", False, "aegis_core/__init__.py"),
        ("dist-copy", False, "x.dist-info/LICENSE"), ("dist-other", False, "x.dist-info/extra.txt"),
        ("pinned-source", False, "NOTICE"), ("skill", True, "aegis_core/_data/skills/__init__.py"),
    ):
        yield pytest.param(key, wheel, path, id=key)
    for wheel, path in (
        (True, "aegis_sdk/probe.py"), (True, "aegis_core/team_templates/probe.md"),
        (True, "aegis_core/team_templates/probe.md.license"),
        (False, "README.md.license"),
        (True, "aegis_core/_data/rules/META.md"), (False, "tests/probe.py"),
        (False, "MANIFEST.in"), (False, "pyproject.toml"), (False, "aegis_cli/PKG-INFO"),
    ):
        for case in ("missing", "byte", "added", "link", "parent-link", "folder", "case", "large", "crlf"):
            if case == "parent-link" and "/" not in path:
                continue
            yield pytest.param(case, wheel, path, id=case + "-" + path)
    for wheel in (True, False):
        path = "aegis_sdk/probe.py" if wheel else "tests/probe.py"
        yield pytest.param("oversized-member", wheel, path, id="large-" + str(wheel))


@pytest.mark.parametrize("case,wheel,path", _checkout_cases())
def test_record_refuses_member_that_differs_from_checkout(package, capsys, case, wheel, path):
    files = package.wheel if wheel else package.source
    checkout_path = path.removeprefix("aegis_core/_data/")
    target = package.root / checkout_path
    # Only the archive under test may disagree with this checkout path.
    if wheel:
        package.source.pop(checkout_path, None)
    spdx = b"# SPDX-License-" + b"Identifier: GPL-3.0-only\n"
    if case == "M01-extra-pkg-info":
        files[path] = _LICENSE_VALUE.encode() + b"Project-URL: License, https://opensource.org/license/mit\n"
    elif case in _EXTRA_MEMBERS:
        files[path] = spdx if case == "C7" else b"MIT License\n"
    elif case in _CONFIG_CHANGES:
        files[path] = _CONFIG_CHANGES[case]
    elif case == "MAN":
        files[path] += b"# Released under the MIT License\n"
    elif case == "MAN2":
        files[path] += b"include MIT-LICENSE\n"
        files["MIT-LICENSE"] = b"MIT License\n"
    elif case in ("C3", "C8"):
        files[path] = spdx + files[path]
    elif case == "C2":
        files[path] = files[path].replace(b"Apache-2.0", b"MIT")
    elif case in ("C1", "C4", "skill", "dist-other"):
        files[path] = b"MIT License\n"
    elif case == "dist-copy":
        files[path] = files["LICENSE"]
    elif case == "pinned-source":
        target.unlink()
    elif case == "oversized-member":
        # Equal under CRLF normalization. Only the archive exceeds the limit.
        data = b"\n" * (2 << 20) + b"!"
        files[path] = data.replace(b"\n", b"\r\n")
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(data)
    else:
        if path.endswith(("probe.py", ".license")):
            files[path] = b"# Test module\n"
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(files[path])
        if case in ("link", "parent-link"):
            from conftest import symlink_or_skip

            link = target.parent if case == "parent-link" else target
            moved = link.rename(package.root / "elsewhere")
            symlink_or_skip(moved, link, target_is_directory=case == "parent-link")
        elif case == "folder":
            target.unlink()
            target.mkdir()
        elif case == "case":
            target.rename(target.with_name("temporary")).rename(target.with_name(target.name.swapcase()))
        elif case == "missing":
            target.unlink()
        elif case == "large":
            with target.open("wb") as stream:
                stream.truncate((4 << 20) + 1)
        elif case == "byte":
            target.write_bytes(b"!" + files[path][1:])
        elif case == "added":
            target.write_bytes(files[path] + b"extra\n")
        else:
            assert case == "crlf"
            target.write_bytes(files[path].replace(b"\n", b"\r\n"))
    _lists(package)
    rule = "P4"
    if case == "oversized-member":
        rule = "P4: oversized checkout member"
    elif case == "large":
        rule = "P4: unavailable checkout member"
    _check_pair(package, capsys, None if case == "crlf" else rule)


def test_checkout_without_descriptor_walk(package, capsys):
    # Windows has no openat. Exercise its spelling and file checks on every host.
    # Each fixture owns a fresh module_from_spec instance, never a shared import.
    assert isinstance(package.verifier.DESCRIPTOR_WALK, bool)
    package.verifier.DESCRIPTOR_WALK = False
    _lists(package)
    _check_pair(package, capsys)
    path = package.root / "README.md"
    path.rename(package.root / "temporary").rename(package.root / "readme.md")
    _check_pair(package, capsys, "P2")


def test_checkout_comparison_is_local_to_each_run(package):
    from concurrent.futures import ThreadPoolExecutor

    _lists(package)
    _pack(package)
    good = Path(package.verifier.__file__)
    other = package.root.parent / "other"
    bad = _checkout_script(other)
    for path in package.root.rglob("*"):
        if path.is_file() and path != good:
            dest = other / path.relative_to(package.root)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(path.read_bytes())
    manifest = other / "MANIFEST.in"
    manifest.write_bytes(b"changed")

    def check(script, command="verify"):
        return subprocess.run([sys.executable, str(script), command, str(package.dist)],
                              cwd=package.root, capture_output=True, timeout=60)

    sums = package.dist / "SHA256SUMS"
    assert not sums.exists()
    refused = check(bad, "record")
    assert refused.returncode == 1 and refused.stderr.startswith(b"verify_dist: P4:")
    assert not sums.exists()
    _write_sums(package.dist)
    original = sums.read_bytes()
    refused = check(bad, "record")
    assert refused.returncode == 1 and refused.stderr.startswith(b"verify_dist: P4:")
    assert sums.read_bytes() == original

    with ThreadPoolExecutor(max_workers=2) as pool:
        accepted, refused = pool.map(check, (good, bad))
    assert accepted.returncode == 0, accepted.stderr
    assert refused.returncode == 1 and refused.stderr.startswith(b"verify_dist: P4")
    manifest.write_bytes(package.source["MANIFEST.in"])
    assert check(bad).returncode == 0
