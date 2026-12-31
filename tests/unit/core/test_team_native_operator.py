# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Public native refusals and the separate read-only fixture inspection."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import storage_confined
from aegis_core.team_lifecycle_schema import GATES
from aegis_core.team_path_proof import MAX_EVIDENCE_BYTES


ROOT = Path(__file__).resolve().parents[3]
CORPUS = ROOT / "tests/fixtures/hierarchy_native_foundation"
SHA = "a" * 64
SOURCE = {"commit": "a" * 40, "tree": "b" * 40, "dirty_sha256": SHA}
REQUEST = {"source": SOURCE}
ADVICE = {
    "unqualified": "Retain the refusal. Native execution is unavailable.",
    "invalid_correlation": "Supply the original request ID and SHA-256.",
    "invalid_provider": "Check the disposable provider and its gates.",
    "invalid_evidence": "Restore the referenced gate evidence and check its digest.",
}


@pytest.fixture
def legacy():
    # The pinned tool changes both process settings on import. Some of its functions import a neighbour
    # late, and a cached tool does not add its folder again.
    original, policy = sys.path.copy(), sys.dont_write_bytecode
    try:
        sys.path.insert(0, str(ROOT / "tools"))
        from tools import hierarchy_operator
        yield hierarchy_operator
    finally:
        sys.path[:] = original
        sys.dont_write_bytecode = policy


@contextmanager
def refusal(code):
    from aegis_core.team_native_operator import OperatorRefusal, NATIVE_HOLD

    with pytest.raises(ValueError) as caught:
        yield
    error = caught.value
    assert type(error) is OperatorRefusal
    assert error.code == code and error.next_action == ADVICE[code]
    assert str(error) == error.reason == (NATIVE_HOLD if code == "unqualified" else code)


def test_native_provider(legacy):
    expected = legacy.NativeProvider().inspect(REQUEST, "operator", 1)
    assert expected["qualified"] is False and expected["mode"] == "native"
    with pytest.raises(ValueError, match=legacy.NATIVE_HOLD):
        legacy.NativeProvider().execute(REQUEST, "attempt")

    from aegis_core import team_native_operator as core

    assert core.NATIVE_HOLD == legacy.NATIVE_HOLD
    assert core.MAX_EVIDENCE_BYTES == legacy.MAX_EVIDENCE_BYTES == MAX_EVIDENCE_BYTES
    provider = core.NativeProvider()
    assert provider.inspect(REQUEST, "operator", 1) == dict(
        expected, code="unqualified", next_action=ADVICE["unqualified"])
    with refusal("unqualified"):
        provider.execute(REQUEST, "attempt")
    for malformed in (None, [], {}, {"missing": "source"}):
        with refusal("invalid_provider"):
            provider.inspect(malformed, "operator", 1)
    args = ("refused", "none", core.NATIVE_HOLD, "attempt")
    assert core.answer(*args) == legacy.answer(*args)
    assert core.answer(*args, code="unqualified", next_action=ADVICE["unqualified"]) == dict(
        legacy.answer(*args), code="unqualified", next_action=ADVICE["unqualified"])


class Fixture:
    def __init__(self, result):
        self.result = result
        self.inspections = []
        self.dispatches = []

    def inspect(self, request, actor, generation):
        self.inspections.append((request, actor, generation))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def execute(self, request, intent_id):
        self.dispatches.append((request, intent_id))


def snapshot(root):
    return {p.relative_to(root): p.read_bytes() if p.is_file() else None for p in root.rglob("*")}


def async_calls(operator, identifier, digest):
    args = (identifier, digest, "operator", 1)
    return (operator.submit(*args, object()), operator.observe(*args),
            operator.cancel(*args, "untrusted\nreason"))


def calls(operator):
    return (operator.execute("work", "operator", 1), *async_calls(operator, "work", SHA))


def test_closed_calls(tmp_path, legacy):
    from aegis_core.team_native_operator import Operator

    root = tmp_path / "journal"
    fixture = Fixture(None)
    for populated in (False, True):
        if populated:
            shutil.copytree(CORPUS / "legacy-intent", root)
        before = snapshot(tmp_path)
        expected = tuple(dict(old, code="unqualified", next_action=ADVICE["unqualified"])
                         for old in calls(legacy.Operator(root, fixture)))
        assert all(row["state"] == "refused" and row["effect"] == "none" for row in expected)
        for options in ({}, {"qualification_gate": lambda: True}, {"evidence_only": True}):
            operator = Operator(root, fixture, **options)
            assert calls(operator) == expected
            with ThreadPoolExecutor(max_workers=2) as pool:
                retries = [pool.submit(calls, operator) for _ in range(2)]
                assert all(future.result(timeout=10) == expected for future in retries)
            assert fixture.inspections == fixture.dispatches == []
            assert snapshot(tmp_path) == before

    # Even converting this root to a filesystem path would fail.
    assert calls(Operator(object(), fixture, evidence_only=True, qualification_gate=lambda: True)) == expected
    assert fixture.inspections == fixture.dispatches == []


def test_invalid_correlation(legacy):
    from aegis_core.team_native_operator import Operator

    fixture = Fixture(None)
    expected = dict(legacy.Operator(".", fixture).observe(None, None, "operator", 1),
                    code="invalid_correlation", reason="invalid_correlation",
                    next_action=ADVICE["invalid_correlation"])
    operator = Operator(object(), fixture, evidence_only=True)
    for identifier in ("work", "raw\nid", "x" * 81, {}, None):
        for digest in (SHA, SHA + "\n", "B" * 64, [], None):
            if identifier == "work" and digest == SHA:
                continue
            assert async_calls(operator, identifier, digest) == (expected,) * 3
    assert fixture.inspections == fixture.dispatches == []


@pytest.fixture
def directory(tmp_path):
    if not storage_confined.descriptor_supported():
        pytest.skip("requires descriptor-relative no-follow reads")
    return tmp_path.resolve()


def artifact(path, data=b"\xff\x00\r\n"):
    path.write_bytes(data)
    return {"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}


def inspection(path):
    return {"mode": "fixture", "qualified": True, "source": SOURCE.copy(), "reason": "checked",
            "gates": {gate: [artifact(path / gate)] for gate in sorted(GATES)}}


def test_evidence(directory):
    from aegis_core.team_native_operator import verify_refs

    first = artifact(directory / "first")
    second = artifact(directory / "second", b"last")
    assert verify_refs([first, second, first]) is None
    (directory / "second").write_bytes(b"lost")
    before = snapshot(directory)
    for bad in (second, dict(first, sha256=SHA), dict(first, path=str(directory)),
                dict(first, path=str(directory / "absent" / "missing"))):
        with refusal("invalid_evidence"):
            verify_refs([first, bad])
        assert snapshot(directory) == before
    (directory / "second").write_bytes(b"last")
    assert verify_refs([first, second]) is None


def test_evidence_limit(directory):
    from aegis_core.team_native_operator import verify_refs

    path = directory / "data"
    zeros = bytes(65536)
    expected = hashlib.sha256()
    for _ in range(MAX_EVIDENCE_BYTES // len(zeros)):
        expected.update(zeros)
    with path.open("wb") as stream:
        stream.truncate(MAX_EVIDENCE_BYTES)
    refs = [{"path": str(path), "sha256": expected.hexdigest()}]
    assert verify_refs(refs) is None
    with path.open("ab") as stream:
        stream.write(b"x")
    with refusal("invalid_evidence"):
        verify_refs(refs)
    expected.update(b"x")
    with refusal("invalid_evidence"):
        verify_refs([dict(refs[0], sha256=expected.hexdigest())])


def test_link_and_parent_exchange(directory, monkeypatch):
    from aegis_core.team_native_operator import verify_refs

    parent = directory / "parent"
    parent.mkdir()
    ref = artifact(parent / "data")
    alias = directory / "alias"
    symlink_or_skip(parent / "data", alias)
    with refusal("invalid_evidence"):
        verify_refs([dict(ref, path=str(alias))])

    # Exchange the directory after validation, just as the storage walk begins.
    moved = directory / "moved"
    supported = storage_confined.descriptor_supported

    def exchange():
        if not moved.exists():
            parent.rename(moved)
            symlink_or_skip(moved, parent, target_is_directory=True)
        return supported()

    monkeypatch.setattr(storage_confined, "descriptor_supported", exchange)
    with refusal("invalid_evidence"):
        verify_refs([ref])
    assert parent.is_symlink()
    with refusal("invalid_evidence"):
        verify_refs([ref])


def test_unsupported(tmp_path, monkeypatch):
    from aegis_core.team_native_operator import verify_refs

    ref = artifact(tmp_path.resolve() / "data")
    monkeypatch.setattr(storage_confined, "descriptor_supported", lambda: False)
    with refusal("invalid_evidence"):
        verify_refs([ref])


def test_malformed_references(tmp_path):
    from aegis_core.team_native_operator import verify_refs

    ref = artifact(tmp_path.resolve() / "data")
    for bad in (None, [], {}, (ref,), [ref] * 65, [None], [[]], [{1: ref}], [dict(ref, extra=True)],
                [dict(ref, path=[])], [dict(ref, path="relative")], [dict(ref, sha256={})],
                [dict(ref, sha256=SHA + "\n")]):
        with refusal("invalid_evidence"):
            verify_refs(bad)


def test_gate_inspection(directory):
    from aegis_core.team_native_operator import inspect_provider

    result = inspection(directory)
    args = (REQUEST, "operator", 1)
    fixture = Fixture(result)
    before = snapshot(directory)
    assert inspect_provider(fixture, *args) is result
    assert fixture.inspections == [args] and not fixture.dispatches
    assert snapshot(directory) == before
    for gate in result["gates"]:
        path = directory / gate
        original = path.read_bytes()
        path.write_bytes(b"changed")
        before = snapshot(directory)
        failed = Fixture(result)
        with refusal("invalid_evidence"):
            inspect_provider(failed, *args)
        assert failed.inspections == [args] and not failed.dispatches
        assert snapshot(directory) == before
        path.write_bytes(original)
    assert inspect_provider(fixture, *args) is result
    assert fixture.inspections == [args, args] and not fixture.dispatches


def test_bad_provider(tmp_path):
    from aegis_core.team_native_operator import NativeProvider, inspect_provider

    result = inspection(tmp_path)
    gates = result["gates"]
    args = (REQUEST, "operator", 1)
    for provider in (object(), SimpleNamespace(inspect=1), NativeProvider()):
        with refusal("invalid_provider"):
            inspect_provider(provider, *args)
    for bad in (None, [], {1: 2}, dict(result, extra=1), dict(result, qualified=1),
                dict(result, mode="native"), dict(result, mode=[]), dict(result, source=[]),
                dict(result, source=dict(SOURCE, tree="c" * 40)), dict(result, reason={}),
                dict(result, qualified=False, reason="private\nsecond line"),
                dict(result, gates=[]), dict(result, gates={1: []}),
                dict(result, gates=dict(gates, extra=[])), ValueError("private"), TimeoutError("private"),
                *({k: v for k, v in result.items() if k != key} for key in result),
                *(dict(result, gates={k: v for k, v in gates.items() if k != key}) for key in gates)):
        fixture = Fixture(bad)
        with refusal("invalid_provider"):
            inspect_provider(fixture, *args)
        assert fixture.inspections == [args] and not fixture.dispatches
    for request in (None, [], {}, {"source": []}):
        with refusal("invalid_provider"):
            inspect_provider(Fixture(result), request, "operator", 1)
    with refusal("invalid_evidence"):
        inspect_provider(Fixture(dict(result, gates=dict(gates, job=None))), *args)

    # Neither Python equality alone nor JSON encoding alone is type-strict.
    for claimed, supplied in ((True, 1), ([], ()), (0, 0.0)):
        request = {"source": {"value": claimed}}
        fixture = Fixture(dict(result, source={"value": supplied}))
        with refusal("invalid_provider"):
            inspect_provider(fixture, request, "operator", 1)
        assert fixture.inspections == [(request, "operator", 1)] and not fixture.dispatches


def test_package_only(tmp_path):
    pins = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))["source_files"]
    for name in ("tools/hierarchy_operator.py", "tests/integration/test_hierarchy_operator.py"):
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == pins[name]
    shutil.copytree(ROOT / "aegis_core", tmp_path / "aegis_core",
                    ignore=shutil.ignore_patterns("__pycache__"))
    program = """
import importlib.util
import sys
sys.path.insert(0, sys.argv[1])
assert importlib.util.find_spec("tools") is None
before = sys.path.copy(), sys.dont_write_bytecode
from aegis_core.team_native_operator import Operator, NativeProvider
operator = Operator("missing", NativeProvider())
assert operator.execute("work", "operator", 1)["code"] == "unqualified"
assert operator.observe("work", "a" * 64, "operator", 1)["effect"] == "none"
assert not any(name == "tools" or name.startswith(("tools.", "hierarchy_")) for name in sys.modules)
assert (sys.path, sys.dont_write_bytecode) == before
"""
    result = subprocess.run([sys.executable, "-I", "-S", "-c", program, str(tmp_path)],
                            env=dict(os.environ, HOME=str(tmp_path), USERPROFILE=str(tmp_path)),
                            cwd=tmp_path, input=b"", capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "missing").exists()
