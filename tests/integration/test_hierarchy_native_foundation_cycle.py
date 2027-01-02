"""Frozen legacy replay; unimplemented integrated cases never count as passing."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shutil
import subprocess
import sys

import pytest

from tests.conftest import symlink_or_skip
from tests.support import hierarchy_foundation_acceptance as replay


ROOT = Path(__file__).resolve().parents[2]
TOOL_RELATIVE = Path("tests/support/hierarchy_foundation_acceptance.py")
TOOL = ROOT / TOOL_RELATIVE
CORPUS = ROOT / "tests" / "fixtures" / "hierarchy_native_foundation"
MANIFEST_SHA256 = "300b3d8d1bf06cf3c3f6f8670d146e966b32a7660931f034734e2477eefa5708"
# Canonical CLI report captured from the pinned tool before its removal.
REPLAY_STDOUT_SHA256 = "be7dcab520f35840e37f905b3292a6608a22bc3048cc1806b142b3be0272bf92"
requires_replay = pytest.mark.skipif(
    not replay.descriptor_supported(), reason="foundation replay requires POSIX descriptor reads",
)

API_REPLAY = r'''
import json, runpy, sys
tool, corpus = sys.argv[1:]
replay = runpy.run_path(tool)
try:
    result = replay["inspect_legacy"](corpus)
except replay["AcceptanceError"] as exc:
    print(json.dumps({"schema": "aegis.foundation-acceptance-error/v1", "code": exc.code}))
    sys.exit(2)
print(json.dumps(result))
'''


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def invoke(tmp_path, corpus=CORPUS, tool=TOOL, surface="cli", *, temp_parent=None,
           temp_env=None, api_driver=API_REPLAY):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), CODEX_HOME=str(home / ".codex"),
               XDG_CONFIG_HOME=str(home / ".config"), XDG_CACHE_HOME=str(home / ".cache"),
               LOCALAPPDATA=str(home / "local"), PYTHONDONTWRITEBYTECODE="1")
    if temp_parent is None and (temp_env is None or "TMPDIR" not in temp_env):
        temp_parent = tmp_path / "job-temp"
        temp_parent.mkdir(mode=0o700, exist_ok=True)
    if temp_parent is not None:
        env["TMPDIR"] = str(temp_parent)
    for name, value in (temp_env or {}).items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    args = ([str(tool), "--fixtures", str(corpus), "legacy"] if surface == "cli"
            else ["-c", api_driver, str(tool), str(corpus)])
    return subprocess.run([sys.executable, "-I", "-B", *args],
                          capture_output=True, text=True, timeout=10, env=env)


def copied_corpus(tmp_path):
    target = tmp_path / "corpus"
    shutil.copytree(CORPUS, target)
    return target


def copied_source(tmp_path):
    target = tmp_path / "source"
    manifest = json.loads((CORPUS / "manifest.json").read_bytes())
    for name in [*manifest["source_files"], "tools/hierarchy_mailbox.py", TOOL_RELATIVE]:
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, path)
    return target


def assert_error(result, code):
    assert result.returncode == 2, result.stdout + result.stderr
    assert result.stderr == ""
    assert json.loads(result.stdout) == {"schema": "aegis.foundation-acceptance-error/v1", "code": code}


def test_public_surface_exists():
    spec = importlib.util.spec_from_file_location("foundation_acceptance_candidate", TOOL)
    candidate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(candidate)
    assert callable(candidate.inspect_legacy)
    assert callable(candidate.main)
    assert issubclass(candidate.AcceptanceError, ValueError)


@requires_replay
@pytest.mark.parametrize("surface", ["cli", "api"])
def test_replays_exact_legacy_bytes_and_reports_coupling_as_held(tmp_path, surface):
    before = snapshot(CORPUS)
    result = invoke(tmp_path, surface=surface)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ""
    value = json.loads(result.stdout)
    assert set(value) == {"schema", "qualification", "corpus_sha256", "source_manifest_sha256",
                          "legacy_cases", "dependency_held", "native_authority", "workflow_restart"}
    assert value["schema"] == "aegis.foundation-acceptance/v1"
    assert value["qualification"] == "reconstructed_fixture_only"
    assert value["corpus_sha256"] == MANIFEST_SHA256
    assert value["native_authority"] == "not_established"
    assert value["workflow_restart"] == "held"
    manifest = json.loads((CORPUS / "manifest.json").read_text())
    expected_source = json.dumps(manifest["source_files"], sort_keys=True, separators=(",", ":")).encode()
    assert value["source_manifest_sha256"] == hashlib.sha256(expected_source).hexdigest()
    assert {case["case_id"] for case in value["legacy_cases"]} == {
        "legacy-unassociated-intent", "legacy-expired-approval"}
    for case in value["legacy_cases"]:
        assert set(case) == {"case_id", "state", "request_sha256", "journal_head", "receipt_sha256",
                             "checkpoint_sha256", "bytes_unchanged"}
        assert case["state"] == "verified" and case["bytes_unchanged"] is True
        definition = next(c for c in manifest["legacy_cases"] if c["case_id"] == case["case_id"])
        folder = CORPUS / definition["prefix"]
        expected_checkpoint = json.loads((folder / "checkpoint.json").read_text())
        expected_request = json.loads((folder / "request.json").read_text())
        assert case["request_sha256"] == expected_request["sha256"]
        assert case["journal_head"] == expected_checkpoint["state"]["head"]
        assert case["checkpoint_sha256"] == expected_checkpoint["sha256"]
        assert case["receipt_sha256"] == hashlib.sha256((folder / "receipt.json").read_bytes()).hexdigest()
    matrix = json.loads((CORPUS / "case-matrix.json").read_text())
    assert value["dependency_held"] == [{"case_id": c["case_id"], "requires": c["requires"]}
                                         for c in matrix["cases"] if c["kind"] == "coupled"]
    assert snapshot(CORPUS) == before


@requires_replay
def test_missing_manifest_fails_without_creating_the_input(tmp_path):
    missing = tmp_path / "missing"
    assert_error(invoke(tmp_path, missing), "FOUNDATION_CORPUS_MISSING")
    assert not missing.exists()


@requires_replay
@pytest.mark.parametrize("surface", ["cli", "api"])
@pytest.mark.parametrize("case", ["legacy-intent", "legacy-expired"])
def test_changed_fixture_is_refused_and_not_rewritten(tmp_path, surface, case):
    corpus = copied_corpus(tmp_path)
    changed = corpus / case / "request.json"
    changed.write_bytes(changed.read_bytes() + b" ")
    before = snapshot(corpus)
    assert_error(invoke(tmp_path, corpus, surface=surface), "FOUNDATION_FIXTURE_HASH_MISMATCH")
    assert snapshot(corpus) == before


@requires_replay
@pytest.mark.parametrize("surface", ["cli", "api"])
@pytest.mark.parametrize("case", ["legacy-intent", "legacy-expired"])
def test_missing_journal_event_is_refused_and_not_repaired(tmp_path, surface, case):
    corpus = copied_corpus(tmp_path)
    missing = corpus / case / "events" / "000002.json"
    missing.unlink()
    before = snapshot(corpus)
    assert_error(invoke(tmp_path, corpus, surface=surface), "FOUNDATION_CORPUS_MISSING")
    assert snapshot(corpus) == before


@requires_replay
def test_manifest_drift_cannot_replace_the_reviewed_oracle(tmp_path):
    corpus = copied_corpus(tmp_path)
    manifest = corpus / "manifest.json"
    manifest.write_bytes(manifest.read_bytes() + b" ")
    assert_error(invoke(tmp_path, corpus), "FOUNDATION_MANIFEST_MISMATCH")


@requires_replay
@pytest.mark.parametrize("unsafe", ["../outside.json", "/outside.json", "a/../b", "a\\b", "a//b"])
def test_manifest_paths_are_rejected_before_external_files_are_read(tmp_path, unsafe):
    corpus = copied_corpus(tmp_path)
    manifest = corpus / "manifest.json"
    value = json.loads(manifest.read_text())
    value["files"][unsafe] = "0" * 64
    manifest.write_text(json.dumps(value))
    outside = tmp_path / "outside.json"
    outside.write_text("must remain untouched")
    assert_error(invoke(tmp_path, corpus), "FOUNDATION_CORPUS_PATH_INVALID")
    assert outside.read_text() == "must remain untouched"


@requires_replay
@pytest.mark.parametrize("component", ["root", "directory", "file"])
def test_symlinked_root_or_fixture_is_refused(tmp_path, component):
    corpus = copied_corpus(tmp_path)
    if component == "root":
        link = tmp_path / "link"
        symlink_or_skip(corpus, link, target_is_directory=True)
        corpus = link
    else:
        original = corpus / "legacy-intent"
        if component == "file":
            original /= "request.json"
        outside = tmp_path / original.name
        original.rename(outside)
        symlink_or_skip(outside, original, target_is_directory=component == "directory")
    assert_error(invoke(tmp_path, corpus), "FOUNDATION_CORPUS_PATH_INVALID")


@requires_replay
def test_nonregular_fixture_is_refused(tmp_path):
    corpus = copied_corpus(tmp_path)
    request = corpus / "legacy-intent" / "request.json"
    request.unlink()
    request.mkdir()
    assert_error(invoke(tmp_path, corpus), "FOUNDATION_CORPUS_PATH_INVALID")
    assert request.is_dir()


@requires_replay
@pytest.mark.parametrize("raw,code", [(b" " * 65537, "FOUNDATION_CORPUS_TOO_LARGE"),
                                      (b'{"schema":1,"schema":2}', "FOUNDATION_CORPUS_INVALID"),
                                      (b'{"schema":NaN}', "FOUNDATION_CORPUS_INVALID"),
                                      (b'{"schema":1e999}', "FOUNDATION_CORPUS_INVALID"),
                                      (b"\xff", "FOUNDATION_CORPUS_INVALID"),
                                      (b"[" * 17 + b"0" + b"]" * 17, "FOUNDATION_CORPUS_INVALID"),
                                      (b"[" + b"0," * 32 + b"0]", "FOUNDATION_CORPUS_INVALID"),
                                      (b"1" * 129, "FOUNDATION_CORPUS_INVALID")],
                         ids=["oversized", "duplicate-key", "nan", "float-overflow", "invalid-utf8",
                              "too-deep", "too-many-items", "oversized-number"])
def test_manifest_sad_paths_have_exact_public_errors(tmp_path, raw, code):
    corpus = copied_corpus(tmp_path)
    (corpus / "manifest.json").write_bytes(raw)
    assert_error(invoke(tmp_path, corpus), code)


@requires_replay
def test_undeclared_fixture_file_cannot_join_the_reviewed_corpus(tmp_path):
    corpus = copied_corpus(tmp_path)
    (corpus / "extra.json").write_text("{}")
    assert_error(invoke(tmp_path, corpus), "FOUNDATION_CORPUS_INVALID")


@requires_replay
@pytest.mark.parametrize("surface", ["cli", "api"])
def test_source_mismatch_refuses_before_unverified_producer_import(tmp_path, surface):
    candidate_root = copied_source(tmp_path)
    changed = candidate_root / "tools" / "hierarchy_lifecycle.py"
    pristine = changed.read_bytes()
    marker = tmp_path / "unverified-producer-observed"
    probe = ("from pathlib import Path\nPath(" + repr(str(marker)) + ").write_bytes(b'executed')\n"
             + 'raise RuntimeError("unverified producer executed")\n').encode()
    future = b"from __future__ import annotations\n"
    changed.write_bytes(pristine.replace(future, future + probe, 1))
    control = subprocess.run([sys.executable, "-I", "-B", str(changed)],
                             capture_output=True, text=True, timeout=10)
    assert control.returncode != 0 and "RuntimeError: unverified producer executed" in control.stderr
    assert marker.read_bytes() == b"executed"
    marker.unlink()
    before = snapshot(candidate_root)
    assert_error(invoke(tmp_path, tool=candidate_root / TOOL_RELATIVE, surface=surface),
                 "FOUNDATION_SOURCE_MISMATCH")
    assert snapshot(candidate_root) == before
    assert not marker.exists()
    changed.write_bytes(pristine)
    retry = invoke(tmp_path, tool=candidate_root / TOOL_RELATIVE, surface=surface)
    assert retry.returncode == 0 and retry.stderr == "", retry.stdout + retry.stderr
    assert not marker.exists()


@requires_replay
@pytest.mark.parametrize("unsafe_ancestor", [False, True])
def test_replay_refuses_renameable_scratch_then_retries(tmp_path, unsafe_ancestor):
    parent = tmp_path / "temp"
    parent.mkdir()
    scratch = parent
    if unsafe_ancestor:
        scratch = parent / "private"
        scratch.mkdir(mode=0o700)
    fallback = tmp_path / "fallback"
    fallback.mkdir(mode=0o700)
    temp_env = {"TMPDIR": str(scratch), "TEMP": str(fallback)}
    corpus = copied_corpus(tmp_path)
    before = snapshot(corpus)
    parent.chmod(0o777)
    try:
        assert_error(invoke(tmp_path, corpus, temp_env=temp_env), "FOUNDATION_LEGACY_MISMATCH")
        assert list(scratch.iterdir()) == []
        assert list(fallback.iterdir()) == []
    finally:
        parent.chmod(0o700)
    retry = invoke(tmp_path, corpus, temp_env=temp_env)
    assert retry.returncode == 0 and retry.stderr == "", retry.stdout + retry.stderr
    assert list(scratch.iterdir()) == []
    assert snapshot(corpus) == before


@requires_replay
def test_replay_refuses_temp_alias_below_unsafe_ancestor(tmp_path):
    unsafe, target = tmp_path / "unsafe", tmp_path / "target"
    unsafe.mkdir()
    target.mkdir(mode=0o700)
    alias = unsafe / "alias"
    symlink_or_skip(target, alias, target_is_directory=True)
    temp_env = {"TMPDIR": str(alias), "TEMP": str(target)}
    unsafe.chmod(0o777)
    try:
        assert_error(invoke(tmp_path, temp_env=temp_env), "FOUNDATION_LEGACY_MISMATCH")
        assert list(target.iterdir()) == []
    finally:
        unsafe.chmod(0o700)
    assert_error(invoke(tmp_path, temp_env=temp_env), "FOUNDATION_LEGACY_MISMATCH")
    retry = invoke(tmp_path, temp_parent=target)
    assert retry.returncode == 0 and retry.stderr == "", retry.stdout + retry.stderr
    assert list(target.iterdir()) == []


@requires_replay
def test_replay_refuses_scratch_acl_without_using_fallback(tmp_path):
    script = r'''
import importlib.util, json, os, sys
from pathlib import Path
from types import SimpleNamespace

tool, corpus = sys.argv[1:]
spec = importlib.util.spec_from_file_location("acceptance_candidate", tool)
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
primary = Path(os.environ["TMPDIR"])
identity = primary.stat()
touched = []

def attrs(handle):
    if os.path.samestat(identity, os.stat(handle)):
        touched.append(handle)
        return ["system.posix_acl_access"]
    return os.listxattr(handle)

candidate.os = SimpleNamespace(**{**vars(os), "listxattr": attrs})
try:
    candidate.inspect_legacy(corpus)
except candidate.AcceptanceError as error:
    assert error.code == "FOUNDATION_LEGACY_MISMATCH"
else:
    raise AssertionError("scratch ACL was admitted")
assert touched and not list(primary.iterdir()) and not list(Path(os.environ["TEMP"]).iterdir())
candidate.os = os
retry = candidate.inspect_legacy(corpus)
assert not list(primary.iterdir())
print(json.dumps({"cases": len(retry["legacy_cases"])}))
'''
    primary, fallback = tmp_path / "acl-parent", tmp_path / "fallback"
    primary.mkdir(mode=0o700)
    fallback.mkdir(mode=0o700)
    result = invoke(tmp_path, surface="api", api_driver=script,
                    temp_env={"TMPDIR": str(primary), "TEMP": str(fallback)})
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"cases": 2}


@requires_replay
def test_scratch_failure_closes_and_removes_partial_writes(tmp_path):
    script = r'''
import errno, importlib.util, json, os, sys
from pathlib import Path
from types import SimpleNamespace

tool, corpus = sys.argv[1:]
spec = importlib.util.spec_from_file_location("acceptance_candidate", tool)
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
scratch = Path(os.environ["TMPDIR"])
opened, rejected = [], []

def open_file(name, flags, mode=0o777, *, dir_fd=None):
    if flags & os.O_CREAT:
        assert dir_fd is not None and name in {"policy.json", "000001.json"}
        assert flags & os.O_NOFOLLOW and flags & os.O_EXCL
        opened.append(name)
    return os.open(name, flags, mode, dir_fd=dir_fd)

def fdopen(fd, mode, **kwargs):
    if mode == "wb" and len(opened) == 2 and not rejected:
        rejected.append(fd)
        raise OSError(errno.EIO, "test-owned write failure")
    return os.fdopen(fd, mode, **kwargs)

candidate.os = SimpleNamespace(**{
    **vars(os), "open": open_file, "fdopen": fdopen, "supports_dir_fd": os.supports_dir_fd | {open_file},
})
try:
    candidate.inspect_legacy(corpus)
except candidate.AcceptanceError as error:
    assert error.code == "FOUNDATION_LEGACY_MISMATCH"
else:
    raise AssertionError("scratch write failure was not refused")
assert opened == ["policy.json", "000001.json"] and len(rejected) == 1
try:
    os.fstat(rejected[0])
except OSError as error:
    assert error.errno == errno.EBADF
else:
    raise AssertionError("scratch writer kept the failed descriptor")
assert not list(scratch.iterdir())
candidate.os = os
retry = candidate.inspect_legacy(corpus)
assert not list(scratch.iterdir())
print(json.dumps({"cases": len(retry["legacy_cases"])}))
'''
    scratch = tmp_path / "temp"
    scratch.mkdir(mode=0o700)
    corpus = copied_corpus(tmp_path)
    before = snapshot(corpus)
    result = invoke(tmp_path, corpus, surface="api", temp_parent=scratch, api_driver=script)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"cases": 2}
    assert snapshot(corpus) == before


@requires_replay
def test_replay_accepts_search_only_corpus_ancestor(tmp_path):
    if os.geteuid() == 0 or not (hasattr(os, "O_PATH") or hasattr(os, "O_SEARCH")):
        pytest.skip("requires an unprivileged host with search-only directory descriptors")
    parent = tmp_path / "search-only"
    parent.mkdir()
    corpus = copied_corpus(parent)
    before = snapshot(corpus)
    parent.chmod(0o100)
    try:
        actual = invoke(tmp_path, corpus)
        assert actual.returncode == 0 and actual.stderr == "", actual.stdout + actual.stderr
        assert hashlib.sha256(actual.stdout.encode()).hexdigest() == REPLAY_STDOUT_SHA256
    finally:
        parent.chmod(0o700)
    assert snapshot(corpus) == before


@requires_replay
def test_replay_refuses_fixture_edits_during_final_inventory(tmp_path):
    script = r'''
import importlib.util, json, os, sys
from pathlib import Path
from types import SimpleNamespace

tool, corpus = sys.argv[1:]
corpus = Path(corpus)
spec = importlib.util.spec_from_file_location("acceptance_candidate", tool)
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
leaf = corpus / "legacy-intent" / "request.json"
original = leaf.read_bytes()
root = corpus.stat()
scans = []

def scan(fd):
    if os.path.samestat(root, os.fstat(fd)):
        scans.append(fd)
        if len(scans) == 2:
            leaf.write_bytes(b" " + original[1:])
    return os.scandir(fd)

candidate.os = SimpleNamespace(**{
    **vars(os), "scandir": scan, "supports_fd": os.supports_fd | {scan},
})
try:
    try:
        candidate.inspect_legacy(corpus)
    except candidate.AcceptanceError as error:
        print(json.dumps({"code": error.code}))
    else:
        print(json.dumps({"code": None}))
    assert len(scans) == 2 and leaf.read_bytes() != original
finally:
    leaf.write_bytes(original)
assert all(case["bytes_unchanged"] for case in candidate.inspect_legacy(corpus)["legacy_cases"])
'''
    corpus = copied_corpus(tmp_path)
    before = snapshot(corpus)
    result = invoke(tmp_path, corpus, surface="api", api_driver=script)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"code": "FOUNDATION_FIXTURE_HASH_MISMATCH"}
    assert snapshot(corpus) == before


@requires_replay
@pytest.mark.parametrize("entry", [".", "manifest.json", "legacy-intent", "legacy-intent/request.json"])
def test_replay_refuses_child_writable_corpus_then_retries(tmp_path, entry):
    corpus = copied_corpus(tmp_path)
    before = snapshot(corpus)
    affected = corpus / entry
    mode = affected.stat().st_mode & 0o777
    affected.chmod(mode | 0o022)
    try:
        assert_error(invoke(tmp_path, corpus), "FOUNDATION_CORPUS_INVALID")
        assert snapshot(corpus) == before
    finally:
        affected.chmod(mode)
    retry = invoke(tmp_path, corpus)
    assert retry.returncode == 0 and retry.stderr == "", retry.stdout + retry.stderr
    assert hashlib.sha256(retry.stdout.encode()).hexdigest() == REPLAY_STDOUT_SHA256


@requires_replay
def test_replay_excludes_child_write_after_final_leaf_sample(tmp_path):
    script = r'''
import importlib.util, json, os, sys
from pathlib import Path
from types import SimpleNamespace

tool, corpus = sys.argv[1:]
corpus = Path(corpus)
spec = importlib.util.spec_from_file_location("acceptance_candidate", tool)
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
leaf = corpus / "case-matrix.json"
original = leaf.read_bytes()
root = corpus.stat()
scans, writes = [], []

def scan(fd):
    if os.path.samestat(root, os.fstat(fd)):
        scans.append(fd)
    return os.scandir(fd)

def sample(name, *args, **kwargs):
    info = os.stat(name, *args, **kwargs)
    if len(scans) == 2 and name == leaf.name and not writes:
        leaf.write_bytes(b" " + original[1:])
        writes.append(name)
    return info

candidate.os = SimpleNamespace(**{
    **vars(os), "scandir": scan, "stat": sample,
    "supports_fd": os.supports_fd | {scan}, "supports_dir_fd": os.supports_dir_fd | {sample},
    "supports_follow_symlinks": os.supports_follow_symlinks | {sample},
})
leaf.chmod(0o666)
try:
    try:
        candidate.inspect_legacy(corpus)
    except candidate.AcceptanceError as error:
        assert error.code == "FOUNDATION_CORPUS_INVALID"
    else:
        raise AssertionError("candidate certified a child-writable corpus")
    assert not writes and leaf.read_bytes() == original
finally:
    leaf.write_bytes(original)
    leaf.chmod(0o644)
candidate.os = os
retry = candidate.inspect_legacy(corpus)
print(json.dumps({"cases": len(retry["legacy_cases"])}))
'''
    corpus = copied_corpus(tmp_path)
    before = snapshot(corpus)
    result = invoke(tmp_path, corpus, surface="api", api_driver=script)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"cases": 2}
    assert snapshot(corpus) == before


@requires_replay
def test_replay_preserves_caller_import_state_during_cold_and_warm_replay(tmp_path):
    script = r'''
import importlib.util, json, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

tool, corpus = sys.argv[1:]
spec = importlib.util.spec_from_file_location("acceptance_candidate", tool)
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
producer = Path(tool).parents[2] / "tools" / "hierarchy_lifecycle.py"
entered, release = Event(), Event()
marker = str(Path(corpus).parent / "caller-plugin-path")

def watch(frame, event, arg):
    if event == "call" and frame.f_code.co_name == "<module>" and frame.f_code.co_filename == str(producer):
        entered.set()
        assert release.wait(3)

def replay_in_thread():
    sys.setprofile(watch)
    try:
        return candidate.inspect_legacy(corpus)
    finally:
        sys.setprofile(None)

with ThreadPoolExecutor(max_workers=1) as executor:
    pending = executor.submit(replay_in_thread)
    try:
        assert entered.wait(3)
        sys.path.append(marker)
        sys.dont_write_bytecode = False
    finally:
        release.set()
    first = pending.result(timeout=5)

class FinderList(list):
    def insert(self, index, value):
        raise AssertionError("warm replay registered a finder")

retained = marker in sys.path and not sys.dont_write_bytecode
original_meta_path = sys.meta_path
sys.meta_path = FinderList(sys.meta_path)
try:
    warm = candidate.inspect_legacy(corpus)
except AssertionError:
    print(json.dumps({"retained": retained, "warm": False}))
else:
    print(json.dumps({"retained": retained, "warm": warm == first}))
finally:
    sys.meta_path = original_meta_path
'''
    result = invoke(tmp_path, surface="api", api_driver=script)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"retained": True, "warm": True}


@requires_replay
def test_replay_survives_caller_reload(tmp_path):
    script = r'''
import importlib, importlib.util, json, sys
from pathlib import Path

tool, corpus = sys.argv[1:]
sys.path.insert(0, str(Path(tool).parents[2] / "tools"))
names = ("hierarchy_mailbox", "hierarchy_lifecycle")
assert all(name not in sys.modules for name in names)
spec = importlib.util.spec_from_file_location("acceptance_candidate", tool)
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
first = candidate.inspect_legacy(corpus)
published = [name for name in names if name in sys.modules]
caller = importlib.import_module("hierarchy_lifecycle")
assert importlib.reload(caller) is caller
caller_safe_path = caller.safe_path
warm = candidate.inspect_legacy(corpus)
assert caller.safe_path is caller_safe_path
print(json.dumps({"published": published, "equal": first == warm}))
'''
    source = copied_source(tmp_path)
    result = invoke(tmp_path, tool=source / TOOL_RELATIVE, surface="api", api_driver=script)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"published": [], "equal": True}


@requires_replay
@pytest.mark.parametrize("producer", ["hierarchy_mailbox", "hierarchy_lifecycle"])
@pytest.mark.parametrize("entry", ["absent", "negative", "same-origin", "foreign"])
def test_producer_resolution(tmp_path, producer, entry):
    script = r'''
import importlib.util, json, os, runpy, sys
from pathlib import Path

tool, corpus = sys.argv[1:]
name, entry = os.environ["FOUNDATION_TEST_PRODUCER"], os.environ["FOUNDATION_TEST_CACHE"]
origin = Path(tool).parents[2] / "tools" / (name + ".py")
stable = importlib.util.spec_from_file_location(name, origin)
calls = []

class Finder:
    def find_spec(self, fullname, path, target=None):
        if fullname == name:
            calls.append(fullname)
            return stable

sys.meta_path.insert(0, Finder())
replay = runpy.run_path(tool)

def attempt():
    try:
        return replay["inspect_legacy"](corpus)
    except replay["AcceptanceError"] as error:
        return error.code

def cache():
    if entry == "negative":
        sys.modules[name] = None
    elif entry != "absent":
        location = origin if entry == "same-origin" else origin.parent.parent / origin.name
        spec = importlib.util.spec_from_file_location(name, location)
        sys.modules[name] = importlib.util.module_from_spec(spec)

refusal = "FOUNDATION_SOURCE_MISMATCH"
cache()
cold = attempt()
if entry != "absent":
    assert cold == refusal and not calls
    del sys.modules[name]
    cold = attempt()
assert isinstance(cold, dict) and cold["workflow_restart"] == "held" and calls == [name], (cold, calls)
assert name not in sys.modules
cache()
warm = attempt()
if entry in ("negative", "foreign"):
    assert warm == refusal
else:
    assert warm == cold
assert len(calls) == (2 if entry == "absent" else 1)
sys.modules.pop(name, None)
assert attempt() == cold and calls[-1] == name
print(json.dumps(cold))
'''
    result = invoke(tmp_path, surface="api", api_driver=script,
                    temp_env={"FOUNDATION_TEST_PRODUCER": producer, "FOUNDATION_TEST_CACHE": entry})
    expected = invoke(tmp_path)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert expected.returncode == 0 and expected.stderr == "", expected.stdout + expected.stderr
    assert json.loads(result.stdout) == json.loads(expected.stdout)


@requires_replay
@pytest.mark.parametrize("lookup", ["mailbox", "lifecycle", "lifecycle-updates-mailbox"])
@pytest.mark.parametrize("entry", ["negative", "same-origin"])
@pytest.mark.parametrize("witness", ["cold", "warm"])
def test_producer_resolution_cache_changed_during_resolution(tmp_path, lookup, entry, witness):
    script = r'''
from concurrent.futures import ThreadPoolExecutor
import importlib.util, json, os, runpy, sys
from pathlib import Path

tool, corpus = sys.argv[1:]
lookup = os.environ["FOUNDATION_TEST_LOOKUP"]
finder_name = "hierarchy_" + lookup.split("-", 1)[0]
target = "hierarchy_mailbox" if lookup.endswith("-mailbox") else finder_name
tools = Path(tool).parents[2] / "tools"
names = ("hierarchy_mailbox", "hierarchy_lifecycle")
specs = {name: importlib.util.spec_from_file_location(name, tools / (name + ".py")) for name in names}
replacement = None if os.environ["FOUNDATION_TEST_CACHE"] == "negative" else importlib.util.module_from_spec(specs[target])
replay = runpy.run_path(tool)
inspect = replay["inspect_legacy"]
dispatched = []
armed = False

def install():
    sys.modules[target] = replacement

class Finder:
    def find_spec(self, fullname, path, target=None):
        if armed and fullname == finder_name:
            worker.submit(install).result(timeout=3)
            dispatched.append(fullname)
        return specs.get(fullname)

sys.meta_path.insert(0, Finder())
with ThreadPoolExecutor(max_workers=1) as worker:
    before = inspect(corpus) if os.environ["FOUNDATION_TEST_WITNESS"] == "warm" else None
    assert all(name not in sys.modules for name in names)
    armed = True
    try:
        inspect(corpus)
    except replay["AcceptanceError"] as error:
        assert error.code == "FOUNDATION_SOURCE_MISMATCH"
    else:
        raise AssertionError("replay accepted a cache entry installed during resolution")
    finally:
        armed = False
    assert dispatched == [finder_name] and sys.modules[target] is replacement
    del sys.modules[target]
    retry = inspect(corpus)
    assert before is None or retry == before
    assert all(name not in sys.modules for name in names)
print(json.dumps(retry, sort_keys=True, separators=(",", ":")))
'''
    result = invoke(tmp_path, surface="api", api_driver=script,
                    temp_env={"FOUNDATION_TEST_LOOKUP": lookup, "FOUNDATION_TEST_CACHE": entry,
                              "FOUNDATION_TEST_WITNESS": witness})
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert hashlib.sha256(result.stdout.encode()).hexdigest() == REPLAY_STDOUT_SHA256


@requires_replay
@pytest.mark.parametrize("resolution", ["cached-lifecycle", "cached-mailbox", "earlier-path"])
def test_public_api_rejects_foreign_loaded_producer(tmp_path, resolution):
    """Use different real producer files, never fabricated producer callbacks."""
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    for name in ("hierarchy_lifecycle.py", "hierarchy_mailbox.py"):
        # Same actual implementation with distinct retained source bytes and origin.
        (foreign / name).write_bytes((ROOT / "tools" / name).read_bytes() + b"\n# foreign fixture copy\n")
    script = r'''
import importlib.util,json,sys
from pathlib import Path
tool,corpus,foreign,resolution=sys.argv[1:]
own=str(Path(tool).parents[2] / "tools")
sys.path.insert(0,foreign)
if resolution == "cached-lifecycle":
    import hierarchy_lifecycle
    assert Path(hierarchy_lifecycle.__file__).parent == Path(foreign)
    sys.path.remove(foreign)
elif resolution == "cached-mailbox":
    import hierarchy_mailbox
    assert Path(hierarchy_mailbox.__file__).parent == Path(foreign)
    sys.path.remove(foreign)
else:
    # The reviewed directory is already present, but after the foreign root.
    sys.path.insert(1,own)
spec=importlib.util.spec_from_file_location("acceptance_candidate",tool)
candidate=importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
try:
    candidate.inspect_legacy(corpus)
except candidate.AcceptanceError as exc:
    print(json.dumps({"code":exc.code}))
else:
    print(json.dumps({"code":None}))
'''
    home = tmp_path / "private-home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), CODEX_HOME=str(home / ".codex"),
               XDG_CONFIG_HOME=str(home / ".config"), XDG_CACHE_HOME=str(home / ".cache"),
               PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(TOOL), str(CORPUS),
                             str(foreign), resolution], capture_output=True, text=True, timeout=10, env=env)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"code": "FOUNDATION_SOURCE_MISMATCH"}


@requires_replay
def test_public_api_rejects_unwitnessed_cache_even_after_same_path_bytes_are_restored(tmp_path):
    candidate_root = copied_source(tmp_path)
    script = r'''
import importlib.util,json,sys
from pathlib import Path
tool,corpus=sys.argv[1:]
tools=Path(tool).parents[2]/"tools"
source=tools/"hierarchy_lifecycle.py"
pristine=source.read_bytes()
source.write_bytes(pristine+b"\n# earlier fixture version at same origin\n")
sys.path.insert(0,str(tools))
import hierarchy_lifecycle
assert Path(hierarchy_lifecycle.__file__) == source
source.write_bytes(pristine)
spec=importlib.util.spec_from_file_location("acceptance_candidate",tool)
candidate=importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
try:
    candidate.inspect_legacy(corpus)
except candidate.AcceptanceError as exc:
    print(json.dumps({"code":exc.code}))
else:
    print(json.dumps({"code":None}))
'''
    home = tmp_path / "home"
    home.mkdir()
    result = subprocess.run([sys.executable, "-I", "-B", "-c", script,
                             str(candidate_root / TOOL_RELATIVE), str(CORPUS)],
                            capture_output=True, text=True, timeout=10,
                            env=dict(os.environ, HOME=str(home), USERPROFILE=str(home),
                                     CODEX_HOME=str(home / ".codex"), PYTHONDONTWRITEBYTECODE="1"))
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"code": "FOUNDATION_SOURCE_MISMATCH"}


@requires_replay
def test_public_api_repeated_replay_reuses_its_verified_source_without_changing_fixtures(tmp_path):
    source = copied_source(tmp_path)
    before_source = snapshot(source)
    script = r'''
import importlib.util,json,sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

tool,corpus=sys.argv[1:]
spec=importlib.util.spec_from_file_location("acceptance_candidate",tool)
candidate=importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
with ThreadPoolExecutor(max_workers=2) as executor:
    pending = [executor.submit(candidate.inspect_legacy, corpus) for _ in range(2)]
    first, second = (result.result(timeout=5) for result in pending)
producer = Path(tool).parents[2] / "tools" / "hierarchy_lifecycle.py"
pristine = producer.read_bytes()
refusals = []
try:
    producer.write_bytes(pristine + b"\n# altered producer")
    for _ in range(2):
        try:
            candidate.inspect_legacy(corpus)
        except candidate.AcceptanceError as error:
            refusals.append(error.code)
finally:
    producer.write_bytes(pristine)
retry = candidate.inspect_legacy(corpus)
print(json.dumps({"equal":first == second == retry,"cases":len(second["legacy_cases"]),
                  "qualification":second["qualification"],"native_authority":second["native_authority"],
                  "refusals":refusals}))
'''
    before = snapshot(CORPUS)
    result = invoke(tmp_path, tool=source / TOOL_RELATIVE, surface="api", api_driver=script)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert json.loads(result.stdout) == {"equal": True, "cases": 2,
                                        "qualification": "reconstructed_fixture_only",
                                        "native_authority": "not_established",
                                        "refusals": ["FOUNDATION_SOURCE_MISMATCH"] * 2}
    assert snapshot(CORPUS) == before
    assert snapshot(source) == before_source


@requires_replay
@pytest.mark.parametrize("producer", ["hierarchy_mailbox", "hierarchy_lifecycle"])
def test_public_api_ignores_valid_poisoned_bytecode_for_pinned_source(tmp_path, producer):
    candidate_root = copied_source(tmp_path)
    corpus = copied_corpus(tmp_path)
    marker = tmp_path / "poison-observed"
    source = candidate_root / "tools" / (producer + ".py")
    pristine = source.read_bytes()
    source.write_text("from pathlib import Path\nPath(" + repr(str(marker))
                      + ").write_text('poison consumed')\nraise RuntimeError('poisoned cache')\n")
    py_compile.compile(str(source), doraise=True,
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    source.write_bytes(pristine)
    before_source, before_corpus = snapshot(candidate_root), snapshot(corpus)
    home = tmp_path / "private-home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), CODEX_HOME=str(home / ".codex"),
               XDG_CONFIG_HOME=str(home / ".config"), XDG_CACHE_HOME=str(home / ".cache"),
               PYTHONDONTWRITEBYTECODE="1")
    control = subprocess.run(
        [sys.executable, "-I", "-B", "-c",
         "import importlib,sys;sys.path.insert(0,sys.argv[1]);importlib.import_module(sys.argv[2])",
         str(candidate_root / "tools"), producer],
        capture_output=True, text=True, timeout=10, env=env)
    assert control.returncode != 0 and "RuntimeError: poisoned cache" in control.stderr
    assert marker.read_text() == "poison consumed"
    marker.unlink()
    assert snapshot(candidate_root) == before_source
    script = r'''
import importlib.util,json,sys
tool,corpus=sys.argv[1:]
spec=importlib.util.spec_from_file_location("acceptance_candidate",tool)
candidate=importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
print(json.dumps(candidate.inspect_legacy(corpus)))
'''
    result = invoke(tmp_path, corpus, candidate_root / TOOL_RELATIVE, surface="api", api_driver=script)
    expected = invoke(tmp_path, corpus=corpus)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert expected.returncode == 0 and expected.stderr == "", expected.stdout + expected.stderr
    assert json.loads(result.stdout) == json.loads(expected.stdout)
    assert not marker.exists()
    assert snapshot(candidate_root) == before_source
    assert snapshot(corpus) == before_corpus
