"""Source witness and export parity, refusal recovery and confinement."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import errno
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import time
from threading import Barrier, local
from types import SimpleNamespace
from unittest.mock import patch
import zlib

import pytest

from aegis_core import gitsafe, pathlookup, storage_confined, team_git
from aegis_core import team_jobs_source as source_module
from aegis_core.pathlookup_gitcache import bound_ordinary_root
from aegis_core.team_jobs_tree import proved_files
from conftest import symlink_or_skip
from tests.helpers_team_git import owned_git as git
from tools import hierarchy_jobs as legacy


def make_store(path):
    if not storage_confined.descriptor_supported() or os.name != "posix":
        pytest.skip("descriptor-relative source and export require POSIX capabilities")
    return path.resolve()


@pytest.fixture
def repo(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("needs Git")
    return build_job_source_repo(tmp_path.resolve() / "repo")


def build_job_source_repo(path):
    path.mkdir()
    git(path, "init", "-q")
    (path / "dir").mkdir()
    (path / "dir/file").write_bytes(b"committed\n")
    (path / "other").write_bytes(b"second blob\n")
    git(path, "add", "--", ".")
    git(path, "commit", "-qm", "fixture")
    return SimpleNamespace(path=path, parent=path.parent,
                           commit=git(path, "rev-parse", "HEAD").decode().strip(),
                           tree=git(path, "rev-parse", "HEAD^{tree}").decode().strip())


def remove_blob(repo):
    oid = git(repo.path, "rev-parse", "HEAD:other").decode().strip()
    path = repo.path / ".git" / "objects" / oid[:2] / oid[2:]
    saved = path.read_bytes()
    path.unlink()
    return path, saved


def dirty(repo):
    git(repo.path, "mv", "--", "other", "renamed")
    (repo.path / "dir/file").write_bytes(b"dirty\n")
    (repo.path / "extra").write_bytes(b"untracked\n")


def snapshot(root):
    return {str(item.relative_to(root)): item.read_bytes()
            for item in root.rglob("*") if item.is_file()}


def test_legacy_measure_source_and_path_refusals(repo):
    dirty(repo)
    before = snapshot(repo.path)
    expected = legacy.source_digest(str(repo.path))
    assert expected == legacy.source_digest(str(repo.path))
    assert expected[1]["dirty_entries"] == 3
    assert snapshot(repo.path) == before
    assert legacy.refuse_paths_outside_commit(repo.path, repo.commit, [".", "dir/", "other::case"]) is None
    with pytest.raises(ValueError, match=r"^path outside is not in commit "):
        legacy.refuse_paths_outside_commit(repo.path, repo.commit, ["outside"])
    with pytest.raises(ValueError, match=r"^could not read the status"):
        legacy.uncommitted_content(repo.parent)
    git(repo.path, "config", "remote.fixture.promisor", "true")
    with pytest.raises(ValueError, match=r"^a partial clone cannot be exported"):
        legacy.refuse_paths_outside_commit(repo.path, repo.commit, ["."])


def test_legacy_measure_export_refusals(repo):
    make_store(repo.parent)
    target = repo.parent / "output"
    with pytest.raises(ValueError, match=r"has tree"):
        legacy.export_commit(repo.path, repo.commit, "0" * 40, target)
    target.mkdir()
    with pytest.raises(FileExistsError):
        legacy.export_commit(repo.path, repo.commit, repo.tree, target)
    target.rmdir()
    location, saved = remove_blob(repo)
    with pytest.raises(ValueError, match=r"^the commit lacks the object"):
        legacy.export_commit(repo.path, repo.commit, repo.tree, target)
    assert not target.exists()
    location.write_bytes(saved)
    git(repo.path, "update-index", "--add", "--cacheinfo", "160000", repo.commit, "fixture-submodule")
    with pytest.raises(ValueError, match=r"^submodules are not supported"):
        legacy.uncommitted_content(repo.path)


@pytest.fixture
def source():
    return source_module


@pytest.fixture
def supported_export():
    if not source_module.descriptor_supported():
        pytest.skip("requires sealed directory publication")


@pytest.fixture
def rejection_only(repo, service):
    """Exercise validation with real descriptors, but never publish on this path."""
    make_store(repo.path)

    def unexpected(*args, **kwargs):
        pytest.fail("a rejected tree reached publication")

    with patch.object(source_module, "sys", SimpleNamespace(platform="linux")):
        if not source_module.descriptor_supported():
            pytest.skip("requires descriptor-relative export operations")
        with patch.object(source_module, "os", _export_os(rename=unexpected)):
            yield


class GitReads:
    """Real Git fixture adapter for the metadata port."""

    def __init__(self, source):
        self.source = source
        self.program = shutil.which("git")
        self.commands = []
        self.environments = []
        self.timeouts = []
        self.override = None

    def run(self, checkout, argv, env, *, timeout, limit, stdin):
        self.commands.append(tuple(argv))
        self.environments.append(env)
        self.timeouts.append(timeout)
        if self.override:
            result = self.override(checkout, argv)
            if result is not None:
                return result
        result = gitsafe.run(argv, checkout, timeout=timeout, stdin=stdin)
        if len(result.stdout) > limit:
            raise self.source.GitReadError("output_limit")
        return result.returncode, result.stdout


@pytest.fixture
def service(source):
    reads = GitReads(source)
    api = source.JobSource(run=reads.run, object_read_argv=team_git.object_read_argv,
                           object_read_env=team_git.object_read_env, child_environment=lambda env, _: env,
                           program=reads.program)
    return api, reads


def refused(source, reason):
    return pytest.raises(source.JobSourceRefusal, match="^job source refused: " + reason + "$")


def test_dirty_digest_parity_and_nonmutation(repo, service):
    make_store(repo.path)
    api, _ = service
    dirty(repo)
    before = snapshot(repo.path)
    old = legacy.source_digest(str(repo.path))
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(api.source_digest, [repo.path] * 2)) == [old, old]
    assert api.uncommitted_content(repo.path) == (old[1]["dirty_content_sha256"], 3)
    assert api.source_state(repo.path) == legacy.source_state(None, repo.path)
    assert snapshot(repo.path) == before


def test_path_refusal_and_retry(source, repo, service):
    api, _ = service
    with refused(source, "path_outside_commit") as failure:
        api.refuse_paths_outside_commit(repo.path, repo.commit, [".", "missing::private-selection"])
    assert failure.value.path_index == 1
    assert failure.value.path is None
    assert failure.value.as_dict() == {
        "status": "refused", "code": 1, "reason": "path_outside_commit",
        "next_action": "Choose a recipe path present in the pinned commit.",
    }
    paths = [".", "dir/", "other::case"]
    assert api.refuse_paths_outside_commit(repo.path, repo.commit, paths) == (
        legacy.refuse_paths_outside_commit(repo.path, repo.commit, paths))


def test_recipe_validation_refuses_before_git_and_retries(source, repo, service, monkeypatch):
    api, reads = service
    reader_calls = _reader(monkeypatch, source)
    envelope = {
        "status": "refused", "code": 1, "reason": "invalid_path",
        "next_action": "Supply a bounded path in the documented format.",
    }

    def refusal(checkout, paths):
        with pytest.raises(source.JobSourceRefusal) as failure:
            api.refuse_paths_outside_commit(checkout, repo.commit, paths)
        error = failure.value
        assert error.path_index is None or type(error.path_index) is int
        return error.path_index, error.as_dict(), str(error)

    cases = [
        ("relative", ["."], None),
        (repo.path, ".", None),
        (repo.path, ["."] * 513, None),
        (repo.path, ["a" * 4096] * 256, None),
        (repo.path, [".", 42], 1),
        (repo.path, [".", ""], 1),
        (repo.path, [".", "a" * 4097], 1),
        (repo.path, [".", "private path"], 1),
        (repo.path, [".", "dir/../other"], 1),
        (repo.path, [".", "other::\ud800"], 1),
    ]
    observed = [refusal(checkout, paths) for checkout, paths, _ in cases]
    assert observed == [(index, envelope, "job source refused: invalid_path") for _, _, index in cases]

    start = Barrier(2, timeout=5)

    def concurrent_refusal(paths):
        start.wait()
        return refusal(repo.path, paths)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(concurrent_refusal, ["private path", "other"])
        second = pool.submit(concurrent_refusal, [".", "other::\ud800"])
        assert first.result(timeout=10) == (0, envelope, "job source refused: invalid_path")
        assert second.result(timeout=10) == (1, envelope, "job source refused: invalid_path")
    assert reads.commands == []
    assert reader_calls == []

    repaired = cases[-1][1]
    repaired[1] = "other::case"
    assert api.refuse_paths_outside_commit(repo.path, repo.commit, repaired) is None
    assert reads.commands and reader_calls


@pytest.mark.parametrize("nested", [False, True])
def test_membership_uses_injected_program_without_ambient_search(source, repo, service, nested):
    api, reads = service
    previous = os.environ.get("PATH")
    scope = gitsafe.custody(scratch=repo.parent, env=team_git.object_read_env(), replace_env=True,
                            program=reads.program) if nested else nullcontext()
    try:
        os.environ["PATH"] = os.devnull
        with scope:
            assert api.refuse_paths_outside_commit(repo.path, repo.commit, ["dir/file"]) is None
            with refused(source, "path_outside_commit") as failure:
                api.refuse_paths_outside_commit(repo.path, repo.commit, ["dir/file", "missing"])
            assert failure.value.path_index == 1
    finally:
        if previous is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = previous


def test_job_source_validates_an_injected_program_at_construction(source, tmp_path):
    reads = GitReads(source)
    invalid = ["git", 123, str(tmp_path / "missing"), str(tmp_path)]
    if os.name == "posix":
        nonexecutable = tmp_path / "not-executable"
        nonexecutable.write_bytes(b"fixture\n")
        nonexecutable.chmod(0o600)
        invalid.append(str(nonexecutable))
    for program in invalid:
        with refused(source, "invalid_input"):
            source.JobSource(run=reads.run, object_read_argv=team_git.object_read_argv,
                             object_read_env=team_git.object_read_env, child_environment=lambda env, _: env,
                             program=program)
    assert reads.commands == []


def test_job_source_keeps_the_injected_program_when_path_changes(source, repo):
    make_store(repo.path)
    reads = GitReads(source)
    folder = repo.parent / "owner-bin"
    folder.mkdir()
    selected = folder / "git"
    selected.write_text(f'#!/bin/sh\nexec {shlex.quote(reads.program)} "$@"\n', encoding="utf-8")
    selected.chmod(0o700)
    original_cwd = Path.cwd()
    previous_root = pathlookup.ordinary_root.get()
    previous_path = os.environ.get("PATH")
    with _temporary_environment("PATH"):
        with bound_ordinary_root(repo.path):
            os.environ["PATH"] = str(folder)
            api = source.JobSource(run=reads.run, object_read_argv=team_git.object_read_argv,
                                   object_read_env=team_git.object_read_env, child_environment=lambda env, _: env,
                                   program=str(selected))
            os.environ["PATH"] = os.devnull
            assert api.refuse_paths_outside_commit(repo.path, repo.commit, ["dir/file"]) is None
    assert pathlookup.ordinary_root.get() == previous_root
    assert Path.cwd() == original_cwd
    assert os.environ.get("PATH") == previous_path


@contextmanager
def _temporary_environment(*names):
    saved = {name: os.environ.get(name) for name in names}
    try:
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def test_job_source_requires_an_injected_program_without_executing_path(source, repo):
    make_store(repo.path)
    reads = GitReads(source)
    controller = repo.parent / "controller"
    controller.mkdir()
    git(controller, "init", "-q")
    folder = repo.path / "bin"
    folder.mkdir()
    marker = repo.path / "invoked"
    candidate = folder / "git"
    candidate.write_text(f"#!/bin/sh\nprintf invoked > {shlex.quote(str(marker))}\n", encoding="utf-8")
    candidate.chmod(0o700)
    original_cwd = Path.cwd()
    previous_root = pathlookup.ordinary_root.get()
    previous_path = os.environ.get("PATH")
    try:
        with bound_ordinary_root(controller):
            with _temporary_environment("PATH"):
                os.chdir(controller)
                os.environ["PATH"] = str(folder)
                with refused(source, "invalid_input"):
                    source.JobSource(run=reads.run, object_read_argv=team_git.object_read_argv,
                                     object_read_env=team_git.object_read_env, child_environment=lambda env, _: env)
    finally:
        os.chdir(original_cwd)
        assert not marker.exists()
    assert pathlookup.ordinary_root.get() == previous_root
    assert Path.cwd() == original_cwd
    assert os.environ.get("PATH") == previous_path


def writable_exports(*targets):
    for directory in targets:
        for current, _, _ in os.walk(directory):
            Path(current).chmod(0o700)


@pytest.mark.usefixtures("supported_export")
def test_export_missing_blob_retry_and_parity(source, repo, service):
    make_store(repo.path)
    api, reads = service
    target = repo.parent / "output"
    location, saved = remove_blob(repo)
    with refused(source, "missing_object"):
        api.export_commit(repo.path, repo.commit, repo.tree, target)
    assert set(repo.parent.iterdir()) == {repo.path}
    assert not any("fetch" in argv or "--batch" in argv for argv in reads.commands)
    location.write_bytes(saved)
    record = api.export_commit(repo.path, repo.commit, repo.tree, target, git_stub=True)
    comparison = repo.parent / "legacy"
    try:
        assert record == legacy.export_commit(repo.path, repo.commit, repo.tree, comparison, git_stub=True)
        assert snapshot(target) == snapshot(comparison)
        assert (target / "dir/file").stat().st_mode & 0o777 == 0o444
        assert target.stat().st_mode & 0o777 == 0o555
    finally:
        writable_exports(target, comparison)


def test_partial_clone_refused_before_object_reads(source, repo, service):
    api, reads = service
    git(repo.path, "config", "remote.fixture.promisor", "true")
    git(repo.path, "config", "remote.fixture.url", "ext::false")
    with refused(source, "partial_clone"):
        api.refuse_paths_outside_commit(repo.path, repo.commit, ["."])
    assert len(reads.commands) == 2 and all("config" in argv for argv in reads.commands)
    git(repo.path, "config", "remote.fixture.promisor", "false")
    assert api.refuse_paths_outside_commit(repo.path, repo.commit, ["."]) is None


def test_unsupported_platform_has_typed_refusal(source, tmp_path, service, monkeypatch):
    api, reads = service
    monkeypatch.setattr(source_module, "_witness_descriptor_supported", lambda: False)
    monkeypatch.setattr(source_module, "descriptor_supported", lambda: False)
    monkeypatch.setattr(source_module, "open_directory", lambda *_a, **_kw: pytest.fail("opened checkout"))
    for witness in (api.uncommitted_content, api.source_state, api.source_digest):
        with refused(source, "unsupported_platform"):
            witness(tmp_path.resolve())
    with refused(source, "unsupported_platform"):
        api.export_commit(tmp_path.resolve(), "0" * 40, "0" * 40, tmp_path.resolve() / "output")
    assert reads.commands == []


@pytest.mark.parametrize("backend", ["native", "darwin", "unknown", "disabled"])
def test_export_requires_sealed_publication(source, tmp_path, monkeypatch, backend):
    if backend == "native":
        operations = (storage_confined.descriptor_supported()
                      and {os.readlink, os.rmdir, os.symlink} <= os.supports_dir_fd
                      and os.scandir in os.supports_fd and hasattr(os, "fchmod") and hasattr(os, "O_NONBLOCK"))
        assert source.descriptor_supported() is (sys.platform == "linux" and operations)
        if source.descriptor_supported():
            return
    elif backend == "disabled":
        monkeypatch.setattr(source_module, "descriptor_supported", lambda: False)
    else:
        monkeypatch.setattr(source_module, "sys", SimpleNamespace(platform=backend))

    calls = []

    def unexpected(*args, **kwargs):
        calls.append(True)
        pytest.fail("used a port or opened the destination before admission")

    api = source.JobSource(run=unexpected, object_read_argv=unexpected, object_read_env=unexpected,
                           child_environment=unexpected, program=sys.executable)
    monkeypatch.setattr(source_module, "open_directory", unexpected)
    root = tmp_path.resolve()
    existing = root / "occupied"
    existing.mkdir()
    sentinel = existing / "sentinel"
    sentinel.write_bytes(b"keep")
    alternate = root / "nested"
    alternate.mkdir()

    def inventory():
        return {p: (s.st_dev, s.st_ino, s.st_mode, s.st_mtime_ns) for p in (root, *root.rglob("*"))
                for s in (p.lstat(),)}

    before = inventory()
    cases = [(target, oid, stub) for target in (existing, root / "absent", alternate / "out")
             for oid in ("a" * 40, "invalid") for stub in (False, True)]

    def denied(case):
        target, oid, stub = case
        with refused(source, "unsupported_platform") as caught:
            api.export_commit(root / "missing", oid, oid, target, stub)
        assert caught.value.as_dict() == {
            "status": "refused", "reason": "unsupported_platform", "code": 1,
            "next_action": "Use a host with descriptor-relative no-follow operations.",
        }
        assert caught.value.path is None and caught.value.path_index is None

    for case in cases:
        denied(case)
        denied(case)
    ready = Barrier(2, timeout=5)

    def concurrent(case):
        ready.wait()
        denied(case)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(concurrent, cases, timeout=10))
    assert not calls
    assert inventory() == before
    assert sentinel.read_bytes() == b"keep"
    assert not list(alternate.iterdir())


def test_witness_qualifies_read_capabilities_independently_of_export(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    monkeypatch.setattr(source_module, "descriptor_supported", lambda: False)
    assert api.uncommitted_content(repo.path)[1] == 0
    assert api.source_state(repo.path)["source_revision"] == repo.commit
    assert api.source_digest(repo.path)[1]["commit"] == repo.commit
    assert api.refuse_paths_outside_commit(repo.path, repo.commit, ["dir/file"]) is None
    with refused(source, "unsupported_platform"):
        api.export_commit(repo.path, repo.commit, repo.tree, repo.parent / "output")


def test_symlink_swap_does_not_witness_outside_file(source, repo, service):
    make_store(repo.path)
    api, reads = service
    dirty_dir = repo.path / "dir"
    (dirty_dir / "file").write_bytes(b"dirty\n")
    outside = repo.parent / "outside"
    outside.mkdir()
    (outside / "file").write_bytes(b"private\n")
    saved = repo.parent / "saved"

    def swap(checkout, argv):
        if "ls-files" in argv:
            dirty_dir.rename(saved)
            symlink_or_skip(outside, dirty_dir, target_is_directory=True)

    reads.override = swap
    with refused(source, "unsafe_checkout_entry"):
        api.uncommitted_content(repo.path)
    assert (outside / "file").read_bytes() == b"private\n"
    dirty_dir.unlink()
    saved.rename(dirty_dir)
    reads.override = None
    assert api.uncommitted_content(repo.path) == legacy.uncommitted_content(repo.path)


def test_invalid_status_and_timeout_refuse_then_retry(source, repo, service):
    make_store(repo.path)
    api, reads = service
    dirty(repo)

    def malformed(checkout, argv):
        if "status" in argv:
            return 0, b"R  renamed\0"

    reads.override = malformed
    with refused(source, "git_protocol"):
        api.uncommitted_content(repo.path)

    def timed_out(checkout, argv):
        raise source.GitReadError("timeout")

    reads.override = timed_out
    with refused(source, "git_timeout"):
        api.source_digest(repo.path)
    reads.override = None
    assert api.source_digest(repo.path) == legacy.source_digest(str(repo.path))


def test_submodule_scans_share_caller_deadline(source, tmp_path, monkeypatch):
    checkout = make_store(tmp_path)
    left, right, base = "1" * 40, "2" * 40, "3" * 40
    normal = b"100644 normal\0"
    gitlink = b"160000 blocked\0"
    state = local()
    both_at_index = Barrier(2, timeout=10)
    rows = source._rows
    budget = source._READ_SECONDS

    def observe_rows(raw, *args):
        index_scan = state.commands[-1:] == ["ls-files"] and not args
        for row in rows(raw, *args):
            if index_scan and state.expire == "row" and row.startswith(b"160000 "):
                state.elapsed = budget
            yield row
        if index_scan and state.expire == "completion":
            state.elapsed = budget

    monkeypatch.setattr(source_module, "time", SimpleNamespace(monotonic=lambda: state.elapsed))
    monkeypatch.setattr(source_module, "_rows", observe_rows)
    monkeypatch.setattr(source_module, "apply_owner_policy", lambda env, *_args, **_options: env)

    def run(_checkout, argv, _env, *, timeout, limit, stdin):
        command = argv[0]
        state.commands.append(command)
        if command in ("status", "config"):
            state.elapsed += 10
            return int(command == "config"), b""
        if command == "rev-parse":
            return 0, right.encode("ascii") + b"\n"
        if command == "merge-base":
            return 0, base.encode("ascii") + b"\n"
        if command == "ls-files":
            assert timeout == budget - 10
            if state.concurrent:
                both_at_index.wait()
            if state.expire == "reply":
                state.elapsed = budget + 1
            return 0, state.index
        assert command in ("ls-tree", "diff-tree")
        return 0, b""

    def read_env(overrides, *, inherit_config):
        return team_git.object_read_env(overrides, inherit_config=inherit_config, environ={})

    api = source.JobSource(run=run, object_read_argv=lambda *args: args,
                           object_read_env=read_env, child_environment=lambda env, _: env,
                           program=sys.executable)

    def scan(call, index=b"", *, expire=None, concurrent=False):
        state.elapsed, state.expire = 0, expire
        state.index, state.concurrent = index, concurrent
        state.commands = []
        return call()

    def witness():
        return api.uncommitted_content(checkout)

    def preflight():
        return api.merge_refusals(checkout, left, right)

    clean = ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 0)
    for call, success in ((witness, clean), (preflight, None)):
        assert scan(call) == success
        for phase, index in (("reply", b""), ("row", normal + gitlink), ("completion", normal)):
            with refused(source, "git_timeout"):
                scan(call, index, expire=phase)
            assert state.commands[-1:] == ["ls-files"]
            assert scan(call) == success
        with refused(source, "submodule"):
            scan(call, gitlink)

    def late_witness():
        with refused(source, "git_timeout"):
            scan(witness, expire="reply", concurrent=True)
        assert state.commands[-1:] == ["ls-files"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        expired = pool.submit(late_witness)
        timely = pool.submit(scan, preflight, concurrent=True)
        expired.result(timeout=10)
        assert timely.result(timeout=10) is None


@pytest.mark.usefixtures("supported_export")
def test_lost_blob_after_listing_has_no_partial_export(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _reads = service
    target = repo.parent / "output"
    held = {}

    def blob_sizes(cwd, oids, **kwargs):
        found = gitsafe.blob_sizes(cwd, list(oids), **kwargs)
        if kwargs.get("kind", "blob") == "blob" and "saved" not in held:
            held["location"], held["saved"] = remove_blob(repo)
        return found

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=gitsafe.run, custody=gitsafe.custody, GitError=gitsafe.GitError,
        blob_sizes=blob_sizes, read_blobs=gitsafe.read_blobs,
        stream_bounded_object=gitsafe.stream_bounded_object, iter_objects=gitsafe.iter_objects))
    with refused(source, "missing_object"):
        api.export_commit(repo.path, repo.commit, repo.tree, target)
    assert set(repo.parent.iterdir()) == {repo.path}
    held["location"].write_bytes(held["saved"])
    try:
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_export_publishers_leave_one_complete_winner(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    target = repo.parent / "output"
    first = git(repo.path, "rev-parse", "HEAD:dir/file").decode().strip()
    ready = Barrier(2, timeout=10)

    def synchronized_blobs(cwd, oids, **kwargs):
        wanted = list(oids)
        if kwargs.get("kind", "blob") == "blob" and first in wanted:
            ready.wait()
        return gitsafe.read_blobs(cwd, wanted, **kwargs)

    def export():
        try:
            return api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"]
        except source.JobSourceRefusal as exc:
            return exc.reason

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=gitsafe.run, custody=gitsafe.custody, GitError=gitsafe.GitError,
        blob_sizes=gitsafe.blob_sizes, read_blobs=synchronized_blobs,
        stream_bounded_object=gitsafe.stream_bounded_object, iter_objects=gitsafe.iter_objects))
    try:
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(lambda _: export(), range(2), timeout=15))
        assert set(results) == {2, "export_exists"}
        assert snapshot(target) == {"dir/file": b"committed\n", "other": b"second blob\n"}
        assert set(repo.parent.iterdir()) == {repo.path, target}
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_symlink_escape_refusal_and_internal_link_parity(source, repo, service):
    make_store(repo.path)
    api, _ = service
    link = repo.path / "link"
    target = repo.parent / "output"
    old_target = repo.parent / "legacy"
    symlink_or_skip("../outside", link)
    git(repo.path, "add", "--", "link")
    git(repo.path, "commit", "-qm", "escaping link")
    commit = git(repo.path, "rev-parse", "HEAD").decode().strip()
    tree = git(repo.path, "rev-parse", "HEAD^{tree}").decode().strip()
    with pytest.raises(ValueError, match=r"^the commit has a symlink that leaves it"):
        legacy.export_commit(repo.path, commit, tree, old_target)
    assert old_target.is_dir()
    with refused(source, "unsafe_link") as failure:
        api.export_commit(repo.path, commit, tree, target)
    assert failure.value.path == b"link"
    assert failure.value.path_index is None
    assert failure.value.as_dict() == {
        "status": "refused", "reason": "unsafe_link", "code": 1,
        "next_action": "Choose a commit whose exported symlinks stay within the export.",
    }
    assert not target.exists()
    link.unlink()
    symlink_or_skip("dir/file", link)
    git(repo.path, "add", "--", "link")
    git(repo.path, "commit", "-qm", "confined link")
    commit = git(repo.path, "rev-parse", "HEAD").decode().strip()
    tree = git(repo.path, "rev-parse", "HEAD^{tree}").decode().strip()
    try:
        assert api.export_commit(repo.path, commit, tree, target)["entries"] == 3
        assert os.readlink(target / "link") == "dir/file"
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_size_limit_precedes_batch_open(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, reads = service
    target = repo.parent / "output"
    oid = git(repo.path, "rev-parse", "HEAD:other").strip().decode()
    lie = {"on": True}

    def blob_sizes(cwd, oids, **kwargs):
        found = gitsafe.blob_sizes(cwd, list(oids), **kwargs)
        if kwargs.get("kind", "blob") == "blob" and lie["on"] and oid in found:
            found = dict(found)
            found[oid] = 2147483649
        return found

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=gitsafe.run, custody=gitsafe.custody, GitError=gitsafe.GitError,
        blob_sizes=blob_sizes, read_blobs=gitsafe.read_blobs,
        stream_bounded_object=gitsafe.stream_bounded_object, iter_objects=gitsafe.iter_objects))
    with refused(source, "export_blob_limit"):
        api.export_commit(repo.path, repo.commit, repo.tree, target)
    assert set(repo.parent.iterdir()) == {repo.path}
    assert not any("--batch" in argv for argv in reads.commands)
    lie["on"] = False
    try:
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_measured_corrupt_object_refusal_and_recovery(source, repo, service):
    make_store(repo.path)
    api, _ = service
    location, original = remove_blob(repo)
    location.write_bytes(zlib.compress(b"blob 12\0wrong bytes\n"))
    target = repo.parent / "output"
    legacy_target = repo.parent / "legacy-output"
    try:
        assert legacy.export_commit(repo.path, repo.commit, repo.tree, legacy_target)["entries"] == 2
        assert (legacy_target / "other").read_bytes() == b"wrong bytes\n"
        with refused(source, "invalid_object"):
            api.export_commit(repo.path, repo.commit, repo.tree, target)
        assert set(repo.parent.iterdir()) == {repo.path, legacy_target}
        location.write_bytes(original)
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
        assert (target / "other").read_bytes() == b"second blob\n"
    finally:
        writable_exports(legacy_target, target)


@pytest.mark.usefixtures("supported_export")
def test_export_verifies_tree_identity_before_publication(source, repo, service):
    make_store(repo.path)
    api, _ = service
    target = repo.parent / "output"
    subtree = git(repo.path, "rev-parse", "HEAD:dir").decode().strip()
    for oid in (repo.tree, subtree):
        location = repo.path / ".git" / "objects" / oid[:2] / oid[2:]
        saved = location.read_bytes()
        frame = bytearray(zlib.decompress(saved))
        name = frame.index(b" ", frame.index(b"\0") + 1) + 1
        frame[name] ^= 1
        location.unlink()
        location.write_bytes(zlib.compress(frame))
        try:
            with refused(source, "invalid_object"):
                api.export_commit(repo.path, repo.commit, repo.tree, target)
            assert set(repo.parent.iterdir()) == {repo.path}
        finally:
            location.unlink()
            location.write_bytes(saved)
            if target.exists():
                writable_exports(target)
                shutil.rmtree(target)

    try:
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
        assert snapshot(target) == {"dir/file": b"committed\n", "other": b"second blob\n"}
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_export_streams_blob_above_the_batch_without_holding_it(
        source, tmp_path, service, monkeypatch, object_format):
    parent = make_store(tmp_path)
    if shutil.which("git") is None:
        pytest.skip("needs Git")
    checkout = parent / "repo"
    checkout.mkdir()
    try:
        git(checkout, "init", "-q", "--object-format=" + object_format)
    except subprocess.CalledProcessError as error:
        if b"unknown option" in error.stderr or b"unknown hash algorithm" in error.stderr:
            pytest.skip("Git does not support explicit " + object_format + " repositories")
        raise
    api, _ = service
    blob, target = checkout / "large", parent / "output"
    repo = SimpleNamespace(path=checkout)
    size = 134217729
    with blob.open("xb") as stream:
        stream.truncate(size)
    commit, tree = _commit(repo, "streamed blob")
    calls = _reader(monkeypatch, source)
    try:
        result = api.export_commit(checkout, commit, tree, target)
        assert result == {"commit": commit, "tree": tree, "entries": 1, "bytes": size}
        exported = target / blob.name
        assert exported.stat().st_size == size
        with exported.open("rb") as stream:
            stream.seek(-1, os.SEEK_END)
            assert stream.read(1) == b"\0"
    finally:
        writable_exports(target)
    assert not any(item[0] == "read_blobs" and item[1] == "blob" for item in calls)
    assert ("stream_bounded_object", "blob", 1) in calls


@pytest.mark.usefixtures("supported_export")
def test_public_reader_census_with_real_export(repo, service):
    from tests.unit.core.test_gitsafe import test_no_package_module_reaches_gitsafe_private_names as check_reader_census

    make_store(repo.path)
    api, _ = service
    target = repo.parent / "output"
    try:
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
        assert (target / "dir/file").read_bytes() == b"committed\n"
        check_reader_census()
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("rejection_only")
def test_measured_outside_detour_refused(source, repo, service):
    make_store(repo.path)
    api, _ = service
    symlink_or_skip("../output/dir/file", repo.path / "link")
    git(repo.path, "add", "--", "link")
    git(repo.path, "commit", "-qm", "outside detour")
    commit = git(repo.path, "rev-parse", "HEAD").decode().strip()
    tree = git(repo.path, "rev-parse", "HEAD^{tree}").decode().strip()
    target = repo.parent / "output"
    try:
        assert legacy.export_commit(repo.path, commit, tree, target)["entries"] == 3
        assert (target / "link").read_bytes() == b"committed\n"
    finally:
        writable_exports(target)
    shutil.rmtree(target)
    with refused(source, "unsafe_link"):
        api.export_commit(repo.path, commit, tree, target)
    assert set(repo.parent.iterdir()) == {repo.path}


def _reader(monkeypatch, source):
    """Count public-reader calls on this module's gitsafe binding, not the global."""
    calls = []

    def blob_sizes(cwd, oids, **kwargs):
        wanted = list(oids)
        calls.append(("blob_sizes", kwargs.get("kind", "blob"), len(wanted)))
        return gitsafe.blob_sizes(cwd, wanted, **kwargs)

    def read_blobs(cwd, oids, **kwargs):
        wanted = list(oids)
        calls.append(("read_blobs", kwargs.get("kind", "blob"), len(wanted)))
        return gitsafe.read_blobs(cwd, wanted, **kwargs)

    def run(*args, **kwargs):
        calls.append(("run", tuple(args[0]) if args else ()))
        return gitsafe.run(*args, **kwargs)

    def stream_bounded_object(cwd, oid, **kwargs):
        calls.append(("stream_bounded_object", kwargs.get("kind", "blob"), 1))
        return gitsafe.stream_bounded_object(cwd, oid, **kwargs)

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=run, custody=gitsafe.custody, GitError=gitsafe.GitError,
        blob_sizes=blob_sizes, read_blobs=read_blobs, iter_objects=gitsafe.iter_objects,
        stream_bounded_object=stream_bounded_object))
    return calls


def _commit(repo, message):
    git(repo.path, "add", "--", ".")
    git(repo.path, "commit", "-qm", message)
    return (git(repo.path, "rev-parse", "HEAD").decode().strip(),
            git(repo.path, "rev-parse", "HEAD^{tree}").decode().strip())


def _build_commit(repo, files):
    """Commit path bytes without creating those spellings on the fixture filesystem."""

    def tree(entries):
        folders, blobs = {}, []
        for path, mode, payload in entries:
            head, sep, tail = path.partition(b"/")
            if sep:
                folders.setdefault(head, []).append((tail, mode, payload))
            else:
                oid = git(repo, "hash-object", "-w", "--stdin", data=payload).decode().strip()
                blobs.append((mode.encode(), head, oid))
        rows = [(mode, name, oid, False) for mode, name, oid in blobs]
        for name, nested in folders.items():
            rows.append((b"40000", name, tree(nested), True))
        body = bytearray()
        for mode, name, oid, is_tree in sorted(rows, key=lambda row: row[1] + (b"/" if row[3] else b"")):
            body += mode + b" " + name + b"\0" + bytes.fromhex(oid)
        return git(repo, "hash-object", "-t", "tree", "-w", "--stdin", data=bytes(body)).decode().strip()

    root = tree(files)
    return git(repo, "commit-tree", root, "-m", "alias fixture").decode().strip(), root


def _probe_directory(parent):
    probe = parent / ("alias-probe-%s" % os.urandom(4).hex())
    probe.mkdir()
    return probe


def _directory_aliases(parent, first, second):
    """True when the destination treats the two directory spellings as one entry."""
    probe = _probe_directory(parent)
    try:
        os.mkdir(probe / first)
        try:
            os.mkdir(probe / second)
        except FileExistsError:
            return True
        left, right = os.stat(probe / first), os.stat(probe / second)
        return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)
    finally:
        shutil.rmtree(probe)


def _name_aliases(parent, first, second):
    """True when a symlink created as first is visible as second."""
    probe = _probe_directory(parent)
    try:
        os.symlink(".", probe / first)
        try:
            found = os.readlink(probe / second)
        except FileNotFoundError:
            return False
        return found == "."
    finally:
        shutil.rmtree(probe)


@pytest.mark.usefixtures("supported_export")
def test_export_uses_public_reader_batches_not_one_process_per_path(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    for index in range(6):
        (repo.path / ("same-%d" % index)).write_bytes(b"shared\n")
    (repo.path / "unique-a").write_bytes(b"aaa\n")
    (repo.path / "unique-b").write_bytes(b"bbb\n")
    commit, tree = _commit(repo, "many paths")
    calls = _reader(monkeypatch, source)
    target = repo.parent / "output"
    try:
        record = api.export_commit(repo.path, commit, tree, target)
    finally:
        writable_exports(target)
    facade = [item for item in calls if item[0] != "run"]
    blob_reads = [count for kind, name, count in facade if (kind, name) == ("read_blobs", "blob")]
    blob_sizes = [count for kind, name, count in facade if (kind, name) == ("blob_sizes", "blob")]
    assert blob_sizes and blob_reads
    assert sum(blob_reads) < record["entries"]
    assert max(blob_reads) < record["entries"]
    assert ("blob_sizes", "commit", 1) in facade
    assert ("read_blobs", "commit", 1) in facade
    assert not any(item[0] == "run" and tuple(item[1][:2]) == ("cat-file", "blob") for item in calls)
    assert (target / "same-0").read_bytes() == b"shared\n"
    assert record["entries"] > len(blob_reads)


@pytest.mark.usefixtures("supported_export")
def test_blob_preflight_refuses_underreported_oversize_before_read(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    oversized = repo.path / "oversized"
    ceiling = {40: 134217671, 64: 134217647}[len(repo.commit)]
    git(repo.path, "rm", "-q", "-r", "--", "dir", "other")
    with oversized.open("xb") as stream:
        stream.truncate(ceiling + 1)
    commit, tree = _commit(repo, "underreported")
    oid = git(repo.path, "rev-parse", "HEAD:oversized").decode().strip()
    real_sizes = gitsafe.blob_sizes
    state = {"size": 4}

    def blob_sizes(cwd, oids, **kwargs):
        found = real_sizes(cwd, list(oids), **kwargs)
        if kwargs.get("kind", "blob") == "blob" and state["size"] is not None and oid in found:
            found = dict(found)
            found[oid] = state["size"]
        return found

    calls = _reader(monkeypatch, source)
    monkeypatch.setattr(source_module.gitsafe, "blob_sizes", blob_sizes)
    target = repo.parent / "output"
    with refused(source, "git_protocol"):
        api.export_commit(repo.path, commit, tree, target)
    assert not target.exists()
    assert any(item[0] == "read_blobs" and item[1] == "blob" for item in calls)
    calls.clear()
    state["size"] = source_module._READ_BATCH_BYTES
    with refused(source, "invalid_object"):
        api.export_commit(repo.path, commit, tree, target)
    assert not target.exists()
    assert not any(item[0] == "read_blobs" and item[1] == "blob" for item in calls)
    assert ("stream_bounded_object", "blob", 1) in calls
    state["size"] = None
    try:
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_corrupt_commit_is_refused_before_publication(source, repo, service):
    make_store(repo.path)
    api, _ = service
    oid = repo.commit
    location = repo.path / ".git" / "objects" / oid[:2] / oid[2:]
    original = location.read_bytes()
    payload = b"tree " + b"0" * 40 + b"\n"
    location.unlink()
    location.write_bytes(zlib.compress(b"commit %d\0%s" % (len(payload), payload)))
    target = repo.parent / "output"
    try:
        with refused(source, "invalid_object"):
            api.export_commit(repo.path, repo.commit, repo.tree, target)
        assert not target.exists()
        location.unlink()
        location.write_bytes(original)
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_case_folded_paths_are_refused_and_retry_exports(source, repo, service):
    """Directory spellings collide only when the destination reports one identity."""
    make_store(repo.path)
    api, _ = service
    commit, tree = _build_commit(repo.path, [
        (b"Dir/a", "100644", b"a\n"),
        (b"dir/b", "100644", b"b\n"),
    ])
    target = repo.parent / "output"
    aliases = _directory_aliases(repo.parent, "dir", "Dir")
    try:
        if aliases:
            with refused(source, "unsafe_tree"):
                api.export_commit(repo.path, commit, tree, target)
            assert not target.exists()
        else:
            assert api.export_commit(repo.path, commit, tree, target)["entries"] == 2
            assert (target / "Dir" / "a").read_bytes() == b"a\n"
            assert (target / "dir" / "b").read_bytes() == b"b\n"
    finally:
        writable_exports(target)
        if target.exists():
            shutil.rmtree(target)
    repaired, repaired_tree = _build_commit(repo.path, [(b"Dir/a", "100644", b"a\n")])
    try:
        assert api.export_commit(repo.path, repaired, repaired_tree, target)["bytes"] > 0
        assert (target / "Dir" / "a").read_bytes() == b"a\n"
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_case_insensitive_link_escape_is_refused(source, repo, service):
    """A case alias is an escaping link only when the destination equates the names."""
    make_store(repo.path)
    api, _ = service
    commit, tree = _build_commit(repo.path, [
        (b"d", "120000", b"."),
        (b"escape", "120000", b"D/../outside"),
    ])
    target = repo.parent / "output"
    aliases = _name_aliases(repo.parent, "d", "D")
    try:
        if aliases:
            with refused(source, "unsafe_link"):
                api.export_commit(repo.path, commit, tree, target)
            assert not target.exists()
        else:
            assert api.export_commit(repo.path, commit, tree, target)["entries"] == 2
            assert os.readlink(target / "escape") == "D/../outside"
    finally:
        writable_exports(target)
        if target.exists():
            shutil.rmtree(target)
    repaired, repaired_tree = _build_commit(repo.path, [
        (b"dir/file", "100644", b"committed\n"),
        (b"escape", "120000", b"dir/file"),
    ])
    try:
        assert api.export_commit(repo.path, repaired, repaired_tree, target)["entries"] == 2
        assert os.readlink(target / "escape") == "dir/file"
        assert (target / "escape").read_bytes() == b"committed\n"
    finally:
        writable_exports(target)


def _check_attr_source_supported(repo):
    """The repository's Git 2.40 check for check-attr --source."""
    from aegis_core.team_git_snapshot import GitRefusal, attribute_version
    try:
        attribute_version(git(repo.path, "--version"))
    except GitRefusal:
        return False
    return True


def test_head_ref_accepts_unicode_line_separator_and_refuses_a_second_record(source, repo, service):
    api, reads = service
    ref = "refs/heads/line\u2028sep"
    git(repo.path, "check-ref-format", ref)
    git(repo.path, "symbolic-ref", "HEAD", ref)
    assert ref.splitlines() != [ref]
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(api.head_ref, [repo.path, repo.path])) == [ref, ref]
    assert api.head_ref(repo.path) == legacy.head_ref(repo.path) == ref
    trailing = "refs/heads/trail\u2028"
    probe = subprocess.run(["git", "check-ref-format", trailing], cwd=repo.path, capture_output=True)
    if probe.returncode == 0:
        git(repo.path, "symbolic-ref", "HEAD", trailing)
        # Legacy str.strip drops a trailing U+2028. The core record keeps it (parity exception).
        assert api.head_ref(repo.path) == trailing
        assert legacy.head_ref(repo.path) == trailing.strip()
        assert api.head_ref(repo.path) != legacy.head_ref(repo.path)
        git(repo.path, "symbolic-ref", "HEAD", ref)
        assert api.head_ref(repo.path) == ref

    def second_record(_checkout, argv):
        if "symbolic-ref" in argv:
            return 0, b"refs/heads/one\nrefs/heads/two\n"
        return None

    reads.override = second_record
    with refused(source, "git_protocol"):
        api.head_ref(repo.path)
    reads.override = None
    assert api.head_ref(repo.path) == ref


def test_merge_preflight_and_detached_head_parity(source, repo, service):
    api, _ = service
    assert api.head_ref(repo.path) == legacy.head_ref(repo.path)
    with refused(source, "merge_contained"):
        api.merge_refusals(repo.path, repo.commit, repo.commit)
    with pytest.raises(ValueError, match="already contained"):
        legacy.merge_refusals(repo.path, repo.commit, repo.commit)
    git(repo.path, "checkout", "-qb", "side")
    (repo.path / "other").write_bytes(b"side\n")
    git(repo.path, "commit", "-qam", "side")
    side = git(repo.path, "rev-parse", "HEAD").decode().strip()
    git(repo.path, "checkout", "-q", "--detach", repo.commit)
    assert api.head_ref(repo.path) is legacy.head_ref(repo.path) is None
    if _check_attr_source_supported(repo):
        assert api.merge_refusals(repo.path, repo.commit, side) is None


def _merge_graph(repo):
    def commit(label, parents):
        _, tree = _build_commit(repo.path, [(label.encode(), "100644", b"fixture\n")])
        options = [option for parent in parents for option in ("-p", parent)]
        return git(repo.path, "commit-tree", tree, "-m", label, *options).decode().strip()

    a = commit("base-a", (repo.commit,))
    b = commit("base-b", (repo.commit,))
    return commit("left", (a, b)), commit("right", (b, a)), commit("unrelated", ()), {a, b}


_MERGE_COMMANDS = (
    "config", "rev-parse", "merge-base", "ls-files", "ls-tree", "ls-tree",
    "diff-tree", "diff-tree", "diff-tree", "diff-tree", "check-attr", "check-attr",
)


@pytest.fixture
def oversized_launcher_environment():
    entries = {f"AEGIS_TEST_LAUNCHER_{index}": "fixture" for index in range(513)}
    with _temporary_environment(*entries):
        os.environ.update(entries)
        yield


@pytest.fixture
def merge_preflight(source, repo, monkeypatch):
    left, right, unrelated, bases = _merge_graph(repo)
    has_check_attr_source = _check_attr_source_supported(repo)
    startup = {}
    if os.name == "nt":
        startup = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP") if key in os.environ}
    state = local()
    both_entered = Barrier(2, timeout=10)
    rows, oid = source._rows, source._OID

    def expire():
        state.elapsed += 120

    def check_oid(raw):
        match = oid.fullmatch(raw)
        if match and state.reduction == "merge-base" and state.completed[:1] == ("merge-base",):
            expire()
        return match

    def observe_rows(raw, *args):
        command = state.completed[0]
        for index, row in enumerate(rows(raw, *args)):
            # Attribute rows are path, name, value for each of filter and merge.
            first_path = 5 if command == "check-attr" else 0
            if state.reduction == command and index == first_path:
                expire()
            yield row
        if state.reduction == "name-screen" and state.completed[:5] == (
                "check-attr", "-z", "--stdin", "--source", right):
            expire()

    monkeypatch.setattr(source_module, "time", SimpleNamespace(monotonic=lambda: state.elapsed))
    monkeypatch.setattr(source_module, "_OID", SimpleNamespace(fullmatch=check_oid))
    monkeypatch.setattr(source_module, "_rows", observe_rows)

    def run(checkout, argv, env, *, timeout, limit, stdin):
        args = tuple(argv[len(team_git.object_read_argv()):])
        command = args[0]
        state.calls.append(args)
        state.timeouts.append(timeout)
        if state.concurrent and command == "config":
            both_entered.wait()
        state.elapsed += 120 if command == state.expire else state.cost
        state.completed = args
        if command in state.overrides:
            return state.overrides[command]
        if command == "check-attr" and not has_check_attr_source:
            # Emulate only the transport feature absent on Git older than 2.40.
            attrs = (path + b"\0filter\0unspecified\0" + path + b"\0merge\0text\0"
                     for path in stdin[:-1].split(b"\0"))
            return 0, b"".join(attrs)
        result = gitsafe.run(argv, checkout, timeout=timeout, stdin=stdin)
        return result.returncode, result.stdout

    def read_env(overrides, *, inherit_config):
        return team_git.object_read_env(overrides, inherit_config=inherit_config, environ=startup)

    api = source.JobSource(run=run, object_read_argv=team_git.object_read_argv,
                           object_read_env=read_env, child_environment=lambda env, _: env,
                           program=shutil.which("git"))

    def preflight(commit=left, merge=right, *, expire_at=None, cost=0, overrides=None,
                  concurrent=False, reduction=None):
        state.elapsed, state.expire, state.cost = 0, expire_at, cost
        state.overrides, state.concurrent, state.reduction = overrides or {}, concurrent, reduction
        state.completed = ()
        state.calls, state.timeouts = [], []
        return api.merge_refusals(repo.path, commit, merge)

    return SimpleNamespace(run=preflight, state=state, left=left, right=right, unrelated=unrelated, bases=bases)


def test_merge_preflight_shares_budget_and_uses_validated_bases(merge_preflight):
    preflight = merge_preflight
    state = preflight.state
    assert preflight.run(cost=9) is None
    assert tuple(args[0] for args in state.calls) == _MERGE_COMMANDS
    assert state.timeouts == [120 - 9 * index for index in range(len(_MERGE_COMMANDS))]
    assert state.calls[2] == ("merge-base", "--all", preflight.left, preflight.right)
    assert [args[-2:] for args in state.calls if args[0] == "diff-tree"] in (
        [(a, preflight.left), (a, preflight.right), (b, preflight.left), (b, preflight.right)]
        for a, b in (sorted(preflight.bases), sorted(preflight.bases, reverse=True))
    )


def test_merge_preflight_compares_distinct_nonidentity_pairs(source, merge_preflight):
    preflight = merge_preflight
    first, second = sorted(preflight.bases, reverse=True)
    repeated = (first + "\n") * 2
    topology = {"merge-base": (0, (repeated + second + "\n").encode("ascii"))}
    expected_pairs = [(base, side) for base in (first, second) for side in (preflight.left, preflight.right)]

    def pairs():
        return [args[-2:] for args in preflight.state.calls if args[0] == "diff-tree"]

    assert preflight.run(overrides=topology) is None
    assert pairs() == expected_pairs

    identity = {"merge-base": (0, repeated.encode("ascii"))}
    with refused(source, "submodule"):
        preflight.run(first, overrides={**identity, "ls-tree": (0, b"160000 blocked\0")})
    assert pairs() == []
    assert preflight.run(first, overrides=identity) is None
    assert tuple(args[0] for args in preflight.state.calls) == (*_MERGE_COMMANDS[:7], "check-attr", "check-attr")
    assert pairs() == [(first, preflight.right)]

    for tail, reason in (("invalid\n", "git_protocol"), (preflight.right + "\n", "merge_contained")):
        with refused(source, reason):
            preflight.run(overrides={"merge-base": (0, (repeated + tail).encode("ascii"))})
        assert tuple(args[0] for args in preflight.state.calls) == _MERGE_COMMANDS[:3]
    with refused(source, "git_timeout"):
        preflight.run(overrides=topology, reduction="merge-base")
    assert tuple(args[0] for args in preflight.state.calls) == _MERGE_COMMANDS[:3]

    def attempt(expire_at):
        if expire_at:
            with refused(source, "git_timeout"):
                preflight.run(overrides=topology, expire_at=expire_at, concurrent=True)
        else:
            assert preflight.run(overrides=topology, cost=9, concurrent=True) is None
        return pairs()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(attempt, ("diff-tree", None), timeout=20)) == [expected_pairs[:1], expected_pairs]
    assert preflight.run(overrides=topology) is None
    assert pairs() == expected_pairs


@pytest.mark.parametrize("case,reason", [
    ("same", "merge_contained"),
    ("ancestor", "merge_contained"),
    ("unrelated", "merge_unrelated"),
])
def test_merge_preflight_refuses_graph_and_retries(source, repo, merge_preflight, case, reason):
    preflight = merge_preflight
    commit, merge = {
        "same": (repo.commit, repo.commit),
        "ancestor": (preflight.right, repo.commit),
        "unrelated": (preflight.right, preflight.unrelated),
    }[case]
    with refused(source, reason):
        preflight.run(commit, merge)
    assert [args[0] for args in preflight.state.calls] == ["config", "rev-parse", "merge-base"]
    assert preflight.run() is None


@pytest.mark.parametrize("case,reason", [
    ("invalid-oid", "git_protocol"),
    ("missing-lf", "git_protocol"),
    ("empty-line", "git_protocol"),
    ("wrong-width", "git_protocol"),
    ("crlf", "git_protocol"),
    ("nonzero-with-output", "git_protocol"),
    ("contains-tip", "merge_contained"),
    ("no-bases", "merge_unrelated"),
    ("git-failed", "git_failed"),
])
def test_merge_preflight_refuses_extended_merge_base_input_and_retries(source, merge_preflight, case, reason):
    preflight = merge_preflight
    candidate = preflight.right.encode("ascii") + b"\n"
    other = min(preflight.bases).encode("ascii") + b"\n"
    wrong_width = b"0" * (64 if len(preflight.right) == 40 else 40) + b"\n"
    reply = {
        "invalid-oid": (0, candidate + b"invalid\n"),
        "missing-lf": (0, other + candidate[:-1]),
        "empty-line": (0, candidate + b"\n"),
        "wrong-width": (0, other + wrong_width),
        "crlf": (0, other.rstrip() + b"\r\n"),
        "nonzero-with-output": (1, candidate),
        "contains-tip": (0, other + candidate),
        "no-bases": (0, b""),
        "git-failed": (2, candidate),
    }[case]
    with refused(source, reason):
        preflight.run(preflight.right, preflight.right, overrides={"merge-base": reply})
    assert [args[0] for args in preflight.state.calls] == ["config", "rev-parse", "merge-base"]
    assert preflight.run() is None


@pytest.mark.parametrize("configured", [True, False], ids=["merge-config", "missing-commit"])
def test_merge_preflight_refuses_before_reducing_bases(source, merge_preflight, configured):
    preflight = merge_preflight
    overrides = {"config": (0, b"configured\n")} if configured else None
    with refused(source, "merge_config" if configured else "merge_commit"):
        preflight.run(preflight.right, "0" * len(preflight.right), overrides=overrides)
    assert preflight.run() is None


@pytest.mark.parametrize("command", tuple(dict.fromkeys(_MERGE_COMMANDS)))
def test_merge_preflight_times_out_at_git_read_and_retries(source, merge_preflight, command):
    preflight = merge_preflight
    with refused(source, "git_timeout"):
        preflight.run(expire_at=command)
    assert tuple(args[0] for args in preflight.state.calls) == _MERGE_COMMANDS[:_MERGE_COMMANDS.index(command) + 1]
    assert preflight.run() is None


def test_merge_preflight_reaches_git_read_with_oversized_launcher_environment(
        oversized_launcher_environment, source, merge_preflight):
    preflight = merge_preflight
    with refused(source, "git_timeout"):
        preflight.run(expire_at="diff-tree")
    assert preflight.state.calls[-1][0] == "diff-tree"
    assert preflight.run() is None


@pytest.mark.parametrize("phase,reason", [
    ("merge-base", "git_protocol"),
    ("ls-tree", "submodule"),
    ("diff-tree", "invalid_path"),
    ("check-attr", "git_protocol"),
])
@pytest.mark.parametrize("expired", [False, True], ids=["invalid", "expired"])
def test_merge_preflight_refuses_extended_input_during_reduction(source, merge_preflight, phase, reason, expired):
    preflight = merge_preflight
    raw = {
        "merge-base": min(preflight.bases).encode() + b"\ninvalid\n",
        "ls-tree": b"100644 normal\0" + b"160000 blocked\0",
        "diff-tree": b"valid\0.git\0",
        "check-attr": b"base-a\0filter\0unspecified\0base-a\0merge\0text\0",
    }[phase]
    with refused(source, "git_timeout" if expired else reason):
        preflight.run(overrides={phase: (0, raw)}, reduction=phase if expired else None)
    assert preflight.state.calls[-1][0] == phase
    assert preflight.run() is None


def test_merge_preflight_times_out_at_final_name_screen(source, merge_preflight):
    preflight = merge_preflight
    with refused(source, "git_timeout"):
        preflight.run(reduction="name-screen")
    assert preflight.state.calls[-2:] == [
        ("check-attr", "-z", "--stdin", "--source", side, "filter", "merge")
        for side in (preflight.left, preflight.right)
    ]
    assert preflight.run() is None


def test_merge_preflight_budgets_are_independent_across_threads(source, merge_preflight):
    preflight = merge_preflight

    def concurrent_attempt(expire_at):
        if expire_at:
            with refused(source, "git_timeout"):
                preflight.run(expire_at=expire_at, concurrent=True)
        else:
            assert preflight.run(cost=9, concurrent=True) is None
        return preflight.state.timeouts[0]

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(concurrent_attempt, ("diff-tree", None), timeout=20)) == [120, 120]


@pytest.fixture
def distinct_merge_paths(source, tmp_path, monkeypatch):
    left, right, base = "1" * 40, "2" * 40, "3" * 40
    state = local()
    both_entered = Barrier(2, timeout=10)
    parts = source._parts

    def validate(path, reason):
        state.validations.append(path)
        return parts(path, reason)

    rows = source._rows

    def observe_rows(raw, *args):
        for row in rows(raw, *args):
            if state.expire and state.read_second_diff and row == b"z":
                state.elapsed = source._READ_SECONDS
            yield row

    monkeypatch.setattr(source_module, "_parts", validate)
    monkeypatch.setattr(source_module, "_rows", observe_rows)
    monkeypatch.setattr(source_module, "time", SimpleNamespace(monotonic=lambda: state.elapsed))
    monkeypatch.setattr(source_module, "_MAX_ENTRIES", 2)

    def run(_checkout, argv, _env, *, timeout, limit, stdin):
        command = argv[0]
        if command == "config":
            if state.concurrent:
                both_entered.wait()
            return 1, b""
        if command == "rev-parse":
            return 0, right.encode("ascii") + b"\n"
        if command == "merge-base":
            return 0, base.encode("ascii") + b"\n"
        if command in ("ls-files", "ls-tree"):
            return 0, b""
        if command == "diff-tree":
            assert argv[-2] == base
            if argv[-1] == left:
                return 0, state.first
            assert argv[-1] == right
            state.read_second_diff = True
            return 0, state.second
        assert command == "check-attr"
        state.attributes.append((argv[4], stdin))
        return 0, (b"a\0filter\0unspecified\0a\0merge\0text\0"
                   b"z\0filter\0unspecified\0z\0merge\0text\0")

    def read_env(overrides, *, inherit_config):
        return team_git.object_read_env(overrides, inherit_config=inherit_config, environ={})

    api = source.JobSource(run=run, object_read_argv=lambda *args: args,
                           object_read_env=read_env, child_environment=lambda env, _: env,
                           program=sys.executable)

    def preflight(first, second, *, expire=False, concurrent=False):
        state.validations, state.attributes = [], []
        state.read_second_diff, state.elapsed = False, 0
        state.first, state.second = first, second
        state.expire, state.concurrent = expire, concurrent
        return api.merge_refusals(tmp_path, left, right)

    def admit(first, *, concurrent=False):
        assert preflight(first, b"z\0", concurrent=concurrent) is None
        assert state.attributes == [(left, b"a\0z\0"), (right, b"a\0z\0")]
        assert state.validations == first[:-1].split(b"\0")

    return SimpleNamespace(run=preflight, admit=admit, state=state)


@pytest.mark.parametrize("first,second,expire,reason,validations", [
    (b"z\0a\0", b"z\0.git\0", False, "git_output_limit", [b"z", b"a"]),
    (b"z\0", b"z\0.git\0", False, "invalid_path", [b"z", b".git"]),
    (b"z\0a\0", b"z\0z", False, "git_protocol", [b"z", b"a"]),
    (b"z\0a\0", b"z\0z", True, "git_timeout", [b"z", b"a"]),
], ids=["path-count", "invalid-path", "unterminated-path", "expired-duplicate"])
def test_merge_preflight_validates_each_distinct_path_once(
        source, distinct_merge_paths, first, second, expire, reason, validations):
    preflight = distinct_merge_paths
    with refused(source, reason):
        preflight.run(first, second, expire=expire)
    assert preflight.state.validations == validations
    assert preflight.state.attributes == []
    preflight.admit(b"z\0a\0")


def test_distinct_merge_paths_reaches_second_diff_with_oversized_launcher_environment(
        oversized_launcher_environment, source, distinct_merge_paths):
    preflight = distinct_merge_paths
    with refused(source, "git_timeout"):
        preflight.run(b"z\0a\0", b"z\0", expire=True)
    assert preflight.state.read_second_diff
    assert preflight.state.attributes == []
    preflight.admit(b"z\0a\0")


def test_merge_preflight_tracks_distinct_paths_independently_across_threads(distinct_merge_paths):
    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(distinct_merge_paths.admit, rows, concurrent=True) for rows in (b"z\0a\0", b"a\0z\0")]
        for attempt in attempts:
            attempt.result(timeout=10)


@pytest.mark.usefixtures("supported_export")
def test_absolute_link_must_match_the_export_root_bytewise(source, repo, service):
    """OUTPUT is a different path from output, including through a nested link."""
    make_store(repo.path)
    api, _ = service
    target = repo.parent / "output"
    root = os.fsencode(os.fspath(target))
    parent, name = root.rsplit(b"/", 1)
    assert name == b"output"
    hostile = parent + b"/OUTPUT/secret"
    symlink_or_skip(os.fsdecode(hostile), repo.path / "direct")
    symlink_or_skip("direct", repo.path / "hop")
    commit, tree = _commit(repo, "absolute aliases")
    with refused(source, "unsafe_link"):
        api.export_commit(repo.path, commit, tree, target)
    assert not target.exists()
    (repo.path / "direct").unlink()
    (repo.path / "hop").unlink()
    symlink_or_skip(os.fsdecode(root + b"/dir/file"), repo.path / "direct")
    symlink_or_skip("direct", repo.path / "hop")
    commit, tree = _commit(repo, "absolute repaired")
    try:
        assert api.export_commit(repo.path, commit, tree, target)["entries"] >= 3
        assert os.readlink(target / "direct") == os.fsdecode(root + b"/dir/file")
        assert (target / "direct").read_bytes() == b"committed\n"
        assert (target / "hop").read_bytes() == b"committed\n"
    finally:
        writable_exports(target)


def _export_os(*, fstat=os.fstat, scandir=os.scandir, mkdir=os.mkdir, write=os.write,
               rename=os.rename, rmdir=os.rmdir):
    return SimpleNamespace(
        O_RDONLY=os.O_RDONLY, O_WRONLY=os.O_WRONLY, O_DIRECTORY=os.O_DIRECTORY,
        O_NOFOLLOW=os.O_NOFOLLOW, O_CREAT=os.O_CREAT, O_EXCL=os.O_EXCL,
        path=os.path, fsencode=os.fsencode, fspath=os.fspath, open=os.open, close=os.close, write=write,
        stat=os.stat, fstat=fstat, scandir=scandir, mkdir=mkdir, fchmod=os.fchmod,
        O_NONBLOCK=os.O_NONBLOCK, readlink=os.readlink, symlink=os.symlink,
        supports_dir_fd=os.supports_dir_fd | {rmdir}, supports_fd=os.supports_fd,
        rename=rename, unlink=os.unlink, rmdir=rmdir)


@pytest.mark.usefixtures("supported_export")
@pytest.mark.parametrize("fail_removal", [False, True])
def test_sealed_export_rename_failure_and_retry(source, repo, service, fail_removal):
    make_store(repo.path)
    api, _ = service
    target = repo.parent / "output"
    sentinel = repo.parent / "sentinel"
    sentinel.write_bytes(b"untouched")
    original = sentinel.stat()
    before = set(repo.parent.iterdir())
    files = [(b"nested/dir/plain", "100644", b"plain\n"), (b"run", "100755", b"run\n"),
             (b"link", "120000", b"nested/dir/plain")]
    commit, tree = _build_commit(repo.path, files)
    stages = []

    def check_modes(parent, name):
        for part in ("", "/nested", "/nested/dir", "/run", "/.git", "/.git/refs", "/.git/objects"):
            assert stat.S_IMODE(os.stat(name + part, dir_fd=parent, follow_symlinks=False).st_mode) == 0o555
        for part in ("/nested/dir/plain", "/.git/HEAD", "/.git/config"):
            assert stat.S_IMODE(os.stat(name + part, dir_fd=parent, follow_symlinks=False).st_mode) == 0o444
        assert os.readlink(name + "/link", dir_fd=parent) == "nested/dir/plain"

    def rename(stage, name, *, src_dir_fd, dst_dir_fd):
        assert src_dir_fd == dst_dir_fd and name == target.name
        assert os.path.samestat(os.fstat(dst_dir_fd), repo.parent.stat())
        assert target.is_dir() and not list(target.iterdir())
        check_modes(src_dir_fd, stage)
        stages.append(repo.parent / stage)
        if len(stages) == 1:
            raise PermissionError(errno.EACCES, "private rename diagnostic")
        os.rename(stage, name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        check_modes(dst_dir_fd, name)

    def rmdir(name, *, dir_fd):
        if fail_removal and name == stages[0].name:
            raise OSError(errno.EIO, "private removal diagnostic")
        os.rmdir(name, dir_fd=dir_fd)

    reason = "export_cleanup" if fail_removal else "export_io"
    action = ("Inspect the owner-controlled export parent before retrying." if fail_removal
              else "Restore the owner-controlled export parent and retry.")
    try:
        with patch.object(source_module, "os", _export_os(rename=rename, rmdir=rmdir)):
            with refused(source, reason) as caught:
                api.export_commit(repo.path, commit, tree, target, git_stub=True)
            assert caught.value.as_dict() == {
                "status": "refused", "code": 1, "reason": reason, "next_action": action}
            assert len(stages) == 1
            if fail_removal:
                assert set(repo.parent.iterdir()) == before | {stages[0]}
                stages[0].rmdir()
            assert set(repo.parent.iterdir()) == before
            assert os.path.samestat(original, sentinel.stat()) and sentinel.read_bytes() == b"untouched"
            record = api.export_commit(repo.path, commit, tree, target, git_stub=True)
            assert record == {"commit": commit, "tree": tree, "entries": len(files), "git_stub": True,
                              "bytes": sum(len(data) for _, _, data in files)}
            assert len(stages) == 2 and stages[0] != stages[1]
            assert (target / "link").read_bytes() == (target / "nested/dir/plain").read_bytes() == b"plain\n"
            assert (target / "run").read_bytes() == b"run\n"
            assert (target / ".git/HEAD").read_bytes() == commit.encode() + b"\n"
            assert set(repo.parent.iterdir()) == before | {target}
            with refused(source, "export_exists"):
                api.export_commit(repo.path, commit, tree, sentinel)
            assert os.path.samestat(original, sentinel.stat()) and sentinel.stat().st_mode == original.st_mode
            assert sentinel.read_bytes() == b"untouched" and set(repo.parent.iterdir()) == before | {target}
    finally:
        writable_exports(target, *stages)


@pytest.mark.usefixtures("supported_export")
@pytest.mark.parametrize("fault", ["fstat", "scandir"])
def test_export_directory_observation_failure_refuses_then_retries(
        source, repo, service, monkeypatch, fault):
    make_store(repo.path)
    api, _ = service
    target = repo.parent / "output"
    commit, tree = _build_commit(repo.path, [
        (b"shared/a", "100644", b""),
        (b"shared/b", "100644", b""),
    ])
    real = os.fstat if fault == "fstat" else os.scandir
    failed = []

    def observe(fd):
        if not failed:
            failed.append(True)
            raise OSError("private fixture diagnostic")
        return real(fd)

    fixture_os = _export_os(fstat=observe) if fault == "fstat" else _export_os(scandir=observe)
    monkeypatch.setattr(source_module, "descriptor_supported", lambda: True)
    monkeypatch.setattr(source_module, "os", fixture_os)
    with refused(source, "unsafe_tree") as failure:
        api.export_commit(repo.path, commit, tree, target)
    assert failed
    assert "private fixture diagnostic" not in str(failure.value)
    assert not target.exists()
    assert not list(repo.parent.glob(".aegis-job-export-*"))
    try:
        assert api.export_commit(repo.path, commit, tree, target)["entries"] == 2
        assert (target / "shared" / "a").read_bytes() == b""
        assert (target / "shared" / "b").read_bytes() == b""
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
@pytest.mark.parametrize("git_stub", [False, True])
def test_export_refuses_unowned_directory_identity_then_retries(
        source, repo, service, monkeypatch, git_stub):
    make_store(repo.path)
    api, _ = service
    commit, tree = _build_commit(repo.path, [
        (b"shared/a", "100644", b""),
        (b"shared/b", "100644", b""),
    ])
    selected = b".git" if git_stub else b"shared"
    calls = []

    def mkdir(name, mode, *, dir_fd):
        if name == selected:
            calls.append(name)
            if len(calls) == (1 if git_stub else 2):
                if not git_stub:
                    os.rename(name, b"previous", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.mkdir(name, mode, dir_fd=dir_fd)
        os.mkdir(name, mode, dir_fd=dir_fd)

    target = repo.parent / "output"
    monkeypatch.setattr(source_module, "descriptor_supported", lambda: True)
    monkeypatch.setattr(source_module, "os", _export_os(mkdir=mkdir))
    with refused(source, "unsafe_tree"):
        api.export_commit(repo.path, commit, tree, target, git_stub)
    assert calls and not target.exists()
    assert not list(repo.parent.glob(".aegis-job-export-*"))
    try:
        assert api.export_commit(repo.path, commit, tree, target, git_stub)["entries"] == 2
    finally:
        writable_exports(target)


def test_normalization_aliases_follow_destination_identity(source, repo, service, request):
    """Composed and decomposed spellings collide only when the destination equates them."""
    make_store(repo.path)
    api, _ = service
    composed, decomposed = "é".encode(), "e\u0301".encode()
    commit, tree = _build_commit(repo.path, [
        (composed, "120000", b"."),
        (b"escape", "120000", decomposed + b"/../outside"),
    ])
    target = repo.parent / "output"
    aliases = _name_aliases(repo.parent, composed.decode(), decomposed.decode())
    publish = source.descriptor_supported()
    if not publish:
        request.getfixturevalue("rejection_only")
    try:
        if aliases:
            with refused(source, "unsafe_link"):
                api.export_commit(repo.path, commit, tree, target)
            assert not target.exists()
        elif publish:
            assert api.export_commit(repo.path, commit, tree, target)["entries"] == 2
            assert os.readlink(target / "escape") == (decomposed + b"/../outside").decode()
    finally:
        writable_exports(target)
        if target.exists():
            shutil.rmtree(target)
    directories, directory_tree = _build_commit(repo.path, [
        (composed + b"/a", "100644", b"a\n"),
        (decomposed + b"/b", "100644", b"b\n"),
    ])
    merged = _directory_aliases(repo.parent, composed.decode(), decomposed.decode())
    if not (publish or aliases or merged):
        pytest.skip("distinct spellings require sealed directory publication")
    try:
        if merged:
            with refused(source, "unsafe_tree"):
                api.export_commit(repo.path, directories, directory_tree, target)
            assert not target.exists()
        elif publish:
            assert api.export_commit(repo.path, directories, directory_tree, target)["entries"] == 2
            assert (target / composed.decode() / "a").read_bytes() == b"a\n"
            assert (target / decomposed.decode() / "b").read_bytes() == b"b\n"
    finally:
        writable_exports(target)


def test_corrupt_commit_is_refused_before_recipe_membership(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    location = repo.path / ".git" / "objects" / repo.commit[:2] / repo.commit[2:]
    original = location.read_bytes()
    payload = b"tree " + b"0" * 40 + b"\n"
    location.unlink()
    location.write_bytes(zlib.compress(b"commit %d\0%s" % (len(payload), payload)))
    membership = []

    def run(argv, checkout, **kwargs):
        membership.append((tuple(argv), checkout))
        return gitsafe.run(argv, checkout, **kwargs)

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=run, custody=gitsafe.custody, GitError=gitsafe.GitError,
        blob_sizes=gitsafe.blob_sizes, read_blobs=gitsafe.read_blobs))
    try:
        with refused(source, "invalid_object"):
            api.refuse_paths_outside_commit(repo.path, repo.commit, ["dir/file"])
        assert membership == []
    finally:
        if location.exists():
            location.unlink()
        location.write_bytes(original)
    assert api.refuse_paths_outside_commit(repo.path, repo.commit, ["dir/file"]) is None
    assert len(membership) == 1
    with refused(source, "path_outside_commit"):
        api.refuse_paths_outside_commit(repo.path, repo.commit, ["missing"])


@pytest.mark.parametrize("disable_export", [False, True])
def test_public_reads_stay_in_bounded_custody_for_the_checkout(source, repo, service, monkeypatch, disable_export):
    make_store(repo.path)
    api, _ = service
    foreign = repo.parent / "foreign"
    foreign.mkdir()
    git(foreign, "init", "-q")
    (foreign / "foreign").write_bytes(b"other-repo\n")
    git(foreign, "add", "--", ".")
    git(foreign, "commit", "-qm", "foreign")
    events = []

    @contextmanager
    def custody(**kwargs):
        events.append(("custody", kwargs))
        with gitsafe.custody(**kwargs):
            yield

    def blob_sizes(cwd, oids, **kwargs):
        events.append(("blob_sizes", kwargs.get("kind", "blob"), os.fspath(cwd)))
        assert events[-2][0] == "custody"
        return gitsafe.blob_sizes(cwd, list(oids), **kwargs)

    def read_blobs(cwd, oids, **kwargs):
        events.append(("read_blobs", kwargs.get("kind", "blob"), os.fspath(cwd)))
        assert events[-2][0] == "custody"
        return gitsafe.read_blobs(cwd, list(oids), **kwargs)

    def run(argv, cwd, **kwargs):
        assert events[-1][0] == "custody"
        scope = events[-1][1]
        assert scope["stdout_limit"] == 0
        assert scope["replace_env"] is True
        assert scope["env"]["GIT_CONFIG_GLOBAL"] == os.devnull
        assert "GIT_DIR" not in scope["env"]
        assert tuple(argv[-3:-1]) == ("cat-file", "-e")
        events.append(("membership", "commit", os.fspath(cwd)))
        return gitsafe.run(argv, cwd, **kwargs)

    def stream_bounded_object(cwd, oid, **kwargs):
        events.append(("stream_bounded_object", kwargs.get("kind", "blob"), os.fspath(cwd)))
        assert events[-2][0] == "custody"
        return gitsafe.stream_bounded_object(cwd, oid, **kwargs)

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=run, custody=custody, GitError=gitsafe.GitError,
        blob_sizes=blob_sizes, read_blobs=read_blobs, iter_objects=gitsafe.iter_objects,
        stream_bounded_object=stream_bounded_object))
    if disable_export:
        monkeypatch.setattr(source_module, "descriptor_supported", lambda: False)
    publish = source.descriptor_supported()
    saved = os.environ.get("GIT_DIR")
    os.environ["GIT_DIR"] = str(foreign / ".git")
    target = repo.parent / "output"
    try:
        if publish:
            assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
            assert (target / "dir/file").read_bytes() == b"committed\n"
        else:
            with refused(source, "unsupported_platform"):
                api.export_commit(repo.path, repo.commit, repo.tree, target)
            assert not events and not target.exists()
        assert api.refuse_paths_outside_commit(repo.path, repo.commit, ["dir/file"]) is None
    finally:
        if saved is None:
            os.environ.pop("GIT_DIR", None)
        else:
            os.environ["GIT_DIR"] = saved
        writable_exports(target)
    reader_events = [item for item in events if item[0] != "custody"]
    kinds = [(item[0], item[1]) for item in reader_events]
    assert ("blob_sizes", "commit") in kinds
    assert ("read_blobs", "commit") in kinds
    if publish:
        assert ("blob_sizes", "blob") in kinds
        assert ("read_blobs", "blob") in kinds
        assert ("stream_bounded_object", "tree") in kinds
    held = [item[1] for item in events if item[0] == "custody"]
    limits = [item["stdout_limit"] for item in held]
    assert limits and all(type(limit) is int and 0 <= limit <= 134217728 for limit in limits)
    assert all(item["env"].get("GIT_DIR") is None and item["env"].get("GIT_NO_REPLACE_OBJECTS") == "1"
               for item in held)
    assert all(item[2] == str(repo.path) for item in reader_events)
    assert ("membership", "commit") in kinds


@pytest.mark.usefixtures("supported_export")
@pytest.mark.parametrize("planned", [True, False])
def test_export_isolates_all_reader_children(source, repo, service, planned):
    make_store(repo.path)
    _, reads = service
    foreign = repo.parent / "foreign"
    foreign.mkdir()
    git(foreign, "init", "-q")
    ambient = {
        "OPENAI_" + "API_KEY": "synthetic-fixture",
        "GIT_DIR": str(foreign / ".git"),
        "GIT_WORK_TREE": str(foreign),
        "GIT_INDEX_FILE": str(foreign / ".git" / "index"),
        "GIT_OBJECT_DIRECTORY": str(foreign / ".git" / "objects"),
        "GIT_CONFIG_PARAMETERS": "'core.abbrev=12'",
    }
    keys = tuple(ambient)
    ambient["GIT_CONFIG_GLOBAL"] = str(foreign / ".git" / "config")
    real_git = shutil.which("git")
    observer = repo.parent / "git-observer"
    script = repo.parent / "observe_git.py"
    observations = repo.parent / "readers.log"
    script.write_text(
        "import os, sys\n"
        f"flags = [key in os.environ for key in {keys!r}]\n"
        "flags.append(os.environ.get('GIT_CONFIG_GLOBAL') != os.devnull)\n"
        "if 'cat-file' in sys.argv[1:]:\n"
        "    kind = 'size' if '--batch-check' in sys.argv[1:] else 'payload'\n"
        f"    with open({str(observations)!r}, 'a', encoding='ascii') as log:\n"
        "        log.write(kind + ' ' + ''.join('1' if present else '0' for present in flags) + '\\n')\n"
        f"os.execv({real_git!r}, [{real_git!r}, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    observer.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -I {shlex.quote(str(script))} "$@"\n',
        encoding="utf-8",
    )
    observer.chmod(0o700)
    api = source.JobSource(run=reads.run, object_read_argv=team_git.object_read_argv,
                           object_read_env=team_git.object_read_env, child_environment=lambda env, _: env,
                           program=str(observer))
    original_cwd = Path.cwd()
    previous_root = pathlookup.ordinary_root.get()
    saved = {key: os.environ.get(key) for key in (*ambient, "PATH")}
    target = repo.parent / "output"
    try:
        with _temporary_environment(*saved):
            with bound_ordinary_root(repo.path):
                os.environ.update(ambient)
                assert api.export_commit(repo.path, repo.commit, repo.tree, target, planned=planned)["entries"] == 2
                assert (target / "dir" / "file").read_bytes() == b"committed\n"
                absent = "0" * (len(keys) + 1)
                assert observations.read_text(encoding="ascii").splitlines() == [
                    "size " + absent, "payload " + absent,
                    "size " + absent, "payload " + absent,
                    "size " + absent, "payload " + absent,
                    "size " + absent, "payload " + absent,
                ]
    finally:
        writable_exports(target)
    assert pathlookup.ordinary_root.get() == previous_root
    assert Path.cwd() == original_cwd
    assert all(os.environ.get(key) == value for key, value in saved.items()), "environment was not restored"
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    assert stat.S_IMODE((target / "dir").stat().st_mode) == 0o700


@pytest.mark.usefixtures("supported_export")
def test_deadline_covers_empty_files_repeated_links_and_directory_creation(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    state = {"empty_clocks": 0, "place_clocks": 0, "create_clocks": 0,
             "in_write": False, "empty": False, "in_place": False, "in_create": False,
             "fail_empty": False}
    real_clock, real_write = source_module._clock, source_module._write_file
    real_place, real_descend = source_module._place_entry, source_module._descend

    def clock(deadline):
        if state["fail_empty"] and state["in_write"] and state["empty"]:
            raise source_module.JobSourceRefusal("git_timeout")
        if state["in_write"] and state["empty"]:
            state["empty_clocks"] += 1
        if state["in_place"] and not state["in_write"] and not state["in_create"]:
            state["place_clocks"] += 1
        if state["in_create"]:
            state["create_clocks"] += 1
        return real_clock(deadline)

    def write(parent, name, mode, data, deadline):
        state["in_write"] = True
        state["empty"] = len(data) == 0
        try:
            return real_write(parent, name, mode, data, deadline)
        finally:
            state["in_write"] = False
            state["empty"] = False

    def place(*args, **kwargs):
        state["in_place"] = True
        try:
            return real_place(*args, **kwargs)
        finally:
            state["in_place"] = False

    @contextmanager
    def descend(*args, **kwargs):
        state["in_create"] = bool(kwargs.get("create"))
        try:
            with real_descend(*args, **kwargs) as parent:
                yield parent
        finally:
            state["in_create"] = False

    monkeypatch.setattr(source_module, "_clock", clock)
    monkeypatch.setattr(source_module, "_write_file", write)
    monkeypatch.setattr(source_module, "_place_entry", place)
    monkeypatch.setattr(source_module, "_descend", descend)
    symlink_or_skip("dir/file", repo.path / "link-a")
    symlink_or_skip("dir/file", repo.path / "link-b")
    (repo.path / "nested").mkdir()
    (repo.path / "nested" / "empty").write_bytes(b"")
    commit, tree = _commit(repo, "deadline placements")
    target = repo.parent / "output"
    try:
        record = api.export_commit(repo.path, commit, tree, target)
        assert state["empty_clocks"] >= 1
        assert state["place_clocks"] >= record["entries"]
        assert state["create_clocks"] >= 1
        writable_exports(target)
        shutil.rmtree(target)
        state["fail_empty"] = True
        with refused(source, "git_timeout"):
            api.export_commit(repo.path, commit, tree, target)
        assert not target.exists()
        state["fail_empty"] = False
        assert api.export_commit(repo.path, commit, tree, target)["entries"] == record["entries"]
    finally:
        writable_exports(target)


def _loose_object(repo, kind, payload):
    raw = b"%s %d\0%s" % (kind, len(payload), payload)
    digest = hashlib.sha256(raw) if len(repo.commit) == 64 else hashlib.sha1(raw, usedforsecurity=False)
    oid = digest.hexdigest()
    path = repo.path / ".git" / "objects" / oid[:2] / oid[2:]
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    path.write_bytes(zlib.compress(raw))
    return oid


def _commit_text(tree):
    return (b"tree %s\nauthor Export <e@example> 1 +0000\ncommitter Export <e@example> 1 +0000\n\nfixture\n"
            % tree.encode("ascii"))


def _record(mode, name, oid):
    return mode + b" " + name + b"\0" + bytes.fromhex(oid)


def _hand_commit(repo, body):
    tree = _loose_object(repo, b"tree", body)
    return _loose_object(repo, b"commit", _commit_text(tree)), tree


def _blob(repo, payload):
    return git(repo.path, "hash-object", "-w", "--stdin", data=payload).decode().strip()


def _no_published(parent, target):
    assert not target.exists()
    assert not list(parent.glob(".aegis-job-export-*"))


@pytest.mark.usefixtures("supported_export")
def test_export_missing_folder_retries_after_the_object_returns(source, repo, service):
    make_store(repo.path)
    api, _ = service
    subtree = git(repo.path, "rev-parse", "HEAD:dir").decode().strip()
    location = repo.path / ".git" / "objects" / subtree[:2] / subtree[2:]
    saved = location.read_bytes()
    location.unlink()
    target = repo.parent / "output"
    try:
        with refused(source, "missing_object"):
            api.export_commit(repo.path, repo.commit, repo.tree, target)
        _no_published(repo.parent, target)
    finally:
        if location.exists():
            location.unlink()
        location.write_bytes(saved)
    try:
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
        assert (target / "dir" / "file").read_bytes() == b"committed\n"
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_export_walk_accepts_old_modes_empty_and_merged_folders(source, repo, service):
    make_store(repo.path)
    api, _ = service
    blob = _blob(repo, b"old-mode\n")
    other = _blob(repo, b"merged\n")
    commit, tree = _hand_commit(repo, _record(b"100664", b"legacy", blob))
    target = repo.parent / "output"
    try:
        record = api.export_commit(repo.path, commit, tree, target)
        assert record == {"commit": commit, "tree": tree, "entries": 1, "bytes": len(b"old-mode\n")}
        assert (target / "legacy").read_bytes() == b"old-mode\n"
        assert stat.S_IMODE((target / "legacy").stat().st_mode) == 0o444
        writable_exports(target)
        shutil.rmtree(target)
        left = _loose_object(repo, b"tree", _record(b"100644", b"a", blob))
        right = _loose_object(repo, b"tree", _record(b"100644", b"b", other))
        body = _record(b"40000", b"dir", left) + _record(b"40000", b"dir", right)
        commit, tree = _hand_commit(repo, body)
        record = api.export_commit(repo.path, commit, tree, target)
        assert record["entries"] == 2
        assert (target / "dir" / "a").read_bytes() == b"old-mode\n"
        assert (target / "dir" / "b").read_bytes() == b"merged\n"
        writable_exports(target)
        shutil.rmtree(target)
        commit, tree = _hand_commit(repo, b"")
        record = api.export_commit(repo.path, commit, tree, target)
        assert record == {"commit": commit, "tree": tree, "entries": 0, "bytes": 0}
        assert target.is_dir() and snapshot(target) == {}
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("rejection_only")
def test_export_walk_refuses_hostile_tree_records(source, repo, service):
    make_store(repo.path)
    api, _ = service
    blob = _blob(repo, b"kept\n")
    width = 32 if len(repo.commit) == 64 else 20
    cases = (
        ("submodule", _record(b"160000", b"nested", repo.commit), "submodule"),
        ("slash", _record(b"100644", b"x/y", blob), "unsafe_tree"),
        ("duplicate", _record(b"100644", b"same", blob) + _record(b"100644", b"same", blob), "unsafe_tree"),
        ("cut", b"100644 file\0" + (b"\x11" * (width - 1)), "unsafe_tree"),
    )
    target = repo.parent / "output"
    for name, body, reason in cases:
        commit, tree = _hand_commit(repo, body)
        with refused(source, reason):
            api.export_commit(repo.path, commit, tree, target)
        assert not target.exists(), name
        assert not list(repo.parent.glob(".aegis-job-export-*")), name


@pytest.mark.usefixtures("rejection_only")
def test_export_walk_stops_repeated_folders_at_the_entry_limit(source, repo, service):
    make_store(repo.path)
    api, _ = service
    current = _loose_object(repo, b"tree", b"")
    for _level in range(6):
        body = b"".join(_record(b"40000", str(index).encode("ascii"), current) for index in range(10))
        current = _loose_object(repo, b"tree", body)
    commit = _loose_object(repo, b"commit", _commit_text(current))
    target = repo.parent / "output"
    started = time.monotonic()
    with refused(source, "export_limit"):
        api.export_commit(repo.path, commit, current, target)
    assert time.monotonic() - started < 30
    _no_published(repo.parent, target)


def _walk(folders, entries):
    """Walk made-up folder objects; the root has the id 0. A row is (name, id of a folder or None)."""
    def body(rows):
        return b"".join(row if type(row) is bytes else _record(
            b"100644" if row[1] is None else b"40000", row[0], f"{row[1] or 99:040x}") for row in rows)

    def require(accepted, reason):
        if not accepted:
            raise ValueError(reason)

    bodies = {f"{number:040x}": body(rows) for number, rows in folders.items()}
    return proved_files(f"{0:040x}", lambda oid, remaining: bodies[oid], lambda: None, require,
                        entries=entries, path=4096, components=128, listing=1 << 20)


@pytest.mark.parametrize("folders", [
    {0: [(b"a", None), (b"b", None), (b"c", None), (b"d", None), b"broken"]},
    {0: [(b"a", 1), (b"b", 2), (b"c", 3), b"broken"]},
    {0: [(b"a", 1), (b"b", None), (b"c", None)], 1: [(b"d", None), (b"e", None), b"broken"]},
    {0: [(b"a", 1), (b"b", 2)], 1: [(b"c", 3), b"broken"], 2: [], 3: []},
], ids=["files", "folders", "files-of-two-objects", "folders-of-two-objects"])
def test_export_walk_keeps_no_row_beyond_the_entry_limit(folders):
    # The broken row lies behind the limit. A walk that decodes it first says unsafe_tree.
    with pytest.raises(ValueError, match="^export_limit$"):
        _walk(folders, 3)


def test_export_walk_accepts_a_tree_exactly_at_the_entry_limit():
    assert len(_walk({0: [(b"a", None), (b"b", None), (b"c", None)]}, 3)) == 3
    assert _walk({0: [(b"a", 1), (b"b", 2)], 1: [], 2: []}, 3) == []
    folders = {0: [(b"a", 1), (b"b", 1), (b"c", None)], 1: [(b"d", None)]}
    assert [row[0] for row in _walk(folders, 3)] == [b"a/d", b"b/d", b"c"]
    with pytest.raises(ValueError, match="^export_limit$"):
        _walk({0: [*folders[0], (b"e", None)], 1: folders[1]}, 3)


def _plant(location, raw):
    if location.exists():
        location.unlink()
    location.write_bytes(raw)


def _cut_after_header(saved):
    """Cut the compressed file after its header is readable and before the end."""
    raw = zlib.decompress(saved)
    header_end = raw.find(b"\0") + 1
    assert header_end > 1 and header_end < len(raw)
    decoder = zlib.decompressobj()
    produced = 0
    ready = None
    for index in range(len(saved)):
        produced += len(decoder.decompress(saved[index:index + 1]))
        if produced >= header_end:
            ready = index + 1
            break
    assert ready is not None and ready < len(saved) - 1
    middle = (ready + len(saved)) // 2
    assert ready <= middle < len(saved)
    cut = saved[:middle]
    assert len(zlib.decompressobj().decompress(cut)) >= header_end
    try:
        zlib.decompress(cut)
    except zlib.error:
        return cut
    raise AssertionError("cut compressed object is complete")


@pytest.mark.usefixtures("supported_export")
def test_streamed_blob_damage_cut_and_broken_store_keep_their_reasons(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    oid = git(repo.path, "rev-parse", "HEAD:other").decode().strip()
    location = repo.path / ".git" / "objects" / oid[:2] / oid[2:]
    saved = location.read_bytes()
    target = repo.parent / "output"
    frame = bytearray(zlib.decompress(saved))
    frame[-1] ^= 1
    # Git reports an unreadable header as missing. A header it can read, then a
    # broken stream, is git_failed. A batch file and a streamed file share that reason.
    cases = (
        (zlib.compress(bytes(frame)), "invalid_object"),
        (zlib.compress(b"blob 12\0short"), "invalid_object"),
        (b"broken", "missing_object"),
        (_cut_after_header(saved), "git_failed"),
    )
    ways = (("batch", 32), ("stream", 8))
    try:
        for way, threshold in ways:
            monkeypatch.setattr(source_module, "_READ_BATCH_BYTES", threshold)
            for raw, reason in cases:
                _plant(location, raw)
                try:
                    with refused(source, reason):
                        api.export_commit(repo.path, repo.commit, repo.tree, target)
                except AssertionError as failure:
                    failure.args = ("a %s file kept %s" % (way, failure),)
                    raise
                _no_published(repo.parent, target)
        _plant(location, saved)
        for way, threshold in ways:
            monkeypatch.setattr(source_module, "_READ_BATCH_BYTES", threshold)
            if target.exists():
                writable_exports(target)
                shutil.rmtree(target)
            assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2, way
            assert (target / "other").read_bytes() == b"second blob\n", way
            assert (target / "dir" / "file").read_bytes() == b"committed\n", way
    finally:
        _plant(location, saved)
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_streamed_reader_timeout_leaves_nothing_and_retries(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    monkeypatch.setattr(source_module, "_READ_BATCH_BYTES", 8)
    state = {"fail": True}

    def stream_bounded_object(cwd, oid, **kwargs):
        if kwargs.get("kind") == "blob" and state["fail"]:
            raise gitsafe.GitError("bounded object timed out", code="git_timeout")
        return gitsafe.stream_bounded_object(cwd, oid, **kwargs)

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=gitsafe.run, custody=gitsafe.custody, GitError=gitsafe.GitError,
        blob_sizes=gitsafe.blob_sizes, read_blobs=gitsafe.read_blobs,
        stream_bounded_object=stream_bounded_object))
    target = repo.parent / "output"
    with refused(source, "git_timeout"):
        api.export_commit(repo.path, repo.commit, repo.tree, target)
    _no_published(repo.parent, target)
    state["fail"] = False
    try:
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
        assert (target / "dir" / "file").read_bytes() == b"committed\n"
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_stream_sink_keeps_full_disk_and_deadline(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    monkeypatch.setattr(source_module, "_READ_BATCH_BYTES", 8)
    state = {"phase": "enospc", "inside": False}
    real_clock = source_module._clock

    def write(fd, data):
        if state["phase"] == "enospc":
            raise OSError(errno.ENOSPC, "no space")
        return os.write(fd, data)

    def clock(deadline):
        if state["inside"]:
            raise source_module.JobSourceRefusal("git_timeout")
        return real_clock(deadline)

    def stream_bounded_object(cwd, oid, **kwargs):
        sink = kwargs.get("sink")
        if kwargs.get("kind") == "blob" and state["phase"] == "deadline" and sink is not None:
            def armed(chunk, sink=sink):
                state["inside"] = True
                try:
                    return sink(chunk)
                finally:
                    state["inside"] = False
            kwargs = dict(kwargs, sink=armed)
        return gitsafe.stream_bounded_object(cwd, oid, **kwargs)

    monkeypatch.setattr(source_module, "descriptor_supported", lambda: True)
    monkeypatch.setattr(source_module, "os", _export_os(write=write))
    monkeypatch.setattr(source_module, "_clock", clock)
    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=gitsafe.run, custody=gitsafe.custody, GitError=gitsafe.GitError,
        blob_sizes=gitsafe.blob_sizes, read_blobs=gitsafe.read_blobs,
        stream_bounded_object=stream_bounded_object))
    target = repo.parent / "output"
    with refused(source, "export_io") as failure:
        api.export_commit(repo.path, repo.commit, repo.tree, target)
    assert "no space" not in str(failure.value)
    _no_published(repo.parent, target)
    state["phase"] = "deadline"
    with refused(source, "git_timeout"):
        api.export_commit(repo.path, repo.commit, repo.tree, target)
    _no_published(repo.parent, target)
    state["phase"] = None
    try:
        assert api.export_commit(repo.path, repo.commit, repo.tree, target)["entries"] == 2
        assert (target / "other").read_bytes() == b"second blob\n"
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_injected_sizes_honor_the_two_gibibyte_file_and_sum(source, repo, service, monkeypatch):
    make_store(repo.path)
    api, _ = service
    monkeypatch.setattr(source_module, "_READ_BATCH_BYTES", 1)
    limit = 2147483648
    state = {"plan": None, "blobs": [], "reads": []}

    def blob_sizes(cwd, oids, **kwargs):
        wanted = list(oids)
        if kwargs.get("kind") == "blob" and state["plan"] is not None:
            assert len(wanted) == len(state["plan"])
            return {oid: size for oid, size in zip(wanted, state["plan"])}
        return gitsafe.blob_sizes(cwd, wanted, **kwargs)

    def read_blobs(cwd, oids, **kwargs):
        state["reads"].append(kwargs.get("kind", "blob"))
        return gitsafe.read_blobs(cwd, list(oids), **kwargs)

    def stream_bounded_object(cwd, oid, **kwargs):
        if kwargs.get("kind") == "blob":
            state["blobs"].append(kwargs["max_bytes"])
            kwargs["sink"](b"\x00")
            return kwargs["max_bytes"]
        return gitsafe.stream_bounded_object(cwd, oid, **kwargs)

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=gitsafe.run, custody=gitsafe.custody, GitError=gitsafe.GitError,
        blob_sizes=blob_sizes, read_blobs=read_blobs,
        stream_bounded_object=stream_bounded_object))
    one_commit, one_tree = _build_commit(repo.path, [(b"only", "100644", b"x")])
    two_commit, two_tree = _build_commit(repo.path, [(b"a", "100644", b"a"), (b"b", "100644", b"b")])
    target = repo.parent / "output"
    half = limit // 2
    state["plan"] = [limit + 1]
    with refused(source, "export_blob_limit"):
        api.export_commit(repo.path, one_commit, one_tree, target)
    assert state["blobs"] == [] and "blob" not in state["reads"]
    _no_published(repo.parent, target)
    state["plan"] = [half, half + 1]
    with refused(source, "export_limit"):
        api.export_commit(repo.path, two_commit, two_tree, target)
    assert state["blobs"] == [] and "blob" not in state["reads"]
    _no_published(repo.parent, target)
    state["plan"] = [limit]
    try:
        record = api.export_commit(repo.path, one_commit, one_tree, target)
        assert record["bytes"] == limit and record["entries"] == 1
        assert state["blobs"] == [limit]
        assert (target / "only").read_bytes() == b"\x00"
        writable_exports(target)
        shutil.rmtree(target)
        state["blobs"] = []
        state["plan"] = [half, half]
        record = api.export_commit(repo.path, two_commit, two_tree, target)
        assert record["bytes"] == limit and record["entries"] == 2
        assert state["blobs"] == [half, half]
        assert (target / "a").read_bytes() == b"\x00"
        assert (target / "b").read_bytes() == b"\x00"
        assert "blob" not in state["reads"]
    finally:
        writable_exports(target)


@pytest.mark.usefixtures("supported_export")
def test_concurrent_damaged_and_good_exports_publish_only_the_good_commit(source, repo, service):
    make_store(repo.path)
    api, _ = service
    good = build_job_source_repo(repo.parent / "good")
    location = repo.path / ".git" / "objects" / repo.tree[:2] / repo.tree[2:]
    saved = location.read_bytes()
    frame = bytearray(zlib.decompress(saved))
    name = frame.index(b" ", frame.index(b"\0") + 1) + 1
    frame[name] ^= 1
    _plant(location, zlib.compress(bytes(frame)))
    bad_target = repo.parent / "bad-output"
    good_target = repo.parent / "good-output"
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            damaged = pool.submit(api.export_commit, repo.path, repo.commit, repo.tree, bad_target)
            healthy = pool.submit(api.export_commit, good.path, good.commit, good.tree, good_target)
            with refused(source, "invalid_object"):
                damaged.result(timeout=60)
            assert healthy.result(timeout=60)["entries"] == 2
        _no_published(repo.parent, bad_target)
        assert (good_target / "dir" / "file").read_bytes() == b"committed\n"
        assert (good_target / "other").read_bytes() == b"second blob\n"
    finally:
        _plant(location, saved)
        writable_exports(bad_target, good_target)
