# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Exercise exact source copies against independent snapshots and real Git stores."""
from concurrent.futures import ThreadPoolExecutor
import errno
import os
import shlex
import shutil
import stat
import subprocess
from threading import Barrier
import time
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
import zlib

import pytest

from aegis_core import gitsafe_run, team_git, team_jobs_source, team_test_copy
from aegis_core.diagnostic_messages import receipt_value
from conftest import symlink_or_skip
from tests.helpers_team_git import make_store, owned_git as git, queue_seed_env, strict_program_guard
from tests.unit.core.test_team_jobs_source import (
    _build_commit, _loose_object, _temporary_environment, build_job_source_repo, writable_exports,
)


@pytest.fixture
def private_root(tmp_path):
    strict_program_guard()
    if not team_jobs_source.descriptor_supported() or not shutil.which("git"):
        pytest.skip("needs Git and descriptor-relative exports")
    root = tmp_path.resolve()
    for key in ("HOME", "TMPDIR"):
        (root / key).mkdir()
    env = dict(PATH=os.environ["PATH"], HOME=str(root / "HOME"), TMPDIR=str(root / "TMPDIR"), LANG="C")
    with _temporary_environment(*os.environ, *env):
        os.environ.clear()
        os.environ.update(env)
        old = os.umask(0o022)
        try:
            yield root
        finally:
            os.umask(old)
            writable_exports(root)


def _locate(repo):
    def resolve(*args):
        return (repo.path / os.fsdecode(git(repo.path, "rev-parse", *args).rstrip(b"\n"))).resolve()

    repo.common = resolve("--git-common-dir")
    repo.admin = resolve("--absolute-git-dir")
    repo.index = resolve("--git-path", "index")
    return repo


def _lane(root, linked=True, packed=False):
    root.mkdir(exist_ok=True)
    repo = build_job_source_repo(root / 'project "é')
    if packed:
        git(repo.path, "gc", "--quiet")
    if linked:
        git(repo.path, "worktree", "add", "-q", "--detach", str(root / "lane"))
        repo.path = root / "lane"
    return _locate(repo)


def _inventory(repo):
    result = {}
    for root in (repo.path, repo.common, repo.admin, repo.index):
        for entry in [root, *root.rglob("*")]:
            if entry in result or not os.path.lexists(entry):
                continue
            info = entry.lstat()
            body = (os.readlink(entry) if entry.is_symlink() else
                    entry.read_bytes() if stat.S_ISREG(info.st_mode) else None)
            administration = (entry.is_relative_to(repo.common) or entry.is_relative_to(repo.admin)
                              or entry == repo.index)
            stamp = () if administration else (info.st_ino, info.st_mtime_ns, info.st_ctime_ns)
            result[entry] = info.st_mode, body, stamp
    return result


def _attempt(repo, *, work=None, barrier=None, occupied=False, **options):
    from aegis_core.team_test_copy import copy_exact

    work = work or repo.parent / uuid4().hex
    work.mkdir(mode=0o700)
    if occupied:
        (work / "git").mkdir()
    before, env = _inventory(repo), dict(os.environ)
    if barrier:
        barrier.wait(timeout=30)
    try:
        return copy_exact(repo.path, work, **options), work
    finally:
        assert _inventory(repo) == before
        assert dict(os.environ) == env


def _reject(repo, reason, action, place=None, **options):
    from aegis_core.team_test_copy import ExactCopyRefusal

    work = repo.parent / uuid4().hex
    with pytest.raises(ExactCopyRefusal) as caught:
        _attempt(repo, work=work, **options)
    error = caught.value
    assert (error.reason, error.next_action, error.place) == (reason, action, place)
    assert not os.path.lexists(work / "source")


def _oracle(repo):
    with make_store(repo.path) as store:
        return team_git.snapshot_tree(store)


_BASE = {"dir/file": b"committed\n", "other": b"second blob\n"}
_CONVERSION = ("Aegis cannot apply a configured content filter, for example for large files, or the index "
               "of this worktree is split into two files. Test a commit instead of the worktree.")


def _check(repo, files, *, executable=(), tree=None, commit=None, stub=False, barrier=None):
    expected = tree or (repo.tree if commit else _oracle(repo))
    result, work = _attempt(repo, barrier=barrier, commit=commit, tree=expected, git_stub=stub)
    assert result == {"kind": "commit" if commit else "worktree", "base": commit or repo.commit,
                      "tree": expected, "entries": len(files), "bytes": sum(map(len, files.values()))}
    source = work / "source"
    assert stat.S_IMODE(source.stat().st_mode) == 0o555
    seen = {}
    for item in source.rglob("*"):
        name = item.relative_to(source).as_posix()
        if stub and name.split("/")[0] == ".git":
            continue
        if item.is_symlink():
            seen[name] = os.fsencode(os.readlink(item))
        elif item.is_dir():
            assert any(key.startswith(name + "/") for key in files)
            assert stat.S_IMODE(item.stat().st_mode) == 0o555
        else:
            assert stat.S_IMODE(item.stat().st_mode) == (0o555 if name in executable else 0o444)
            seen[name] = item.read_bytes()
    assert seen == files
    if commit:
        assert not (work / "git").exists()
    else:
        for folder in (work / "git", work / "git/objects"):
            assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    if stub:
        dot = source / ".git"
        assert {entry.name for entry in dot.iterdir()} == {"HEAD", "config", "objects", "refs"}
        assert (dot / "objects").is_dir() and (dot / "refs").is_dir() and (dot / "config").is_file()
        head = (dot / "HEAD").read_text().rstrip("\n")
        if commit:
            assert head == commit
        else:
            env = dict(queue_seed_env(repo.path), GIT_OBJECT_DIRECTORY=str(work / "git/objects"))
            headers = git(repo.path, "cat-file", "commit", head, env=env).decode().splitlines()
            assert headers[:2] == ["tree " + expected, "parent " + repo.commit]
    return work


def _dirty_lane(repo):
    root = repo.path
    (root / "other").unlink()
    (root / "dir/file").chmod(0o755)
    changed = {"dir/file": b"edited\n", "new": b"new", ".gitignore": b"omit\n",
               "dir/.gitignore": b"nested\n", ".gitattributes": b"*.top text\n",
               "dir/.gitattributes": b"*.sub text\n"}
    for name, body in changed.items():
        (root / name).write_bytes(body)
    info = repo.common / "info"
    info.mkdir(exist_ok=True)
    (info / "attributes").write_bytes(b"*.local text\n")
    (info / "exclude").write_bytes(b"hidden\n")
    for name in ("omit", "dir/nested", "hidden"):
        (root / name).write_bytes(b"excluded")
    for name in ("one.top", "dir/two.sub", "three.local"):
        (root / name).write_bytes(b"convert\r\n")
        changed[name] = b"convert\n"
    return changed


def test_copy_snapshot_matrix(private_root):
    for linked in (True, False):
        for packed in (False, True):
            repo = _lane(private_root / uuid4().hex, linked, packed)
            _check(repo, _BASE, tree=repo.tree)
            (repo.path / "borrowed").write_bytes(b"unchanged")
            for rule in (".gitattributes", ".gitignore", "dir/.gitattributes", "dir/.gitignore"):
                (repo.path / rule).write_bytes(b"# original\n")
            git(repo.path, "add", ".")
            git(repo.path, "commit", "-qm", "borrowed")
            repo.commit = git(repo.path, "rev-parse", "HEAD").decode().strip()
            files = {**_dirty_lane(repo), "borrowed": b"unchanged"}
            _check(repo, files, executable={"dir/file"})


def _process_port(launch):
    return SimpleNamespace(**{**vars(subprocess), "Popen": launch})


def test_copy_private_stream_environment(private_root, monkeypatch):
    repo = _lane(private_root)
    files = {**_BASE, "large": b"x" * 65, "small": b"!"}
    for name in ("large", "small"):
        (repo.path / name).write_bytes(files[name])
    expected = _oracle(repo)
    large = git(repo.path, "hash-object", "--stdin", data=files["large"])
    observed = []

    def observe(args, **kwargs):
        if observed or "extensions.partialClone" in args:
            payload = os.pread(kwargs["stdin"].fileno(), 256, 0) if "--batch" in args else None
            observed.append((payload, dict(kwargs["env"])))
        return subprocess.Popen(args, **kwargs)

    monkeypatch.setattr(team_jobs_source, "_READ_BATCH_BYTES", 64)
    monkeypatch.setattr(gitsafe_run, "subprocess", _process_port(observe))
    work = _check(repo, files, tree=expected)
    alternate = '"' + "".join("\\%03o" % c for c in os.fsencode(repo.common / "objects")) + '"'
    assert any(payload == large for payload, _ in observed)
    for _, env in observed:
        assert env == dict(team_git.object_read_env(), GIT_OBJECT_DIRECTORY=str(work / "git/objects"),
                           GIT_ALTERNATE_OBJECT_DIRECTORIES=alternate)


def test_copy_split_index(private_root):
    """Git marks an entry staged again after the split, or written in the second of the index."""
    for linked in (True, False):
        for packed in (False, True):
            repo = _lane(private_root / uuid4().hex, linked, packed)
            earlier = time.time_ns() - 10 * 10**9
            for name in _BASE:
                os.utime(repo.path / name, ns=(earlier, earlier))
            git(repo.path, "update-index", "--refresh")
            git(repo.path, "update-index", "--split-index")
            _check(repo, _BASE)
            (repo.path / "other").write_bytes(b"staged again")
            git(repo.path, "add", "other")
            _reject(repo, "conversion_unavailable", _CONVERSION)
            _check(repo, _BASE, commit=repo.commit)


def test_copy_overlapping_snapshots(private_root):
    barrier = Barrier(2)
    calls = []
    for value in (b"first", b"second"):
        repo = _lane(private_root / value.decode())
        (repo.path / "other").write_bytes(value)
        calls.append((repo, {**_BASE, "other": value}, _oracle(repo)))
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = [pool.submit(_check, repo, files, tree=tree, barrier=barrier) for repo, files, tree in calls]
        for task in tasks:
            task.result(timeout=90)


_MISSING = "Name a commit that exists in this repository."
_CHANGED = "Read the tree again; the files changed after the run was asked for."
_REPAIR = "Free disk space or repair the Git repository, then retry."
_RESTED = "Files changed while Aegis copied them. Let the work in this worktree rest, then retry."
_DAMAGED = "Repair the corrupt local Git object before exporting again."


def test_copy_commit_and_stub(private_root):
    for linked in (True, False):
        for packed in (False, True):
            repo = _lane(private_root / uuid4().hex, linked, packed)
            (repo.path / "other").write_bytes(b"edited")
            for stub in (True, False):
                _check(repo, _BASE, commit=repo.commit, stub=stub)
                _check(repo, {**_BASE, "other": b"edited"}, stub=stub)


def test_copy_expectation_and_commit_names(private_root):
    for linked in (True, False):
        for packed in (False, True):
            repo = _lane(private_root / uuid4().hex, linked, packed)
            for choice in (None, repo.commit):
                _reject(repo, "tree_changed", _CHANGED, commit=choice, tree="0" * 40)
            git(repo.path, "tag", "-a", "named", "-m", "tag")
            tag = git(repo.path, "rev-parse", "named").decode().strip()
            for choice in ("", repo.commit.upper(), repo.commit[:8], "refs/heads/main", "HEAD",
                           "a" * 40, "a" * 64, tag, repo.tree, b"bad", False, "x\n" * 500):
                place = receipt_value(choice, limit=256) if type(choice) is str else None
                _reject(repo, "commit_missing", _MISSING, place, commit=choice)
    unborn = private_root / "unborn"
    unborn.mkdir()
    git(unborn, "init", "-q")
    _reject(_locate(SimpleNamespace(path=unborn, parent=private_root)), "commit_missing", _MISSING)


def test_copy_long_object_format(private_root):
    path = private_root / "long"
    path.mkdir()
    git(path, "init", "-q", "--object-format=sha256")
    (path / "a").write_bytes(b"a")
    git(path, "add", "a")
    git(path, "commit", "-qm", "long")
    repo = _locate(SimpleNamespace(path=path, parent=private_root,
                       commit=git(path, "rev-parse", "HEAD").decode().strip(),
                       tree=git(path, "rev-parse", "HEAD^{tree}").decode().strip()))
    assert len(repo.commit) == 64
    _check(repo, {"a": b"a"}, commit=repo.commit)
    _check(repo, {"a": b"a"})
    _reject(repo, "commit_missing", _MISSING, repo.commit[:40], commit=repo.commit[:40])


def test_copy_object_failures(private_root):
    repo = _lane(private_root, linked=False)
    blob = git(repo.path, "rev-parse", "HEAD:other").decode().strip()
    for oid in (blob, repo.commit):
        obj = repo.common / "objects" / oid[:2] / oid[2:]
        saved = obj.read_bytes()
        obj.unlink()
        if oid == blob:
            _reject(repo, "missing_object", "Restore the required object locally and retry the export.",
                    commit=repo.commit)
        frame = zlib.decompress(saved)
        obj.write_bytes(zlib.compress(frame[:-1] + b"!"))
        _reject(repo, "invalid_object", _DAMAGED if oid == blob else _REPAIR, commit=repo.commit)
        obj.write_bytes(saved)
    bad = _loose_object(repo, b"commit", b"tree " + b"f" * 64 + b"\n")
    _reject(repo, "git_protocol", _REPAIR, commit=bad)
    git(repo.path, "config", "remote.fixture.promisor", "true")
    _reject(repo, "partial_clone", "Use a full local repository with all required objects present.",
            commit=repo.commit)
    git(repo.path, "config", "--unset", "remote.fixture.promisor")

    def timeout(args, **kwargs):
        if initiated[0] and "cat-file" in args:
            raise subprocess.TimeoutExpired(args, 1)
        if "extensions.partialClone" in args:
            initiated[0] = True
        return subprocess.Popen(args, **kwargs)

    for lookup in (True, False):
        initiated = [lookup]
        with patch.object(gitsafe_run, "subprocess", _process_port(timeout)):
            _reject(repo, "git_timeout", _REPAIR if lookup else "Restore local Git responsiveness and retry.",
                    commit=repo.commit)
    _check(repo, _BASE, commit=repo.commit)


_LINK = "Remove this link, or let it point to a place inside the worktree by a relative path."


def test_copy_link_names(private_root):
    repo = _lane(private_root)
    symlink_or_skip("../other", repo.path / "dir/good")
    symlink_or_skip("missing", repo.path / "dir/dangling")
    files = {**_BASE, "dir/good": b"../other", "dir/dangling": b"missing"}
    _check(repo, files)
    (repo.parent / "outside").write_bytes(b"outside")
    name = "dir/bad\nname"
    link = repo.path / name
    for target in ("../../outside", "../../gone", link.name, str(repo.path / "other")):
        symlink_or_skip(target, link)
        _reject(repo, "unsafe_link", _LINK, receipt_value(name, limit=256))
        link.unlink()
    for payload in (b"", b"a" * 4097, b"bad\0target"):
        commit, _ = _build_commit(repo.path, [(b"path/link", "120000", payload)])
        _reject(repo, "unsafe_link", _LINK, commit=commit)
    _check(repo, files)


_SIZE = ("Ignore files that are not part of the project, or test a commit instead of the worktree. "
         "A worktree may have 10,000 files, 16 MiB for one file and 128 MiB for all together.")
_DISK = "Free disk space, or give your account the right to write in this folder, then retry."
_REMOVE = "Remove nested repositories, submodules and special files from the worktree, or ignore them."


def test_copy_editor_advice(private_root):
    repo = _lane(private_root)
    with _temporary_environment("EDITOR"):
        os.environ["EDITOR"] = "unprinted"
        _reject(repo, "ambient_git_environment", "Unset EDITOR in the environment, then retry.")
        _check(repo, _BASE, commit=repo.commit)
    _check(repo, _BASE)


def _git_reply(change):
    def complete(argv, code, stdout, stderr):
        return subprocess.CompletedProcess(argv, *change(argv, code, stdout), stderr)

    return SimpleNamespace(**{**vars(subprocess), "CompletedProcess": complete})


def test_copy_limits_and_conversions(private_root):
    from aegis_core.team_test_copy import MAX_WORKTREE_BYTES

    assert MAX_WORKTREE_BYTES == team_git.MAX_SNAPSHOT_BYTES
    repo = _lane(private_root)
    for change in (patch.object(team_git, "MAX_PATHS", 1), patch.object(team_git, "MAX_FILE_BYTES", 8),
                   patch.object(team_git, "MAX_SNAPSHOT_BYTES", 15)):
        with change:
            _reject(repo, "size_limit", _SIZE)
        _check(repo, _BASE)
    git(repo.path, "config", "filter.example.clean", "false")
    attrs = repo.path / ".gitattributes"
    attrs.write_bytes(b"* filter=example\n")
    _reject(repo, "conversion_unavailable", _CONVERSION)
    attrs.unlink()
    git(repo.path, "config", "--unset", "filter.example.clean")
    old = _git_reply(lambda args, code, data: (code, b"git version 2.34.1\n" if args[-1] == "version" else data))
    with patch.object(gitsafe_run, "subprocess", old):
        _reject(repo, "conversion_unavailable", "Install Git 2.40 or newer, then retry the snapshot.")
    _check(repo, _BASE)


def test_copy_disk_errors(private_root):
    repo = _lane(private_root)

    def full(fd, data):
        raise OSError(errno.ENOSPC, "write failed")

    with patch.object(team_jobs_source, "os", SimpleNamespace(**{**vars(os), "write": full})):
        _reject(repo, "export_io", _DISK)
    _check(repo, _BASE)
    failure = _git_reply(lambda args, code, data: (1 if "commit-tree" in args else code, data))
    with patch.object(gitsafe_run, "subprocess", failure):
        _reject(repo, "git_failed", _REPAIR)
    _check(repo, _BASE)
    _reject(repo, "export_io", _DISK, occupied=True)
    _check(repo, _BASE)


def test_copy_unstable_files(private_root):
    repo = _lane(private_root)
    target = repo.path / "other"
    inode = target.stat().st_ino
    seen = []

    def changed(fd):
        info = os.fstat(fd)
        if info.st_ino == inode:
            seen.append(fd)
            if len(seen) == 2:
                return SimpleNamespace(st_size=info.st_size, st_ctime_ns=info.st_ctime_ns,
                                       st_mtime_ns=info.st_mtime_ns + 1)
        return info

    def unreadable(name, flags, **kwargs):
        if name in ("other", b"other") and "dir_fd" in kwargs:
            raise PermissionError(errno.EACCES, "read failed")
        return os.open(name, flags, **kwargs)

    with patch.object(team_git, "os", SimpleNamespace(**{**vars(os), "fstat": changed})):
        _reject(repo, "worktree_changed", _RESTED)
    _check(repo, _BASE)
    platform = SimpleNamespace(**{**vars(os), "open": unreadable, "supports_dir_fd": os.supports_dir_fd | {unreadable}})
    with patch.object(team_git, "os", platform):
        _reject(repo, "path_unreadable",
                "Give your account the right to read all files of the worktree, or ignore the file, then retry.")
    _check(repo, _BASE)
    directory = repo.path / "dir"
    moved = repo.parent / "moved"
    directory.rename(moved)
    symlink_or_skip(moved, directory, target_is_directory=True)
    _reject(repo, "unsafe_path", _REMOVE)
    directory.unlink()
    moved.rename(directory)
    _check(repo, _BASE)
    target.unlink()
    os.mkfifo(target)
    _reject(repo, "unsupported_file", _REMOVE)
    target.unlink()
    target.write_bytes(_BASE["other"])
    _check(repo, _BASE)


@pytest.mark.parametrize("before", [True, False])
@pytest.mark.parametrize("linked", [True, False])
def test_copy_refuses_a_moved_head(private_root, linked, before):
    """A reset beside the snapshot moves files and HEAD; the base of the copy is then another commit's."""
    from aegis_core.team_test_copy import copy_exact, ExactCopyRefusal

    repo = _lane(private_root, linked)
    first = repo.commit
    (repo.path / "other").write_bytes(b"later")
    git(repo.path, "commit", "-qam", "later")
    later = git(repo.path, "rev-parse", "HEAD").decode().strip()
    snapshot = team_git.snapshot_tree

    def beside(store):
        if before:
            git(repo.path, "reset", "-q", "--hard", first)
            return snapshot(store)
        tree = snapshot(store)
        git(repo.path, "reset", "-q", "--soft", first)
        return tree

    work = repo.parent / uuid4().hex
    work.mkdir(mode=0o700)
    with patch.object(team_git, "snapshot_tree", beside), pytest.raises(ExactCopyRefusal) as caught:
        copy_exact(repo.path, work)
    assert (caught.value.reason, caught.value.next_action, caught.value.place) == ("worktree_changed", _RESTED, None)
    assert not os.path.lexists(work / "source")
    git(repo.path, "reset", "-q", "--hard", later)
    repo.commit = later
    _check(repo, {**_BASE, "other": b"later"})


def test_copy_ignores_checkout_git(private_root):
    repo = _lane(private_root)
    planted = repo.path / "git"
    marker = private_root / "marker"
    planted.write_text("#!/bin/sh\n: > " + shlex.quote(str(marker)) + "\nexit 1\n")
    planted.chmod(0o755)
    expected = _oracle(repo)
    with _temporary_environment("PATH"):
        os.environ["PATH"] = str(repo.path) + os.pathsep + os.environ["PATH"]
        _check(repo, {**_BASE, "git": planted.read_bytes()}, executable={"git"}, tree=expected)
        _check(repo, _BASE, commit=repo.commit)
    assert not marker.exists()


def test_copy_unsupported_export(tmp_path, monkeypatch):
    if not shutil.which("git"):
        pytest.skip("needs Git")
    repo = _locate(build_job_source_repo(tmp_path.resolve() / "repo"))
    monkeypatch.setattr(team_jobs_source, "descriptor_supported", lambda: False)
    _reject(repo, "unsupported_platform", "Use a host with descriptor-relative no-follow operations.",
            commit=repo.commit)


def test_copy_refuses_before_custody_or_scratch(tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("entered Git custody before qualifying publication")

    monkeypatch.setattr(team_jobs_source, "descriptor_supported", lambda: False)
    monkeypatch.setattr(team_test_copy, "gitsafe", SimpleNamespace(
        custody=unexpected, GitError=team_test_copy.gitsafe.GitError))
    work = tmp_path / "work"
    work.mkdir()
    for commit in (None, "a" * 40, "malformed"):
        for stub in (False, True):
            with pytest.raises(team_test_copy.ExactCopyRefusal) as caught:
                team_test_copy.copy_exact(tmp_path / "absent", work, commit=commit, git_stub=stub)
            error = caught.value
            assert (error.reason, error.next_action, error.place) == (
                "unsupported_platform", "Use a host with descriptor-relative no-follow operations.", None)
            assert list(work.iterdir()) == []


def test_copy_commit_read_budget(private_root):
    repo = _lane(private_root)

    def oversized(args, code, data):
        if "--batch-check" in args:
            return code, repo.commit.encode() + b" commit 999999999\n"
        return code, data

    with patch.object(gitsafe_run, "subprocess", _git_reply(oversized)):
        _reject(repo, "git_output_limit", _REPAIR, commit=repo.commit)
    _check(repo, _BASE, commit=repo.commit)
