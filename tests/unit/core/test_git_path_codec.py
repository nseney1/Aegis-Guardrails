"""Byte-level contracts for Git path decoding."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_core import git_path_codec, gitsafe, gitsafe_run
from aegis_core.insights import keys
from tests.conftest import symlink_or_skip


@pytest.mark.parametrize("decode", [git_path_codec.path_text, gitsafe_run.path_text], ids=["direct", "transport"])
@pytest.mark.parametrize("raw, gitfile, expected", [
    (None, False, None),
    (b"", False, ""),
    (b" leading \n", False, " leading "),
    (b"gitdir:  leading \n", True, " leading "),
    (b"trailing\n\n", False, "trailing\n"),
    (b"trailing\r\n", False, "trailing\r"),
], ids=["unavailable", "empty", "edge-spaces", "gitfile-spaces", "trailing-lf", "trailing-cr"])
def test_path_decoder_preserves_shared_results(decode, raw, gitfile, expected):
    assert decode(raw, gitfile=gitfile) == expected


@pytest.mark.parametrize("decode", [git_path_codec.path_text, gitsafe_run.path_text], ids=["direct", "transport"])
@pytest.mark.parametrize("raw, gitfile, code, message", [
    (b"private-\xff", False, "git_path_encoding", "Git path is not decodable."),
    (b"private\0path", False, "git_path_invalid", "Git path framing is invalid."),
    (b"x" * (git_path_codec.MAX_PATH_BYTES + 1), False, "git_path_limit", "Git path output exceeds its byte limit."),
    (b"gitdir: private\npath\n", True, "git_path_record_invalid", "Git path record must contain one nonempty line."),
], ids=["encoding", "nul", "limit", "embedded-lf"])
def test_path_decoder_preserves_fixed_refusals_and_recovers(decode, raw, gitfile, code, message):
    for _ in range(2):
        with pytest.raises(gitsafe.GitError) as caught:
            decode(raw, gitfile=gitfile)
        assert (caught.value.code, str(caught.value)) == (code, message)
        assert decode(b" repaired \n") == " repaired "


_UNAVAILABLE = ("git_path_unavailable", "Git metadata path is unavailable.")


def _make_special(path, kind):
    """Create a FIFO or socket without opening it. A FIFO open can block."""
    if kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("mkfifo is unavailable")
        os.mkfifo(path)
        return
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("unix sockets are unavailable")
    handle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        handle.bind(os.fspath(path))
    except OSError:
        pytest.skip("unix socket bind is unavailable")
    finally:
        handle.close()
    if not stat.S_ISSOCK(os.lstat(path).st_mode):
        pytest.skip("bound path is not a socket")


def _descriptor_set():
    proc = "/proc/self/fd"
    if not os.path.isdir(proc):
        return None
    return set(os.listdir(proc))


def _assert_marker_unavailable(marker, parent, *, alias, missing_ok):
    with pytest.raises(gitsafe.GitError) as caught:
        git_path_codec.read_marker(marker, checkout=parent, missing_ok=missing_ok)
    assert (caught.value.code, str(caught.value)) == _UNAVAILABLE
    assert caught.value.git_path_source == {".git": "gitfile", "commondir": "commondir"}.get(marker.name, "query")
    assert caught.value.marker_alias is alias
    assert caught.value.marker_file_seen is False
    assert os.fspath(parent) not in str(caught.value)


def _repeat_and_race(check):
    for _ in range(2):
        check()
    gate = Barrier(2, timeout=15)

    def run(_item):
        gate.wait()
        check()
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(run, (0, 1), timeout=30)) == [True, True]


def _block_git(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("git discovery was started")

    monkeypatch.setattr(keys, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": refuse, "common_dir": refuse}))


def _assert_insight_unavailable(workspace, source):
    with pytest.raises(gitsafe.GitError) as caught:
        keys.insight_workspace_id(workspace)
    assert (caught.value.code, str(caught.value), caught.value.git_path_source) == (*_UNAVAILABLE, source)
    assert os.fspath(workspace) not in str(caught.value)


def _identity(common, workspace):
    assert Path(workspace).is_dir()
    canon = Path(os.path.realpath(common)).as_posix() + "\x00."
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="POSIX marker descriptors are unavailable")
@pytest.mark.parametrize("kind", ["fifo", "socket"])
@pytest.mark.parametrize(("name", "source"), [(".git", "gitfile"), ("commondir", "commondir")],
                         ids=["git", "commondir"])
def test_special_marker_leaf_is_unavailable_not_missing(tmp_path, name, source, kind):
    """A FIFO or socket leaf is unavailable, including when absence would be allowed."""
    parent = tmp_path.resolve()
    marker = parent / name
    _make_special(marker, kind)
    before = _descriptor_set()

    def check():
        for missing_ok in (True, False):
            _assert_marker_unavailable(marker, parent, alias=False, missing_ok=missing_ok)

    _repeat_and_race(check)
    after = _descriptor_set()
    assert before is None or after == before
    assert (stat.S_ISFIFO if kind == "fifo" else stat.S_ISSOCK)(os.lstat(marker).st_mode)
    marker.unlink()
    marker.mkdir()
    assert git_path_codec.read_marker(marker, checkout=parent, missing_ok=True) == (None, parent)
    marker.rmdir()
    payload = b"gitdir: admin\n" if source == "gitfile" else b"common\n"
    marker.write_bytes(payload)
    for _ in range(2):
        assert git_path_codec.read_marker(marker, checkout=parent, missing_ok=True) == (payload, parent)


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="POSIX marker descriptors are unavailable")
@pytest.mark.parametrize("name", [".git", "commondir"], ids=["git", "commondir"])
def test_fifo_marker_through_alias_is_unavailable(tmp_path, name):
    """A link whose final entry is a FIFO is unavailable, not a missing marker."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo is unavailable")
    parent = tmp_path.resolve()
    target = parent / "pipe"
    marker = parent / name
    os.mkfifo(target)
    symlink_or_skip("pipe", marker)
    before = _descriptor_set()

    def check():
        for missing_ok in (True, False):
            _assert_marker_unavailable(marker, parent, alias=True, missing_ok=missing_ok)

    _repeat_and_race(check)
    after = _descriptor_set()
    assert before is None or after == before
    assert stat.S_ISLNK(os.lstat(marker).st_mode)
    assert stat.S_ISFIFO(os.lstat(target).st_mode)
    marker.unlink()
    target.unlink()
    marker.mkdir()
    assert git_path_codec.read_marker(marker, checkout=parent, missing_ok=True) == (None, parent)
    marker.rmdir()
    payload = b"common\n"
    marker.write_bytes(payload)
    for _ in range(2):
        assert git_path_codec.read_marker(marker, checkout=parent, missing_ok=True) == (payload, parent)


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="POSIX marker descriptors are unavailable")
def test_directory_marker_leaf_stays_missing(tmp_path):
    parent = tmp_path.resolve()
    marker = parent / "commondir"
    marker.mkdir()
    for _ in range(2):
        assert git_path_codec.read_marker(marker, checkout=parent, missing_ok=True) == (None, parent)


@pytest.mark.skipif(os.name != "posix", reason="special marker files need POSIX")
@pytest.mark.parametrize("kind", ["fifo", "socket"])
def test_insight_refuses_special_git_instead_of_an_outer_repository(tmp_path, monkeypatch, kind):
    """A direct FIFO or socket .git refuses insight identity and does not adopt an outer repository."""
    _block_git(monkeypatch)
    outer = tmp_path / "outer"
    inner = outer / "inner"
    inner.mkdir(parents=True)
    (inner / ".aegis").mkdir()
    (outer / ".git").mkdir()
    _make_special(inner / ".git", kind)

    def check():
        _assert_insight_unavailable(inner, "gitfile")

    _repeat_and_race(check)
    (inner / ".git").unlink()
    admin = inner / "admin"
    admin.mkdir()
    (inner / ".git").write_bytes(b"gitdir: admin\n")
    if git_path_codec.descriptor_supported():
        expected = _identity(admin, inner)
        for _ in range(2):
            assert keys.insight_workspace_id(inner) == expected


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="POSIX marker descriptors are unavailable")
def test_insight_refuses_git_symlink_to_fifo(tmp_path, monkeypatch):
    """A .git link to a FIFO refuses insight identity instead of continuing upward."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo is unavailable")
    _block_git(monkeypatch)
    outer = tmp_path / "outer"
    inner = outer / "inner"
    inner.mkdir(parents=True)
    (inner / ".aegis").mkdir()
    (outer / ".git").mkdir()
    os.mkfifo(inner / "pipe")
    symlink_or_skip("pipe", inner / ".git")

    def check():
        _assert_insight_unavailable(inner, "gitfile")

    _repeat_and_race(check)
    (inner / ".git").unlink()
    (inner / "pipe").unlink()
    admin = inner / "admin"
    admin.mkdir()
    (inner / ".git").write_bytes(b"gitdir: admin\n")
    expected = _identity(admin, inner)
    for _ in range(2):
        assert keys.insight_workspace_id(inner) == expected


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="POSIX marker descriptors are unavailable")
@pytest.mark.parametrize("alias", [False, True], ids=["direct", "link"])
def test_insight_refuses_fifo_commondir(tmp_path, monkeypatch, alias):
    """A FIFO commondir, direct or through a link, is unavailable rather than absent."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo is unavailable")
    _block_git(monkeypatch)
    root = tmp_path / "root"
    admin = root / "admin"
    admin.mkdir(parents=True)
    (root / ".aegis").mkdir()
    (root / ".git").write_bytes(b"gitdir: admin\n")
    if alias:
        os.mkfifo(admin / "pipe")
        symlink_or_skip("pipe", admin / "commondir")
    else:
        os.mkfifo(admin / "commondir")

    def check():
        _assert_insight_unavailable(root, "commondir")

    _repeat_and_race(check)
    selected = admin / "commondir"
    if alias:
        selected.unlink()
        (admin / "pipe").unlink()
    else:
        selected.unlink()
    selected.write_bytes(b"common\n")
    expected = _identity(admin / "common", root)
    for _ in range(2):
        assert keys.insight_workspace_id(root) == expected


def _git_init(path):
    path.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        ["git", "-c", "user.name=Writer", "-c", "user.email=writer@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.devnull,
         "-c", "core.fsmonitor=false", "init", "-q"],
        cwd=path, check=False, capture_output=True, timeout=15)
    result.check_returncode()


_GIT_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_CEILING_DIRECTORIES")


@contextmanager
def _quiet_git_env():
    """Drop inherited Git layout variables for one test, then put them back."""
    saved = {name: os.environ.pop(name) for name in _GIT_ENV if name in os.environ}
    try:
        yield
    finally:
        for name in _GIT_ENV:
            os.environ.pop(name, None)
        os.environ.update(saved)


def _outer_project(tmp_path):
    """A real repository around a governed project that has no repository of its own yet."""
    outer = tmp_path / "outer"
    _git_init(outer)
    project = outer / "project"
    project.mkdir()
    (project / ".aegis").mkdir()
    return outer, project


def _placed_identity(common, workspace, top):
    relative = os.path.relpath(os.path.realpath(workspace), os.path.realpath(top)).replace(os.sep, "/")
    canon = Path(os.path.realpath(common)).as_posix() + "\x00" + relative
    return hashlib.sha256(canon.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _standalone_identity(workspace):
    canon = Path(os.path.realpath(workspace)).as_posix()
    return hashlib.sha256(canon.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _remove_entry(path):
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink()
    else:
        os.rmdir(path)


def _install_entry(path, kind):
    """Replace ``path`` with a pipe, socket, file, link to itself, empty directory, or nothing."""
    _remove_entry(path)
    if kind == "removed":
        return
    if kind == "regular":
        path.write_bytes(b"gitdir: admin\n")
        return
    if kind == "loop":
        symlink_or_skip(path.name, path)
        return
    if kind == "directory":
        path.mkdir()
        return
    if kind == "pipe" and os.name != "posix":
        pytest.skip("pipes need POSIX")
    _make_special(path, "fifo" if kind == "pipe" else "socket")


def _swap_after_first_look(monkeypatch, marker, kind):
    """The module's lstat seam: the first look still sees the old entry, then it is replaced."""
    real = keys._lstat_or_none
    state = {"armed": True}

    def look(path):
        found = real(path)
        if state["armed"] and os.fspath(path) == os.fspath(marker):
            state["armed"] = False
            _install_entry(marker, kind)
        return found

    monkeypatch.setattr(keys, "_lstat_or_none", look)
    return real


def _swap_before_git(monkeypatch, marker, kind, outer):
    """The toplevel seam: replace the marker after the read and before Git is asked."""
    real_top = gitsafe.toplevel
    real_common = gitsafe.common_dir

    def toplevel(cwd):
        _install_entry(marker, kind)
        if kind == "pipe":
            worktree = os.environ.get("GIT_WORK_TREE")
            if worktree:
                return Path(os.path.realpath(worktree))
            return Path(os.path.realpath(outer))
        return real_top(cwd)

    def common_dir(cwd):
        if kind == "pipe":
            git_dir = os.environ.get("GIT_DIR")
            return Path(os.path.realpath(git_dir)) if git_dir else None
        return real_common(cwd)

    monkeypatch.setattr(keys, "gitsafe", SimpleNamespace(
        **{**vars(gitsafe), "toplevel": toplevel, "common_dir": common_dir}))


def _restore_project_marker(project):
    marker = project / ".git"
    _remove_entry(marker)
    admin = project / "admin"
    admin.mkdir()
    marker.write_bytes(b"gitdir: admin\n")
    return _identity(admin, project)


@pytest.mark.skipif(not git_path_codec.descriptor_supported(),
                    reason="the marker parent is recorded only when descriptors are available")
@pytest.mark.parametrize("origin", ["regular", "link"])
@pytest.mark.parametrize("kind", ["pipe", "socket", "directory", "removed"])
def test_insight_replaced_git_entry_does_not_adopt_an_outer_repository(tmp_path, monkeypatch, origin, kind):
    """A .git file or link replaced or removed after the first look is git_path_unavailable."""
    if kind in {"pipe", "socket"} and os.name != "posix":
        pytest.skip("special files need POSIX")
    with _quiet_git_env():
        _replaced_entry(tmp_path, monkeypatch, origin, kind)


def _replaced_entry(tmp_path, monkeypatch, origin, kind):
    _, project = _outer_project(tmp_path)
    marker = project / ".git"
    if origin == "link":
        symlink_or_skip("absent-target", marker)
    else:
        marker.write_bytes(b"gitdir: admin\n")
    real_look = _swap_after_first_look(monkeypatch, marker, kind)
    _assert_insight_unavailable(project, "gitfile")
    monkeypatch.setattr(keys, "_lstat_or_none", real_look)
    restored = _restore_project_marker(project)
    assert keys.insight_workspace_id(project) == restored


@pytest.mark.skipif(not git_path_codec.descriptor_supported(),
                    reason="the marker parent is recorded only when descriptors are available")
@pytest.mark.parametrize("changed, kind", [
    *((".git", kind) for kind in ("pipe", "socket", "regular", "loop", "directory", "removed")),
    *(("store", kind) for kind in ("pipe", "regular", "removed")),
])
def test_insight_linked_git_replaced_after_the_read_does_not_adopt_an_outer_repository(
        tmp_path, monkeypatch, changed, kind):
    """The reader saw a link to a directory; what replaced either of them is neither used nor passed over."""
    if kind in {"pipe", "socket"} and os.name != "posix":
        pytest.skip("special files need POSIX")
    with _quiet_git_env():
        _, project = _outer_project(tmp_path)
        marker = project / ".git"
        (project / "store").mkdir()
        symlink_or_skip("store", marker, target_is_directory=True)
        real = git_path_codec.read_marker
        reads = []

        def read(path, **options):
            found = real(path, **options)
            if not reads and os.fspath(path) == os.fspath(marker):
                reads.append(found[0])
                _install_entry(project / changed, kind)
            return found

        monkeypatch.setattr(git_path_codec, "read_marker", read)
        _assert_insight_unavailable(project, "gitfile")
        assert reads == [None]
        monkeypatch.setattr(git_path_codec, "read_marker", real)
        restored = _restore_project_marker(project)
        assert keys.insight_workspace_id(project) == restored


@pytest.mark.parametrize("moved, change", [(".git", "other"), (".git", "removed"), ("middle", "other")])
def test_insight_linked_directory_must_stay_the_one_that_was_seen(tmp_path, monkeypatch, moved, change):
    """The directory is resolved and then looked at; a link that moves in between is unavailable."""
    with _quiet_git_env():
        _, project = _outer_project(tmp_path)
        marker = project / ".git"
        for name in ("store", "other"):
            (project / name).mkdir()
        if moved == "middle":
            symlink_or_skip("middle", marker, target_is_directory=True)
        symlink_or_skip("store", project / moved, target_is_directory=True)
        moves = []

        def realpath(path, **options):
            found = os.path.realpath(path, **options)
            if not moves and os.fspath(path) == os.fspath(marker):
                moves.append(change)
                _remove_entry(project / moved)
                if change == "other":
                    symlink_or_skip("other", project / moved, target_is_directory=True)
            return found

        path = SimpleNamespace(**{**vars(os.path), "realpath": realpath})
        monkeypatch.setattr(keys, "os", SimpleNamespace(**{**vars(os), "path": path}))
        _assert_insight_unavailable(project, "gitfile")
        assert moves == [change]
        monkeypatch.setattr(keys, "os", os)
        restored = _restore_project_marker(project)
        assert keys.insight_workspace_id(project) == restored


@pytest.mark.skipif(not git_path_codec.descriptor_supported(),
                    reason="the marker walk needs descriptors")
@pytest.mark.parametrize("moved", [".git", "middle", "gitfile"])
def test_insight_marker_bytes_come_from_the_file_of_the_first_look(tmp_path, monkeypatch, moved):
    """A name leads to another gitfile only while the marker is read, and then back to the first one."""
    with _quiet_git_env():
        outer, project = _outer_project(tmp_path)
        marker = project / ".git"
        (project / "admin").mkdir()
        (project / "gitfile").write_bytes(b"gitdir: admin\n")
        symlink_or_skip("gitfile", project / "middle")
        symlink_or_skip("middle", marker)
        expected = _identity(project / "admin", project)
        assert keys.insight_workspace_id(project) == expected
        foreign, aside = project / "foreign", project / "aside"
        foreign.write_bytes(b"gitdir: " + os.fsencode(outer / ".git") + b"\n")
        real = git_path_codec.read_marker
        read = []

        def redirected(path, **options):
            if os.fspath(path) != os.fspath(marker):
                return real(path, **options)
            read.append(moved)
            os.rename(project / moved, aside)
            try:
                symlink_or_skip("foreign", project / moved)
                return real(path, **options)
            finally:
                os.unlink(project / moved)
                os.rename(aside, project / moved)

        monkeypatch.setattr(git_path_codec, "read_marker", redirected)
        _assert_insight_unavailable(project, "gitfile")
        assert read == [moved]
        monkeypatch.setattr(git_path_codec, "read_marker", real)
        assert keys.insight_workspace_id(project) == expected


def _to_outer(entry, outer):
    """Put a link to the metadata of the outer repository in the place of ``entry``."""
    if entry.is_symlink():
        entry.unlink()
    else:
        entry.rename(entry.with_name(entry.name + "-before"))
    symlink_or_skip(outer / ".git", entry, target_is_directory=True)


@pytest.mark.skipif(not git_path_codec.descriptor_supported(),
                    reason="the marker walk needs descriptors")
@pytest.mark.parametrize("moment", ["before the read", "after the read"])
@pytest.mark.parametrize("moved", ["store", "middle"])
def test_insight_link_target_must_stay_the_one_of_the_first_look(tmp_path, monkeypatch, moved, moment):
    """The .git link stays as it is; the directory behind it, or a link between them, is exchanged."""
    with _quiet_git_env():
        outer, project = _outer_project(tmp_path)
        marker = project / ".git"
        (project / "store").mkdir()
        symlink_or_skip("store", project / "middle", target_is_directory=True)
        symlink_or_skip("middle", marker, target_is_directory=True)
        assert keys.insight_workspace_id(project) == _identity(project / "store", project)
        real = git_path_codec.read_marker
        moves = []

        def read(path, **options):
            first = not moves and os.fspath(path) == os.fspath(marker)
            if first and moment == "before the read":
                moves.append(moment)
                _to_outer(project / moved, outer)
            found = real(path, **options)
            if first and moment == "after the read":
                moves.append(moment)
                _to_outer(project / moved, outer)
            return found

        monkeypatch.setattr(git_path_codec, "read_marker", read)
        _assert_insight_unavailable(project, "gitfile")
        assert moves == [moment]


@pytest.mark.parametrize("returns", [False, True], ids=["stays", "comes back"])
@pytest.mark.parametrize("linked", [False, True], ids=["directory", "link"])
def test_insight_directory_exchanged_while_it_is_resolved_is_unavailable(tmp_path, monkeypatch, linked, returns):
    """The path is resolved while an outer directory stands in for the one that was seen."""
    with _quiet_git_env():
        outer, project = _outer_project(tmp_path)
        marker = project / ".git"
        place = project / "store" if linked else marker
        place.mkdir()
        if linked:
            symlink_or_skip("store", marker, target_is_directory=True)
        moves = []

        def realpath(path, **options):
            if moves or os.fspath(path) != os.fspath(marker):
                return os.path.realpath(path, **options)
            moves.append(place)
            _to_outer(place, outer)
            found = os.path.realpath(path, **options)
            if returns:
                place.unlink()
                place.with_name(place.name + "-before").rename(place)
            assert found == os.path.realpath(outer / ".git")
            return found

        path = SimpleNamespace(**{**vars(os.path), "realpath": realpath})
        monkeypatch.setattr(keys, "os", SimpleNamespace(**{**vars(os), "path": path}))
        _assert_insight_unavailable(project, "gitfile")
        assert moves == [place]
        monkeypatch.setattr(keys, "os", os)
        if returns:
            assert keys.insight_workspace_id(project) == _identity(place, project)


@pytest.mark.skipif(not git_path_codec.descriptor_supported(),
                    reason="the marker walk needs descriptors")
@pytest.mark.parametrize("before, after", [("file", "file"), ("link to a file", "file"),
                                           ("link to a directory", "file"), ("link to a file", "directory")])
def test_insight_reads_only_the_marker_of_the_first_look(tmp_path, monkeypatch, before, after):
    """What is read must be what was found: another file or a directory in its place is unavailable."""
    with _quiet_git_env():
        outer, project = _outer_project(tmp_path)
        marker = project / ".git"
        place = marker if before == "file" else project / "store"
        (project / "admin").mkdir()
        if before == "link to a directory":
            place.mkdir()
        else:
            place.write_bytes(b"gitdir: admin\n")
        if place != marker:
            symlink_or_skip("store", marker, target_is_directory=before == "link to a directory")
        real = git_path_codec.read_marker
        moves = []

        def read(path, **options):
            if not moves and os.fspath(path) == os.fspath(marker):
                moves.append(after)
                place.rename(project / "before")
                if after == "file":
                    place.write_bytes(b"gitdir: " + os.fsencode(outer / ".git") + b"\n")
                else:
                    symlink_or_skip(outer / ".git", place, target_is_directory=True)
            return real(path, **options)

        monkeypatch.setattr(git_path_codec, "read_marker", read)
        _assert_insight_unavailable(project, "gitfile")
        assert moves == [after]


@pytest.mark.skipif(not git_path_codec.descriptor_supported(),
                    reason="the marker walk needs descriptors")
def test_insight_never_takes_a_file_for_the_git_directory(tmp_path, monkeypatch):
    """A link on the way leads to a directory only while it is read; before and after it is a file."""
    with _quiet_git_env():
        outer, project = _outer_project(tmp_path)
        marker, middle = project / ".git", project / "middle"
        for name in ("files", "directories"):
            (project / name).mkdir()
        (project / "files" / "store").write_bytes(b"gitdir: admin\n")
        symlink_or_skip(outer / ".git", project / "directories" / "store", target_is_directory=True)
        symlink_or_skip("files", middle, target_is_directory=True)
        symlink_or_skip(Path("middle", "store"), marker)
        real = git_path_codec.read_marker
        reads = []

        def lead_to(name):
            middle.unlink()
            symlink_or_skip(name, middle, target_is_directory=True)

        def read(path, **options):
            lead_to("directories")
            found = real(path, **options)
            lead_to("files")
            reads.append(found[0])
            return found

        monkeypatch.setattr(git_path_codec, "read_marker", read)
        _assert_insight_unavailable(project, "gitfile")
        assert reads == [None]


@pytest.mark.parametrize("linked", [False, True], ids=["directory", "link"])
def test_insight_accepts_a_git_directory_that_is_written_during_the_lookup(tmp_path, monkeypatch, linked):
    """Git makes and removes files in its directory all the time; that is no exchange."""
    with _quiet_git_env():
        _, project = _outer_project(tmp_path)
        marker = project / ".git"
        place = project / "store" if linked else marker
        place.mkdir()
        if linked:
            symlink_or_skip("store", marker, target_is_directory=True)
        expected, writes = _identity(place, project), []

        def realpath(path, **options):
            if os.fspath(path) == os.fspath(marker):
                writes.append(path)
                (place / ("index.lock-%d" % len(writes))).mkdir()
                os.utime(place, ns=(len(writes), len(writes)))
            return os.path.realpath(path, **options)

        path = SimpleNamespace(**{**vars(os.path), "realpath": realpath})
        monkeypatch.setattr(keys, "os", SimpleNamespace(**{**vars(os), "path": path}))
        assert keys.insight_workspace_id(project) == expected
        assert writes


@pytest.mark.parametrize("exchanged", [False, True], ids=["kept", "exchanged"])
def test_insight_follows_a_windows_junction_like_a_link(tmp_path, monkeypatch, exchanged):
    """A junction looks like a directory of its own; what it leads to decides, as with a link."""
    with _quiet_git_env():
        outer, project = _outer_project(tmp_path)
        marker = project / ".git"
        (project / "store").mkdir()
        symlink_or_skip("store", marker, target_is_directory=True)

        def lstat(path, **options):
            info = os.lstat(path, **options)
            if os.fspath(path) != os.fspath(marker):
                return info
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_dev=info.st_dev, st_ino=info.st_ino,
                                   st_reparse_tag=0xA0000003)

        def realpath(path, **options):
            if exchanged and os.fspath(path) == os.fspath(marker) and not (project / "store").is_symlink():
                _to_outer(project / "store", outer)
            return os.path.realpath(path, **options)

        path = SimpleNamespace(**{**vars(os.path), "realpath": realpath})
        monkeypatch.setattr(keys, "os", SimpleNamespace(**{**vars(os), "path": path, "lstat": lstat}))
        if exchanged:
            _assert_insight_unavailable(project, "gitfile")
        else:
            assert keys.insight_workspace_id(project) == _identity(project / "store", project)


@pytest.mark.parametrize("marker_kind", ["text", "unopenable"])
@pytest.mark.parametrize("kind", ["pipe", "removed"])
def test_insight_marker_replaced_after_read_does_not_adopt_an_outer_repository(
        tmp_path, monkeypatch, marker_kind, kind):
    """After a non-gitdir or unopenable marker is read, a later replacement is not an outer repo."""
    if os.name != "posix" and (kind == "pipe" or marker_kind == "unopenable"):
        pytest.skip("pipes and unreadable modes need POSIX")
    if marker_kind == "unopenable" and os.geteuid() == 0:
        pytest.skip("root can open a mode 0 file")
    with _quiet_git_env():
        _replaced_after_read(tmp_path, monkeypatch, marker_kind, kind)


def _replaced_after_read(tmp_path, monkeypatch, marker_kind, kind):
    outer, project = _outer_project(tmp_path)
    marker = project / ".git"
    marker.write_bytes(b"not a gitfile\n" if marker_kind == "text" else b"gitdir: admin\n")
    if marker_kind == "unopenable":
        os.chmod(marker, 0)
    _swap_before_git(monkeypatch, marker, kind, outer)
    _assert_insight_unavailable(project, "gitfile")
    if os.path.lexists(marker) and not marker.is_symlink() and not marker.is_dir():
        os.chmod(marker, 0o644)
    monkeypatch.setattr(keys, "gitsafe", gitsafe)
    restored = _restore_project_marker(project)
    assert keys.insight_workspace_id(project) == restored


@pytest.mark.parametrize("marker_kind", ["text", "unopenable"])
def test_insight_rejected_marker_without_replacement_keeps_its_answer(tmp_path, marker_kind):
    """An invalid or unopenable marker that stays in place keeps the no-repository answer."""
    if marker_kind == "unopenable" and (os.name != "posix" or os.geteuid() == 0):
        pytest.skip("unreadable modes need an unprivileged POSIX host")
    with _quiet_git_env():
        _rejected_marker(tmp_path, marker_kind)


def _rejected_marker(tmp_path, marker_kind):
    _outer, project = _outer_project(tmp_path)
    marker = project / ".git"
    marker.write_bytes(b"not a gitfile\n" if marker_kind == "text" else b"gitdir: admin\n")
    if marker_kind == "unopenable":
        os.chmod(marker, 0)
    assert keys.insight_workspace_id(project) == _standalone_identity(project)
    if marker_kind == "unopenable":
        os.chmod(marker, 0o644)
    restored = _restore_project_marker(project)
    assert keys.insight_workspace_id(project) == restored


@pytest.mark.parametrize("marker_kind", ["text", "unopenable"])
@pytest.mark.parametrize("kind", ["pipe", "removed"])
def test_insight_explicit_git_layout_keeps_its_answer_after_replacement(
        tmp_path, monkeypatch, marker_kind, kind):
    """GIT_DIR and GIT_WORK_TREE still select today's identity after the marker is replaced."""
    if os.name != "posix" and (kind == "pipe" or marker_kind == "unopenable"):
        pytest.skip("pipes and unreadable modes need POSIX")
    if marker_kind == "unopenable" and os.geteuid() == 0:
        pytest.skip("root can open a mode 0 file")
    with _quiet_git_env():
        _explicit_after_replacement(tmp_path, monkeypatch, marker_kind, kind)


def _explicit_after_replacement(tmp_path, monkeypatch, marker_kind, kind):
    outer, project = _outer_project(tmp_path)
    marker = project / ".git"
    marker.write_bytes(b"not a gitfile\n" if marker_kind == "text" else b"gitdir: admin\n")
    if marker_kind == "unopenable":
        os.chmod(marker, 0)
    os.environ["GIT_DIR"] = str(outer / ".git")
    os.environ["GIT_WORK_TREE"] = str(outer)
    expected = _placed_identity(outer / ".git", project, outer)
    _swap_before_git(monkeypatch, marker, kind, outer)
    assert keys.insight_workspace_id(project) == expected
    if os.path.lexists(marker) and not marker.is_symlink() and not marker.is_dir():
        os.chmod(marker, 0o644)
    monkeypatch.setattr(keys, "gitsafe", gitsafe)
    os.environ.pop("GIT_DIR", None)
    os.environ.pop("GIT_WORK_TREE", None)
    restored = _restore_project_marker(project)
    assert keys.insight_workspace_id(project) == restored


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="POSIX marker descriptors are unavailable")
@pytest.mark.parametrize("name", [".git", "commondir"])
@pytest.mark.parametrize("kind", ["socket", "loop", "removed"])
def test_insight_marker_that_changes_before_it_is_opened_is_unavailable(tmp_path, monkeypatch, name, kind):
    """The entry was a file when it was looked at and cannot be opened any more: no fallback."""
    from aegis_core import pathlookup_fence as fence

    with _quiet_git_env():
        _, project = _outer_project(tmp_path)
        admin = project / "store"
        admin.mkdir()
        (project / ".git").write_bytes(b"gitdir: store\n")
        (admin / "commondir").write_bytes(b"common\n")
        marker = project / ".git" if name == ".git" else admin / name
        opened = []

        def open_leaf(parent, leaf):
            if leaf == name and not opened:
                opened.append(leaf)
                _install_entry(marker, kind)
            return fence.open_leaf(parent, leaf)

        monkeypatch.setattr(git_path_codec, "pathlookup_fence",
                            SimpleNamespace(open_directory=fence.open_directory, open_leaf=open_leaf))
        _assert_insight_unavailable(project, "gitfile" if name == ".git" else "commondir")
        assert opened == [name]


@pytest.mark.parametrize("removed_before", ["common_dir", "workspace_relative"])
def test_insight_takes_every_answer_of_git_from_one_question(tmp_path, monkeypatch, removed_before):
    """A repository that is there for the first question only never mixes with the outer one."""
    with _quiet_git_env():
        _, project = _outer_project(tmp_path)
        marker = project / ".git"
        marker.write_bytes(b"not a gitfile\n")
        admin = project / "store"
        _git_init(admin)
        asked = []

        def toplevel(cwd):
            _remove_entry(marker)
            (admin / ".git").rename(marker)
            asked.append("toplevel")
            return gitsafe.toplevel(cwd)

        def leave(name, real):
            def ask(cwd):
                if name == removed_before:
                    marker.rename(admin / ".git")
                    asked.append(name)
                return real(cwd)
            return ask

        monkeypatch.setattr(keys, "workspace_relative", leave("workspace_relative", keys.workspace_relative))
        monkeypatch.setattr(keys, "gitsafe", SimpleNamespace(
            **{**vars(gitsafe), "toplevel": toplevel, "common_dir": leave("common_dir", gitsafe.common_dir)}))
        assert keys.insight_workspace_id(project) == _placed_identity(project / ".git", project, project)
        assert asked == ["toplevel", removed_before]


@pytest.mark.skipif(not git_path_codec.descriptor_supported(),
                    reason="a directory alias is classified by the marker walk")
def test_insight_linked_git_directory_identity_ignores_an_outer_repository(tmp_path):
    """A .git link to a Git directory names that directory with or without an outer repository."""
    with _quiet_git_env():
        _linked_directory(tmp_path)


def _linked_directory(tmp_path):
    outer, project = _outer_project(tmp_path)
    _git_init(project)
    admin = tmp_path / "admin"
    (project / ".git").rename(admin)
    symlink_or_skip(admin, project / ".git", target_is_directory=True)
    expected = _identity(admin, project)
    saved = tmp_path / "saved-outer-git"
    (outer / ".git").rename(saved)
    assert keys.insight_workspace_id(project) == expected
    saved.rename(outer / ".git")
    assert keys.insight_workspace_id(project) == expected
    (project / ".git").unlink()
    admin.rename(project / ".git")
    assert keys.insight_workspace_id(project) == _identity(project / ".git", project)


def _file_link(text):
    """One Windows file link with this text, answered by a stand-in for the two native calls."""
    spelled = text.encode("utf-16-le")
    record = struct.pack("<I6HI", 0xA000000C, 12 + len(spelled), 0, 0, len(spelled), 0, 0, 1) + spelled

    def control(_handle, _code, _in, _in_size, out, _out_size, used, _overlapped):
        out[:len(record)] = record
        used._obj.value = len(record)
        return True

    return SimpleNamespace(DeviceIoControl=control)


def _link_kind(attribute):
    def attributes(_handle, _kind, info, _size):
        info[0], info[1] = attribute, 0xA000000C  # a reparse point of the kind symlink
        return True

    return attributes


@pytest.mark.parametrize("text, asks_directory", [
    ("..\\real", False), ("..\\real\\", True), ("..\\real\\.", True), ("../real/", True), ("..\\real.", False),
], ids=["file", "separator", "separator-dot", "slash", "dot-in-name"])
def test_windows_file_link_that_ends_in_a_separator_asks_for_a_directory(text, asks_directory):
    """The stand-in answers the two native calls, so the text rule is seen on every platform."""
    walk = git_path_codec._MarkerWalk()
    target = git_path_codec._windows_alias_target(_file_link(text), _link_kind(0x400), 1, walk, True)
    assert target == (Path(text), asks_directory)
    assert walk.leaf_alias and walk.require_file is not asks_directory


@pytest.mark.parametrize("later, attribute", [("real", 0x410), ("real\\", 0x400)],
                         ids=["directory-link", "separator"])
def test_windows_later_link_keeps_the_file_requirement(later, attribute):
    """A file link to a link that asks for a directory never ends as a missing marker."""
    walk = git_path_codec._MarkerWalk()
    for text, kind in (("next", 0x400), (later, attribute)):
        git_path_codec._windows_alias_target(_file_link(text), _link_kind(kind), 1, walk, True)
    with pytest.raises(OSError) as caught:
        walk.directory()
    assert type(caught.value) is OSError
