# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""A vacancy needs four independent observations, all read only."""
import ast
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pickle
import shutil
import subprocess
import time
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe, pathlookup, storage_confined, team, team_lane_view as view
from aegis_core import team_lease_custody, team_lease_liveness as live
from aegis_core.errors import AegisValidationError
from conftest import symlink_or_skip
from tests.helpers_team_git import owned_git, strict_program_guard


@pytest.fixture
def repo(tmp_path):
    strict_program_guard()
    root = tmp_path / "my repo"
    root.mkdir()
    owned_git(root, "init", "-b", "work")
    owned_git(root, "commit", "--allow-empty", "-m", "start")
    return root


def snapshot(base):
    def entry(p):
        if p.is_symlink():
            return os.readlink(p)
        return p.read_bytes() if p.is_file() else None

    return {p: (p.lstat().st_mode, entry(p)) for p in base.rglob("*")}


@contextmanager
def unchanged(root):
    before = snapshot(root.parent)
    try:
        yield
    finally:
        assert snapshot(root.parent) == before


@pytest.fixture(autouse=True)
def descriptors():
    fds = Path("/proc/self/fd")
    if fds.is_dir():
        count = len(os.listdir(fds))
        yield
        assert len(os.listdir(fds)) == count
    else:
        yield


@contextmanager
def refused(reason, code=1):
    with pytest.raises(view.LaneError) as caught:
        yield caught
    assert (caught.value.reason, caught.value.code) == (reason, code)


def test_records():
    oid = b"f" * 40
    first = b"worktree /main\0HEAD " + oid + b"\0branch refs/heads/work\0\0"
    raw = (first + b"worktree /bare\0bare\0locked\0\0worktree /a\n\xff\0HEAD " + oid +
           b"\0detached\0locked a b\0prunable x\0\0")
    assert live.worktree_records(raw, limit=len(raw)) == (
        live.WorktreeRecord(b"/main", oid.decode(), b"refs/heads/work"),
        live.WorktreeRecord(b"/bare", None, None, bare=True, locked=True),
        live.WorktreeRecord(b"/a\n\xff", oid.decode(), None, detached=True, locked=True, prunable=True))
    for bad in (raw[:-1], first[:-1] + b"branch refs/heads/b\0\0", raw):
        with pytest.raises(gitsafe.GitError, match="^liveness_unknown$") as caught:
            live.worktree_records(bad, limit=len(bad) - (bad == raw))
        assert caught.value.code == "git_failed"


def test_inventory(repo):
    other = repo.parent / "linked"
    owned_git(repo, "worktree", "add", "-b", "two", other)
    with unchanged(repo):
        a, b = view.inventory(str(repo)), view.inventory(other)
        for item in (a, b):
            assert (item.main, item.common, item.directory, item.registrations) == (
                repo, repo / ".git", repo.parent / "my repo-lanes", a.registrations)
            assert {r.path for r in item.registrations} == {os.fsencode(repo), os.fsencode(other)}
        custom = view.inventory(other, lanes_root=repo.parent / "new", branch_prefix="task-")
        assert (custom.directory, custom.prefix) == (repo.parent / "new", "task-")


def test_arguments(repo, monkeypatch):
    calls = record_calls(monkeypatch)
    with unchanged(repo):
        for bad in (1, "relative", repo / "..", "/\0", "//server", "/" + "a"*16384,
                    *("/a" + c for c in "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")):
            with refused("invalid_path", 2):
                view.inventory(bad)
            with refused("invalid_path", 2):
                view.inventory(repo, lanes_root=bad)
        for field, reason, values in (
                ("lane", "invalid_lane_name", (None, "x.lock", "../x")),
                ("branch_prefix", "invalid_branch", ("", "-", "refs/heads/", "a b", 1)),
                ("limits", "invalid_arguments", (
                    1, view.LaneLimits(seconds=float("nan")), view.LaneLimits(listing_bytes=-1),
                    view.LaneLimits(listing_bytes=128 * 1024 * 1024 + 1))),
                ("expected_lease_oid", "invalid_arguments", (1, "A"*40, "0"*39, "a"*65))):
            for value in values:
                with refused(reason, 2), view.observe_vacant(repo, **{"lane": "x", field: value}):
                    pytest.fail()
        assert not calls
        most = view.LaneLimits(listing_bytes=128 * 1024 * 1024)
        assert view.inventory(repo, branch_prefix="lane/x.loc", limits=most).prefix == "lane/x.loc"
        calls.clear()
        with refused("invalid_branch", 2), view.observe_vacant(repo, "k", branch_prefix="lane/x.loc"):
            pytest.fail()
        assert [c[0] for c in calls] == ["rev-parse", "worktree", "check-ref-format"]


def record_calls(monkeypatch):
    calls, run = [], gitsafe.run

    def record(args, *a, **kw):
        calls.append(args)
        return run(args, *a, **kw)

    monkeypatch.setattr(gitsafe, "run", record)
    return calls


def test_roots(repo, monkeypatch):
    other, link = repo.parent / "other", repo.parent / "link"
    (repo / "sub").mkdir()
    for root in (other, repo / "sub", repo / ".git"):
        with unchanged(repo), refused("invalid_path", 2):
            view.inventory(root)
    symlink_or_skip(other, link, True)
    for exists in (False, True):
        if exists:
            other.mkdir()
        with unchanged(repo), refused("unsafe_path"):
            view.inventory(link)
        with unchanged(repo), refused("unsafe_path"):
            view.inventory(repo, lanes_root=link)
    (other / ".git").write_text(f"gitdir: {repo}/.git\n")
    with unchanged(repo), refused("repository_changed"):
        view.inventory(other)
    (other / ".git").unlink()
    (other / ".git").mkdir()
    with unchanged(repo), refused("repository_changed"):
        view.inventory(other)
    calls = record_calls(monkeypatch)
    owned_git(repo, "config", "core.worktree", str(other))
    with unchanged(repo), refused("repository_changed"):
        view.inventory(repo)
    assert [args[0] for args in calls] == ["rev-parse"]


def test_special_repos(repo):
    base = repo.parent
    owned_git(base, "init", "--separate-git-dir", base / "admin", "separate")
    with unchanged(repo), refused("repository_changed"):
        view.inventory(base / "separate")
    owned_git(base, "clone", "--bare", repo, "bare")
    owned_git(base / "bare", "worktree", "add", base / "linked", "work")
    with unchanged(repo), refused("inventory_unknown"):
        view.inventory(base / "linked")


def test_overlap(repo):
    other = repo.parent / "linked"
    owned_git(repo, "worktree", "add", "-b", "two", other)
    for bad in (repo, repo / "sub", repo / ".git" / "new", repo.parent, other, other / "sub"):
        with unchanged(repo), refused("invalid_path", 2):
            view.inventory(repo, lanes_root=bad)


def test_free(repo):
    with unchanged(repo):
        with view.observe_vacant(repo, "v4.1_x") as first:
            assert (first.path, first.branch, first.lease) == (
                repo.parent / "my repo-lanes/v4.1_x", "lane/v4.1_x", None)
            assert not first.directory.exists()
        with view.observe_vacant(repo, "v4.1_x") as second:
            assert first == second
            second.check()


def lease(repo, kind="live"):
    ref = team.lane_ref("x")
    if kind == "symbolic":
        owned_git(repo, "symbolic-ref", ref, "refs/heads/absent")
        return ""
    data = dict(v=1, lane="x", owner="me", role="writer", claim_id="2"*16, gen=1,
                paths=["one two" if kind == "legacy" else "one"], ttl_s=600,
                branch={"other": "two", "none": None, "full": "refs/heads/lane/x", "fullother": "refs/heads/two",
                        "remote": "refs/remotes/lane/x", "odd": "refs/heads/a..b"}.get(kind, "lane/x"),
                ts=1 if kind == "expired" else int(time.time()))
    raw = {"bad": b"{", "large": b"x" * (team.MAX_LEASE_BYTES+1)}.get(kind, json.dumps(data).encode())
    oid = (owned_git(repo, "rev-parse", "HEAD^{tree}") if kind == "tree" else
           owned_git(repo, "hash-object", "-w", "--stdin", data=raw)).decode().strip()
    owned_git(repo, "update-ref", ref, oid)
    if kind == "missing":
        (repo / ".git/objects" / oid[:2] / oid[2:]).unlink()
    return oid


@pytest.mark.parametrize("kind,reason", [
    ("file", "residual"), ("dir", "residual"), ("link", "residual"), ("all", "residual"),
    ("registered", "registered"), ("nested", "registered"), ("elsewhere", "checked_out"),
    *((k, "branch_exists") for k in ("direct", "symbol", "above", "below", "symabove", "symbelow", "symdeep")),
    *((k, "taken") for k in ("live", "expired", "bad", "symbolic"))])
def test_busy(repo, kind, reason):
    folder, other = repo.parent / "lanes", repo.parent / "other"
    folder.mkdir()
    path, oid = folder / "x", None
    if kind in ("registered", "all", "elsewhere"):
        owned_git(repo, "worktree", "add", "-b", "lane/x", other if kind == "elsewhere" else path)
        if kind == "registered":
            shutil.rmtree(path)
    if kind == "nested":
        owned_git(repo, "worktree", "add", "-b", "two", path / "sub")
        shutil.rmtree(path)
    if kind == "file":
        path.touch()
    if kind == "dir":
        path.mkdir()
    if kind == "link":
        symlink_or_skip("absent", path)
    branch = dict(above="feat", below="lane/x/more", symabove="lane", symbelow="lane/x/more",
                  symdeep="lane/x/more/deep").get(kind, "lane/x")
    if kind.startswith("sym") and reason == "branch_exists":
        owned_git(repo, "symbolic-ref", "refs/heads/" + branch, "refs/heads/absent")
    if kind in ("direct", "above", "below"):
        owned_git(repo, "branch", branch)
    if reason == "taken" or kind == "all":
        oid = lease(repo, "live" if kind == "all" else kind)
    prefix = "feat/" if kind == "above" else "lane/"
    with unchanged(repo), refused(reason) as caught, view.observe_vacant(
            repo, "x", branch_prefix=prefix, lanes_root=folder):
        pytest.fail()
    assert caught.value.details["lease_oid"] == oid
    if reason == "branch_exists":
        assert caught.value.details["branch"] == branch
    if reason == "checked_out":
        assert caught.value.details["path"] == other
    if reason == "registered":
        assert caught.value.details["path"] == (path / "sub" if kind == "nested" else path)


@pytest.mark.parametrize("kind", ["live", "symbolic", None])
@pytest.mark.parametrize("fault,cause", [
    ("cut", None), ("odd", None), ("failed", "git_timeout"), ("symbolic", "git_failed"), ("folder", None)])
def test_unknown_names_the_lease(repo, monkeypatch, kind, fault, cause):
    oid, original = lease(repo, kind) if kind else None, gitsafe.run

    def altered(args, *a, **kw):
        listing = args[0] == "for-each-ref" and args[-1] == "refs/heads"  # read_ref lists the lease too
        if fault == "failed" and listing:
            raise gitsafe.GitError("private", code=cause)
        result = original(args, *a, **kw)
        if listing and fault in ("cut", "odd"):
            result.stdout = b"refs/heads/partial" if fault == "cut" else b"other\n"
        if fault == "symbolic" and args[0] == "symbolic-ref" and args[-1] == "refs/heads/lane/x":
            result.stderr = b"odd"
        return result

    def unsafe(opener, root, **kw):
        if "refs" in root.parts:
            raise storage_confined.ConfinedFileError("unsafe")
        return opened(opener, root, **kw)

    opened = storage_confined.open_directory
    monkeypatch.setattr(gitsafe, "run", altered)
    if fault == "folder":
        monkeypatch.setattr(storage_confined, "open_directory", unsafe)
    with unchanged(repo), refused("observation_unknown") as caught, view.observe_vacant(repo, "x"):
        pytest.fail()
    assert caught.value.details == {"lease_oid": oid, **({"cause": cause} if cause else {})}


def test_empty_branch_folders(repo, monkeypatch):
    folder = repo / ".git/refs/heads/lane/x"
    (folder / "one/two").mkdir(parents=True)
    with unchanged(repo), view.observe_vacant(repo, "x") as place:
        place.check()
    monkeypatch.setattr(view, "_EMPTY_FOLDERS", 2)
    with unchanged(repo), refused("observation_unknown"), view.observe_vacant(repo, "x"):
        pytest.fail()
    owned_git(repo, "branch", "lane/x")
    assert folder.is_file()


def test_many_branch_folders(repo, monkeypatch):
    folder, seen = repo / ".git/refs/heads/lane/x", []
    folder.mkdir(parents=True)
    for n in range(20):
        (folder / str(n)).mkdir()

    @contextmanager
    def counted(fd):
        with original(fd) as entries:
            yield (seen.append(e.name) or e for e in entries)

    monkeypatch.setattr(view, "_EMPTY_FOLDERS", 21)
    with view.observe_vacant(repo, "x"):
        pass
    monkeypatch.setattr(view, "_EMPTY_FOLDERS", 3)
    original = os.scandir
    monkeypatch.setattr(view, "os", SimpleNamespace(**{**vars(os), "scandir": counted}))
    with refused("observation_unknown"), view.observe_vacant(repo, "x"):
        pytest.fail()
    assert len(seen) == 3  # the name itself and two folders fit, the third one ends the search


def test_link_below_branch(repo):
    folder = repo / ".git/refs/heads/lane/x"
    folder.mkdir(parents=True)
    symlink_or_skip("absent", folder / "more")
    with unchanged(repo), refused("branch_exists") as caught, view.observe_vacant(repo, "x"):
        pytest.fail()
    assert caught.value.details["branch"] == "lane/x/more"
    with pytest.raises(subprocess.CalledProcessError):  # Git refuses the name as well
        owned_git(repo, "branch", "lane/x")


@pytest.mark.parametrize("kind,reason", [
    ("absent", "stale"), ("wrong", "stale"), ("symbolic", "stale"), ("file", "residual"),
    *((k, "unreadable") for k in ("bad", "large", "tree", "missing", "mismatch")),
    ("legacy", "legacy_paths"),
    *((k, "branch_mismatch") for k in ("other", "none", "fullother", "remote", "odd"))])
def test_expected(repo, monkeypatch, kind, reason):
    oid = None if kind == "absent" else lease(repo, kind)
    if kind == "file":
        (repo.parent / "my repo-lanes").mkdir()
        (repo.parent / "my repo-lanes/x").touch()
    if kind == "mismatch":
        original = gitsafe.run

        def altered(args, *a, **kw):
            result = original(args, *a, **kw)
            if args[:2] == ["cat-file", "blob"]:
                result.stdout += b" "
            return result

        monkeypatch.setattr(gitsafe, "run", altered)
    expected = "f"*40 if kind == "wrong" or not oid else oid
    with unchanged(repo), refused(reason) as caught, view.observe_vacant(repo, "x", expected_lease_oid=expected):
        pytest.fail()
    assert caught.value.details["lease_oid"] == oid


def test_recheck(repo):
    owned_git(repo, "symbolic-ref", "refs/heads/lane/y", "refs/heads/work")
    with refused("stale"), view.observe_vacant(repo, "x") as place:
        oid = lease(repo)
        with unchanged(repo), refused("taken"):
            place.check()
        with unchanged(repo):
            place.check(lease_oid=oid)
            place.check()
            with view.observe_vacant(repo, "x", expected_lease_oid=oid) as claimed:
                assert claimed.lease.oid == oid
        lease(repo, "expired")
        place.check()
    oid = lease(repo, "full")
    with unchanged(repo), view.observe_vacant(repo, "x", expected_lease_oid=oid) as claimed:
        assert (claimed.branch, claimed.lease.branch) == ("lane/x", "refs/heads/lane/x")
        claimed.check()


@pytest.mark.parametrize("again", [False, True])
def test_exchange_after_lease(repo, monkeypatch, again):
    oid, original, calls = lease(repo), gitsafe.run_checked, []

    def exchanged(args, *a, **kw):
        result = original(args, *a, **kw)
        if args[0] == "cat-file":
            calls.append(args)
            if len(calls) == 1 + again:
                shutil.copytree(repo.rename(repo.parent / "old"), repo)
        return result

    monkeypatch.setattr(gitsafe, "run_checked", exchanged)
    with refused("changed") as caught, view.observe_vacant(repo, "x", expected_lease_oid=oid) as place:
        assert again
        place.check()
    assert caught.value.details == {"lease_oid": oid}


@pytest.mark.parametrize("which", ["main", "lanes"])
def test_exchange(repo, which):
    folder = repo.parent / "my repo-lanes"
    folder.mkdir()
    with refused("changed"), view.observe_vacant(repo, "x") as place:
        target = repo if which == "main" else folder
        old = target.rename(repo.parent / "old")
        shutil.copytree(old, target)
        with unchanged(repo):
            place.check()


def test_exit(repo, monkeypatch):
    with view.observe_vacant(repo, "x") as place:
        place.directory.mkdir()
        owned_git(repo, "worktree", "add", "-b", "lane/y", place.directory / "y")
    with refused("residual"), view.observe_vacant(repo, "x") as place:
        place.path.touch()
    calls = record_calls(monkeypatch)
    error = OSError("body")
    with unchanged(repo), pytest.raises(OSError) as caught, view.observe_vacant(repo, "z"):
        calls.clear()
        raise error
    assert caught.value is error and not calls


def test_program(repo, hermetic_environment_and_mcp_isolation):
    if pathlookup.git_fence(repo) != os.path.realpath(repo):
        pytest.skip("a .git entry above the test folder closes the copy before it is looked at")
    linked = repo.parent / "linked"
    owned_git(repo, "worktree", "add", "-b", "two", linked)
    shutil.copy2(shutil.which("git"), linked / "git")
    os.environ["PATH"] = str(linked)
    with unchanged(repo), refused("unsafe_path"):
        view.inventory(repo)


def test_git(repo, hermetic_environment_and_mcp_isolation):
    trace = repo.parent / "trace"
    (repo.parent / ".gitconfig").write_text("broken = [\n")
    os.environ.update(EDITOR="a", GIT_DIR="/nowhere", GIT_TRACE=str(trace), HOME=str(repo.parent))
    with unchanged(repo):
        git = view.inventory(repo).git
        with view.observe_vacant(repo, "x"):
            assert not trace.exists()
        with refused("inventory_unknown") as failed:
            view.inventory(repo, limits=view.LaneLimits(listing_bytes=100))
        for action in ("Look here.", None):
            with refused("own_reason") as caught, git.reading("own_reason", 100, next_action=action):
                gitsafe.run_checked(["rev-parse", "--verify", "absent"], repo)
            assert caught.value.next_action == (action or failed.value.next_action)
            assert caught.value.details["cause"] == "git_failed"
        os.environ["PATH"] = str(repo.parent)
        with refused("inventory_unknown") as missing:
            view.inventory(repo)
        assert missing.value.details["cause"] == "git_missing"


@pytest.mark.parametrize("where,mode", [("main", 0o777), ("parent", 0o777), ("leaf", 0o777),
                                        ("leaf", 0o1777), ("leaf", 0o775), ("parent", 0o775)])
def test_modes(repo, monkeypatch, where, mode):
    folder = repo.parent / "parent/leaf"
    folder.mkdir(parents=True)
    target = dict(main=repo, parent=folder.parent, leaf=folder)[where]
    target.chmod(mode)

    def deny(info, *, owner_uid):
        raise AegisValidationError()

    with unchanged(repo):
        if mode == 0o775:
            monkeypatch.setattr(team_lease_custody, "check_executable_directory_write", lambda *a, **kw: None)
            view.inventory(repo, lanes_root=folder)
            monkeypatch.setattr(team_lease_custody, "check_executable_directory_write", deny)
        with refused("unsafe_path"):
            view.inventory(repo, lanes_root=folder)


def test_unsupported(tmp_path, monkeypatch):
    def unsupported(*args, **kw):
        raise storage_confined.ConfinedFileError("unsupported")

    monkeypatch.setattr(storage_confined, "open_directory", unsupported)
    with refused("unsupported_platform"):
        view.inventory(tmp_path)


def test_permission_change(repo):
    with refused("unsafe_path"), view.observe_vacant(repo, "x") as place:
        repo.chmod(0o777)
        with unchanged(repo):
            place.check()


def test_incomplete_refs(repo, monkeypatch):
    original = gitsafe.run

    def truncated(args, *a, **kw):
        result = original(args, *a, **kw)
        if args[:2] == ["for-each-ref", "--format=%(refname)"]:
            result.stdout = b"refs/heads/partial"
        return result

    monkeypatch.setattr(gitsafe, "run", truncated)
    with unchanged(repo), refused("observation_unknown"), view.observe_vacant(repo, "x"):
        pytest.fail()


def test_unknown(repo, monkeypatch):
    original = gitsafe.run
    failures = ["worktree", "for-each-ref"]

    def timeout(args, *a, **kw):
        if failures and args[0] == failures[0]:
            failures.pop(0)
            raise gitsafe.GitError("private", code="git_timeout")
        return original(args, *a, **kw)

    monkeypatch.setattr(gitsafe, "run", timeout)
    with unchanged(repo):
        for why in ("inventory_unknown", "observation_unknown"):
            with refused(why) as caught, view.observe_vacant(repo, "x"):
                pytest.fail()
            assert caught.value.details["cause"] == "git_timeout"
        with view.observe_vacant(repo, "x"):
            pass


def test_commands():
    tree = ast.parse(Path(view.__file__).read_text(encoding="utf-8"))
    listings = []
    for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
        if not isinstance(call.func, ast.Attribute) or call.func.attr not in {"run", "run_checked"}:
            continue
        argv = call.args[0]
        assert isinstance(argv, (ast.List, ast.Tuple)) and argv.elts
        head = argv.elts[0]
        assert isinstance(head, ast.Constant) and isinstance(head.value, str) and not head.value.startswith("-")
        if head.value == "worktree":
            listings.append(ast.literal_eval(argv))
    assert listings == [["worktree", "list", "--porcelain", "-z"]]


def test_error():
    details = dict(raw=b"\n\xff", path=Path("p"), more=(1,), n=3, text="\x1b[31m" + "x"*300)
    error = view.LaneError("why", "next", code=2, details=details)
    assert str(error) == "why"
    assert set(error.diagnostics) == {"raw", "path", "n", "text"}
    assert all(len(v) <= 200 and all(c.isprintable() for c in v) for v in error.diagnostics.values())
    with pytest.raises(TypeError):
        error.details["n"] = 0
    copy = pickle.loads(pickle.dumps(error))
    assert (copy.reason, copy.next_action, copy.code, copy.details) == ("why", "next", 2, details)
