# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Independent Git histories for private tip planning and proof."""
import os
from functools import partial
from types import SimpleNamespace

import pytest

from aegis_core import team_git, team_lane_tip
from aegis_core.git_tree_path import tree_path_components
from tests.helpers_team_git import IDENTITY, make_store, new_store, queue_seed_env, shared_bytes
from tests.unit.core.test_team_git import symlink_or_skip
from tests.unit.core.test_team_landing_registry import git

BRANCH = "refs/heads/topic"
TARGET = "refs/heads/upstream"


def _seed(tmp_path, algorithm="sha1", **files):
    repo = tmp_path / algorithm
    context = make_store(repo)
    repo.mkdir()
    run = partial(git, repo, env=queue_seed_env(repo))
    run("init", "-q", "-b", "upstream", "--object-format=" + algorithm)
    lane = SimpleNamespace(repo=repo, run=run, context=context)
    lane.base = _commit(lane, files or {"doc": b"one\ntwo\nthree\n"})
    return lane


def _commit(lane, files):
    for name, data in files.items():
        path = lane.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    lane.run("add", "-A")
    lane.run("commit", "-qm", "fixture")
    return lane.run("rev-parse", "HEAD").strip().decode()


def _refuses(code, fn, *args, **kwargs):
    with pytest.raises(team_git.GitRefusal) as caught:
        fn(*args, **kwargs)
    assert caught.value.code == code
    assert str(caught.value) == "Lane Git operation refused: " + code
    return caught.value


def test_changes(tmp_path):
    for algorithm in ("sha1", "sha256"):
        lane = _seed(tmp_path, algorithm, mode=b"a", edit=b"a", drop=b"a", swap=b"a")
        raw = b"\xff"
        (lane.repo / "mode").chmod(0o755)
        (lane.repo / "drop").unlink()
        (lane.repo / "swap").unlink()
        tip = _commit(lane, {"edit": b"b", "swap/x": b"b", os.fsdecode(raw): b"b"})
        a = lane.run("rev-parse", lane.base + ":edit").strip().decode()
        b = lane.run("rev-parse", tip + ":edit").strip().decode()
        old, new = (b"100644", a), (b"100644", b)
        rows = ((b"drop", old, None), (b"edit", old, new), (b"mode", old, (b"100755", a)),
                (b"swap", old, None), (b"swap/x", None, new), (raw, None, new))
        with lane.context as store:
            reader = store.landing_git()
            left, right = reader.tree(lane.base), reader.tree(tip)
            assert reader.changes(left, right, limit=len(rows)) == rows
            assert reader.changes(right, left, limit=len(rows)) == tuple((p, r, l) for p, l, r in rows)
            _refuses("size_limit", reader.changes, left, right, limit=len(rows) - 1)


def test_index_tree(tmp_path, monkeypatch):
    lane = _seed(tmp_path)
    index = lane.repo / ".git/index"
    (lane.repo / "doc").write_bytes(b"staged")
    lane.run("add", "doc")
    expected = lane.run("write-tree").strip().decode()
    (lane.repo / "intent").write_bytes(b"intent")
    lane.run("add", "-N", "intent")
    before = index.read_bytes()
    with lane.context as store:
        reader = store.landing_git()
        read = partial(reader.index_tree, max_paths=10, max_path_bytes=100, max_bytes=4096)
        assert read() == expected
        real_read = os.read
        busy = []

        def observe(fd, size):
            if not busy:
                busy.append(_refuses("store_busy", read))
            return real_read(fd, size)

        monkeypatch.setattr(team_git, "os", SimpleNamespace(**{**vars(os), "read": observe}))
        team_git.snapshot_tree(store)
        assert busy and read() == expected
        assert index.read_bytes() == before
        oid = lane.run("rev-parse", ":doc").strip()
        lane.run("update-index", "--index-info", data=b"0 " + b"0" * len(oid) + b"\tdoc\n100644 " + oid + b" 2\tdoc\n")
        before = index.read_bytes()
        _refuses("index_unmerged", read)
        assert index.read_bytes() == before


def _topic(lane, tip=None):
    lane.tip = tip or lane.base
    lane.run("checkout", "-qb", "topic", lane.base)
    return lane


def _files(repo):
    return {p.relative_to(repo): (p.lstat().st_mode, os.readlink(p) if p.is_symlink()
                                  else p.read_bytes() if p.is_file() else None)
            for p in repo.rglob("*") if ".git" not in p.parts}


def _plan(lane, store, **options):
    from aegis_core.team_lane_tip import plan_tip

    before = shared_bytes(lane.repo), _files(lane.repo)
    try:
        inputs = dict(branch=BRANCH, target=TARGET, base=lane.base, identity=IDENTITY)
        return plan_tip(store, **{**inputs, **options})
    finally:
        assert (shared_bytes(lane.repo), _files(lane.repo)) == before


def _blocked(plan, step, *paths):
    assert plan.blocked == step
    assert plan.paths == paths
    assert plan.head is plan.work is None
    assert plan.next_action.endswith("then plan again.")
    assert all(os.fsdecode(p) not in repr(plan) for p in paths)


def test_contained(tmp_path):
    from aegis_core.team_lane_tip import verify_tip

    lane = _topic(_seed(tmp_path))
    with lane.context as store:
        plan = _plan(lane, store)
        assert plan.base == plan.head == lane.base
        assert plan.work == plan.old_work and not plan.changes
        tip = _commit(lane, {"first": b"new"})
        lane.run("update-ref", TARGET, tip)
        head = _commit(lane, {"second": b"new"})
        (lane.repo / "open").write_bytes(b"more")
        plan = _plan(lane, store)
        assert plan.base == tip and plan.old_base == lane.base
        assert plan.old_head == plan.head == head
        assert plan.work == plan.old_work == team_git.snapshot_tree(store)
        assert not plan.blocked and not plan.changes and not plan.next_action
        assert BRANCH not in repr(plan) and TARGET not in repr(plan)
        assert verify_tip(store, plan) == tip


def test_fast_forward(tmp_path):
    lane = _seed(tmp_path, edit=b"a", delete=b"b", mode=b"c")
    _topic(lane, _commit(lane, {"incoming": b"tip"}))
    (lane.repo / "edit").write_bytes(b"edited")
    (lane.repo / "delete").unlink()
    (lane.repo / "mode").chmod(0o755)
    (lane.repo / "extra").write_bytes(b"extra")
    with lane.context as store:
        plan = _plan(lane, store)
        assert plan.head == plan.base == lane.tip
        assert store.read_blob(plan.work, "edit") == b"edited"
        assert store.read_blob(plan.work, "extra") == b"extra"
        assert store.read_blob(plan.work, "incoming") == b"tip"
        rows = store.landing_git().changes(store.landing_git().tree(lane.tip), plan.work, limit=4)
        assert [p for p, _, _ in rows] == [b"delete", b"edit", b"extra", b"mode"]
        assert rows[0][2] is None and rows[-1][2][0] == b"100755"
        assert plan.changes == store.landing_git().changes(plan.old_work, plan.work, limit=1)
        assert plan.changes[0][:2] == (b"incoming", None)
        assert "incoming" not in repr(plan)


def test_diverged(tmp_path):
    lane = _seed(tmp_path)
    _topic(lane, _commit(lane, {"doc": b"first\ntwo\nthree\n"}))
    head = _commit(lane, {"other": b"topic"})
    (lane.repo / "doc").write_bytes(b"one\ntwo\nlast\n")
    with lane.context as store:
        plan = _plan(lane, store)
        assert plan.base == lane.tip
        assert store.read_blob(plan.work, "doc") == b"first\ntwo\nlast\n"
        assert store.read_blob(plan.work, "other") == b"topic"
        parents = [line[7:].decode() for line in store.object(plan.head, "commit").splitlines()
                   if line.startswith(b"parent ")]
        assert parents == [head, lane.tip]
    with new_store(lane.repo) as store:
        assert _plan(lane, store) == plan


def test_conflicts(tmp_path):
    lane = _seed(tmp_path)
    _topic(lane, _commit(lane, {"doc": b"tip"}))
    (lane.repo / "doc").write_bytes(b"mine")
    with lane.context as store:
        _blocked(_plan(lane, store), "work", b"doc")
        _commit(lane, {"doc": b"mine"})
        _blocked(_plan(lane, store), "head", b"doc")


def test_unlisted(tmp_path):
    lane = _seed(tmp_path)
    _topic(lane, _commit(lane, {"incoming": b"tip"}))
    with lane.context as store:
        (lane.repo / "incoming").write_bytes(b"mine")
        _blocked(_plan(lane, store), "work", b"incoming")
        (lane.repo / "incoming").write_bytes(b"tip")
        plan = _plan(lane, store)
        assert plan.work == plan.old_work and not plan.blocked


def test_disk(tmp_path):
    lane = _seed(tmp_path, **{"flat": b"file", "folder/old": b"old",
                              ".gitignore": b"/incoming\n/link\n/folder/ignored\n/parent\n"})
    repo = lane.repo
    (repo / "flat").unlink()
    (repo / "folder/old").unlink()
    (repo / "folder").rmdir()
    # Force-add ignored paths to the target.
    for name in ("incoming", "link/child", "parent/child"):
        (repo / name).parent.mkdir(exist_ok=True)
        (repo / name).write_bytes(b"target")
        lane.run("add", "-f", name)
    _topic(lane, _commit(lane, {"folder": b"new", "flat/child": b"new"}))
    outside = tmp_path / "empty"
    outside.mkdir()
    symlink_or_skip(outside, repo / "link")
    for name in ("folder/ignored", "incoming", "parent"):
        (repo / name).write_bytes(b"foreign")
    with lane.context as store:
        _blocked(_plan(lane, store), "disk", b"folder", b"incoming", b"link/child", b"parent/child")
        for name in ("link", "folder/ignored", "incoming", "parent"):
            (repo / name).unlink()
        plan = _plan(lane, store)
        assert not plan.blocked and plan.work == store.landing_git().tree(lane.tip)


@pytest.mark.parametrize("nested", [True, False], ids=["folder", "file"])
@pytest.mark.parametrize("name", [b".git", b".GIT", b".Git", b".git ", b".git.", b".git::$INDEX_ALLOCATION", b"GIT~1",
                                  ".g\u200cit".encode(), "\ufeff.git".encode()], ids=ascii)
def test_metadata_names(tmp_path, name, nested):
    # Some file systems open the .git directory under each of these names, so
    # nothing on this disk would show the collision. Git refuses them as well.
    lane = _topic(_seed(tmp_path))
    blob = lane.run("hash-object", "-w", "--stdin", data=b"new").strip()
    row = b"100644 blob " + blob + b"\t"
    if nested:
        row = b"040000 tree " + lane.run("mktree", data=row + b"new\n").strip() + b"\t"
    tree = lane.run("mktree", data=lane.run("ls-tree", lane.base) + row + name + b"\n").strip().decode()
    tip = lane.run("commit-tree", tree, "-p", lane.base, "-m", "fixture").strip().decode()
    lane.run("update-ref", TARGET, tip)
    with lane.context as store:
        _refuses("invalid_object", _plan, lane, store)


def test_ordinary_names_near_metadata():
    for name in (b".github", b".gitignore", b".gitmodules", b"git", b"a.git", b".git2", b"git~2", b"\xff.git"):
        assert tree_path_components(b"doc/" + name) == [b"doc", name]


def test_staging(tmp_path):
    lane = _seed(tmp_path)
    _topic(lane, _commit(lane, {"incoming": b"new"}))
    with lane.context as store:
        (lane.repo / "doc").write_bytes(b"staged")
        lane.run("add", "doc")
        (lane.repo / "doc").write_bytes(b"other")
        _blocked(_plan(lane, store), "index", b"doc")
        (lane.repo / "doc").write_bytes(b"staged")
        assert not _plan(lane, store).blocked
        lane.run("rm", "-q", "--cached", "doc")
        plan = _plan(lane, store)
        assert store.read_blob(plan.work, "doc") == b"staged"


def test_refusals(tmp_path):
    lane = _seed(tmp_path)
    _topic(lane, _commit(lane, {"incoming": b"new"}))
    with lane.context as store:
        for base in (lane.tip, "a" * 40, "b" * 64):
            _refuses("invalid_review_base", _plan, lane, store, base=base)
        _refuses("invalid_oid", _plan, lane, store, base="bad")
        _refuses("tip_missing", _plan, lane, store, target="refs/heads/gone")
        _refuses("head_moved", _plan, lane, store, branch="refs/heads/gone")
        _refuses("head_moved", _plan, lane, store, branch=TARGET)
        lane.run("merge", "--ff-only", TARGET)
        lane.run("update-ref", TARGET, lane.base)
        _refuses("invalid_review_base", _plan, lane, store, base=lane.tip)
    _refuses("store_closed", _plan, lane, store)


def test_moving(tmp_path, monkeypatch):
    from aegis_core.team_lane_tip import plan_tip

    lane = _seed(tmp_path)
    _topic(lane, _commit(lane, {"incoming": b"new"}))
    snapshot = team_git.snapshot_tree
    index = lane.repo / ".git/index"
    before = index.read_bytes(), _files(lane.repo)
    with lane.context as store:
        for ref, oid, code in ((TARGET, lane.base, "tip_moved"), (BRANCH, lane.tip, "head_moved")):
            def move(active):
                work = snapshot(active)
                lane.run("update-ref", ref, oid)
                return work

            monkeypatch.setattr(team_git, "snapshot_tree", move)
            _refuses(code, plan_tip, store, branch=BRANCH, target=TARGET, base=lane.base, identity=IDENTITY)
            assert (index.read_bytes(), _files(lane.repo)) == before


def _install(lane, store, plan):
    pack = lane.run("pack-objects", "--stdout", "--revs", env=store.env, data=(plan.head + "\n").encode())
    lane.run("unpack-objects", "-q", data=pack)
    lane.run("update-ref", BRANCH, plan.head)
    for path, _, new in plan.changes:
        name = os.fsdecode(path)
        if new is None:
            (lane.repo / name).unlink()
        else:
            (lane.repo / name).write_bytes(store.read_blob(plan.work, name))


def test_verify(tmp_path):
    from dataclasses import replace
    from aegis_core.team_lane_tip import verify_tip

    for name in ("added", "doc"):
        root = tmp_path / name
        root.mkdir()
        lane = _seed(root)
        tip = _commit(lane, {name: b"new version"})
        later = _commit(lane, {"later": b"further"})
        lane.run("update-ref", TARGET, tip)
        _topic(lane, tip)
        with lane.context as store:
            (lane.repo / name).write_bytes(b"conflict")
            blocked = _plan(lane, store)
            assert blocked.blocked == "work"
            if name == "added":
                (lane.repo / name).unlink()
            else:
                lane.run("checkout", "--", name)
            plan = _plan(lane, store)
            refuse = partial(_refuses, "sync_unproved", verify_tip, store)
            refuse(None)
            refuse(blocked)
            refuse(plan)
            _install(lane, store, plan)
            assert team_git.snapshot_tree(store) == plan.work
            refuse(plan)
            lane.run("read-tree", plan.head)
            lane.run("update-ref", TARGET, later)
            assert verify_tip(store, plan) == tip
            refuse(replace(plan, old_head=later))
            refuse(replace(plan, old_head="a" * 40))
            refuse(replace(plan, old_head="bad"))
            refuse(replace(plan, old_base=later))
            refuse(replace(plan, base=later))
            refuse(replace(plan, branch=TARGET))
            (lane.repo / name).write_bytes(b"another edit")
            refuse(plan)
            lane.run("add", name)
            (lane.repo / name).write_bytes(b"new version")
            refuse(plan)
            lane.run("read-tree", plan.head)
            assert verify_tip(store, plan) == tip


def test_ignore(tmp_path):
    from aegis_core.team_lane_tip import verify_tip

    for disappears in (True, False):
        root = tmp_path / str(disappears)
        root.mkdir()
        rule = b"/extra\n"
        lane = _seed(root, **{".gitignore": b"" if disappears else rule})
        _topic(lane, _commit(lane, {".gitignore": rule if disappears else b""}))
        extra = lane.repo / "extra"
        extra.write_bytes(b"unlisted")
        with lane.context as store:
            plan = _plan(lane, store)
            _install(lane, store, plan)
            lane.run("read-tree", plan.head)
            error = _refuses("sync_unproved", verify_tip, store, plan)
            assert "ignore rules" in error.next_action
            changes = store.landing_git().changes(plan.work, team_git.snapshot_tree(store), limit=1)
            assert changes[0][0] == b"extra" and (changes[0][2] is None) == disappears
            if disappears:
                lane.run("add", "-f", "extra")
            else:
                extra.rename(root / "saved")
            assert verify_tip(store, plan) == lane.tip


def test_unsupported(tmp_path, monkeypatch):
    lane = _topic(_seed(tmp_path))
    with lane.context as store:
        monkeypatch.setattr(team_git, "descriptor_support", lambda: False)
        _refuses("unsupported_platform", _plan, lane, store)


def test_rename(tmp_path, monkeypatch):
    lane = _seed(tmp_path)
    _topic(lane, _commit(lane, {"nested/new": b"target"}))
    directory = lane.repo / "nested"
    directory.mkdir()
    saved = tmp_path / "saved"

    def exchange(name, *, dir_fd=None):
        observed = os.lstat(name, dir_fd=dir_fd)
        if name == b"nested" and not saved.exists():
            directory.rename(saved)
            directory.mkdir()
        return observed

    with lane.context as store:
        monkeypatch.setattr(team_lane_tip, "os", SimpleNamespace(**{**vars(os), "lstat": exchange}))
        _refuses("worktree_changed", _plan, lane, store)
        assert not _plan(lane, store).blocked
