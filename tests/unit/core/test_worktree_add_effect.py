# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Receipt-only linked checkouts through the existing Git transport."""
from __future__ import annotations

from contextlib import contextmanager
import os
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from aegis_core import gitops_fds, gitsafe, gitsafe_policy, gitsafe_run, team_gitops
from tests.conftest import symlink_or_skip
from tests.helpers_team_git import owned_commit, owned_git, strict_program_guard


def command(path, oid, branch="topic/custom"):
    return ["worktree", "add", "--quiet", "--no-track", "-b", branch, "--", str(path), oid]


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    strict_program_guard()
    if not gitops_fds.descriptor_supported() or not team_gitops.descriptor_supported():
        pytest.skip("requires journal and holder descriptor custody")
    program = shutil.which("git")
    if not program:
        pytest.skip("Git unavailable")
    main, home = tmp_path / "main", tmp_path / "home"
    scratch, parent = tmp_path / "scratch", tmp_path / "destinations"
    for directory in (main, home, scratch, parent):
        directory.mkdir(mode=0o700)
    owned_git(main, "init", "-q")
    owned_commit(main, ".gitattributes", b"sample filter=example\n")
    oid = owned_commit(main, "sample", b"original\n")
    # Keep a synthetic HOME, with no selectors left from Git fixture setup or CI.
    ambient = {"HOME": str(home), "PATH": os.environ.get("PATH", os.defpath)}
    monkeypatch.setattr(gitsafe_run, "os", SimpleNamespace(**{**vars(os), "environ": ambient}))
    return SimpleNamespace(main=main, home=home, scratch=scratch, parent=parent, ambient=ambient,
                           leaf=parent / "child", oid=oid, program=program,
                           journal=team_gitops.GitOpsJournal(main / ".git"))


@contextmanager
def receipt(c, request="first"):
    with c.journal.record_intent(op="worktree_add", lane="lane-1", request_id=request,
                                 expected_old=None, expected_new=c.oid, actor="session-1") as grant:
        assert grant.created
        yield grant.inheritable_fds()


def custody(c, **changes):
    options = dict(scratch=c.scratch, worktree_root=c.main, env={"GIT_ATTR_NOSYSTEM": "1"})
    return gitsafe.custody(**{**options, **changes})


def run(c, fds, args=None, **changes):
    options = dict(cwd=str(c.main), effect_fds=fds, worktree_root=c.main, write_roots=(c.parent,))
    return gitsafe.run(command(c.leaf, c.oid) if args is None else args, **{**options, **changes})


def test_receipt_creates_quiet_untracked_checkout(checkout):
    c = checkout
    for hook in ("post-checkout", "reference-transaction"):
        path = c.main / ".git" / "hooks" / hook
        path.parent.mkdir(exist_ok=True)
        path.write_text('#!/bin/sh\ntouch "$HOME/' + hook + '"\n', encoding="ascii")
        path.chmod(0o700)
    with receipt(c) as fds, custody(c):
        result = run(c, fds)
    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")
    assert owned_git(c.leaf, "rev-parse", "HEAD").strip() == c.oid.encode()
    assert owned_git(c.leaf, "symbolic-ref", "HEAD") == b"refs/heads/topic/custom\n"
    assert owned_git(c.leaf, "for-each-ref", "--format=%(upstream)", "refs/heads/topic/custom") == b"\n"
    entries = owned_git(c.main, "worktree", "list", "--porcelain", "-z").split(b"\0")
    assert b"worktree " + os.fsencode(c.leaf) in entries
    assert not (c.home / "post-checkout").exists()
    assert not (c.home / "reference-transaction").exists()


def test_global_filter_runs_only_in_control(checkout):
    c = checkout
    control = c.parent / "control"
    marker = c.home / "filtered"
    owned_git(c.main, "config", "--file", str(c.home / ".gitconfig"),
              "filter.example.smudge", 'touch "$HOME/filtered"; sed s/original/changed/')
    owned_git(c.main, "worktree", "add", "-q", "--detach", str(control), c.oid,
              env=dict(c.ambient, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1"))
    assert marker.exists() and (control / "sample").read_bytes() == b"changed\n"
    marker.unlink()
    with receipt(c) as fds, custody(c):
        result = run(c, fds, write_roots=[str(c.parent)], worktree_root=str(c.main))
    assert result.returncode == 0
    assert not marker.exists()
    assert (c.leaf / "sample").read_bytes() == b"original\n"


@contextmanager
def refused(code="effect_command_refused"):
    with pytest.raises(gitsafe.GitError) as caught:
        yield
    assert caught.value.code == code
    assert caught.value.process_started is False
    assert "untrusted-value" not in str(caught.value)


def no_launch(*args, **kwargs):
    pytest.fail("unexpected process launch")


@pytest.fixture
def inert(monkeypatch):
    boundary = SimpleNamespace(**{**vars(subprocess), "run": no_launch, "Popen": no_launch})
    monkeypatch.setattr(gitsafe, "subprocess", boundary)
    monkeypatch.setattr(gitsafe_run, "subprocess", boundary)


def capture(c, args, fds=None, **changes):
    options = dict(cwd=c.main, env={}, stdin=None, timeout=10, effect_fds=fds,
                   worktree_root=c.main, write_roots=(c.parent,))
    return gitsafe_run.capture((c.program, *args), **{**options, **changes})


def ordinary_prefix():
    return (*gitsafe_policy.DEFAULT_HARDENING, "-c", "core.hooksPath=" + os.devnull,
            "-c", "gc.auto=0", "-c", "maintenance.auto=false")


def test_closed_effect_grammar(checkout, inert):
    c = checkout
    add = command(c.leaf, c.oid)
    with receipt(c) as fds, custody(c):
        for args in (
            ["-c", "color.ui=false", *add], [*add[:2], "--force", *add[2:]],
            [*add[:2], *add[3:]], [*add[:3], *add[4:]], [*add[:6], *add[7:]],
            [*add, "--force"], ["worktree", "repair"], ["worktree", "remove", str(c.main)],
            ["worktree", "list", "--porcelain"], ["worktree", "prune", "--dry-run"],
            ["worktree", "prune"], ["worktree"], ["-C", str(c.main), *add],
            *[command(c.leaf, c.oid, branch) for branch in
              ("", "HEAD", "-f", "refs/heads/test", ".bad", "a..b", "x.lock", "a\nb", "b" * 241)],
            *[command(c.leaf, oid) for oid in
              ("1" * 39, "A" * 40, "0" * 40, "0" * 64, "a" * 40 + "\n", "z" * 64)],
        ):
            with refused():
                run(c, fds, args)
        hardening = gitsafe_policy.DEFAULT_HARDENING
        for options in (dict(stdin=b""), dict(tty=True), dict(_env={}), dict(timeout=0),
                        dict(_hardening=hardening[2:]), dict(_hardening=hardening[::-1]),
                        dict(_hardening=(*hardening, "-c", "gc.auto=0"))):
            with refused():
                run(c, fds, **options)
        for prefix in (ordinary_prefix()[2:], (*ordinary_prefix(), "-c", "gc.auto=0")):
            with refused():
                capture(c, (*prefix, *add), fds)


def test_destination_needs_one_separate_declared_parent(checkout, inert):
    c = checkout
    occupied, linked = c.parent / "occupied", c.parent / "linked"
    occupied.mkdir()
    symlink_or_skip(c.parent / "missing", linked)
    alias = c.home / "alias"
    symlink_or_skip(c.parent, alias, target_is_directory=True)
    nested = c.parent / "nested"
    nested.mkdir()
    candidates = (
        ("child", (c.parent,)), (str(c.parent) + "/./child", (c.parent,)),
        (str(c.parent) + "//child", (c.parent,)), (str(c.leaf) + "/", (c.parent,)),
        ("/" + str(c.leaf), (c.parent,)), (nested / ".." / "child", (c.parent,)),
        (c.leaf, (str(c.parent) + "/.",)), (c.leaf, ("/" + str(c.parent),)),
        (alias / "child", (alias,)), (linked, (c.parent,)), (occupied, (c.parent,)),
        (nested / "child", (c.parent,)), (c.parent / "bad\nleaf", (c.parent,)),
        (c.parent / "bad\\leaf", (c.parent,)), (c.leaf, ()), (c.leaf, (c.home,)),
        (c.leaf, (c.home, c.parent)), (c.scratch / "child", ()), (c.scratch / "child", (c.home,)),
        (c.scratch / "child", (c.scratch,)), (c.main / "child", (c.main,)),
        (c.leaf / "child", (c.leaf,)),
    )
    with custody(c), receipt(c) as fds:
        for path, roots in candidates:
            args = command(path, c.oid)
            with refused():
                run(c, fds, args, write_roots=roots)
            with refused():
                capture(c, (*ordinary_prefix(), *args), fds, write_roots=roots)
        with refused("invalid_effect_cwd"):
            run(c, fds, write_roots=("relative",))
        with refused("effect_environment_unavailable"):
            run(c, fds, write_roots=None)
        with refused():
            run(c, fds, worktree_root=None)
        with refused():
            run(c, fds, cwd=c.main / ".git")


def test_parent_replaced_during_lookup_is_refused_then_fresh_attempt_succeeds(checkout, monkeypatch):
    c = checkout
    original = gitsafe.git_executable
    moved = c.home / "moved"

    def replace_parent(**kwargs):
        c.parent.rename(moved)
        c.parent.mkdir(mode=0o700)
        return original(**kwargs)

    monkeypatch.setattr(gitsafe, "git_executable", replace_parent)
    monkeypatch.setattr(gitsafe_run, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": no_launch}))
    with custody(c), receipt(c) as fds, refused():
        run(c, fds)
    assert moved.exists() and not c.leaf.exists()
    monkeypatch.setattr(gitsafe, "git_executable", original)
    monkeypatch.setattr(gitsafe_run, "subprocess", subprocess)
    with custody(c), receipt(c, "second") as fds:
        assert run(c, fds).returncode == 0


def test_ordinary_worktree_gates_before_lookup_and_launch(tmp_path, inert, monkeypatch):
    def no_lookup(**kwargs):
        pytest.fail("unexpected executable lookup")

    monkeypatch.setattr(gitsafe, "git_executable", no_lookup)
    c = SimpleNamespace(main=tmp_path, scratch=tmp_path, program="git", parent=tmp_path)
    add = command(tmp_path / "child", "a" * 40)
    with refused():
        gitsafe.run(add, tmp_path, _hardening=None)
    for args in (add, ["worktree", "remove", "untrusted-value"], ["worktree", "list"],
                 ["worktree", "prune", "--dry-run", "--verbose"], ["worktree", "lock"],
                 ["-C", "path", "-c", "foo.bar=x", *add], ["--git-dir", "repo", *add],
                 ["--work-tree", "root", *add], ["-Cpath", "-cfoo.bar=x", *add],
                 ["--git-dir=repo", "--work-tree=root", *add], ["--no-pager", *add]):
        with refused():
            gitsafe.run(args, tmp_path)
        with custody(c):
            with refused():
                gitsafe.run(tuple(args), tmp_path)
            with refused():
                capture(c, args)


def test_descriptor_and_strict_priority(checkout, inert):
    c = checkout
    add = command(c.leaf, c.oid)
    prefix = ordinary_prefix()
    with receipt(c) as live:
        with refused():
            run(c, live)
        with custody(c, worktree_root=None), refused():
            run(c, live)
        with custody(c, replace_env=True), refused("invalid_custody"):
            run(c, live)
        with custody(c):
            with refused():
                capture(c, (*prefix, *add), live)
            with refused():
                gitops_fds.prepare_capture(
                    [c.program, *prefix, *add], {}, None, 10, live, error=gitsafe.GitError,
                    strict=False, cwd=c.main, custody_root=c.main, worktree_root=c.main,
                    roots=(c.parent, c.scratch), transport=gitsafe_run.transport_services())
        with custody(c, env={}, strict_lane=True):
            for fds in (None, live):
                with refused("git_custody_refused"):
                    run(c, fds)
                with refused("git_custody_refused"):
                    capture(c, (*gitsafe_policy.DEFAULT_HARDENING, *gitsafe_policy.LANE_OPTIONS, *add), fds)
    with custody(c):
        for bad in (live, (-1,), (), (True,)):
            with refused("invalid_effect_descriptor"):
                run(c, bad)
            with refused("invalid_effect_descriptor"):
                capture(c, (*prefix, *add), bad)


def test_unsupported_descriptor_platform(tmp_path, inert, monkeypatch):
    monkeypatch.setattr(gitops_fds, "descriptor_supported", lambda: False)
    args = command(tmp_path / "child", "a" * 40)
    with refused("unsupported_effect_platform"):
        gitsafe.run(args, tmp_path, effect_fds=(3,))
    with refused("unsupported_effect_platform"):
        gitsafe_run.capture(["git", *args], cwd=tmp_path, env={}, stdin=None, timeout=5,
                            effect_fds=(3,))


def test_ordinary_reads_and_data_operands(checkout):
    c = checkout
    for args in (["worktree", "list", "--porcelain"], ["worktree", "list", "--porcelain", "-z"],
                 ["worktree", "prune", "--dry-run"], ["ls-files", "--", "worktree", "add"]):
        assert gitsafe.run(args, c.main).returncode == 0
        with custody(c):
            assert gitsafe.run(args, c.main).returncode == 0
            assert capture(c, args, env=dict(c.ambient)).returncode == 0


def test_selector_refusals_precede_add_policy(checkout, inert):
    c = checkout
    with receipt(c) as fds:
        for values in ({}, {"GIT_ATTR_NOSYSTEM": "0"}, {"GIT_ATTR_NOSYSTEM": "1", "X": "2"}):
            with custody(c, env=values), refused():
                run(c, fds)
        for key in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"):
            injected = {key: "untrusted-value"}
            with custody(c, env=injected), refused("git_custody_refused"):
                run(c, fds)
            with custody(c):
                with refused("git_custody_refused"):
                    run(c, fds, _env=injected)
                with refused("ambient_git_environment"):
                    run(c, fds, _environ=injected)


def test_final_environment_is_specific_to_checkout(checkout, monkeypatch):
    c = checkout
    seen = []

    def launch(argv, **options):
        seen.append(options["env"])
        return subprocess.Popen(argv, **options)

    monkeypatch.setattr(gitsafe_run, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": launch}))
    with receipt(c) as fds, custody(c):
        assert run(c, fds).returncode == 0
    with receipt(c, "other") as fds, gitsafe.custody(scratch=c.scratch, worktree_root=c.main):
        assert run(c, fds, ["ls-files", "--", "worktree", "add"]).returncode == 0
    add, other = seen
    for env in (add, other):
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["HOME"] == str(c.home)
        assert all(env[key] == value for key, value in gitsafe_policy.BASE_ENV.items())
    assert add["GIT_CONFIG_GLOBAL"] == os.devnull
    assert add["GIT_ATTR_NOSYSTEM"] == "1"
    assert "GIT_CONFIG_GLOBAL" not in other and "GIT_ATTR_NOSYSTEM" not in other


def test_merged_roots_cannot_supply_a_missing_declaration(checkout, inert):
    c = checkout
    transport = gitsafe_run.transport_services()
    roots = (c.parent, c.scratch)
    with custody(c), receipt(c) as fds:
        env = gitops_fds.effect_environment(None, c.main, error=gitsafe.GitError, roots=roots,
            scope={"GIT_ATTR_NOSYSTEM": "1"}, worktree_root=c.main, transport=transport)
        for declared in ((), (c.home,), (c.scratch,)):
            with refused():
                gitops_fds.prepare_capture(
                    [c.program, *ordinary_prefix(), *command(c.leaf, c.oid)], env, None, 10, fds,
                    error=gitsafe.GitError, strict=False, cwd=c.main, worktree_root=c.main,
                    custody_root=c.main, roots=roots, write_roots=declared, transport=transport)


def test_private_scratch_and_original_arguments_are_required(checkout, inert):
    c = checkout
    with receipt(c) as fds:
        for scratch in (c.main, c.main / ".git", c.parent / "missing", c.home):
            if scratch == c.home:
                scratch.chmod(0o755)
            with custody(c, scratch=scratch), refused():
                run(c, fds)
        with custody(c):
            for changes in ({"_environ": {}}, {"_hardening": None}):
                with refused():
                    run(c, fds, **changes)
            with refused():
                run(c, fds, command(c.parent / "\ud800", c.oid))


def test_leaf_created_after_lookup_is_refused(checkout, inert, monkeypatch):
    c = checkout
    original = gitsafe.git_executable

    def create_leaf(**kwargs):
        program = original(**kwargs)
        symlink_or_skip(c.home / "missing", c.leaf)
        return program

    monkeypatch.setattr(gitsafe, "git_executable", create_leaf)
    with receipt(c) as fds, custody(c), refused():
        run(c, fds)
    assert c.leaf.is_symlink()
