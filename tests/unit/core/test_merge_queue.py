"""Serial queue contracts using test-owned history and real qualification records."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, replace
from itertools import permutations, product
import json
import os
from pathlib import Path
import pickle
import shutil
import subprocess
from threading import Barrier, Event
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe_run, merge_queue as mq, merge_queue_types, team_gitops, team_qualify as qual
from aegis_core import team_git, team_landing_registry as registry, team_profile
from tests import helpers_team_git
from tests.helpers_reviewed_sources import git_environment, run_isolated_test
from tests.helpers_team_git import (
    IDENTITY, copied_rig, copy_immutable_repo, make_store,
    queue_seed_env, rig_template, shared_bytes, state,
)
from tests.helpers_team_git import commit as seed_commit, git as seed_git
from tests.helpers_team_git import owned_commit as commit, owned_git as git
from tests.unit.core.test_team_custody import rig as custody_rig
from tests.unit.core.test_team_custody_checks import rig as custody_checks_rig

# Today's repository values, held only as test data. The product has no default list.
LEGS = ("linux-3.12", "linux-3.9")


class StateBackend:
    """Atomic owner-storage boundary retained across queue instances in tests."""

    def __init__(self):
        self.state = None
        self.lanes, self.commits = {}, {}
        self.fail = None
        self.healths = {}
        self.dirty = False
        self.pending = {}

    def load(self, target):
        if self.state is None:
            assert not self.dirty
            return None
        state = self.state
        health = self.healths.get(state.health_commit, state.health_result)
        issued = state.issued
        if issued is not None:
            issued = replace(issued, result=self.healths.get(issued.landing.commit, issued.result))
        cleanup = state.cleanup
        if cleanup is not None:
            cleanup = replace(cleanup, result=self.healths.get(cleanup.landing.commit, cleanup.result))
        results = state.results
        if self.pending:
            if type(results) is not tuple or len(results) > mq.MAX_REPLAY_RESULTS:
                raise OSError("invalid checkpoint result bounds")
            replayed = {row.commit: row for row in results}
            if len(replayed) != len(results):
                raise OSError("invalid checkpoint result bindings")
            for oid in self.pending:
                if (oid != state.health_commit and (issued is None or oid != issued.landing.commit)
                        and (cleanup is None or oid != cleanup.landing.commit)):
                    replayed[oid] = self.healths[oid]
            results = tuple(replayed.values())
        return replace(state, issued=issued, cleanup=cleanup, health_result=health,
                       red=state.red or (health is not None and not health.passed),
                       results=results,
                       reconciliation_required=self.dirty or state.reconciliation_required)

    def begin(self, target, expected, observation, recovering):
        generation = self.state.generation if self.state is not None else 0
        unsettled = self.dirty
        if observation is not None:
            old = self.healths.get(observation.commit)
            if (old is None or observation.attempt > old.attempt
                    or observation.attempt == old.attempt and not observation.passed):
                self.healths[observation.commit] = observation
            self.pending[observation.commit] = self.healths[observation.commit]
        if generation != expected or unsettled and not recovering:
            self.dirty = unsettled or observation is not None
            return False
        self.dirty = True
        if self.fail == "begin":
            raise OSError("private intent reply lost")
        return True

    def health(self, target, commit):
        if self.fail == "health":
            raise OSError("private health archive failure")
        if self.fail == "health-invalid":
            return object()
        return self.healths.get(commit)

    def save(self, target, expected, state, completion):
        generation = self.state.generation if self.state is not None else 0
        if generation != expected:
            return False
        finishing = self.state is not None and self.state.cleanup is not None and state.cleanup is None
        if self.fail == "issue-before" and state.issued is not None:
            raise OSError("private issuance checkpoint failure")
        if self.fail == "before" or self.fail == "cleanup-before" and finishing:
            raise OSError("private storage failure")
        if completion is not None:
            old = self.lanes.get(completion.entry.lane)
            assert old is None or replace(old, result=completion.result) == completion
            self.lanes[completion.entry.lane] = completion
            self.commits[completion.landing.commit] = completion
        self.state = state
        if self.fail == "after" or self.fail == "cleanup-after" and finishing:
            raise OSError("private storage reply lost")
        self.dirty = False
        self.pending.clear()
        return True

    def lane(self, target, lane):
        return self.lanes.get(lane)

    def commit(self, target, commit):
        if self.fail == "commit-exception":
            raise OSError("private archive failure")
        if self.fail == "commit-invalid":
            return object()
        return self.commits.get(commit)

    def port(self):
        return mq.QueueStorage(self.load, self.save, self.lane, self.commit, self.begin, self.health)


def landing_policy(required=LEGS, *, target="integration", present=True):
    """Resolved policy.landing. Absent required_legs stays absent."""
    landing = {"target_branch": target}
    if present:
        landing["required_legs"] = list(required)
    return team_profile.resolve(repo={"policy": {"landing": landing}})["profile"]["policy"]["landing"]


def fresh_queue(rig, *, backend=None, initialize=True, **config):
    backend = backend or StateBackend()
    if "landing" not in config:
        config["landing"] = landing_policy()
    q = mq.MergeQueue("integration", storage=backend.port(), **config)
    rig.backends[q] = backend
    if initialize and backend.state is None:
        q.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base)
    return q


def issue(q, rig, candidate):
    return q.revalidate(rig.store, candidate, read_target=lambda _: candidate.tip,
                        read_mode=lambda *args: "none", identity=IDENTITY, now=100)


def build_merge_queue_graph(repo, env=None, *, run_git=seed_git):
    """Main at ``other``, lane/a at ``head``, both children of ``base``."""
    pinned = queue_seed_env(repo, env)
    run_git(repo, "init", "-q", "--object-format=sha1", "--template=", "-b", "main", env=pinned)
    # The seed template is empty, so init does not create info/. The merge-driver
    # test writes .git/info/attributes and needs that directory.
    (Path(repo) / ".git" / "info").mkdir(exist_ok=True)
    base = seed_commit(repo, "base", b"base\n", env=pinned, run_git=run_git)
    run_git(repo, "checkout", "-qb", "lane/a", env=pinned)
    head = seed_commit(repo, "a", b"a\n", env=pinned, run_git=run_git)
    tree = run_git(repo, "rev-parse", "HEAD^{tree}", env=pinned).decode().strip()
    run_git(repo, "checkout", "-q", "main", env=pinned)
    other = seed_commit(repo, "b", b"b\n", env=pinned, run_git=run_git)
    return SimpleNamespace(repo=repo, base=base, head=head, tree=tree, other=other)


@pytest.fixture(scope="module")
def merge_queue_template(tmp_path_factory):
    """One immutable graph per worker. Each test mutates only its own copy."""
    if shutil.which("git") is None:
        pytest.skip("needs git")
    repo = tmp_path_factory.mktemp("merge-queue-template") / "repo"
    repo.mkdir()
    template = build_merge_queue_graph(repo)
    template.baseline = state(template)
    yield template
    assert state(template) == template.baseline


def _queue_store(repo):
    context = make_store(repo)
    if not qual.descriptor_supported():
        pytest.skip("qualification requires descriptor-relative custody")
    return context


@contextmanager
def _queue_rig(template, directory, context, *, copy_file=None):
    repo = copy_immutable_repo(template, directory, copy_file=copy_file)
    with context as store:
        yield SimpleNamespace(repo=repo, store=store, base=template.base,
                              head=template.head, tree=template.tree,
                              other=template.other,
                              journal=team_gitops.GitOpsJournal(repo / ".git"), count=0,
                              backends={})


@pytest.fixture
def rig(tmp_path, request):
    context = _queue_store(tmp_path / "repo")
    template = request.getfixturevalue("merge_queue_template")
    with _queue_rig(template, tmp_path, context) as candidate:
        yield candidate


@contextmanager
def sequence_stores():
    """Close every store opened for one sequence before the caller continues."""
    opened = []
    with ExitStack() as stack:
        def open_store(repo):
            store = stack.enter_context(make_store(repo))
            opened.append(store.scratch)
            return store
        yield open_store
    for scratch in opened:
        assert not scratch.exists()


def _commit_identity(repo, oid, env):
    """Author and committer lines from the raw commit object. One line each."""
    raw = seed_git(repo, "cat-file", "commit", oid, env=env)
    authors = [line for line in raw.split(b"\n") if line.startswith(b"author ")]
    committers = [line for line in raw.split(b"\n") if line.startswith(b"committer ")]
    assert len(authors) == 1 and len(committers) == 1
    return authors[0], committers[0]


@pytest.mark.parametrize("caller", ["team_custody", "team_custody_checks", "merge_queue", "custody-template"])
def test_fixture_git_ignores_launcher_environment(tmp_path, caller):
    if shutil.which("git") is None:
        pytest.skip("needs git")
    launcher = tmp_path / "launcher"
    hooks = launcher / "template" / "hooks"
    hooks.mkdir(parents=True)
    hook = hooks / "pre-commit"
    hook.write_bytes(b"#!/bin/sh\nexit 1\n")
    if os.name != "nt":
        hook.chmod(0o755)
    config = launcher / ".gitconfig"
    config.write_text("[core]\n\thooksPath = launcher-hooks\n[user]\n\tname = Launcher\n", encoding="ascii")
    clean = git_environment()
    clean.update(HOME=str(tmp_path / "clean-home"), XDG_CONFIG_HOME=str(tmp_path / "clean-config"))
    elsewhere = launcher / "elsewhere"
    elsewhere.mkdir()
    redirected = launcher / "redirected.git"
    hostile = dict(clean, HOME=str(launcher), GIT_DIR=str(redirected),
                   GIT_WORK_TREE=str(elsewhere), GIT_CONFIG_GLOBAL=str(config),
                   GIT_TEMPLATE_DIR=str(hooks.parent))
    program = """
from importlib import import_module
from pathlib import Path
from tests.helpers_team_git import custody_git_readers, init_custody_repo, owned_git, queue_seed_env

caller, directory, config = sys.argv[2:]
repo = Path(directory)
if caller == 'custody-template':
    head = init_custody_repo(repo)
    readers = custody_git_readers(repo)
    for _ in range(2):
        assert readers['read_head']() == head
        assert readers['read_branch']() == 'lane/work'
    git, name = owned_git, 'src/a.py'
else:
    consumer = import_module('tests.unit.core.test_' + caller)
    git, name = consumer.git, 'change.txt'
    repo.mkdir()
    git(repo, 'init', '-q', '-b', 'lane/work')
    if caller == 'merge_queue':
        consumer.commit(repo, name, b'fixture data\\n')
    else:
        (repo / name).write_bytes(b'fixture data\\n')
        git(repo, 'add', '--', name)
        git(repo, 'commit', '-qm', 'fixture change')
assert not (repo / '.git/hooks/pre-commit').exists()
override = queue_seed_env(repo)
override['GIT_CONFIG_GLOBAL'] = config
assert git(repo, 'config', '--get', 'core.hooksPath', env=override).splitlines() == [b'launcher-hooks']
print(json.dumps([
    git(repo, 'symbolic-ref', '--short', 'HEAD').decode().strip(),
    git(repo, 'rev-parse', 'HEAD^{tree}').decode().strip(),
    git(repo, 'config', '--get-all', 'user.name').decode().splitlines(),
    git(repo, 'show', 'HEAD:' + name).hex(),
]))
"""
    with ThreadPoolExecutor(max_workers=2) as pool:
        baseline_run = pool.submit(run_isolated_test, program, caller, tmp_path / "clean", config, env=clean)
        hostile_run = pool.submit(run_isolated_test, program, caller, tmp_path / "hostile", config, env=hostile)
        baseline, actual = baseline_run.result(), hostile_run.result()
    assert baseline.returncode == 0, "fixture Git failed in a clean child"
    assert actual.returncode == 0, "fixture Git failed with inherited Git settings"
    assert json.loads(actual.stdout) == json.loads(baseline.stdout)
    assert not redirected.exists() and not list(elsewhere.iterdir())


def test_fresh_graph_matches_the_immutable_template(tmp_path, merge_queue_template):
    repo = tmp_path / "repo"
    repo.mkdir()
    built = build_merge_queue_graph(repo)
    assert (built.base, built.head, built.tree, built.other) == (
        merge_queue_template.base, merge_queue_template.head,
        merge_queue_template.tree, merge_queue_template.other)
    assert (repo / "base").read_bytes() == (merge_queue_template.repo / "base").read_bytes() == b"base\n"
    assert (repo / "b").read_bytes() == b"b\n"
    assert not (repo / "a").exists()
    assert not (merge_queue_template.repo / "a").exists()


def test_queue_seed_pins_identity_against_the_launcher_environment(tmp_path, merge_queue_template):
    """Invariant: author, committer, and both dates are the pin, never the launcher.

    A multi-line launcher value is replaced whole. Two hostile sources and a
    concurrent rebuild share one graph id with the worker template.
    """
    pinned_author = b"author Test <test@example.com> 1700000000 +0000"
    pinned_committer = b"committer Test <test@example.com> 1700000000 +0000"
    hostile = dict(os.environ)
    hostile.update({
        "GIT_AUTHOR_NAME": "Launcher\nJoined",
        "git_author_name": "lower\nname",
        "GIT_AUTHOR_EMAIL": "launcher@example.com",
        "GIT_AUTHOR_DATE": "1800000000 +0000",
        "GIT_COMMITTER_NAME": "Other Person",
        "GIT_COMMITTER_EMAIL": "other@example.com",
        "GIT_COMMITTER_DATE": "1900000000 +0000",
        "EMAIL": "ambient@example.com",
    })
    again = dict(hostile)
    again["GIT_AUTHOR_NAME"] = "Second\rLauncher"
    again["GIT_COMMITTER_NAME"] = "Third"
    again["GIT_COMMITTER_DATE"] = "2000000000 +0000"

    def build(name, source):
        directory = tmp_path / name
        directory.mkdir()
        repo = directory / "repo"
        repo.mkdir()
        return build_merge_queue_graph(repo, source)

    built = build("fresh", hostile)
    retried = build("retry", again)
    assert (built.base, built.head, built.tree, built.other) == (
        retried.base, retried.head, retried.tree, retried.other) == (
        merge_queue_template.base, merge_queue_template.head,
        merge_queue_template.tree, merge_queue_template.other)
    env = queue_seed_env(built.repo, hostile)
    assert env["GIT_AUTHOR_NAME"] == env["GIT_COMMITTER_NAME"] == "Test"
    assert env["GIT_AUTHOR_EMAIL"] == env["GIT_COMMITTER_EMAIL"] == "test@example.com"
    assert env["GIT_AUTHOR_DATE"] == env["GIT_COMMITTER_DATE"] == "1700000000 +0000"
    assert "\n" not in env["GIT_AUTHOR_NAME"] and "\r" not in env["GIT_COMMITTER_NAME"]
    folded = [key for key in env if key.casefold() == "git_author_name"]
    assert folded == ["GIT_AUTHOR_NAME"]
    for oid in (built.base, built.head, built.other):
        assert _commit_identity(built.repo, oid, env) == (pinned_author, pinned_committer)
    for oid in (merge_queue_template.base, merge_queue_template.head, merge_queue_template.other):
        assert _commit_identity(merge_queue_template.repo, oid,
                                queue_seed_env(merge_queue_template.repo)) == (pinned_author, pinned_committer)

    def concurrent(name):
        return build(name, hostile if name == "left" else again)

    with ThreadPoolExecutor(max_workers=2) as pool:
        left, right = tuple(pool.map(concurrent, ("left", "right")))
    assert (left.base, left.head, left.tree, left.other) == (right.base, right.head, right.tree, right.other) == (
        built.base, built.head, built.tree, built.other)
    assert state(merge_queue_template) == merge_queue_template.baseline


def _hostile_launcher_source(root, object_format):
    """Launcher home, global encoding, hash, and template. The seed must ignore them."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    home = root / "home"
    home.mkdir()
    config = home / ".gitconfig"
    config.write_text("[i18n]\n\tcommitEncoding = ISO-8859-1\n", encoding="ascii")
    xdg = home / ".config" / "git"
    xdg.mkdir(parents=True)
    (xdg / "config").write_text("[i18n]\n\tcommitEncoding = ISO-8859-1\n", encoding="ascii")
    template = root / "hostile-template"
    template.mkdir()
    (template / "config").write_text("[i18n]\n\tcommitEncoding = ISO-8859-1\n", encoding="ascii")
    (template / "description").write_text("hostile\n", encoding="ascii")
    source = dict(os.environ)
    source.update({
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "GIT_CONFIG_GLOBAL": str(config),
        "GIT_CONFIG_SYSTEM": str(config),
        "GIT_CONFIG_NOSYSTEM": "0",
        "GIT_DEFAULT_HASH": object_format,
        "git_default_hash": "sha256",
        "GIT_TEMPLATE_DIR": str(template),
        "GIT_CONFIG": str(config),
        "GIT_CONFIG_PARAMETERS": "'i18n.commitEncoding=ISO-8859-1'",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "i18n.commitEncoding",
        "GIT_CONFIG_VALUE_0": "ISO-8859-1",
    })
    return source, template


def _sha256_supported(directory, source=None, *, run_git=seed_git):
    """Probe an explicit object format with the same isolation as the queue seed."""
    probe = directory / "sha256-probe"
    probe.mkdir()
    env = queue_seed_env(probe, source)
    try:
        run_git(probe, "init", "-q", "--object-format=sha256", "--template=", env=env)
    except subprocess.CalledProcessError as error:
        lines = error.stderr.splitlines() if error.stderr else []
        if lines and (error.returncode, lines[0]) in {
            (128, b"fatal: unknown hash algorithm 'sha256'"),
            (129, b"error: unknown option `object-format=sha256'"),
        }:
            return False
        raise
    assert run_git(probe, "rev-parse", "--show-object-format", env=env).strip() == b"sha256"
    return True


@pytest.mark.parametrize("launcher_setting", ["attributes", "old-config", "redirect"])
def test_queue_seed_ignores_launcher_settings_on_direct_build(
        tmp_path, merge_queue_template, launcher_setting):
    source, hostile_template = _hostile_launcher_source(tmp_path / "launcher", "sha1")
    run_git = seed_git
    if launcher_setting == "attributes":
        attributes = Path(source["XDG_CONFIG_HOME"]) / "git" / "attributes"
        attributes.write_text("a working-tree-encoding=UTF-16LE\n", encoding="ascii")
    elif launcher_setting == "old-config":
        def git_without_config_overrides(repo, *args, data=None, env=None):
            legacy = {key: value for key, value in env.items()
                      if key not in {"GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"}}
            return seed_git(repo, *args, data=data, env=legacy)

        # Both direct commands and the shared commit helper cross this boundary.
        run_git = git_without_config_overrides
    else:
        source.update({
            "GIT_DIR": str(tmp_path / "redirected-git"),
            "GIT_WORK_TREE": str(hostile_template),
            "GIT_INDEX_FILE": str(tmp_path / "redirected-index"),
            "GIT_OBJECT_DIRECTORY": str(tmp_path / "redirected-objects"),
            "gIt_AlTeRnAtE_oBjEcT_dIrEcToRiEs": str(tmp_path / "alternate-objects"),
        })
    repo = tmp_path / "repo"
    repo.mkdir()
    built = build_merge_queue_graph(repo, source, run_git=run_git)
    assert (built.base, built.head, built.tree, built.other) == (
        merge_queue_template.base, merge_queue_template.head,
        merge_queue_template.tree, merge_queue_template.other)
    assert not list(tmp_path.glob("redirected-*"))


def test_queue_seed_passes_its_environment_to_every_graph_command(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("needs git")
    source, _ = _hostile_launcher_source(tmp_path / "launcher", "sha256")
    repo = tmp_path / "repo"
    repo.mkdir()
    expected = queue_seed_env(repo, source)
    calls = []

    def audit_git(cwd, *args, data=None, env=None):
        assert cwd == repo and env == expected
        calls.append(args)
        return seed_git(cwd, *args, data=data, env=env)

    build_merge_queue_graph(repo, source, run_git=audit_git)
    assert calls[0] == ("init", "-q", "--object-format=sha1", "--template=", "-b", "main")
    assert [args[0] for args in calls] == [
        "init", "add", "commit", "rev-parse", "checkout", "add", "commit", "rev-parse",
        "rev-parse", "checkout", "add", "commit", "rev-parse",
    ]


def test_sha256_probe_propagates_unrelated_git_failure(tmp_path):
    failure = subprocess.CalledProcessError(128, ["git"], stderr=b"fatal: cannot read config\n")

    def failing_git(*args, **kwargs):
        raise failure

    with pytest.raises(subprocess.CalledProcessError) as caught:
        _sha256_supported(tmp_path, run_git=failing_git)
    assert caught.value is failure


@pytest.mark.parametrize("returncode, stderr", [
    (128, b"fatal: unknown hash algorithm 'sha256'\n"),
    (129, b"error: unknown option `object-format=sha256'\nusage: git init\n"),
], ids=["unknown-hash", "unknown-option"])
def test_sha256_probe_reports_recognized_unsupported_git(tmp_path, returncode, stderr):
    def unsupported_git(repo, *args, env):
        assert args == ("init", "-q", "--object-format=sha256", "--template=")
        assert env == queue_seed_env(repo)
        raise subprocess.CalledProcessError(returncode, ["git"], stderr=stderr)

    assert not _sha256_supported(tmp_path, run_git=unsupported_git)


@pytest.mark.parametrize("shown", [b"sha256\n", b"sha1\n"], ids=["sha256", "wrong-format"])
def test_sha256_probe_checks_the_created_object_format(tmp_path, shown):
    calls = []

    def probe_git(repo, *args, env):
        calls.append(args)
        assert env == queue_seed_env(repo)
        return shown if args[0] == "rev-parse" else b""

    if shown == b"sha256\n":
        assert _sha256_supported(tmp_path, run_git=probe_git)
    else:
        with pytest.raises(AssertionError):
            _sha256_supported(tmp_path, run_git=probe_git)
    assert calls == [("init", "-q", "--object-format=sha256", "--template="),
                     ("rev-parse", "--show-object-format")]


def test_queue_seed_env_drops_launcher_hash_encoding_and_template(tmp_path):
    """Invariant: the seed env has no launcher config, no template, and sha1."""
    source, hostile_template = _hostile_launcher_source(tmp_path, "sha256")
    source.update(GiT_TrAcE=str(tmp_path / "trace"), GiT_DiR=str(hostile_template),
                  home=source["HOME"], xdg_config_home=source["XDG_CONFIG_HOME"],
                  PATH="launcher-path", SystemRoot="launcher-system-root")
    repo = tmp_path / "repo"
    env = queue_seed_env(repo, source)
    assert env["PATH"] == source["PATH"] and env["SystemRoot"] == source["SystemRoot"]
    assert env["GIT_DEFAULT_HASH"] == "sha1"
    assert [key for key in env if key.casefold() == "git_default_hash"] == ["GIT_DEFAULT_HASH"]
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_CONFIG_SYSTEM"] == os.devnull
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_ATTR_NOSYSTEM"] == "1"
    assert Path(env["HOME"]) == tmp_path / "repo-seed-home"
    assert Path(env["XDG_CONFIG_HOME"]) == Path(env["HOME"]) / ".config"
    assert list(Path(env["HOME"]).iterdir()) == [Path(env["XDG_CONFIG_HOME"])]
    assert not any(Path(env["XDG_CONFIG_HOME"]).iterdir())
    folded = {key.casefold() for key in env}
    assert {key for key in folded if key.startswith("git_")} == {
        "git_author_name", "git_author_email", "git_author_date", "git_committer_name",
        "git_committer_email", "git_committer_date", "git_config_global", "git_config_system",
        "git_config_nosystem", "git_attr_nosystem", "git_default_hash",
    }
    assert "home" not in env and "xdg_config_home" not in env
    assert env["GIT_AUTHOR_NAME"] == env["GIT_COMMITTER_NAME"] == "Test"
    assert env["GIT_AUTHOR_DATE"] == env["GIT_COMMITTER_DATE"] == "1700000000 +0000"


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_queue_graph_ids_ignore_launcher_hash_and_global_encoding(
        tmp_path, merge_queue_template, object_format):
    """Invariant: varying GIT_DEFAULT_HASH and a global i18n.commitEncoding keeps four ids.

    The sha256 variant is skipped, with a stated reason, when this git cannot
    create a sha256 repository. The commit object stays a sha1 id with no
    encoding header.
    """
    source, _hostile = _hostile_launcher_source(tmp_path / "launcher", object_format)
    attributes = Path(source["XDG_CONFIG_HOME"]) / "git" / "attributes"
    attributes.write_text("a working-tree-encoding=UTF-16LE\n", encoding="ascii")
    source.update(GIT_DIR=str(tmp_path / "redirected-git"),
                  GIT_INDEX_FILE=str(tmp_path / "redirected-index"),
                  GIT_OBJECT_DIRECTORY=str(tmp_path / "redirected-objects"))
    if object_format == "sha256" and not _sha256_supported(tmp_path, source):
        pytest.skip("installed git has no sha256 support")

    def build(name, env):
        repo = tmp_path / name
        repo.mkdir()
        return build_merge_queue_graph(repo, env)

    clean = build("reference", None)
    built = build("fresh", source)
    retry = build("retry", source)
    start = Barrier(2)

    def concurrent(name):
        start.wait(timeout=30)
        return build(name, source)

    with ThreadPoolExecutor(max_workers=2) as pool:
        left, right = tuple(pool.map(concurrent, ("left", "right")))
    expected = (clean.base, clean.head, clean.tree, clean.other)
    for graph in (merge_queue_template, built, retry, left, right):
        assert (graph.base, graph.head, graph.tree, graph.other) == expected
    assert not list(tmp_path.glob("redirected-*"))
    repo = built.repo
    assert len(built.base) == 40 and len(built.tree) == 40
    assert (repo / ".git" / "info").is_dir()
    assert not (repo / ".git" / "description").exists()
    env = queue_seed_env(repo, source)
    shown = seed_git(repo, "rev-parse", "--show-object-format", env=env).decode().strip()
    assert shown == "sha1"
    raw = seed_git(repo, "cat-file", "commit", built.base, env=env)
    assert b"\nencoding " not in raw
    pinned_author = b"author Test <test@example.com> 1700000000 +0000"
    pinned_committer = b"committer Test <test@example.com> 1700000000 +0000"
    for oid in (built.base, built.head, built.other):
        assert _commit_identity(repo, oid, env) == (pinned_author, pinned_committer)
    assert state(merge_queue_template) == merge_queue_template.baseline


def test_rig_capability_checks_run_before_copy_or_queue_template(tmp_path, request, monkeypatch):
    monkeypatch.setattr(helpers_team_git, "team_git", SimpleNamespace(descriptor_support=lambda: False))
    reason = "snapshot requires descriptor-relative no-follow opens and bound executables"
    with pytest.raises(pytest.skip.Exception, match=reason):
        request.getfixturevalue("rig")
    # A source object without a repo would fail if the copy ran before the guard.
    with pytest.raises(pytest.skip.Exception, match=reason):
        with copied_rig(object(), tmp_path):
            pytest.fail("unsupported platform yielded a custody rig")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(("fixture_name", "template_name"), [
    pytest.param("rig", "merge_queue_template", id="queue"),
    pytest.param("custody_rig", "rig_template", id="custody"),
    pytest.param("custody_checks_rig", "rig_template", id="custody-checks"),
])
def test_fixture_yields_template_bytes(request, fixture_name, template_name):
    candidate = request.getfixturevalue(fixture_name)
    template = request.getfixturevalue(template_name)
    assert state(candidate) == template.baseline


def test_failed_copy_leaves_the_template_unchanged_and_retry_matches(tmp_path, merge_queue_template):
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    (blocked / "repo").mkdir()
    with pytest.raises(FileExistsError):
        copy_immutable_repo(merge_queue_template, blocked)
    assert state(merge_queue_template) == merge_queue_template.baseline
    assert list((blocked / "repo").iterdir()) == []
    repo = copy_immutable_repo(merge_queue_template, tmp_path)
    again = tmp_path / "retry"
    again.mkdir()
    retried = copy_immutable_repo(merge_queue_template, again)
    assert state(SimpleNamespace(repo=repo)) == merge_queue_template.baseline
    assert state(SimpleNamespace(repo=retried)) == merge_queue_template.baseline
    assert repo != retried


def test_partial_copy_keeps_source_and_sibling_bytes_and_retry_matches(tmp_path, merge_queue_template):
    """Invariant: a checked copy can fail partway without changing source bytes or another copy."""
    sibling = copy_immutable_repo(merge_queue_template, tmp_path)
    sibling_before = state(SimpleNamespace(repo=sibling))
    source_base = (merge_queue_template.repo / "base").read_bytes()
    copied = []

    def copy_file(source, destination, *, follow_symlinks=True):
        if copied:
            raise OSError("injected partial copy failure")
        shutil.copy2(source, destination, follow_symlinks=follow_symlinks)
        copied.append(Path(destination))

    def corrupt_base(source, destination, *, follow_symlinks=True):
        shutil.copy2(source, destination, follow_symlinks=follow_symlinks)
        if Path(source).name == "base":
            Path(destination).write_bytes(b"not-the-template\n")

    partial = tmp_path / "partial"
    partial.mkdir()
    with pytest.raises(shutil.Error):
        copy_immutable_repo(merge_queue_template, partial, copy_file=copy_file)
    assert copied and copied[0].is_file()
    assert state(SimpleNamespace(repo=partial / "repo")) != merge_queue_template.baseline
    assert (merge_queue_template.repo / "base").read_bytes() == source_base
    assert state(merge_queue_template) == merge_queue_template.baseline
    assert state(SimpleNamespace(repo=sibling)) == sibling_before
    mismatched = tmp_path / "mismatched"
    mismatched.mkdir()
    with pytest.raises(AssertionError):
        copy_immutable_repo(merge_queue_template, mismatched, copy_file=corrupt_base)
    assert (mismatched / "repo" / "base").read_bytes() == b"not-the-template\n"
    assert (merge_queue_template.repo / "base").read_bytes() == source_base
    assert state(SimpleNamespace(repo=sibling)) == sibling_before
    retry_dir = tmp_path / "after-failure"
    retry_dir.mkdir()
    retried = copy_immutable_repo(merge_queue_template, retry_dir)
    assert state(SimpleNamespace(repo=retried)) == merge_queue_template.baseline
    assert (retried / "base").read_bytes() == source_base


class _FalseyCopy:
    """A callable whose bool is false. The helper must still invoke it."""

    def __init__(self):
        self.calls = 0

    def __bool__(self):
        return False

    def __call__(self, source, destination, *, follow_symlinks=True):
        self.calls += 1
        return shutil.copy2(source, destination, follow_symlinks=follow_symlinks)


def test_falsey_copy_file_is_used(tmp_path, merge_queue_template):
    """Invariant: shutil.copy2 is selected only when copy_file is None."""
    copier = _FalseyCopy()
    destination = tmp_path / "falsey"
    destination.mkdir()
    repo = copy_immutable_repo(merge_queue_template, destination, copy_file=copier)
    assert copier.calls > 0
    assert state(SimpleNamespace(repo=repo)) == merge_queue_template.baseline
    assert state(merge_queue_template) == merge_queue_template.baseline


_INJECTED_COPY_ERROR = "injected partial copy failure"


def _copy_that_pauses_after_first_file(release):
    """Copy one file and wait for the sibling before injecting the copy error."""
    entered = Event()
    copied = {}

    def copy_file(source, destination, *, follow_symlinks=True):
        if "path" not in copied:
            shutil.copy2(source, destination, follow_symlinks=follow_symlinks)
            copied.update(path=Path(destination), source=Path(source))
            entered.set()
            assert release.wait(timeout=30), "sibling did not finish while the partial copy was pending"
        raise OSError(_INJECTED_COPY_ERROR)

    return copy_file, entered, copied


def test_partial_copy_pause_timeout_is_not_an_injected_copy_error(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"one file\n")
    destination = tmp_path / "destination"
    copy_file, entered, _ = _copy_that_pauses_after_first_file(
        SimpleNamespace(wait=lambda *, timeout: False))
    with pytest.raises(AssertionError, match="sibling did not finish"):
        copy_file(source, destination)
    assert entered.is_set() and destination.read_bytes() == source.read_bytes()


@contextmanager
def _paused_copy_failure(open_failed_rig, failed_dir, template):
    release = Event()
    copy_file, entered, copied = _copy_that_pauses_after_first_file(release)

    def fail():
        with open_failed_rig(copy_file) as candidate:
            pytest.fail("partial copy yielded a rig")

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(fail)
        try:
            assert entered.wait(timeout=30), "failing copy did not pause after its first file"
            assert copied["path"].read_bytes() == copied["source"].read_bytes()
            yield
            assert not future.done(), "failing copy finished before the sibling"
        finally:
            release.set()
        with pytest.raises(shutil.Error) as caught:
            future.result(timeout=30)
        errors, = caught.value.args
        assert {message for _, _, message in errors} == {_INJECTED_COPY_ERROR}
    assert copied["path"].read_bytes() == copied["source"].read_bytes()
    assert state(SimpleNamespace(repo=failed_dir / "repo")) != template.baseline
    assert list(failed_dir.iterdir()) == [failed_dir / "repo"]


def test_concurrent_partial_copy_isolates_the_sibling(tmp_path, request):
    failed_dir = tmp_path / "fail"
    context = _queue_store(failed_dir / "repo")
    template = request.getfixturevalue("merge_queue_template")
    failed_dir.mkdir()
    source_base = (template.repo / "base").read_bytes()
    early_dir = tmp_path / "early"
    early_dir.mkdir()
    early = SimpleNamespace(repo=copy_immutable_repo(template, early_dir))
    early_before = state(early)

    def failing_rig(copy_file):
        return _queue_rig(template, failed_dir, context, copy_file=copy_file)

    with _paused_copy_failure(failing_rig, failed_dir, template):
        sibling = request.getfixturevalue("rig")
        sibling_state = state(sibling)
        assert sibling_state == template.baseline
        assert (template.repo / "base").read_bytes() == source_base
    assert state(sibling) == sibling_state
    assert state(early) == early_before
    assert (template.repo / "base").read_bytes() == source_base
    assert state(template) == template.baseline
    retry_dir = tmp_path / "retry"
    retry_dir.mkdir()
    with _queue_rig(template, retry_dir, _queue_store(retry_dir / "repo")) as retried:
        assert state(retried) == template.baseline
        assert (retried.repo / "base").read_bytes() == source_base
        scratch = retried.store.scratch
    assert not scratch.exists()


def test_copied_rig_partial_failure_does_not_yield_and_retry_is_isolated(tmp_path, rig_template):
    source_base = (rig_template.repo / "src" / "a.py").read_bytes()
    failed = tmp_path / "failed"
    failed.mkdir()
    sibling_dir = tmp_path / "sibling"
    sibling_dir.mkdir()

    def failing_rig(copy_file):
        return copied_rig(rig_template, failed, copy_file=copy_file)

    with ExitStack() as rigs:
        with _paused_copy_failure(failing_rig, failed, rig_template):
            sibling = rigs.enter_context(copied_rig(rig_template, sibling_dir))
            sibling_bytes = (sibling.repo / "src" / "a.py").read_bytes()
            sibling_state = state(sibling)
            sibling_scratch = sibling.store.scratch
            assert sibling_bytes == source_base
            assert sibling_state == rig_template.baseline
            assert sibling_scratch.exists()
            assert (rig_template.repo / "src" / "a.py").read_bytes() == source_base

        assert state(sibling) == sibling_state
        assert (sibling.repo / "src" / "a.py").read_bytes() == sibling_bytes
        assert state(rig_template) == rig_template.baseline
        assert (rig_template.repo / "src" / "a.py").read_bytes() == source_base
        retry_dir = tmp_path / "retry"
        retry_dir.mkdir()
        with copied_rig(rig_template, retry_dir) as retried:
            assert (retried.repo / "src" / "a.py").read_bytes() == source_base
            assert state(retried) == rig_template.baseline
            retry_scratch = retried.store.scratch
            assert retry_scratch != sibling_scratch
            assert retry_scratch.exists() and sibling_scratch.exists()
        assert not retry_scratch.exists() and sibling_scratch.exists()
    assert not sibling_scratch.exists()


def test_concurrent_copies_mutate_only_their_own_bytes(tmp_path, merge_queue_template):
    barrier = Barrier(2)

    def mutate(name):
        directory = tmp_path / name
        directory.mkdir()
        repo = copy_immutable_repo(merge_queue_template, directory)
        barrier.wait(timeout=30)
        commit(repo, name + ".txt", name.encode() + b"\n")
        return repo

    with ThreadPoolExecutor(max_workers=2) as pool:
        left, right = tuple(pool.map(mutate, ("left", "right")))
    assert (left / "left.txt").read_bytes() == b"left\n"
    assert not (left / "right.txt").exists()
    assert (right / "right.txt").read_bytes() == b"right\n"
    assert not (right / "left.txt").exists()
    assert (left / "base").read_bytes() == (right / "base").read_bytes() == b"base\n"
    assert state(merge_queue_template) == merge_queue_template.baseline


def test_rig_mutation_does_not_change_the_template_or_a_sibling_copy(rig, tmp_path, request):
    # rig already passed the capability guards; do not resolve the template first.
    merge_queue_template = request.getfixturevalue("merge_queue_template")
    sibling_dir = tmp_path / "sibling"
    sibling_dir.mkdir()
    sibling = copy_immutable_repo(merge_queue_template, sibling_dir)
    (rig.repo / "base").write_bytes(b"mutated-by-this-test\n")
    assert (sibling / "base").read_bytes() == b"base\n"
    assert (merge_queue_template.repo / "base").read_bytes() == b"base\n"
    assert state(merge_queue_template) == merge_queue_template.baseline


def test_sequence_store_closes_on_failure_and_retry_opens_another(rig):
    failed = None
    with pytest.raises(RuntimeError, match="injected sequence failure"):
        with sequence_stores() as open_store:
            store = open_store(rig.repo)
            failed = store.scratch
            assert failed.exists() and failed != rig.store.scratch
            raise RuntimeError("injected sequence failure")
    assert failed is not None and not failed.exists()
    with sequence_stores() as open_store:
        store = open_store(rig.repo)
        retried = store.scratch
        assert retried.exists() and retried != failed
    assert not retried.exists()


def test_concurrent_sequence_stores_release_independent_scratches(tmp_path, request):
    # Main-thread capability skip. Workers must not be the first make_store probe.
    make_store(tmp_path)
    merge_queue_template = request.getfixturevalue("merge_queue_template")

    def once(name):
        directory = tmp_path / name
        directory.mkdir()
        repo = copy_immutable_repo(merge_queue_template, directory)
        with sequence_stores() as open_store:
            store = open_store(repo)
            scratch = store.scratch
            assert scratch.exists()
        assert not scratch.exists()
        return str(scratch)

    with ThreadPoolExecutor(max_workers=2) as pool:
        scratches = tuple(pool.map(once, ("one", "two")))
    assert scratches[0] != scratches[1]
    assert state(merge_queue_template) == merge_queue_template.baseline


def passing(rig, tree=None, head=None, legs=LEGS):
    tree, head = tree or rig.tree, head or rig.head
    for leg in legs:
        if qual.qualified(rig.store, tree, (leg,)):
            continue
        rig.count += 1
        qual.record_pass(rig.store, qual.QualificationResult(tree, leg, head, "run-%d" % rig.count, True),
                         expected=None, identity=IDENTITY, journal=rig.journal,
                         lane="a", request_id="qual-%d" % rig.count, actor="executor")


def entry(rig, **changes):
    reviews = tuple(mq.Review(session, rig.head, rig.tree, "ACCEPT", True)
                    for session in ("reviewer-1", "reviewer-2"))
    return replace(mq.QueueEntry("a", "writer", rig.head, reviews), **changes)


def successor_entry(rig, *, parent=None, **changes):
    """A real new lane commit, even when the previous lane already landed."""
    head = git(rig.repo, "commit-tree", rig.tree, "-p", parent or rig.head,
               data=b"next reviewed lane commit\n").decode().strip()
    reviews = tuple(mq.Review(session, head, rig.tree, "ACCEPT", True)
                    for session in ("reviewer-1", "reviewer-2"))
    return entry(rig, head=head, reviews=reviews, **changes)


def queue(rig, **changes):
    passing(rig, legs=("linux-3.12",))
    result = fresh_queue(rig)
    assert result.enqueue(rig.store, entry(rig, **changes)) == "queued"
    return result


def direct_prepare(q, rig, tip=None):
    """One prepare call. The scheduling helper may restore the target first."""
    observed = rig.base if tip is None else tip
    return q.prepare(rig.store, read_target=lambda target: observed,
                     read_mode=lambda *args: "none", identity=IDENTITY, now=100)


def prepare(q, rig, tip=None, mode="none"):
    """Supply test-owned authentication when scheduling explicitly requires it."""
    observed = tip or rig.base
    state = rig.backends[q].state
    if (state is not None and state.entries and state.health_commit != observed
            and state.issued is None and not state.red and not state.results):
        q.restore_target(rig.store, mq.HostedResult(observed, True), read_target=lambda _: observed)
    result = q.prepare(rig.store, read_target=lambda target: observed,
                       read_mode=lambda target, base, head: mode, identity=IDENTITY, now=100)
    if (result.status == "target-unobserved" and state is not None and state.entries
            and state.health_commit == observed and not state.reconciliation_required
            and state.issued is None and state.cleanup is None and not state.red and not state.results):
        q.restore_target(rig.store, mq.HostedResult(observed, True), read_target=lambda _: observed)
        result = q.prepare(rig.store, read_target=lambda target: observed,
                           read_mode=lambda target, base, head: mode, identity=IDENTITY, now=100)
    return result


def refused(code, action):
    with pytest.raises(mq.QueueRefused) as caught:
        action()
    assert caught.value.code == code
    assert str(caught.value) == mq.REFUSALS[code]
    assert caught.value.next_action


def refusal_of(code, action):
    """Same fixed-text checks as refused, returning the custodian refusal."""
    with pytest.raises(mq.QueueRefused) as caught:
        action()
    assert caught.value.code == code
    assert str(caught.value) == mq.REFUSALS[code]
    assert caught.value.args == (mq.REFUSALS[code],)
    assert caught.value.next_action["actor"] == "custodian"
    assert caught.value.next_action["command"] == mq.REFUSALS[code]
    return caught.value


def _refuse_restore_cycle(action):
    with pytest.raises(mq.QueueRefused) as caught:
        action()
    assert caught.value.code == "state_unavailable"
    assert str(caught.value) == mq.REFUSALS["state_unavailable"]
    assert caught.value.next_action == {
        "actor": "custodian",
        "command": "reconcile durable queue dependencies before restarting",
    }


def _withdrawal_entry(lane, head, **changes):
    reviews = changes.pop("reviews", None)
    if reviews is None:
        reviews = tuple(mq.Review(session, "c" * 40, "b" * 40, "ACCEPT", True)
                        for session in ("reviewer-1", "reviewer-2"))
    return replace(mq.QueueEntry(lane, "writer", head, reviews), **changes)


@pytest.mark.parametrize("name", merge_queue_types.__all__)
def test_model_and_queue_export_the_existing_record_type(name):
    from aegis_core import merge_queue_model as model

    legacy = getattr(merge_queue_types, name)
    assert getattr(mq, name) is getattr(model, name) is legacy
    assert legacy.__module__ == "aegis_core.merge_queue_types"
    assert pickle.loads(pickle.dumps(legacy, protocol=4)) is legacy


def test_model_checkpoint_json_fields_load_through_queue():
    from aegis_core import merge_queue_model as model

    commit = "a" * 40
    recorded = mq.QueueState("integration", LEGS, LEGS[:1],
                             health_commit=commit, health_result=mq.HostedResult(commit, True),
                             health_order=1, green_order=1, serial=1)
    fields = json.loads(json.dumps(asdict(recorded)))
    for field in ("required_legs", "entry_legs", "entries", "results"):
        fields[field] = tuple(fields[field])
    fields["health_result"] = model.HostedResult(**fields["health_result"])
    recovered = model.QueueState(**fields)
    assert recovered == recorded
    assert isinstance(recovered, mq.QueueState)

    backend = StateBackend()
    backend.state = recovered
    queue = mq.MergeQueue("integration", landing=landing_policy(), storage=backend.port())
    assert queue.hosted_result(commit, passed=False, attempt=1) == "target-red"
    assert backend.state.health_result == model.HostedResult(commit, False, 1)
    assert backend.state.generation == 1


def json_round_trip_backend(backend):
    from aegis_core import merge_queue_model as model

    def entry_record(row):
        return model.QueueEntry(**{**row, "parents": tuple(row["parents"]),
                                   "reviews": tuple(model.Review(**review) for review in row["reviews"])})

    def landing_record(row):
        return model.Landing(**{**row, "missing_legs": tuple(row["missing_legs"])})

    def result_record(row):
        return None if row is None else model.HostedResult(**row)

    def issued_record(row):
        if row is None:
            return None
        return model.IssuedRecord(**{**row, "entry": entry_record(row["entry"]),
                                     "landing": landing_record(row["landing"]),
                                     "result": result_record(row["result"])})

    def completion_record(row):
        return model.Completion(**{**row, "entry": entry_record(row["entry"]),
                                   "landing": landing_record(row["landing"]),
                                   "result": result_record(row["result"])})

    fields, lanes, commits, healths, pending, dirty = json.loads(json.dumps([
        asdict(backend.state),
        {key: asdict(row) for key, row in backend.lanes.items()},
        {key: asdict(row) for key, row in backend.commits.items()},
        {key: asdict(row) for key, row in backend.healths.items()},
        {key: asdict(row) for key, row in backend.pending.items()},
        backend.dirty,
    ]))
    recovered = StateBackend()
    recovered.state = model.QueueState(**{
        **fields, "required_legs": tuple(fields["required_legs"]), "entry_legs": tuple(fields["entry_legs"]),
        "entries": tuple(entry_record(row) for row in fields["entries"]),
        "results": tuple(result_record(row) for row in fields["results"]),
        "health_result": result_record(fields["health_result"]),
        "issued": issued_record(fields["issued"]), "cleanup": issued_record(fields["cleanup"]),
    })
    recovered.lanes = {key: completion_record(row) for key, row in lanes.items()}
    recovered.commits = {key: completion_record(row) for key, row in commits.items()}
    recovered.healths = {key: result_record(row) for key, row in healths.items()}
    recovered.pending = {key: result_record(row) for key, row in pending.items()}
    recovered.dirty = dirty
    return recovered


def test_model_json_checkpoint_reopens_queued_entry_with_parent(rig):
    original = queue(rig, parents=("parent",))
    backend = rig.backends[original]
    recovered = json_round_trip_backend(backend)
    restarted = fresh_queue(rig, backend=recovered, initialize=False)
    assert recovered.state == backend.state
    assert restarted.enqueue(rig.store, entry(rig, parents=("parent",))) == "already"
    assert prepare(restarted, rig).status == "blocked-by-parent"


@pytest.mark.parametrize("disposition", ["pending", "replayed"])
def test_model_json_checkpoint_recovers_unapplied_results(rig, disposition):
    original = queue(rig)
    backend = rig.backends[original]
    result = mq.HostedResult(rig.other, False, 4)
    if disposition == "pending":
        assert original.hosted_result(result.commit, passed=result.passed, attempt=result.attempt) == "unapplied"
    else:
        backend.fail = "before"
        refused("state_unavailable", lambda: original.hosted_result(
            result.commit, passed=result.passed, attempt=result.attempt))

    recovered = json_round_trip_backend(backend)
    restarted = fresh_queue(rig, backend=recovered, initialize=False)
    assert recovered.state == backend.state
    assert recovered.pending == backend.pending
    assert prepare(restarted, rig).status == "unapplied-results"
    assert restarted.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base) == "green"
    observed = []

    def not_applied(row):
        observed.append(row)
        return "not_applied"

    assert restarted.reconcile_result(rig.store, result.commit, read_outcome=not_applied,
                                      read_target=lambda _: rig.base) == "not_applied"
    assert restarted.reconcile_result(rig.store, result.commit, read_outcome=not_applied,
                                      read_target=lambda _: rig.base) == "already"
    assert observed == [result]
    assert prepare(restarted, rig).status == "pending"


@pytest.mark.parametrize("phase", ["issued", "completed"])
@pytest.mark.parametrize("has_result", [False, True], ids=["without-result", "with-result"])
def test_model_json_checkpoint_reopens_receipts_and_archive(rig, phase, has_result):
    original = queue(rig)
    backend = rig.backends[original]
    passing(rig)
    receipt = issue(original, rig, prepare(original, rig))
    if has_result:
        assert original.hosted_result(receipt.commit, passed=True, attempt=3) == "pending"

    def acknowledge(active):
        return active.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit)

    if phase == "completed":
        assert acknowledge(original) == "done"

    recovered = json_round_trip_backend(backend)
    restarted = fresh_queue(rig, backend=recovered, initialize=False)
    assert recovered.state == backend.state
    assert recovered.lanes == backend.lanes
    assert recovered.commits == backend.commits
    if phase == "issued":
        assert restarted.issued == receipt
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(acknowledge, (restarted, restarted))) == ["already", "done"]
    assert restarted.issued is None
    assert acknowledge(restarted) == "already"
    assert restarted.hosted_result(receipt.commit, passed=False, attempt=2) == (
        "green" if has_result else "target-red")
    assert restarted.hosted_result(receipt.commit, passed=False, attempt=3) == "target-red"

    descendant = git(rig.repo, "commit-tree", receipt.tree, "-p", receipt.commit,
                     data=b"next target after the archived landing\n").decode().strip()
    assert restarted.restore_target(rig.store, mq.HostedResult(descendant, True),
                                    read_target=lambda _: descendant) == "green"
    assert restarted.hosted_result(receipt.commit, passed=True, attempt=4) == "stale"


# Test-owned durable strings and outcomes. Coverage is compared with the model's
# named declaration; these literals are not read from the validator source.
DURABLE_CLEANUP_OUTCOMES = {
    "issuing": "not_applied",
    "aborted": "not_applied",
    "done": "already",
    "not_applied": "not_applied",
    "released": "released",
}
UNKNOWN_CLEANUP_RESOLUTIONS = ("unknown", "done\n", "not_applied\r", "issuing aborted", "ISSUING", "")


def _synthetic_entry(lane, parents=()):
    commit, tree = "a" * 40, "b" * 40
    reviews = tuple(mq.Review(session, commit, tree, "ACCEPT", True)
                    for session in ("reviewer-1", "reviewer-2"))
    return mq.QueueEntry(lane, "writer", commit, reviews, parents=tuple(parents))


def _validated_state(entries, cleanup=None, serial=0):
    from aegis_core import merge_queue_model as model

    state = model.QueueState("integration", LEGS, LEGS[:1],
                             entries=tuple(entries), cleanup=cleanup, serial=serial)
    return model.validate_state(state, "integration", LEGS, model.MAX_ENTRIES)


def _cleanup_state(resolution, result=None):
    from aegis_core import merge_queue_model as model

    entry = _synthetic_entry("a")
    landing = model.Landing("ready", "a", "c" * 40, entry.head, "b" * 40, issuance=1)
    record = model.IssuedRecord(entry, landing, result=result, resolution=resolution,
                                ref=model.pin_ref("integration", landing), expected=entry.head)
    return _validated_state((entry,), record, serial=1)


def test_cleanup_resolution_declaration_matches_independent_recovery_table():
    """Invariant: the durable resolution declaration and the test-owned table agree."""
    from aegis_core import merge_queue_model as model

    declared = getattr(model, "CLEANUP_RESOLUTIONS", None)
    assert type(declared) is tuple and declared
    assert len(set(declared)) == len(declared)
    assert set(declared) == set(DURABLE_CLEANUP_OUTCOMES)
    for value in declared:
        assert type(value) is str and value == value.strip() and "\n" not in value and "\r" not in value
        assert " " not in value


def test_validate_state_pins_declared_cleanup_resolutions_and_refuses_unknown():
    """Unknown and multi-line resolutions are refused whole; a declared value retries."""
    from aegis_core import merge_queue_model as model

    for resolution in DURABLE_CLEANUP_OUTCOMES:
        for result in (None, model.HostedResult("a" * 40, True, 3)):
            state = _cleanup_state(resolution, result)
            assert state.cleanup.resolution == resolution
            assert state.cleanup.result == result
    for resolution in UNKNOWN_CLEANUP_RESOLUTIONS:
        for result in (None, model.HostedResult("a" * 40, True, 3)):
            refused("state_unavailable", lambda resolution=resolution, result=result:
                    _cleanup_state(resolution, result))
            repaired = _cleanup_state("issuing", result)
            assert repaired.cleanup.resolution == "issuing"
            assert repaired.cleanup.result == result


def test_validate_state_rejects_pending_cycles_and_keeps_external_parents():
    """One cycle check: enqueue root is parent_cycle; full restore is state_unavailable."""
    from aegis_core import merge_queue_model as model

    solo = _synthetic_entry("solo", ("outside",))
    left = _synthetic_entry("left", ("right",))
    right = _synthetic_entry("right", ("left",))
    diamond_d = _synthetic_entry("d")
    diamond_b = _synthetic_entry("b", ("d",))
    diamond_c = _synthetic_entry("c", ("d", "outside"))
    diamond_a = _synthetic_entry("a", ("b", "c"))
    acyclic = {"solo": solo, "d": diamond_d, "b": diamond_b, "c": diamond_c, "a": diamond_a}
    snapshot = dict(acyclic)

    model.check_acyclic(_synthetic_entry("fresh", ("outside",)), acyclic)
    refused("parent_cycle", lambda: model.check_acyclic(_synthetic_entry("right", ("left",)),
                                                        {"left": left}))
    hidden = {"loop-a": _synthetic_entry("loop-a", ("loop-b",)),
              "loop-b": _synthetic_entry("loop-b", ("loop-a",))}
    refused("parent_cycle", lambda: model.check_acyclic(_synthetic_entry("child", ("loop-a",)), hidden))
    model.check_acyclic(_synthetic_entry("child", ("outside",)), dict(hidden))
    assert acyclic == snapshot

    _validated_state((solo, diamond_d, diamond_b, diamond_c, diamond_a))
    _validated_state(())
    refused("state_unavailable", lambda: _validated_state((solo, left, right)))
    refused("state_unavailable", lambda: _validated_state((
        _synthetic_entry("a", ("b",)), _synthetic_entry("b", ("c",)), _synthetic_entry("c", ("a",)))))
    refused("state_unavailable", lambda: _validated_state((_synthetic_entry("a", ("a",)),)))
    chain = tuple(_synthetic_entry("n%d" % index, (("n%d" % (index + 1),) if index < 4 else ("n0",)))
                  for index in range(5))
    refused("state_unavailable", lambda: _validated_state((solo,) + chain))
    repaired = _validated_state((solo, left, replace(right, parents=("outside",))))
    assert {item.lane for item in repaired.entries} == {"solo", "left", "right"}
    refused("state_unavailable", lambda: model.check_acyclic(None, {"left": left, "right": right}))
    model.check_acyclic(None, {item.lane: item for item in repaired.entries})


@pytest.mark.parametrize("resolution", list(DURABLE_CLEANUP_OUTCOMES))
@pytest.mark.parametrize("has_result", [False, True], ids=["without-result", "with-result"])
def test_model_json_checkpoint_recovers_every_cleanup_resolution(rig, resolution, has_result):
    original = queue(rig)
    backend = rig.backends[original]
    passing(rig)
    candidate = prepare(original, rig)
    if resolution in ("issuing", "aborted"):
        backend.fail = "issue-before"
        refused("state_unavailable", lambda: issue(original, rig, candidate))
        backend.fail = None
        original = fresh_queue(rig, backend=backend, initialize=False)
    else:
        issue(original, rig, candidate)
    receipt = original.issued
    observed = []

    def settled(row):
        observed.append(row)
        return "not_applied"

    def reconcile(active, read_outcome=settled):
        return active.reconcile_not_landed(rig.store, receipt, read_target=lambda _: receipt.tip,
                                           read_outcome=read_outcome)

    def withdraw(active):
        return active.withdraw(receipt.lane, expected_head=rig.head, store=rig.store,
                               read_target=lambda _: receipt.tip, read_outcome=settled)

    def acknowledge(active):
        return active.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit)

    expected = DURABLE_CLEANUP_OUTCOMES[resolution]
    recover = {"not_applied": reconcile, "already": acknowledge, "released": withdraw}[expected]
    if resolution != "issuing":
        backend.fail = "cleanup-before"
        refused("state_unavailable", lambda: recover(original))
        backend.fail = None
    if has_result:
        observer = fresh_queue(rig, backend=backend, initialize=False)
        assert observer.hosted_result(receipt.commit, passed=True, attempt=3) == "pending"
    assert backend.state.cleanup.resolution == resolution
    assert backend.state.cleanup.result == (mq.HostedResult(receipt.commit, True, 3) if has_result else None)

    recovered = json_round_trip_backend(backend)
    checkpoint = recovered.state
    restarted = fresh_queue(rig, backend=recovered, initialize=False)
    assert restarted.issued == receipt
    observed.clear()
    if resolution in ("issuing", "aborted"):
        refused("landing_unconfirmed", lambda: reconcile(restarted, lambda _: "pending"))
        assert restarted.issued == receipt
    assert recover(restarted) == expected
    assert observed == ([receipt] if resolution in ("issuing", "aborted") else [])
    assert restarted.issued is None
    assert checkpoint == backend.state
    assert recovered.lanes == backend.lanes
    assert recovered.commits == backend.commits
    if expected == "not_applied":
        refused("stale_candidate", lambda: recover(restarted))
    else:
        assert recover(restarted) == "already"
    assert git(rig.repo, "for-each-ref", "--format=%(objectname)", "refs/aegis/merge-queue/") == b""


@pytest.mark.parametrize("has_result", [False, True], ids=["without-result", "with-result"])
def test_unknown_cleanup_resolution_reopen_refuses_and_declared_retry_recovers(rig, has_result):
    """Reopen refuses unknown input whole; a declared resolution retries the saved result."""
    original = queue(rig)
    backend = rig.backends[original]
    passing(rig)
    candidate = prepare(original, rig)
    backend.fail = "issue-before"
    refused("state_unavailable", lambda: issue(original, rig, candidate))
    backend.fail = None
    original = fresh_queue(rig, backend=backend, initialize=False)
    receipt = original.issued
    if has_result:
        assert original.hosted_result(receipt.commit, passed=True, attempt=3) == "pending"
    saved_result = mq.HostedResult(receipt.commit, True, 3) if has_result else None
    assert backend.state.cleanup.resolution == "issuing"
    assert backend.state.cleanup.result == saved_result

    def reopen(active_backend):
        fresh_queue(rig, backend=active_backend, initialize=False)

    for unknown in UNKNOWN_CLEANUP_RESOLUTIONS:
        backend.state = replace(backend.state, cleanup=replace(backend.state.cleanup, resolution=unknown))
        recovered = json_round_trip_backend(backend)
        assert recovered.state.cleanup.resolution == unknown
        assert recovered.state.cleanup.result == saved_result
        refused("state_unavailable", lambda recovered=recovered: reopen(recovered))
        assert recovered.state.cleanup.resolution == unknown

    backend.state = replace(backend.state, cleanup=replace(backend.state.cleanup, resolution="done\n"))
    recovered = json_round_trip_backend(backend)
    barrier = Barrier(2)

    def concurrent(_):
        barrier.wait(timeout=10)
        try:
            reopen(recovered)
            return "opened"
        except mq.QueueRefused as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(concurrent, (0, 1))) == ["state_unavailable", "state_unavailable"]
    assert recovered.state.cleanup.resolution == "done\n"
    assert recovered.state.cleanup.result == saved_result

    recovered.state = replace(recovered.state, cleanup=replace(recovered.state.cleanup, resolution="issuing"))
    restarted = fresh_queue(rig, backend=recovered, initialize=False)
    assert restarted.issued == receipt
    refused("landing_unconfirmed", lambda: restarted.reconcile_not_landed(
        rig.store, receipt, read_target=lambda _: receipt.tip, read_outcome=lambda _: "pending"))
    assert restarted.issued == receipt
    assert restarted.reconcile_not_landed(
        rig.store, receipt, read_target=lambda _: receipt.tip,
        read_outcome=lambda _: "not_applied") == "not_applied"
    assert restarted.issued is None
    refused("stale_candidate", lambda: restarted.reconcile_not_landed(
        rig.store, receipt, read_target=lambda _: receipt.tip, read_outcome=lambda _: "not_applied"))


# Resolutions that are not in the durable declaration. Built directly so recovery
# is tested without validate_state rewriting or refusing them first.
UNDECLARED_CLEANUP_RESOLUTIONS = ("retry", "forced", "done\n", None, [])


def _issuing_checkpoint(rig):
    """Settled issuing cleanup from a lost issuance reply. The caller plants resolutions."""
    original = queue(rig)
    backend = rig.backends[original]
    passing(rig)
    candidate = prepare(original, rig)
    backend.fail = "issue-before"
    refused("state_unavailable", lambda: issue(original, rig, candidate))
    backend.fail = None
    receipt = original.issued
    baseline = backend.state
    assert baseline.cleanup.resolution == "issuing"
    assert receipt == baseline.cleanup.landing
    # The lost reply left the test journal dirty. The planted record is the settled checkpoint.
    backend.dirty = False
    backend.pending.clear()
    return backend, baseline, receipt


def _bind_direct_cleanup(rig, backend, baseline, resolution, result=None):
    """Install cleanup.resolution on a live queue without calling validate_state."""
    planted = replace(baseline, reconciliation_required=baseline.reconciliation_required or backend.dirty,
                      cleanup=replace(baseline.cleanup, resolution=resolution, result=result))
    backend.state = planted
    opened = mq.MergeQueue("integration", landing=landing_policy())
    opened._storage = backend.port()
    opened._state = planted
    opened._repo = rig.store.repo
    rig.backends[opened] = backend
    return opened


def _recovery_snapshot(rig, active, backend):
    cleanup = active._state.cleanup
    return (cleanup.resolution, cleanup.result, tuple(item.lane for item in active._state.entries),
            dict(backend.lanes), dict(backend.commits), active._target_checked, active._faulted,
            git(rig.repo, "rev-parse", cleanup.ref).decode().strip())


def test_direct_undeclared_cleanup_resolution_refuses_without_reopen(rig, monkeypatch):
    """An undeclared resolution built past validate_state refuses at recovery and does not reopen."""
    from aegis_core import merge_queue_model as model

    backend, baseline, receipt = _issuing_checkpoint(rig)
    real_validate = model.validate_state
    validations = []

    def reject_validation(*args, **kwargs):
        validations.append(args)
        raise mq.QueueRefused("state_unavailable")

    monkeypatch.setattr(mq.model, "validate_state", reject_validation)

    def recover_all(active):
        refused("state_unavailable", lambda: active.withdraw(
            receipt.lane, expected_head=rig.head, store=rig.store,
            read_target=lambda _: receipt.tip, read_outcome=lambda _: "not_applied"))
        refused("state_unavailable", lambda: active.observe_landed(
            rig.store, receipt, read_target=lambda _: receipt.commit))
        refused("state_unavailable", lambda: active.reconcile_not_landed(
            rig.store, receipt, read_target=lambda _: receipt.tip, read_outcome=lambda _: "not_applied"))

    for resolution in UNDECLARED_CLEANUP_RESOLUTIONS:
        for result in (None, mq.HostedResult(receipt.commit, True, 3)):
            planted = replace(baseline, cleanup=replace(baseline.cleanup, resolution=resolution, result=result))
            refused("state_unavailable", lambda planted=planted: real_validate(
                planted, "integration", LEGS, model.MAX_ENTRIES))
            opened = _bind_direct_cleanup(rig, backend, baseline, resolution, result)
            before = _recovery_snapshot(rig, opened, backend)
            recover_all(opened)
            assert validations == []
            assert _recovery_snapshot(rig, opened, backend) == before
            assert opened.issued == receipt
            assert opened.prepare(rig.store, read_target=lambda _: rig.base,
                                  read_mode=lambda *args: "none", identity=IDENTITY,
                                  now=100).status == "reconciliation-required"
            assert opened._state.cleanup.resolution == resolution
            assert opened._state.cleanup.result == result

    concurrent = _bind_direct_cleanup(rig, backend, baseline, "retry", mq.HostedResult(receipt.commit, True, 3))
    before = _recovery_snapshot(rig, concurrent, backend)
    barrier = Barrier(3)

    def attack(kind):
        barrier.wait(timeout=10)
        try:
            if kind == "withdraw":
                concurrent.withdraw(receipt.lane, expected_head=rig.head, store=rig.store,
                                    read_target=lambda _: receipt.tip, read_outcome=lambda _: "not_applied")
            elif kind == "acknowledge":
                concurrent.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit)
            else:
                concurrent.reconcile_not_landed(rig.store, receipt, read_target=lambda _: receipt.tip,
                                                read_outcome=lambda _: "not_applied")
            return "opened"
        except mq.QueueRefused as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=3) as pool:
        assert sorted(pool.map(attack, ("withdraw", "acknowledge", "reconcile"))) == ["state_unavailable"] * 3
    assert validations == []
    assert _recovery_snapshot(rig, concurrent, backend) == before
    assert concurrent.issued == receipt

    restart = _bind_direct_cleanup(rig, backend, baseline, "retry")
    before = _recovery_snapshot(rig, restart, backend)
    refused("state_unavailable", lambda: restart.restore_target(
        rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base))
    assert _recovery_snapshot(rig, restart, backend) == before
    assert restart.issued == receipt
    assert restart.prepare(rig.store, read_target=lambda _: rig.base,
                           read_mode=lambda *args: "none", identity=IDENTITY,
                           now=100).status == "reconciliation-required"
    refused("state_unavailable", lambda: restart.withdraw(
        receipt.lane, expected_head=rig.head, store=rig.store,
        read_target=lambda _: receipt.tip, read_outcome=lambda _: "not_applied"))
    assert validations == []

    repaired = _bind_direct_cleanup(rig, backend, baseline, "issuing")
    refused("landing_unconfirmed", lambda: repaired.reconcile_not_landed(
        rig.store, receipt, read_target=lambda _: receipt.tip, read_outcome=lambda _: "pending"))
    assert repaired.issued == receipt
    assert repaired.reconcile_not_landed(
        rig.store, receipt, read_target=lambda _: receipt.tip,
        read_outcome=lambda _: "not_applied") == "not_applied"
    assert repaired.issued is None
    assert validations == []


def test_recovery_dispatch_keys_match_declaration_and_reach_each_handler(rig, monkeypatch):
    """Every declared resolution reaches the one dispatch handler for the independent outcome."""
    from aegis_core import merge_queue_model as model

    declared = model.CLEANUP_RESOLUTIONS
    assert declared == tuple(DURABLE_CLEANUP_OUTCOMES)
    backend, baseline, receipt = _issuing_checkpoint(rig)
    validations = []

    def reject_validation(*args, **kwargs):
        validations.append(args)
        raise mq.QueueRefused("state_unavailable")

    monkeypatch.setattr(mq.model, "validate_state", reject_validation)
    git(rig.repo, "update-ref", baseline.cleanup.ref, baseline.cleanup.expected)

    def reconcile(active, outcome="not_applied"):
        return active.reconcile_not_landed(rig.store, receipt, read_target=lambda _: receipt.tip,
                                           read_outcome=lambda _: outcome)

    def acknowledge(active):
        return active.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit)

    def release(active):
        return active.withdraw(receipt.lane, expected_head=rig.head, store=rig.store,
                              read_target=lambda _: receipt.tip, read_outcome=lambda _: "not_applied")

    wrong = _bind_direct_cleanup(rig, backend, baseline, "done")
    refused("stale_candidate", lambda: reconcile(wrong))
    refused("request_conflict", lambda: release(wrong))
    assert wrong._state.cleanup.resolution == "done"
    held = _bind_direct_cleanup(rig, backend, baseline, "not_applied")
    refused("stale_candidate", lambda: acknowledge(held))
    refused("request_conflict", lambda: release(held))
    assert held._state.cleanup.resolution == "not_applied"

    failed = _bind_direct_cleanup(rig, backend, baseline, "done")
    backend.fail = "cleanup-before"
    refused("state_unavailable", lambda: acknowledge(failed))
    backend.fail = None
    assert failed._state.cleanup.resolution == "done"
    assert failed._faulted is True
    retried = _bind_direct_cleanup(rig, backend, baseline, "done")
    assert acknowledge(retried) == "already"
    assert retried.issued is None

    runners = {"not_applied": reconcile, "already": acknowledge, "released": release}
    for resolution, expected in DURABLE_CLEANUP_OUTCOMES.items():
        git(rig.repo, "update-ref", baseline.cleanup.ref, baseline.cleanup.expected)
        opened = _bind_direct_cleanup(rig, backend, baseline, resolution)
        recover = runners[expected]
        if resolution in ("issuing", "aborted"):
            refused("landing_unconfirmed", lambda opened=opened: reconcile(opened, "pending"))
            assert opened.issued == receipt
            assert opened._state.cleanup.resolution == resolution
        else:
            # A finish-only handler must not rewrite the resolution before the failing save.
            backend.fail = "cleanup-before"
            refused("state_unavailable", lambda opened=opened, recover=recover: recover(opened))
            backend.fail = None
            assert opened._state.cleanup.resolution == resolution
            assert opened._faulted is True
            git(rig.repo, "update-ref", baseline.cleanup.ref, baseline.cleanup.expected)
            opened = _bind_direct_cleanup(rig, backend, baseline, resolution)
        assert recover(opened) == expected
        assert opened.issued is None
    assert validations == []


def test_concurrent_cleanup_recovery_does_not_depend_on_export_order(rig, monkeypatch):
    original = queue(rig)
    passing(rig)
    receipt = issue(original, rig, prepare(original, rig))
    backend = rig.backends[original]

    def acknowledge(active, read_target):
        return active.observe_landed(rig.store, receipt, read_target=read_target)

    backend.fail = "cleanup-before"
    refused("state_unavailable", lambda: acknowledge(original, lambda _: receipt.commit))
    backend.fail = None
    checkpoint = backend.state
    assert checkpoint.cleanup.resolution == "done"
    completion = backend.commits[receipt.commit]
    monkeypatch.setattr(mq.model, "CLEANUP_RESOLUTIONS", tuple(reversed(DURABLE_CLEANUP_OUTCOMES)))

    restarted = fresh_queue(rig, backend=backend, initialize=False)
    barrier = Barrier(2)

    def unexpected_target(_):
        pytest.fail("saved landed cleanup consulted the target again")

    def recover(_):
        barrier.wait(timeout=10)
        return acknowledge(restarted, unexpected_target)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(recover, range(2))) == ["already", "already"]
    assert restarted.issued is None
    assert backend.state.generation == checkpoint.generation + 1
    assert backend.commits[receipt.commit] == backend.lanes[receipt.lane] == completion
    assert acknowledge(restarted, unexpected_target) == "already"
    assert backend.state.generation == checkpoint.generation + 1


@pytest.mark.parametrize("phase", ["empty", "queued", "issued", "cleanup", "completed"])
def test_pickled_model_checkpoint_and_archive_reopen_through_queue(rig, phase):
    from aegis_core import merge_queue_model as model

    original = fresh_queue(rig) if phase == "empty" else queue(rig)
    backend = rig.backends[original]
    receipt = None
    if phase in ("issued", "cleanup", "completed"):
        passing(rig)
        receipt = issue(original, rig, prepare(original, rig))
        assert isinstance(receipt, model.Landing)
        if phase == "cleanup":
            backend.fail = "cleanup-before"
            refused("state_unavailable", lambda: original.observe_landed(
                rig.store, receipt, read_target=lambda _: receipt.commit))
            backend.fail = None
        elif phase == "completed":
            assert original.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit) == "done"

    state = backend.state
    backend.state, backend.lanes, backend.commits = pickle.loads(
        pickle.dumps((state, backend.lanes, backend.commits), protocol=4))
    assert backend.state == state
    assert isinstance(backend.state, model.QueueState)
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    if phase in ("issued", "cleanup"):
        assert restarted.issued == receipt
    else:
        assert restarted.issued is None
    if phase in ("cleanup", "completed"):
        assert isinstance(backend.commits[receipt.commit], model.Completion)
        assert restarted.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit) == "already"
    if phase == "queued":
        assert restarted.enqueue(rig.store, entry(rig)) == "already"


@pytest.mark.parametrize("field", ["session", "commit", "tree", "verdict", "helpers_off"])
def test_review_requires_every_admission_field_explicitly(field):
    values = dict(session="reviewer", commit="a" * 40, tree="b" * 40,
                  verdict="ACCEPT", helpers_off=True)
    del values[field]
    for _ in range(2):
        with pytest.raises(TypeError, match="missing 1 required positional argument: '" + field + "'"):
            mq.Review(**values)


@pytest.mark.parametrize("field,value", [
    ("verdict", None), ("verdict", True), ("verdict", "accept"),
    ("verdict", "ACCEPT\n"), ("verdict", "REJECT"), ("verdict", []),
    ("helpers_off", None), ("helpers_off", False), ("helpers_off", 1),
    ("helpers_off", "True"), ("helpers_off", []),
])
def test_review_refusal_leaves_storage_untouched_and_allows_corrected_retry(rig, field, value):
    passing(rig)
    q = fresh_queue(rig)
    backend = rig.backends[q]
    original = entry(rig)
    bad = replace(original, reviews=(replace(original.reviews[0], **{field: value}),
                                     original.reviews[1]))
    before = backend.state
    for _ in range(2):
        refused("not_reviewed", lambda: q.enqueue(rig.store, bad))
        assert backend.state == before and not backend.dirty
    assert q.enqueue(rig.store, original) == "queued"


class CountingIndexBackend(StateBackend):
    """Records commit-index and health reads on the test-owned storage port."""

    def __init__(self):
        super().__init__()
        self.reads = []

    def commit(self, target, commit):
        self.reads.append(("commit", commit))
        return super().commit(target, commit)

    def health(self, target, commit):
        self.reads.append(("health", commit))
        return super().health(target, commit)


class ImmutableIndexBackend(StateBackend):
    """Same port with an immutable commit-to-completion identity."""

    def save(self, target, expected, state, completion):
        if completion is not None:
            old = self.commits.get(completion.landing.commit)
            if old is not None and replace(old, result=completion.result) != completion:
                raise OSError("immutable completion index")
        return super().save(target, expected, state, completion)


@pytest.mark.parametrize("backend_type", [StateBackend, ImmutableIndexBackend])
@pytest.mark.parametrize("relation", ["equal", "behind", "ahead", "diverged"])
@pytest.mark.parametrize("caller", ["first", "second", "requeued"])
def test_head_relation_and_completion_identity_matrix(rig, backend_type, relation, caller):
    passing(rig)
    descendant = git(rig.repo, "commit-tree", rig.tree, "-p", rig.head,
                     data=b"outside advance\n").decode().strip()
    tip = {"equal": rig.head, "behind": descendant,
           "ahead": rig.base, "diverged": rig.other}[relation]
    backend = backend_type()
    q = fresh_queue(rig, backend=backend)
    q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip)
    original = entry(rig)
    assert q.enqueue(rig.store, original) == "queued"
    integrated = relation in ("equal", "behind")
    if not integrated:
        candidate = prepare(q, rig, tip)
        passing(rig, candidate.tree, candidate.commit)
        candidate = prepare(q, rig, tip)
        assert candidate.status == "ready"
    if caller != "first":
        if integrated:
            if caller == "second":
                assert q.withdraw("a", expected_head=rig.head) == "released"
        else:
            receipt = issue(q, rig, candidate)
            assert q.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit) == "done"
            tip = receipt.commit
            q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip)
            integrated = True
        assert q.enqueue(rig.store, replace(original, lane="second") if caller == "second"
                         else original) == ("queued" if caller == "second" else "already")
    before, archives = backend.state, dict(backend.commits)
    if caller == "requeued" and backend.lanes:
        assert prepare(q, rig, tip).status == "empty"
    elif integrated:
        for _ in range(2):
            refused("already_integrated", lambda: prepare(q, rig, tip))
        assert q.issued is None
    else:
        assert prepare(q, rig, tip) == candidate
    assert backend.state == before and backend.commits == archives and not backend.dirty
    assert len(backend.commits) == len(backend.lanes) <= 1


@pytest.mark.parametrize("events", tuple(permutations(("green", "red0", "red1", "ack"))))
def test_hosted_return_reports_resulting_pause_in_every_arrival_order(rig, events):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    backend = rig.backends[q]
    for event in events:
        if event == "ack":
            assert q.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit) == "done"
        else:
            result = q.hosted_result(receipt.commit, passed=event == "green",
                                     attempt=1 if event == "red1" else 0)
            assert result == ("pending" if backend.state.issued is not None
                              else "target-red" if backend.state.red else "green")
    assert backend.state.red
    assert q.hosted_result(receipt.commit, passed=False, attempt=1) == "target-red"
    assert q.hosted_result(receipt.commit, passed=True, attempt=2) == "green"


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("advanced", [False, True])
def test_landing_target_observation_requires_restore_after_outside_advance(rig, restart, advanced):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    tip = (git(rig.repo, "commit-tree", rig.tree, "-p", receipt.commit,
               data=b"outside advance\n").decode().strip() if advanced else receipt.commit)
    assert q.observe_landed(rig.store, receipt, read_target=lambda _: tip) == "done"
    next_head = git(rig.repo, "commit-tree", rig.tree, "-p", tip,
                    data=b"next lane\n").decode().strip()
    reviews = tuple(mq.Review(s, next_head, rig.tree, "ACCEPT", True) for s in ("r1", "r2"))
    q.enqueue(rig.store, entry(rig, lane="next", head=next_head, reviews=reviews))
    if restart:
        q = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    observed = q.prepare(rig.store, read_target=lambda _: tip, read_mode=lambda *args: "none",
                         identity=IDENTITY, now=100)
    assert observed.status == "target-unobserved"
    refused("observation_failed", lambda: q.restore_target(rig.store,
        mq.HostedResult(rig.base, True), read_target=lambda _: tip))
    q = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip) == "green"
    assert prepare(q, rig, tip).status == "ready"


@pytest.mark.parametrize("field", ["repair", "parents", "deadline", "reviewer sessions", "hosted attempts"])
def test_module_declares_trusted_caller_preconditions(field):
    assert field in mq.__doc__
    assert "trusted caller input" in mq.__doc__
    assert "model-controlled" in mq.__doc__


@pytest.mark.parametrize("backend_type", [StateBackend, ImmutableIndexBackend])
def test_concurrent_equal_head_plans_never_issue_or_change_archive(rig, backend_type):
    passing(rig)
    q = fresh_queue(rig, backend=backend_type())
    q.restore_target(rig.store, mq.HostedResult(rig.head, True), read_target=lambda _: rig.head)
    q.enqueue(rig.store, entry(rig))
    before = rig.backends[q].state
    barrier = Barrier(2)

    def plan(_):
        barrier.wait(timeout=10)
        refused("already_integrated", lambda: prepare(q, rig, rig.head))

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(plan, range(2), timeout=30))
    assert q.issued is None and rig.backends[q].state == before
    assert rig.backends[q].commits == {}


@pytest.mark.parametrize("backend_type", [StateBackend, ImmutableIndexBackend])
def test_archived_commit_cannot_acquire_second_completion_after_target_rewind(rig, backend_type):
    passing(rig)
    q = fresh_queue(rig, backend=backend_type())
    q.enqueue(rig.store, entry(rig))
    receipt = issue(q, rig, prepare(q, rig))
    assert q.observe_landed(rig.store, receipt, read_target=lambda _: rig.head) == "done"
    q.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base)
    q.enqueue(rig.store, entry(rig, lane="second"))
    backend = rig.backends[q]
    before = backend.state
    for _ in range(2):
        refused("archived_completion", lambda: prepare(q, rig))
    assert "ancestor" not in mq.REFUSALS["archived_completion"]
    assert "expected head" in mq.REFUSALS["archived_completion"]
    assert mq.REFUSALS["archived_completion"] != mq.REFUSALS["already_integrated"]
    assert q.issued is None and backend.state == before and not backend.dirty
    assert backend.commits[rig.head].landing == receipt
    assert tuple(backend.lanes) == ("a",)


def test_prepare_uses_one_authenticated_completion_miss(rig):
    """A preparation reads the commit index once and reuses that miss for health.

    Revalidation and issuance keep independent reads. A later preparation does
    not reuse the earlier miss, and a red health result stays a health result.
    """
    passing(rig)
    backend = CountingIndexBackend()
    q = fresh_queue(rig, backend=backend)
    assert q.enqueue(rig.store, entry(rig)) == "queued"
    backend.reads.clear()
    candidate = direct_prepare(q, rig)
    assert [kind for kind, oid in backend.reads] == ["commit", "health"]
    assert all(oid == rig.head for _, oid in backend.reads)
    assert candidate.status == "ready" and candidate.commit == rig.head
    backend.reads.clear()
    assert direct_prepare(q, rig) == candidate
    assert [kind for kind, oid in backend.reads] == ["commit", "health"]
    backend.healths[rig.head] = mq.HostedResult(rig.head, False, 1)
    backend.reads.clear()
    assert direct_prepare(q, rig).status == "target-red"
    assert [kind for kind, oid in backend.reads] == ["commit", "health"]
    assert all(oid == rig.head for _, oid in backend.reads)
    del backend.healths[rig.head]
    ready = direct_prepare(q, rig)
    backend.healths[ready.commit] = mq.HostedResult(ready.commit, False, 1)
    backend.reads.clear()
    refused("target_red", lambda: issue(q, rig, ready))
    assert [kind for kind, oid in backend.reads] == ["commit", "health"]
    del backend.healths[ready.commit]
    ready = direct_prepare(q, rig)
    backend.reads.clear()
    receipt = issue(q, rig, ready)
    assert [kind for kind, oid in backend.reads] == ["commit", "health", "commit", "health"]
    assert all(oid == receipt.commit for _, oid in backend.reads)
    backend.reads.clear()
    assert q.check_issued(rig.store, receipt, read_target=lambda _: rig.base,
                          read_mode=lambda *args: "none", now=100) is True
    assert [kind for kind, oid in backend.reads] == ["commit", "health"]
    assert backend.reads[0][1] == receipt.commit


@pytest.mark.parametrize("shape", ["fast-forward", "merge"])
def test_archived_completion_refusal_is_distinct_from_ancestry(rig, shape):
    """An archived commit stays archived after rewind, including when its result is red.

    Recovery is expected-head withdrawal. A fresh lane on the same commit is
    refused again, and ancestry advice is left unchanged.
    """
    passing(rig)
    backend = CountingIndexBackend()
    q = fresh_queue(rig, backend=backend)
    assert q.enqueue(rig.store, entry(rig)) == "queued"
    tip = rig.base if shape == "fast-forward" else rig.other
    if shape == "merge":
        assert q.restore_target(rig.store, mq.HostedResult(tip, True),
                                read_target=lambda _: tip) == "green"
    candidate = direct_prepare(q, rig, tip)
    passing(rig, candidate.tree, candidate.commit)
    candidate = direct_prepare(q, rig, tip)
    assert candidate.status == "ready"
    receipt = issue(q, rig, candidate)
    assert q.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit) == "done"
    assert q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip) == "green"
    assert q.hosted_result(receipt.commit, passed=False, attempt=1) == "stale"
    assert q.enqueue(rig.store, entry(rig, lane="second")) == "queued"
    assert backend.state.red is False
    before = backend.state
    backend.reads.clear()
    for _ in range(2):
        start = len(backend.reads)
        refused("archived_completion", lambda: direct_prepare(q, rig, tip))
        assert [kind for kind, oid in backend.reads[start:]] == ["commit"]
        assert backend.reads[-1][1] == receipt.commit
    assert "ancestor" not in mq.REFUSALS["archived_completion"]
    assert "expected head" in mq.REFUSALS["archived_completion"]
    assert mq.REFUSALS["archived_completion"] != mq.REFUSALS["already_integrated"]
    assert "ancestor" in mq.REFUSALS["already_integrated"]
    assert q.issued is None and backend.state == before and not backend.dirty
    assert backend.commits[receipt.commit].result == mq.HostedResult(receipt.commit, False, 1)
    assert q.withdraw("second", expected_head=rig.head) == "released"
    assert direct_prepare(q, rig, tip).status == "empty"
    assert q.enqueue(rig.store, entry(rig, lane="third")) == "queued"
    refused("archived_completion", lambda: direct_prepare(q, rig, tip))
    assert backend.commits[receipt.commit].landing == receipt
    assert tuple(backend.lanes) == ("a",)


_WITHDRAWAL_HEAD = "a" * 40
_SPLIT_HEAD = ("a" * 40) + "\n" + ("b" * 40)
_SECRET_LANE = "ghp_" + ("a" * 20)


@pytest.mark.parametrize("withdrawal", [
    None,
    "second",
    {"lane": "second", "expected_head": _WITHDRAWAL_HEAD},
    _withdrawal_entry("ab\ncd", _WITHDRAWAL_HEAD),
    _withdrawal_entry("Second", _WITHDRAWAL_HEAD),
    _withdrawal_entry("second", _SPLIT_HEAD),
    _withdrawal_entry("second", "A" * 40),
    _withdrawal_entry("second", _WITHDRAWAL_HEAD, reviews=()),
    _withdrawal_entry("a" * 64, _WITHDRAWAL_HEAD),
    _withdrawal_entry(_SECRET_LANE, _WITHDRAWAL_HEAD),
    _withdrawal_entry("second", _WITHDRAWAL_HEAD, author="writer\ninjected"),
    _withdrawal_entry("second", _WITHDRAWAL_HEAD, reviews=(
        mq.Review("reviewer-1", _WITHDRAWAL_HEAD, "b" * 40, "ACCEPT", True),)),
], ids=["missing", "text", "dict", "multiline-lane", "uppercase-lane", "multiline-head",
        "uppercase-head", "no-reviews", "long-lane", "secret-lane", "multiline-author",
        "one-review"])
def test_archived_completion_rejects_unvalidated_withdrawal_operands(withdrawal):
    """A refusal without a validated pending entry stays fixed and input-free.

    Multi-line lane or head text is refused. It is not joined, redacted into
    the message, or attached for withdrawal. A later valid record still works.
    """
    refused("state_unavailable", lambda: mq.QueueRefused("archived_completion", withdrawal))
    caught = None
    with pytest.raises(mq.QueueRefused) as recorded:
        raise mq.QueueRefused("archived_completion", withdrawal)
    caught = recorded.value
    assert caught.code == "state_unavailable"
    assert caught.args == (mq.REFUSALS["state_unavailable"],)
    assert set(caught.next_action) == {"actor", "command"}
    rendered = str(caught) + "\n" + caught.next_action["command"]
    assert "\n" not in str(caught) and "\n" not in caught.next_action["command"]
    assert _SPLIT_HEAD not in rendered
    assert ("a" * 40) + ("b" * 40) not in rendered
    assert "ab cd" not in rendered and "abcd" not in rendered
    assert _SECRET_LANE not in rendered and "ghp_REDACTED" not in rendered
    assert "writer\ninjected" not in rendered and "injected" not in rendered
    if type(withdrawal) is mq.QueueEntry and type(withdrawal.lane) is str:
        assert withdrawal.lane not in rendered
    good = _withdrawal_entry("second", _WITHDRAWAL_HEAD)
    restored = mq.QueueRefused("archived_completion", good)
    assert restored.code == "archived_completion"
    assert restored.args == (mq.REFUSALS["archived_completion"],)
    assert restored.next_action == {
        "actor": "custodian",
        "command": mq.REFUSALS["archived_completion"],
        "lane": "second",
        "expected_head": _WITHDRAWAL_HEAD,
    }
    restored.next_action["lane"] = "mutated"
    restored.next_action["command"] = "mutated"
    again = mq.QueueRefused("archived_completion", good)
    assert again.next_action["lane"] == "second"
    assert again.next_action["command"] == mq.REFUSALS["archived_completion"]
    assert again.next_action is not restored.next_action


def test_other_refusals_reject_withdrawal_operands():
    """Only archived completion carries withdrawal operands; fixed text stays put."""
    good = _withdrawal_entry("second", _WITHDRAWAL_HEAD)
    plain = mq.QueueRefused("already_integrated")
    assert plain.next_action == {
        "actor": "custodian",
        "command": mq.REFUSALS["already_integrated"],
    }
    assert set(plain.next_action) == {"actor", "command"}
    refused("invalid_request", lambda: mq.QueueRefused("already_integrated", good))
    caught = refusal_of("invalid_request", lambda: mq.QueueRefused("git_failed", good))
    assert good.lane not in str(caught) and good.head not in str(caught)
    assert set(caught.next_action) == {"actor", "command"}
    assert mq.QueueRefused("archived_completion", good).code == "archived_completion"


def _archived_pair(rig, shape):
    """Land one completion, rewind, and enqueue the selected lane plus a later one."""
    passing(rig)
    backend = CountingIndexBackend()
    q = fresh_queue(rig, backend=backend)
    assert q.enqueue(rig.store, entry(rig)) == "queued"
    tip = rig.base if shape == "fast-forward" else rig.other
    if shape == "merge":
        assert q.restore_target(rig.store, mq.HostedResult(tip, True),
                                read_target=lambda _: tip) == "green"
    candidate = direct_prepare(q, rig, tip)
    passing(rig, candidate.tree, candidate.commit)
    candidate = direct_prepare(q, rig, tip)
    assert candidate.status == "ready"
    receipt = issue(q, rig, candidate)
    assert q.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit) == "done"
    assert q.restore_target(rig.store, mq.HostedResult(tip, True),
                            read_target=lambda _: tip) == "green"
    selected = entry(rig, lane="second")
    later = entry(rig, lane="third")
    assert q.enqueue(rig.store, selected) == "queued"
    assert q.enqueue(rig.store, later) == "queued"
    return q, backend, tip, receipt, selected, later


def _archived_operands(q, rig, tip, receipt, backend):
    start = len(backend.reads)
    caught = refusal_of("archived_completion", lambda: direct_prepare(q, rig, tip))
    assert [kind for kind, oid in backend.reads[start:]] == ["commit"]
    assert backend.reads[-1][1] == receipt.commit
    assert q.issued is None
    return caught


@pytest.mark.parametrize("shape", ["fast-forward", "merge"])
def test_archived_completion_returns_selected_pending_operands(rig, shape):
    """Withdrawal uses only the selected pending lane and expected head.

    Fast-forward and merge both keep the fixed refusal text. A stale head
    does not withdraw. Each refusal reads the commit index once and does not
    issue. The later pending lane stays queued until it is selected.
    """
    q, backend, tip, receipt, selected, later = _archived_pair(rig, shape)
    before = backend.state
    archives = dict(backend.commits)
    backend.reads.clear()
    first = _archived_operands(q, rig, tip, receipt, backend)
    second = _archived_operands(q, rig, tip, receipt, backend)
    assert first.next_action == second.next_action
    ops = first.next_action
    assert list(ops) == ["actor", "command", "lane", "expected_head"]
    assert ops["lane"] == selected.lane and ops["expected_head"] == selected.head
    assert ops["lane"] != later.lane
    assert ops["lane"] not in str(first) and ops["expected_head"] not in str(first)
    if shape == "merge":
        assert ops["expected_head"] != receipt.commit
    else:
        assert ops["expected_head"] == receipt.commit
    assert "ancestor" not in ops["command"]
    assert q.issued is None and backend.state == before and not backend.dirty
    assert backend.commits == archives
    assert [kind for kind, _ in backend.reads] == ["commit", "commit"]
    stale = "0" * len(ops["expected_head"])
    refused("request_conflict", lambda: q.withdraw(ops["lane"], expected_head=stale))
    assert backend.state == before and backend.commits == archives and q.issued is None
    assert q.withdraw(ops["lane"], expected_head=ops["expected_head"]) == "released"
    assert tuple(item.lane for item in backend.state.entries) == (later.lane,)
    assert q.issued is None and set(backend.commits) == set(archives)
    backend.reads.clear()
    follow = _archived_operands(q, rig, tip, receipt, backend)
    assert follow.next_action["lane"] == later.lane
    assert follow.next_action["expected_head"] == later.head
    assert q.withdraw(follow.next_action["lane"],
                      expected_head=follow.next_action["expected_head"]) == "released"
    assert direct_prepare(q, rig, tip).status == "empty"
    assert q.issued is None and set(backend.commits) == set(archives)


@pytest.mark.parametrize("shape", ["fast-forward", "merge"])
def test_concurrent_archived_completion_uses_returned_operands_once(rig, shape):
    """Concurrent refusals share one pending operand pair and withdraw once.

    A stale sibling racing the same lane conflicts and leaves the entry. The
    commit index is read once per preparation. Nothing is issued.
    """
    q, backend, tip, receipt, selected, later = _archived_pair(rig, shape)
    before = backend.state
    archives = dict(backend.commits)
    backend.reads.clear()
    barrier = Barrier(2)

    def plan(_):
        barrier.wait(timeout=10)
        return refusal_of("archived_completion", lambda: direct_prepare(q, rig, tip))

    with ThreadPoolExecutor(max_workers=2) as pool:
        errors = list(pool.map(plan, range(2), timeout=30))
    assert errors[0].next_action == errors[1].next_action
    ops = errors[0].next_action
    assert ops["lane"] == selected.lane and ops["expected_head"] == selected.head
    assert [kind for kind, oid in backend.reads] == ["commit", "commit"]
    assert all(oid == receipt.commit for _, oid in backend.reads)
    assert q.issued is None and backend.state == before and backend.commits == archives
    stale_barrier = Barrier(2)
    stale_head = "0" * len(ops["expected_head"])

    def stale(_):
        stale_barrier.wait(timeout=10)
        refused("request_conflict", lambda: q.withdraw(ops["lane"], expected_head=stale_head))
        return "refused"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(stale, range(2), timeout=30)) == ["refused", "refused"]
    assert backend.state == before and q.issued is None and backend.commits == archives
    release_barrier = Barrier(2)

    def release(_):
        release_barrier.wait(timeout=10)
        return q.withdraw(ops["lane"], expected_head=ops["expected_head"])

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(release, range(2), timeout=30)) == ["already", "released"]
    assert tuple(item.lane for item in backend.state.entries) == (later.lane,)
    assert q.issued is None and set(backend.commits) == set(archives)
    backend.reads.clear()
    follow = _archived_operands(q, rig, tip, receipt, backend)
    assert follow.next_action["lane"] == later.lane
    assert q.withdraw(follow.next_action["lane"],
                      expected_head=follow.next_action["expected_head"]) == "released"
    assert direct_prepare(q, rig, tip).status == "empty"
    assert q.issued is None


@pytest.mark.parametrize("failure", ["commit-exception", "commit-invalid", "health", "health-invalid"])
def test_prepare_completion_fault_skips_the_other_read_and_retries_after_restart(rig, failure):
    """A failed completion or health read returns the documented refusal and faults the queue."""
    passing(rig)
    backend = CountingIndexBackend()
    q = fresh_queue(rig, backend=backend)
    assert q.enqueue(rig.store, entry(rig)) == "queued"
    before = backend.state
    archives = dict(backend.commits)
    backend.fail = failure
    backend.reads.clear()
    refused("state_unavailable", lambda: direct_prepare(q, rig))
    if failure.startswith("commit-"):
        assert [kind for kind, _ in backend.reads] == ["commit"]
    else:
        assert [kind for kind, oid in backend.reads] == ["commit", "health"]
        assert all(oid == rig.head for _, oid in backend.reads)
    assert backend.state == before and backend.commits == archives
    held = list(backend.reads)
    refused("state_unavailable", lambda: direct_prepare(q, rig))
    assert backend.reads == held
    backend.fail = None
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    assert restarted.restore_target(rig.store, mq.HostedResult(rig.base, True),
                                    read_target=lambda _: rig.base) == "green"
    backend.reads.clear()
    candidate = direct_prepare(restarted, rig)
    assert [kind for kind, oid in backend.reads] == ["commit", "health"]
    assert all(oid == rig.head for _, oid in backend.reads)
    assert candidate.status == "ready" and candidate.commit == rig.head


@pytest.mark.parametrize("archived", [False, True])
def test_concurrent_prepares_each_authenticate_one_completion(rig, archived):
    """Concurrent preparations each take one commit-index read and do not publish."""
    passing(rig)
    backend = CountingIndexBackend()
    q = fresh_queue(rig, backend=backend)
    assert q.enqueue(rig.store, entry(rig)) == "queued"
    receipt = None
    if archived:
        receipt = issue(q, rig, prepare(q, rig))
        assert q.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit) == "done"
        assert q.restore_target(rig.store, mq.HostedResult(rig.base, True),
                                read_target=lambda _: rig.base) == "green"
        assert q.enqueue(rig.store, entry(rig, lane="second")) == "queued"
    before = backend.state
    backend.reads.clear()
    barrier = Barrier(2)

    def plan(_):
        barrier.wait(timeout=10)
        if archived:
            refused("archived_completion", lambda: direct_prepare(q, rig))
            return "refused"
        return direct_prepare(q, rig)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(plan, range(2), timeout=30))
    kinds = [kind for kind, _ in backend.reads]
    assert q.issued is None and backend.state == before and not backend.dirty
    if archived:
        assert results == ["refused", "refused"]
        assert kinds == ["commit", "commit"]
        assert all(oid == receipt.commit for _, oid in backend.reads)
        assert backend.commits[rig.head].landing == receipt
    else:
        assert results[0] == results[1] and results[0].status == "ready"
        assert kinds == ["commit", "health", "commit", "health"]
        assert all(oid == rig.head for _, oid in backend.reads)
        assert backend.commits == {}


def test_concurrent_invalid_review_does_not_block_explicit_valid_admission(rig):
    passing(rig)
    q = fresh_queue(rig)
    original = entry(rig)
    invalid = replace(original, reviews=(replace(original.reviews[0], helpers_off=None),
                                         original.reviews[1]))
    barrier = Barrier(2)

    def admit(index):
        barrier.wait(timeout=10)
        if index:
            refused("not_reviewed", lambda: q.enqueue(rig.store, invalid))
            return "refused"
        return q.enqueue(rig.store, original)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(admit, range(2), timeout=30)) == ["queued", "refused"]
    assert q.enqueue(rig.store, original) == "already"
    assert rig.backends[q].state.entries == (original,)


def test_concurrent_higher_red_and_ack_after_early_green_reports_pause(rig):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    assert q.hosted_result(receipt.commit, passed=True) == "pending"
    barrier = Barrier(2)

    def deliver(index):
        barrier.wait(timeout=10)
        if index:
            return q.hosted_result(receipt.commit, passed=False, attempt=1)
        return q.observe_landed(rig.store, receipt, read_target=lambda _: receipt.commit)

    with ThreadPoolExecutor(max_workers=2) as pool:
        result = list(pool.map(deliver, range(2), timeout=30))
    assert result[0] == "done" and result[1] in ("pending", "target-red")
    assert q.hosted_result(receipt.commit, passed=False, attempt=1) == "target-red"
    assert q.hosted_result(receipt.commit, passed=True, attempt=2) == "green"


def test_concurrent_advanced_landing_acknowledgements_require_restore(rig):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    tip = git(rig.repo, "commit-tree", rig.tree, "-p", receipt.commit,
              data=b"concurrent outside advance\n").decode().strip()
    q.enqueue(rig.store, successor_entry(rig, parent=tip, lane="next"))
    barrier = Barrier(2)

    def acknowledge(_):
        barrier.wait(timeout=10)
        return q.observe_landed(rig.store, receipt, read_target=lambda _: tip)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(acknowledge, range(2), timeout=30)) == ["already", "done"]
    assert q.prepare(rig.store, read_target=lambda _: tip, read_mode=lambda *args: "none",
                     identity=IDENTITY, now=100).status == "target-unobserved"
    q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip)
    assert prepare(q, rig, tip).status == "ready"


def test_fast_forward_runs_only_missing_leg_and_never_moves_refs(rig):
    q = queue(rig)
    before = shared_bytes(rig.repo)
    pending = prepare(q, rig)
    assert (pending.status, pending.commit, pending.tree, pending.missing_legs) == (
        "pending", rig.head, rig.tree, ("linux-3.9",))
    assert shared_bytes(rig.repo) == before
    passing(rig)
    ready = prepare(q, rig)
    assert ready.status == "ready" and ready.missing_legs == ()
    assert prepare(q, rig) == ready
    published = issue(q, rig, ready)
    assert replace(published, issuance=0) == ready
    assert published.issuance > 0


def test_merge_requires_both_legs_on_exact_combined_tree_and_replans_on_tip_move(rig):
    q = queue(rig)
    passing(rig)
    merged = prepare(q, rig, rig.other)
    assert merged.status == "pending" and merged.tree != rig.tree
    assert merged.missing_legs == LEGS
    raw = rig.store.object(merged.commit, "commit")
    assert ("parent " + rig.other + "\nparent " + rig.head).encode() in raw
    passing(rig, merged.tree, merged.commit, ("linux-3.12",))
    assert prepare(q, rig, rig.other).missing_legs == ("linux-3.9",)
    passing(rig, merged.tree, merged.commit)
    ready = prepare(q, rig, rig.other)
    assert ready.status == "ready"
    new_tip = commit(rig.repo, "c", b"c\n")
    refused("stale_candidate", lambda: q.revalidate(rig.store, ready,
        read_target=lambda _: new_tip, read_mode=lambda *args: "none", identity=IDENTITY, now=100))
    newer = prepare(q, rig, new_tip)
    assert newer.tree != merged.tree and newer.missing_legs == LEGS
    assert prepare(q, rig, new_tip) == newer


def _proved_queue(rig):
    path, target = "lookup.tsv", "integration"
    git(rig.repo, "checkout", "-qb", target, rig.base)
    base = commit(rig.repo, path, b"m|base\n")
    tip = commit(rig.repo, path, b"m|base\nz|target\n")
    git(rig.repo, "checkout", "-qb", "reviewed", base)
    rig.head = commit(rig.repo, path, b"a|reviewed\nm|base\n")
    rig.tree = git(rig.repo, "rev-parse", "HEAD^{tree}").decode().strip()
    legs = (*LEGS, "audit")
    landing = team_profile.resolve(repo={"policy": {"landing": {
        "target_branch": target, "requalify_repeats": 2, "required_legs": list(legs),
        "registries": [{"path": path, "encoding": "whole_file", "key": "lookup", "separator": "|"}],
    }}})["profile"]["policy"]["landing"]
    q = fresh_queue(rig, landing=landing)
    passing(rig, legs=q.entry_legs)
    assert q.enqueue(rig.store, entry(rig)) == "queued"
    rows = (registry.RegistryRow(path, "work", "source-one", "set", "a", "reviewed"),)
    return q, base, tip, landing, rows


def _prove(rig, landing, rows, base, tip, attempt):
    return registry.build_candidate(rig.store, landing=landing, rows=rows, reviews=entry(rig).reviews,
                                    target_oid=tip, reviewed_base=base, reviewed_head=rig.head,
                                    attempt_id=attempt, identity=IDENTITY)


def _restore_proved_tip(q, rig, tip):
    assert q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip) == "green"


def _prove_refusals(q, rig, proof, issue_proof, landing, rows):
    replaced_row = replace(rows[0], source_revision="unrecorded")
    wrong_parent = team_git.commit_tested(rig.store, proof.tree, proof.parents[::-1], "Reverse\n", IDENTITY)
    git(rig.repo, "checkout", "-qb", "other-tree", proof.target_oid)
    commit(rig.repo, "extra.txt", b"non-registry delta\n")
    # Start with the correct rendered registry bytes and add a non-registry path.
    data = rig.store.read_blob(proof.tree, rows[0].path)
    commit(rig.repo, rows[0].path, data)
    changed_tree = git(rig.repo, "rev-parse", "HEAD^{tree}").decode().strip()
    changed = team_git.commit_tested(rig.store, changed_tree, proof.parents, "Extra path\n", IDENTITY)
    git(rig.repo, "checkout", "-qb", "extra-row", proof.target_oid)
    commit(rig.repo, rows[0].path, data + b"zz|unrecorded\n")
    unrecorded_tree = git(rig.repo, "rev-parse", "HEAD^{tree}").decode().strip()
    unrecorded = team_git.commit_tested(rig.store, unrecorded_tree, proof.parents, "Extra row\n", IDENTITY)
    delivery_ref = "refs/heads/lane/proof-delivery"
    delivery_commit = team_git.commit_tested(
        rig.store, proof.tree, proof.parents[::-1], "Original delivery\n", IDENTITY)
    team_git.cas_fast_forward(rig.store, delivery_ref, None, delivery_commit)
    git(rig.repo, "checkout", "lane/proof-delivery")
    delivery = registry.authenticate_delivery(
        rig.store, landing=landing, target_oid=proof.target_oid, reviewed_base=proof.reviewed_base,
        reviewed_head=proof.reviewed_head, rows=rows, reviews=proof.reviews,
        attempt_id="delivered", delivery_id="delivery",
    )
    extra = team_git.commit_tested(rig.store, proof.tree, (delivery.commit,), "Extra commit\n", IDENTITY)
    team_git.cas_fast_forward(rig.store, delivery_ref, delivery.commit, extra)
    for candidate, code in (
        (replace(proof, commit=wrong_parent), "wrong_parent"),
        (replace(delivery, commit=extra), "extra_commit"),
        (replace(proof, rows=(replaced_row,)), "proof_mismatch"),
        (replace(proof, commit=changed, tree=changed_tree), "unrecorded_diff"),
        (replace(proof, commit=unrecorded, tree=unrecorded_tree), "unrecorded_diff"),
        (replace(proof, reviews=proof.reviews[:1]), "not_reviewed"),
        (replace(proof, tree=["invalid"]), "proof_mismatch"),
    ):
        before = shared_bytes(rig.repo)
        checkpoint = rig.backends[q].state
        refused(code, lambda: issue_proof(q, candidate))
        assert q.issued is None and rig.backends[q].state == checkpoint
        assert shared_bytes(rig.repo) == before


def test_proved_admission_issues_only_the_latest_qualified_tree(rig):
    q, base, tip, landing, rows = _proved_queue(rig)
    ref = "refs/heads/" + landing["target_branch"]
    read_target = lambda _: team_git.ref_oid(rig.store, ref)
    read_mode = lambda *_: "none"

    def admit(queue, proof, *, previous_attempts=(), observe=read_target):
        return queue.admit_proved(rig.store, proof, landing=landing, rows=rows, read_target=observe,
                                  read_mode=read_mode, recorded_attempts=(*previous_attempts, proof.attempt_id),
                                  now=100)

    _restore_proved_tip(q, rig, tip)
    initial = _prove(rig, landing, rows, base, tip, "landing/initial@one")
    before = shared_bytes(rig.repo)
    checkpoint = rig.backends[q].state
    refused("not_qualified", lambda: admit(q, initial))
    assert q.issued is None and rig.backends[q].state == checkpoint
    assert shared_bytes(rig.repo) == before
    _prove_refusals(q, rig, initial, admit, landing, rows)
    passing(rig, initial.tree, initial.commit, legs=("linux-3.12",))
    refused("not_qualified", lambda: admit(q, initial))
    passing(rig, initial.tree, initial.commit)
    refused("not_qualified", lambda: admit(q, initial))
    passing(rig, initial.tree, initial.commit, legs=q.required_legs)

    proofs = [initial]
    for index in (1, 2):
        old = proofs[-1]
        git(rig.repo, "checkout", landing["target_branch"])
        new_tip = commit(rig.repo, "target-%d" % index, b"new target bytes\n")
        previous = tuple(proof.attempt_id for proof in proofs[:-1])
        before = shared_bytes(rig.repo)
        refused("tip_moved", lambda: admit(q, old, previous_attempts=previous))
        assert q.issued is None and shared_bytes(rig.repo) == before
        _restore_proved_tip(q, rig, new_tip)
        proof = _prove(rig, landing, rows, base, new_tip, "landing/repeat@%d" % index)
        refused("not_qualified", lambda: admit(q, proof, previous_attempts=(*previous, old.attempt_id)))
        passing(rig, proof.tree, proof.commit, legs=q.required_legs)
        proofs.append(proof)

    latest = proofs[-1]
    previous = tuple(proof.attempt_id for proof in proofs[:-1])
    backend = rig.backends[q]
    q = fresh_queue(rig, backend=backend, initialize=False, landing=landing)
    refused("observation_failed", lambda: admit(q, latest, previous_attempts=previous))
    _restore_proved_tip(q, rig, latest.target_oid)
    checkpoint = backend.state
    refused("invalid_request", lambda: admit(q, latest, previous_attempts=(*previous, "over-limit")))
    refused("invalid_request", lambda: admit(q, latest, previous_attempts=(latest.attempt_id,)))
    refused("proof_mismatch", lambda: q.admit_proved(
        rig.store, latest, landing=landing, rows=rows, read_target=read_target, read_mode=read_mode,
        recorded_attempts=(*previous, "other-attempt"), now=100,
    ))

    target_tree = git(rig.repo, "rev-parse", ref + "^{tree}").decode().strip()
    moved_tip = git(rig.repo, "commit-tree", target_tree, "-p", latest.target_oid,
                    data=b"Move during final observation\n").decode().strip()
    observations = iter((False, True))
    moved_bytes = []

    def move_during_reread(_):
        if next(observations):
            git(rig.repo, "update-ref", ref, moved_tip, latest.target_oid)
            moved_bytes.append(shared_bytes(rig.repo))
        return latest.target_oid

    refusal = refusal_of("requalify_exhausted", lambda: admit(
        q, latest, previous_attempts=previous, observe=move_during_reread,
    ))
    assert read_target(None) == moved_tip
    assert refusal.latest_target_oid == moved_tip and refusal.retained_proof_id == latest.attempt_id
    assert refusal.resume_argv == ("aegis", "team", "land", "status", "--lane", "a", "--proof", latest.attempt_id)
    assert backend.state == checkpoint and q.issued is None
    assert moved_bytes == [shared_bytes(rig.repo)]
    git(rig.repo, "update-ref", ref, latest.target_oid, moved_tip)
    start = Barrier(2)

    def attempt(_):
        start.wait(timeout=5)
        try:
            return admit(q, latest, previous_attempts=previous)
        except mq.QueueRefused as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = list(pool.map(attempt, range(2)))
    issued = q.issued
    assert attempts.count("issued_unresolved") == 1 and attempts.count(issued) == 1
    assert issued.issuance > 0 and (issued.commit, issued.tree, issued.tip) == (
        latest.commit, latest.tree, latest.target_oid,
    )
    assert backend.state.issued.entry.reviews == initial.reviews
    assert q.check_issued(rig.store, issued, read_target=read_target, read_mode=read_mode, now=100)
    git(rig.repo, "update-ref", ref, issued.commit, issued.tip)
    assert read_target(None) == latest.commit
    refused("tip_moved", lambda: q.check_issued(
        rig.store, issued, read_target=read_target, read_mode=read_mode, now=100,
    ))


@pytest.mark.parametrize("change", ["same_session", "author", "helpers", "wrong_head", "wrong_tree", "reject", "missing"])
def test_review_admission_is_exact_independent_and_helpers_off(rig, change):
    passing(rig)
    original = entry(rig)
    first, second = original.reviews
    second = {"same_session": replace(second, session=first.session),
              "author": replace(second, session=original.author),
              "helpers": replace(second, helpers_off=False),
              "wrong_head": replace(second, commit=rig.base),
              "wrong_tree": replace(second, tree="a" * 40),
              "reject": replace(second, verdict="REJECT")}.get(change, second)
    item = replace(original, reviews=(first,) if change == "missing" else (first, second))
    q = fresh_queue(rig)
    refused("not_reviewed", lambda: q.enqueue(rig.store, item))
    assert prepare(q, rig).status == "empty"


def test_admission_needs_lane_tree_pass_and_retries_are_immutable(rig):
    q = fresh_queue(rig)
    refused("not_qualified", lambda: q.enqueue(rig.store, entry(rig)))
    passing(rig, legs=("linux-3.12",))
    assert q.enqueue(rig.store, entry(rig)) == "queued"
    assert q.enqueue(rig.store, entry(rig)) == "already"
    refused("request_conflict", lambda: q.enqueue(rig.store, entry(rig, author="another-writer")))


def test_parent_order_and_acknowledgement_are_observed_not_asserted(rig):
    passing(rig, legs=("linux-3.12",))
    q = fresh_queue(rig)
    q.enqueue(rig.store, successor_entry(rig, lane="child", parents=("a",)))
    assert prepare(q, rig).status == "blocked-by-parent"
    assert q.enqueue(rig.store, entry(rig)) == "queued"
    passing(rig)
    parent = prepare(q, rig)
    assert parent.lane == "a" and parent.status == "ready"
    parent = issue(q, rig, parent)
    refused("landing_unconfirmed", lambda: q.observe_landed(rig.store, parent, read_target=lambda _: rig.base))
    assert q.observe_landed(rig.store, parent, read_target=lambda _: rig.head) == "done"
    assert q.observe_landed(rig.store, parent, read_target=lambda _: rig.head) == "already"
    assert prepare(q, rig, rig.head).lane == "child"


def test_hosted_red_pauses_regular_lanes_and_prioritizes_repair(rig):
    q = queue(rig)
    passing(rig)
    first = issue(q, rig, prepare(q, rig))
    q.observe_landed(rig.store, first, read_target=lambda _: rig.head)
    assert q.hosted_result(rig.head, passed=False) == "target-red"
    q.enqueue(rig.store, entry(rig, lane="ordinary"))
    assert prepare(q, rig, rig.head).status == "target-red"
    q.enqueue(rig.store, successor_entry(rig, lane="repair", repair=True))
    assert prepare(q, rig, rig.head).lane == "repair"
    assert q.hosted_result(rig.base, passed=True) == "unapplied"
    q.restore_target(rig.store, mq.HostedResult(rig.head, False), read_target=lambda _: rig.head)
    assert q.hosted_result(rig.head, passed=True, attempt=1) == "green"


@pytest.mark.parametrize("mode,status", [("review", "awaiting-owner-review"), ("signature", "awaiting-owner-signature")])
def test_protected_modes_never_return_ready(rig, mode, status):
    q = queue(rig)
    passing(rig)
    assert prepare(q, rig, mode=mode).status == status


def test_policy_and_tip_are_rechecked_after_qualification(rig):
    q = queue(rig)
    passing(rig)
    tips = iter((rig.base, rig.other))
    refused("tip_moved", lambda: q.prepare(rig.store, read_target=lambda _: next(tips),
        read_mode=lambda *args: "none", identity=IDENTITY, now=100))
    modes = iter(("none", "review"))
    assert q.prepare(rig.store, read_target=lambda _: rig.base,
        read_mode=lambda *args: next(modes), identity=IDENTITY, now=100).status == "awaiting-owner-review"


def test_concurrent_duplicate_admission_and_prepare_have_one_candidate(rig):
    passing(rig)
    q = fresh_queue(rig)
    barrier = Barrier(2)

    def submit(_):
        barrier.wait(timeout=10)
        return q.enqueue(rig.store, entry(rig))

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(submit, range(2))) == ["already", "queued"]
        candidates = list(pool.map(lambda _: prepare(q, rig, rig.other), range(2)))
    assert candidates[0] == candidates[1]


@pytest.mark.parametrize("value", [None, [], "../escape", "a\nb", "x" * 257, "ghp_" + "x" * 36])
def test_invalid_target_is_fixed_refusal(value):
    refused("invalid_request", lambda: mq.MergeQueue(value, landing=landing_policy()))


def test_unsupported_platform_probe_precedes_store_access(monkeypatch):
    monkeypatch.setattr(mq, "descriptor_supported", lambda: False)
    q = mq.MergeQueue("integration", landing=landing_policy())
    refused("unsupported_platform", lambda: q.enqueue(None, None))
    refused("unsupported_platform", lambda: q.prepare(None, read_target=None, read_mode=None, identity=None))
    refused("unsupported_platform", lambda: q.admit_proved(
        None, None, landing=None, rows=None, read_target=None, read_mode=None, recorded_attempts=(),
    ))


@pytest.mark.parametrize("phase", ["target", "mode"])
@pytest.mark.parametrize("error", [OSError, ValueError, TimeoutError, RuntimeError])
def test_reader_failures_are_fixed_refusals_and_retry_is_safe(rig, phase, error):
    q = queue(rig)

    def failed(*args):
        raise error("secret\nnever echo")

    refused("observation_failed", lambda: q.prepare(rig.store,
        read_target=failed if phase == "target" else lambda _: rig.base,
        read_mode=failed if phase == "mode" else lambda *args: "none", identity=IDENTITY, now=100))
    assert prepare(q, rig).status == "pending"


@pytest.mark.parametrize("before_ack", [True, False])
@pytest.mark.parametrize("passed", [True, False])
def test_hosted_red_is_retained_in_either_acknowledgement_order(rig, before_ack, passed):
    q = queue(rig)
    passing(rig)
    ready = prepare(q, rig)
    issued = q.revalidate(rig.store, ready, read_target=lambda _: rig.base,
                          read_mode=lambda *args: "none", identity=IDENTITY, now=100)
    if before_ack:
        q.hosted_result(issued.commit, passed=passed)
    assert q.observe_landed(rig.store, issued, read_target=lambda _: issued.commit) == "done"
    if not before_ack:
        q.hosted_result(issued.commit, passed=passed)
    q.enqueue(rig.store, successor_entry(rig, lane="ordinary"))
    assert prepare(q, rig, issued.commit).status == ("ready" if passed else "target-red")


@pytest.mark.parametrize("operation", ["enqueue", "withdraw", "prepare", "hosted", "restore", "result"])
def test_publication_receipt_survives_every_scheduling_invalidation(rig, operation):
    q = queue(rig)
    passing(rig)
    first = prepare(q, rig)
    first = q.revalidate(rig.store, first, read_target=lambda _: rig.base,
                         read_mode=lambda *args: "none", identity=IDENTITY, now=100)
    q.observe_landed(rig.store, first, read_target=lambda _: first.commit)
    other_tree = git(rig.repo, "rev-parse", rig.other + "^{tree}").decode().strip()
    passing(rig, other_tree, rig.other)
    q.enqueue(rig.store, entry(rig, lane="second", head=rig.other,
        reviews=tuple(mq.Review(s, rig.other, other_tree, "ACCEPT", True) for s in ("r1", "r2"))))
    q.enqueue(rig.store, entry(rig, lane="unrelated"))
    pending = prepare(q, rig, first.commit)
    passing(rig, pending.tree, pending.commit)
    ready = prepare(q, rig, first.commit)
    issued = q.revalidate(rig.store, ready, read_target=lambda _: first.commit,
                          read_mode=lambda *args: "none", identity=IDENTITY, now=100)
    if operation == "enqueue":
        q.enqueue(rig.store, entry(rig, lane="extra"))
    elif operation == "withdraw":
        q.withdraw("unrelated", expected_head=rig.head)
    elif operation == "prepare":
        assert prepare(q, rig, issued.commit).status == "reconciliation-required"
    elif operation == "hosted":
        q.hosted_result(first.commit, passed=True)
    elif operation == "restore":
        q.restore_target(rig.store, mq.HostedResult(issued.commit, False),
                         read_target=lambda _: issued.commit)
    else:
        unrelated = git(rig.repo, "commit-tree", rig.tree, "-p", rig.base,
                        data=b"unrelated result\n").decode().strip()
        q.hosted_result(unrelated, passed=False)
        q.reconcile_result(rig.store, unrelated, read_target=lambda _: issued.commit,
                           read_outcome=lambda result: "not_applied")
    assert q.observe_landed(rig.store, issued, read_target=lambda _: issued.commit) == "done"
    assert q.observe_landed(rig.store, issued, read_target=lambda _: issued.commit) == "already"


def test_deadline_and_capacity_refuse_without_consuming_queue(rig):
    passing(rig)
    q = fresh_queue(rig, capacity=1)
    q.enqueue(rig.store, entry(rig, deadline=99))
    assert prepare(q, rig).status == "deadline-passed"
    refused("queue_full", lambda: q.enqueue(rig.store, entry(rig, lane="b")))
    assert q.enqueue(rig.store, entry(rig, deadline=99)) == "already"


def test_conflict_has_no_candidate_or_worktree_effect(rig):
    commit(rig.repo, "a", b"conflicting\n")
    tip = git(rig.repo, "rev-parse", "HEAD").decode().strip()
    q = queue(rig)
    before = shared_bytes(rig.repo)
    result = prepare(q, rig, tip)
    assert result.status == "conflict" and result.commit is None
    assert shared_bytes(rig.repo) == before
    assert prepare(q, rig, tip) == result


def test_prepare_validates_conflicts_without_rendering_paths(rig, monkeypatch):
    q = queue(rig)
    pending = prepare(q, rig, rig.other)
    assert pending.status == "pending" and pending.tree and pending.commit
    assert prepare(q, rig, rig.other) == pending

    tip = commit(rig.repo, "a", b"conflicting\n")
    q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip)
    before = shared_bytes(rig.repo)
    checkpoint = rig.backends[q].state
    paths = (b"z" * 16, b"a")
    barrier = None
    rendered = []
    real_run = gitsafe_run.LaneRunner.run
    real_redact = team_git.redact_insight_text

    def run(runner, args, *rest, **kwargs):
        result = real_run(runner, args, *rest, **kwargs)
        if "merge-tree" not in args:
            return result
        assert result.returncode == 1
        if barrier is not None:
            barrier.wait(timeout=10)
        oid = result.stdout.split(b"\0", 1)[0]
        return subprocess.CompletedProcess(result.args, 1, oid + b"\0" + records, b"")

    def observe_render(text, **kwargs):
        rendered.append(text)
        return real_redact(text, **kwargs)

    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", run)
    monkeypatch.setattr(team_git, "redact_insight_text", observe_render)
    monkeypatch.setattr(team_git, "MAX_PATHS", 2)
    monkeypatch.setattr(team_git, "MAX_PATH_BYTES", 16)
    monkeypatch.setattr(team_git, "MAX_RESPONSE_BYTES", 128)

    for records in (b"secret\0", b"p" * 17 + b"\0\0", b"a\0b\0c\0\0", b"\0" + b"m" * 128):
        refused("git_failed", lambda: direct_prepare(q, rig, tip))
        assert not rendered
        assert rig.backends[q].state == checkpoint

    records = b"\0".join((*paths, b"", b""))
    result = direct_prepare(q, rig, tip)
    assert result == mq.Landing("conflict", "a", tip)
    assert direct_prepare(q, rig, tip) == result
    assert not rendered
    with make_store(rig.repo) as public_store, ThreadPoolExecutor(max_workers=2) as pool:
        barrier = Barrier(2)
        public = pool.submit(team_git.plan_merge, public_store, tip, rig.head)
        assert direct_prepare(q, rig, tip) == result
        plan = public.result(timeout=30)
    assert plan.status == "conflict" and plan.paths == paths
    assert plan.conflicts == tuple(rendered) == ("z" * 16, "a")
    assert rig.backends[q].state == checkpoint and shared_bytes(rig.repo) == before


def test_merged_landing_retry_is_exact_and_never_accepts_forged_fields(rig):
    q = queue(rig)
    pending = prepare(q, rig, rig.other)
    passing(rig, pending.tree, pending.commit)
    ready = issue(q, rig, prepare(q, rig, rig.other))
    q.observe_landed(rig.store, ready, read_target=lambda _: ready.commit)
    assert q.observe_landed(rig.store, ready, read_target=lambda _: ready.commit) == "already"
    refused("stale_candidate", lambda: q.observe_landed(rig.store,
        replace(ready, tree=rig.tree), read_target=lambda _: ready.commit))


def test_delayed_hosted_red_pauses_and_older_green_cannot_clear_newer_red(rig):
    q = queue(rig)
    passing(rig)
    first = issue(q, rig, prepare(q, rig))
    q.observe_landed(rig.store, first, read_target=lambda _: first.commit)
    other_tree = git(rig.repo, "rev-parse", rig.other + "^{tree}").decode().strip()
    passing(rig, other_tree, rig.other, ("linux-3.12",))
    q.enqueue(rig.store, entry(rig, lane="second", head=rig.other,
        reviews=tuple(mq.Review(s, rig.other, other_tree, "ACCEPT", True)
                      for s in ("r1", "r2"))))
    second = prepare(q, rig, first.commit)
    passing(rig, second.tree, second.commit)
    second = issue(q, rig, prepare(q, rig, first.commit))
    q.observe_landed(rig.store, second, read_target=lambda _: second.commit)
    assert q.hosted_result(first.commit, passed=False) == "target-red"
    assert q.hosted_result(second.commit, passed=False) == "target-red"
    assert q.hosted_result(first.commit, passed=True, attempt=1) == "target-red"
    assert q.hosted_result(second.commit, passed=True, attempt=1) == "green"
    assert q.hosted_result(first.commit, passed=False) == "stale"


def test_already_integrated_lane_is_refused_without_remerging(rig):
    git(rig.repo, "merge", "--no-edit", "lane/a")
    tip = git(rig.repo, "rev-parse", "HEAD").decode().strip()
    q = queue(rig)
    refused("already_integrated", lambda: prepare(q, rig, tip))
    refused("already_integrated", lambda: prepare(q, rig, tip))


def test_final_policy_check_uses_exact_merge_commit(rig):
    q = queue(rig)
    q.restore_target(rig.store, mq.HostedResult(rig.other, True), read_target=lambda _: rig.other)
    result = q.prepare(rig.store, read_target=lambda _: rig.other,
        read_mode=lambda target, tip, head: "none" if head == rig.head else "review",
        identity=IDENTITY, now=100)
    assert result.status == "awaiting-owner-review"


def test_parent_cycles_are_rejected_and_retry_keeps_existing_order(rig):
    q = queue(rig, parents=("b",))
    refused("parent_cycle", lambda: q.enqueue(rig.store, entry(rig, lane="b", parents=("a",))))
    assert prepare(q, rig).status == "blocked-by-parent"
    q.enqueue(rig.store, entry(rig, lane="b"))
    assert prepare(q, rig).lane == "b"


def test_enqueue_cycle_refuses_and_open_prefix_restores(rig):
    """Admission refuses parent_cycle; an open external prefix reopens and then retries."""
    passing(rig, legs=("linux-3.12",))
    q = fresh_queue(rig)
    first = entry(rig, lane="a", parents=("c",))
    second = entry(rig, lane="b", parents=("a",))
    closing = entry(rig, lane="c", parents=("b",))
    assert q.enqueue(rig.store, first) == "queued"
    assert q.enqueue(rig.store, second) == "queued"
    refused("parent_cycle", lambda: q.enqueue(rig.store, closing))
    refused("parent_cycle", lambda: q.enqueue(rig.store, closing))
    assert {item.lane for item in rig.backends[q].state.entries} == {"a", "b"}

    restarted = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert prepare(restarted, rig).status == "blocked-by-parent"
    backend = rig.backends[restarted]
    before = backend.state
    barrier = Barrier(2)

    def close(_):
        barrier.wait(timeout=10)
        try:
            return restarted.enqueue(rig.store, closing)
        except mq.QueueRefused as exc:
            assert exc.next_action == {"actor": "custodian", "command": mq.REFUSALS["parent_cycle"]}
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(close, (0, 1))) == ["parent_cycle", "parent_cycle"]
    assert rig.backends[restarted].state == before
    assert not backend.dirty and not backend.pending
    opened = replace(closing, parents=())
    assert restarted.enqueue(rig.store, opened) == "queued"
    assert restarted.enqueue(rig.store, opened) == "already"
    assert prepare(restarted, rig).lane == "c"
    assert {item.lane for item in rig.backends[restarted].state.entries} == {"a", "b", "c"}


def test_restart_refuses_cyclic_checkpoint_and_retries_acyclic_graph(rig):
    """A durable cycle is state_unavailable; repairing it reopens the external parents."""
    passing(rig, legs=("linux-3.12",))
    q = fresh_queue(rig)
    keep = entry(rig, lane="keep", parents=("outside",))
    assert q.enqueue(rig.store, keep) == "queued"
    restarted = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert restarted.enqueue(rig.store, keep) == "already"
    assert prepare(restarted, rig).status == "blocked-by-parent"

    backend = rig.backends[q]
    left = entry(rig, lane="left", parents=("right",))
    right = entry(rig, lane="right", parents=("left",))
    backend.state = replace(backend.state, entries=(keep, left, right))
    recovered = json_round_trip_backend(backend)
    before = recovered.state
    barrier = Barrier(2)

    def reopen(_):
        barrier.wait(timeout=10)
        try:
            fresh_queue(rig, backend=recovered, initialize=False)
            return "opened"
        except mq.QueueRefused as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(reopen, (0, 1))) == ["state_unavailable", "state_unavailable"]
    refused("state_unavailable", lambda: fresh_queue(rig, backend=recovered, initialize=False))
    assert recovered.state == before

    recovered.state = replace(recovered.state, entries=(keep, left, replace(right, parents=("new",))))
    repaired = fresh_queue(rig, backend=recovered, initialize=False)
    assert {item.lane for item in rig.backends[repaired].state.entries} == {"keep", "left", "right"}
    joining = entry(rig, lane="new", parents=("left",))
    refused("parent_cycle", lambda: repaired.enqueue(rig.store, joining))
    assert repaired.enqueue(rig.store, replace(joining, parents=())) == "queued"
    assert prepare(repaired, rig).lane == "new"


def test_pending_dependency_checkpoint_at_capacity():
    """The storage port opens a full chain and refuses corrupt snapshots read-only."""
    lanes = tuple(f"lane-{index}" for index in range(mq.MAX_ENTRIES))
    entries = tuple(_synthetic_entry(lane, (parent,))
                    for lane, parent in zip(lanes, lanes[1:] + ("external",)))
    backend = StateBackend()
    checkpoint = mq.QueueState("integration", LEGS, LEGS[:1], entries=entries)
    backend.state = checkpoint

    def unexpected_write(*args):
        pytest.fail("opening a checkpoint attempted a durable write")

    def open_queue():
        return mq.MergeQueue("integration", landing=landing_policy(), storage=port)

    def concurrent_attempts(attempt):
        barrier = Barrier(2)

        def run(_):
            barrier.wait(timeout=10)
            attempt()

        with ThreadPoolExecutor(max_workers=2) as pool:
            tuple(pool.map(run, (0, 1)))

    port = replace(backend.port(), begin=unexpected_write, save=unexpected_write)
    concurrent_attempts(open_queue)

    # Close the full chain by replacing the only external edge.
    closed = replace(checkpoint, entries=entries[:-1] + (replace(entries[-1], parents=(lanes[0],)),))
    backend.state = closed
    concurrent_attempts(lambda: _refuse_restore_cycle(open_queue))
    _refuse_restore_cycle(open_queue)
    assert backend.state == closed

    # Break the first component away from the final two lanes, then cycle those lanes.
    disconnected = replace(checkpoint, entries=entries[:-3] + (
        replace(entries[-3], parents=("external",)), entries[-2],
        replace(entries[-1], parents=(lanes[-2],)),
    ))
    backend.state = disconnected
    _refuse_restore_cycle(open_queue)
    assert backend.state == disconnected

    duplicate = replace(checkpoint, entries=entries[:-1] + (entries[-2],))
    backend.state = duplicate
    assert refusal_of("state_unavailable", open_queue).next_action == {
        "actor": "custodian", "command": mq.REFUSALS["state_unavailable"],
    }

    def unreadable(target):
        raise OSError("private storage failure")

    readable = port
    port = replace(port, load=unreadable)
    assert refusal_of("state_unavailable", open_queue).next_action == {
        "actor": "custodian", "command": mq.REFUSALS["state_unavailable"],
    }
    assert backend.state == duplicate
    port = readable
    backend.state = checkpoint
    concurrent_attempts(open_queue)
    assert backend.state == checkpoint


def test_reloaded_cycle_refuses_issued_check_until_repaired_restart(rig):
    """check_issued reloads through the same restore validation as restart."""
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    backend = rig.backends[q]
    record = backend.state.issued
    left = entry(rig, lane="left", parents=("right",))
    right = entry(rig, lane="right", parents=("left",))
    backend.state = replace(backend.state, entries=(record.entry, left, right))
    checkpoint = backend.state
    _refuse_restore_cycle(lambda: q.check_issued(
        rig.store, receipt, read_target=lambda _: rig.base, read_mode=lambda *args: "none", now=100))
    refused("state_unavailable", lambda: q.check_issued(
        rig.store, receipt, read_target=lambda _: rig.base, read_mode=lambda *args: "none", now=100))
    assert backend.state == checkpoint
    assert not backend.dirty and not backend.pending
    backend.state = replace(backend.state, entries=(record.entry, left, replace(right, parents=("outside",))))
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    restarted.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base)
    assert restarted.check_issued(rig.store, receipt, read_target=lambda _: rig.base,
                                  read_mode=lambda *args: "none", now=100) is True


@pytest.mark.parametrize("capacity", [0, True, mq.MAX_ENTRIES + 1])
def test_configuration_bounds_refuse_before_git(capacity):
    refused("invalid_request", lambda: mq.MergeQueue(
        "integration", landing=landing_policy(), capacity=capacity))


@pytest.mark.parametrize("changes", [
    {"parents": ["b"]}, {"parents": ("b",) * 33}, {"parents": ("a",)},
    {"parents": ("b", "b")}, {"parents": ("../escape",)}, {"repair": 1},
    {"deadline": True}, {"deadline": -1}, {"deadline": 2**63},
    {"head": "a" * 41}, {"author": "x\ny"}, {"lane": "x" * 64},
])
def test_entry_bounds_and_types_refuse_without_admission(rig, changes):
    q = fresh_queue(rig)
    refused("invalid_request", lambda: q.enqueue(rig.store, entry(rig, **changes)))
    assert prepare(q, rig).status == "empty"


@pytest.mark.parametrize("tip,mode", [(None, "none"), ("x" * 41, "none"), ("a" * 40, None), ("a" * 40, "legacy")])
def test_malformed_observations_refuse_without_candidate(rig, tip, mode):
    q = queue(rig)
    refused("observation_failed", lambda: q.prepare(rig.store, read_target=lambda _: tip,
        read_mode=lambda *args: mode, identity=IDENTITY, now=100))


def test_landing_qualification_and_target_are_rechecked(rig):
    q = queue(rig)
    passing(rig)
    ready = prepare(q, rig)
    git(rig.repo, "update-ref", "-d", qual.qualification_ref(rig.tree, "linux-3.9"))
    refused("stale_candidate", lambda: issue(q, rig, ready))
    assert prepare(q, rig).status == "pending"
    refused("stale_candidate", lambda: q.observe_landed(rig.store, ready, read_target=lambda _: ready.commit))


def test_hosted_red_invalidates_a_previously_ready_regular_candidate(rig):
    q = queue(rig)
    passing(rig)
    first = issue(q, rig, prepare(q, rig))
    q.observe_landed(rig.store, first, read_target=lambda _: first.commit)
    q.enqueue(rig.store, successor_entry(rig, lane="next"))
    ready = prepare(q, rig, rig.head)
    q.hosted_result(rig.head, passed=False)
    refused("stale_candidate", lambda: q.observe_landed(rig.store, ready, read_target=lambda _: ready.commit))
    assert prepare(q, rig).status == "target-red"


def test_withdraw_uses_expected_head_and_invalidates_candidate_before_resubmission(rig):
    q = queue(rig, deadline=99)
    refused("request_conflict", lambda: q.withdraw("a", expected_head=rig.other))
    assert q.withdraw("a", expected_head=rig.head) == "released"
    assert q.withdraw("a", expected_head=rig.head) == "already"
    assert prepare(q, rig).status == "empty"
    passing(rig)
    q.enqueue(rig.store, entry(rig))
    ready = prepare(q, rig)
    q.withdraw("a", expected_head=rig.head)
    refused("stale_candidate", lambda: q.observe_landed(rig.store, ready, read_target=lambda _: ready.commit))


def test_concurrent_landing_observations_acknowledge_once(rig):
    q = queue(rig)
    passing(rig)
    ready = issue(q, rig, prepare(q, rig))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: q.observe_landed(rig.store, ready,
            read_target=lambda _: ready.commit), range(2)))
    assert sorted(results) == ["already", "done"]
    assert prepare(q, rig).status == "empty"


def test_merge_driver_is_refused_without_running_repository_code(rig):
    q = queue(rig)
    marker = rig.repo / "driver-ran"
    git(rig.repo, "config", "merge.hostile.driver", "echo unsafe > driver-ran")
    (rig.repo / ".git" / "info" / "attributes").write_text("* merge=hostile\n")
    refused("git_failed", lambda: prepare(q, rig, rig.other))
    assert not marker.exists()
    git(rig.repo, "config", "--unset", "merge.hostile.driver")
    (rig.repo / ".git" / "info" / "attributes").write_text("")
    assert prepare(q, rig, rig.other).status == "pending"


@pytest.mark.parametrize("message,accepted", [
    ("chore: approve governance state\n\nAegis-Approve: " + "a" * 64 + "\n", True),
    ("chore: ordinary empty commit\n", False),
    ("chore: approve governance state\n\nAegis-Approve: " + "a" * 32 + "\n " + "a" * 32 + "\n", False),
])
def test_only_structural_empty_approval_carries_reviews_to_a_new_head(rig, message, accepted):
    passing(rig, legs=("linux-3.12",))
    head = git(rig.repo, "commit-tree", rig.tree, "-p", rig.head, data=message.encode()).decode().strip()
    q = fresh_queue(rig)
    item = entry(rig, head=head)
    if accepted:
        assert q.enqueue(rig.store, item) == "queued"
        assert q.enqueue(rig.store, item) == "already"
        assert prepare(q, rig).commit == head
    else:
        refused("not_reviewed", lambda: q.enqueue(rig.store, item))
        assert prepare(q, rig).status == "empty"


def test_malformed_candidate_fields_refuse_without_python_type_errors(rig):
    q = fresh_queue(rig)
    candidate = mq.Landing("ready", "a", rig.base, rig.head, rig.tree)
    for changes in ({"lane": []}, {"lane": {}}, {"status": []}, {"tip": []},
                    {"commit": None}, {"tree": "x" * 41}, {"missing_legs": ["linux-3.9"]}):
        malformed = replace(candidate, **changes)
        refused("stale_candidate", lambda: q.observe_landed(rig.store, malformed,
            read_target=lambda _: rig.head))
        refused("stale_candidate", lambda: q.revalidate(rig.store, malformed,
            read_target=lambda _: rig.base, read_mode=lambda *args: "none", identity=IDENTITY))


@pytest.mark.parametrize("ancestor", [True, False])
def test_ancestry_uses_public_read_for_published_commits(rig, monkeypatch, ancestor):
    q = queue(rig)
    tip = rig.base if ancestor else rig.other
    for oid in (tip, rig.head):
        git(rig.repo, "cat-file", "-e", oid + "^{commit}")
    q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip)
    calls, original = [], mq.gitsafe

    def read(args, cwd, **kwargs):
        calls.append((tuple(args), cwd, kwargs))
        return original.run(args, cwd, **kwargs)

    monkeypatch.setattr(mq, "gitsafe", SimpleNamespace(**{**vars(original), "run": read}))
    candidate = prepare(q, rig, tip)
    assert candidate.status == "pending"
    assert (candidate.commit == rig.head) is ancestor
    expected = [("merge-base", "--is-ancestor", tip, rig.head)]
    if not ancestor:
        expected.append(("merge-base", "--is-ancestor", rig.head, tip))
    assert [args for args, _, _ in calls] == expected
    assert all(cwd == rig.repo and not kwargs for _, cwd, kwargs in calls)
    assert prepare(q, rig, tip) == candidate


@pytest.mark.parametrize("failure", ["exit", "git", "timeout", "limit", "os"])
def test_ancestry_read_failures_refuse_without_echo_and_retry_safely(rig, monkeypatch, failure):
    q = queue(rig)
    original, calls = mq.gitsafe, []

    def failed(args, cwd):
        calls.append(tuple(args))
        if failure == "exit":
            return SimpleNamespace(returncode=2)
        if failure == "os":
            raise OSError("untrusted diagnostic must not escape")
        code = {"git": "git_failed", "timeout": "git_timeout", "limit": "git_output_limit"}[failure]
        raise original.GitError("untrusted diagnostic must not escape", code=code)

    real_run = original.run
    monkeypatch.setattr("aegis_core.gitsafe.run", failed)
    try:
        refused("git_failed", lambda: prepare(q, rig))
        refused("git_failed", lambda: prepare(q, rig))
    finally:
        monkeypatch.setattr("aegis_core.gitsafe.run", real_run)
    assert calls == [("merge-base", "--is-ancestor", rig.base, rig.head)] * 2
    assert prepare(q, rig).status == "pending"


def test_restart_restores_red_target_and_issued_early_result(rig):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    q.hosted_result(published.commit, passed=False)
    restarted = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert restarted.issued == published
    assert prepare(restarted, rig).status == "reconciliation-required"
    restarted.observe_landed(rig.store, published, read_target=lambda _: published.commit)
    again = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    again.enqueue(rig.store, entry(rig, lane="ordinary"))
    assert prepare(again, rig, published.commit).status == "target-red"


def test_fresh_queue_requires_authenticated_current_target_health(rig):
    q = fresh_queue(rig, initialize=False)
    passing(rig)
    q.enqueue(rig.store, entry(rig))
    assert q.prepare(rig.store, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", identity=IDENTITY).status == "target-unobserved"
    q.restore_target(rig.store, mq.HostedResult(rig.base, False), read_target=lambda _: rig.base)
    assert prepare(q, rig).status == "target-red"


@pytest.mark.parametrize("failure", ["before", "after"])
def test_issuance_storage_failure_never_grants_publication_and_restart_reconciles(rig, failure):
    q = queue(rig)
    passing(rig)
    ready = prepare(q, rig)
    backend = rig.backends[q]
    backend.fail = failure
    refused("state_unavailable", lambda: issue(q, rig, ready))
    refused("state_unavailable", lambda: prepare(q, rig))
    backend.fail = None
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    if failure == "after":
        assert restarted.issued is not None
        assert prepare(restarted, rig).status == "reconciliation-required"
        refused("landing_unconfirmed", lambda: restarted.reconcile_not_landed(rig.store,
            restarted.issued, read_target=lambda _: rig.base, read_outcome=lambda receipt: "unknown"))
        assert restarted.reconcile_not_landed(rig.store, restarted.issued,
            read_target=lambda _: rig.base, read_outcome=lambda receipt: "not_applied") == "not_applied"
    restarted.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base)
    assert prepare(restarted, rig).status == "ready"


def test_pending_receipt_blocks_withdraw_and_second_publication_until_reconciliation(rig):
    q = queue(rig)
    passing(rig)
    ready = prepare(q, rig)
    published = issue(q, rig, ready)
    refused("issued_unresolved", lambda: q.withdraw("a", expected_head=rig.head))
    refused("issued_unresolved", lambda: issue(q, rig, ready))
    assert prepare(q, rig).status == "reconciliation-required"
    q.reconcile_not_landed(rig.store, published, read_target=lambda _: rig.base,
                           read_outcome=lambda receipt: "not_applied")
    next_issue = issue(q, rig, prepare(q, rig))
    assert next_issue.issuance > published.issuance
    refused("stale_candidate", lambda: q.observe_landed(rig.store, published,
        read_target=lambda _: published.commit))


def test_completed_archive_does_not_exhaust_pending_capacity_or_forget_ids(rig, monkeypatch):
    monkeypatch.setattr(mq, "MAX_ENTRIES", 2)
    q = fresh_queue(rig, capacity=1)
    passing(rig)
    tip = rig.base
    first = entry(rig, lane="lane-0")
    for index in range(4):
        item = first if index == 0 else successor_entry(rig, parent=tip, lane="lane-%d" % index)
        q.enqueue(rig.store, item)
        published = issue(q, rig, prepare(q, rig, tip))
        q.observe_landed(rig.store, published, read_target=lambda _: published.commit)
        tip = published.commit
    restarted = fresh_queue(rig, backend=rig.backends[q], capacity=1, initialize=False)
    assert restarted.enqueue(rig.store, first) == "already"
    refused("request_conflict", lambda: restarted.enqueue(rig.store, replace(first, author="other")))
    restarted.enqueue(rig.store, successor_entry(rig, parent=tip, lane="child", parents=("lane-0",)))
    restarted.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip)
    assert prepare(restarted, rig, tip).lane == "child"


def test_concurrent_hosted_result_and_acknowledgement_keep_the_failure(rig):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    barrier = Barrier(2)

    def act(index):
        barrier.wait(timeout=10)
        if index:
            return q.hosted_result(published.commit, passed=False)
        return q.observe_landed(rig.store, published, read_target=lambda _: published.commit)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(act, range(2), timeout=30))
    q.enqueue(rig.store, entry(rig, lane="ordinary"))
    assert prepare(q, rig, published.commit).status == "target-red"


def test_restart_cannot_use_stale_green_after_a_failed_result_write(rig):
    q = queue(rig)
    passing(rig)
    backend = rig.backends[q]
    backend.fail = "before"
    refused("state_unavailable", lambda: q.hosted_result(rig.base, passed=False))
    backend.fail = None
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    assert restarted.prepare(rig.store, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", identity=IDENTITY).status == "target-unobserved"
    restarted.restore_target(rig.store, mq.HostedResult(rig.base, False), read_target=lambda _: rig.base)
    assert prepare(restarted, rig).status == "target-red"


@pytest.mark.parametrize("failure", ["before", "after"])
def test_acknowledgement_storage_failure_preserves_reconciliation_and_archive(rig, failure):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    q.hosted_result(published.commit, passed=False)
    backend = rig.backends[q]
    backend.fail = failure
    refused("state_unavailable", lambda: q.observe_landed(rig.store, published,
        read_target=lambda _: published.commit))
    assert q.issued == published
    backend.fail = None
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    assert restarted.observe_landed(rig.store, published, read_target=lambda _: published.commit) == (
        "done" if failure == "before" else "already")
    assert len(backend.lanes) == 1
    restarted.enqueue(rig.store, entry(rig, lane="ordinary"))
    assert prepare(restarted, rig, published.commit).status == "target-red"


def test_unknown_hosted_result_blocks_until_authenticated_target_reconciliation(rig):
    q = queue(rig)
    passing(rig)
    assert q.hosted_result(rig.other, passed=False) == "unapplied"
    assert prepare(q, rig).status == "unapplied-results"
    q.restore_target(rig.store, mq.HostedResult(rig.other, False), read_target=lambda _: rig.other)
    assert prepare(q, rig, rig.other).status == "target-red"


def test_not_landed_requires_settled_proof_and_refuses_a_conflicting_hosted_result(rig):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    refused("landing_unconfirmed", lambda: q.reconcile_not_landed(rig.store, published,
        read_target=lambda _: rig.base, read_outcome=lambda receipt: "unknown"))
    q.hosted_result(published.commit, passed=False)
    refused("state_conflict", lambda: q.reconcile_not_landed(rig.store, published,
        read_target=lambda _: rig.base, read_outcome=lambda receipt: "not_applied"))
    assert q.issued == published


@pytest.mark.parametrize("results", [(True, False), (False, True)])
def test_same_attempt_contradiction_is_red_in_any_delivery_order(rig, results):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    for passed in results:
        q.hosted_result(published.commit, passed=passed)
    q.observe_landed(rig.store, published, read_target=lambda _: published.commit)
    q.enqueue(rig.store, entry(rig, lane="ordinary"))
    assert prepare(q, rig, published.commit).status == "target-red"
    assert q.hosted_result(published.commit, passed=True, attempt=1) == "green"


def test_issued_reconciliation_survives_qualification_evidence_retirement(rig):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    git(rig.repo, "update-ref", "-d", qual.qualification_ref(published.tree, "linux-3.9"))
    assert q.observe_landed(rig.store, published, read_target=lambda _: published.commit) == "done"


def test_stale_service_instance_cannot_overwrite_checkpoint(rig):
    q = queue(rig)
    backend = rig.backends[q]
    stale = fresh_queue(rig, backend=backend, initialize=False)
    q.enqueue(rig.store, entry(rig, lane="new"))
    refused("state_unavailable", lambda: stale.enqueue(rig.store, entry(rig, lane="stale")))
    assert {item.lane for item in backend.state.entries} == {"a", "new"}


def test_no_storage_port_never_issues_a_candidate(rig):
    q = mq.MergeQueue("integration", landing=landing_policy())
    refused("state_unavailable", lambda: q.enqueue(rig.store, entry(rig)))


@pytest.mark.parametrize("field", ["entries", "results", "health", "target", "red"])
def test_malformed_loaded_state_is_a_fixed_refusal(rig, field):
    q = queue(rig)
    backend = rig.backends[q]
    changes = {"entries": {"entries": (entry(rig),) * (mq.MAX_ENTRIES + 1)},
               "results": {"results": (mq.HostedResult(rig.base, True),) * (mq.MAX_RESULTS + 1)},
               "health": {"health_commit": []}, "target": {"target": "other"},
               "red": {"red": False, "red_order": backend.state.serial, "green_order": 0}}[field]
    backend.state = replace(backend.state, **changes)
    refused("state_unavailable", lambda: fresh_queue(rig, backend=backend, initialize=False))


@pytest.mark.parametrize("key", ["lane", "commit", "pending"])
def test_archive_bindings_are_checked_before_replay_or_dependency_admission(rig, key):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    q.observe_landed(rig.store, published, read_target=lambda _: published.commit)
    backend = rig.backends[q]
    if key == "lane":
        backend.lanes["missing"] = backend.lanes["a"]
        q.enqueue(rig.store, entry(rig, lane="child", parents=("missing",)))
        refused("state_unavailable", lambda: prepare(q, rig, published.commit))
    elif key == "commit":
        backend.commits[rig.other] = backend.lanes["a"]
        refused("state_unavailable", lambda: q.hosted_result(rig.other, passed=False))
    else:
        backend.state = replace(backend.state, entries=(entry(rig),))
        refused("state_unavailable", lambda: fresh_queue(rig, backend=backend, initialize=False))


def test_concurrent_revalidation_issues_one_unique_receipt(rig):
    q = queue(rig)
    passing(rig)
    ready = prepare(q, rig)
    barrier = Barrier(2)

    def run(_):
        barrier.wait(timeout=10)
        try:
            return issue(q, rig, ready)
        except mq.QueueRefused as exc:
            assert exc.code == "issued_unresolved"
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        receipts = list(pool.map(run, range(2), timeout=30))
    assert sum(receipt is not None for receipt in receipts) == 1
    assert q.issued == next(receipt for receipt in receipts if receipt is not None)


@pytest.mark.parametrize("reason,code", [("red", "target_red"), ("policy", "policy_refused"),
    ("missing_leg", "not_qualified"), ("early_result", "issued_unresolved"),
    ("deadline", "deadline_passed")])
def test_issued_eligibility_can_be_revoked_without_erasing_reconciliation(rig, reason, code):
    q = queue(rig, deadline=101)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    assert q.check_issued(rig.store, published, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", now=100) is True
    if reason == "red":
        q.restore_target(rig.store, mq.HostedResult(rig.base, False), read_target=lambda _: rig.base)
    elif reason == "missing_leg":
        git(rig.repo, "update-ref", "-d", qual.qualification_ref(published.tree, "linux-3.9"))
    elif reason == "early_result":
        q.hosted_result(published.commit, passed=False)
    refused(code, lambda: q.check_issued(rig.store, published, read_target=lambda _: rig.base,
        read_mode=lambda *args: "review" if reason == "policy" else "none",
        now=102 if reason == "deadline" else 100))
    assert q.issued == published
    assert q.observe_landed(rig.store, published, read_target=lambda _: published.commit) == "done"


def test_restart_requires_target_authentication_before_issued_eligibility(rig):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    restarted = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    refused("observation_failed", lambda: restarted.check_issued(rig.store, published,
        read_target=lambda _: rig.base, read_mode=lambda *args: "none", now=100))
    restarted.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base)
    assert restarted.check_issued(rig.store, published, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", now=100) is True


def test_acknowledging_ancestor_preserves_descendant_red_across_restart(rig):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    descendant = git(rig.repo, "commit-tree", rig.tree, "-p", published.commit,
                     data=b"descendant\n").decode().strip()
    q.restore_target(rig.store, mq.HostedResult(descendant, False, 1),
                     read_target=lambda _: descendant)
    q.observe_landed(rig.store, published, read_target=lambda _: descendant)
    restarted = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert restarted.restore_target(rig.store, mq.HostedResult(descendant, True, 0),
                                     read_target=lambda _: descendant) == "target-red"
    restarted.enqueue(rig.store, entry(rig, lane="ordinary"))
    assert prepare(restarted, rig, descendant).status == "target-red"
    assert restarted.hosted_result(descendant, passed=True, attempt=1) == "target-red"
    assert restarted.hosted_result(descendant, passed=True, attempt=2) == "green"


@pytest.mark.parametrize("archived", [True, False])
def test_restoration_merges_all_same_revision_copies(rig, archived):
    q = queue(rig)
    passing(rig)
    first = issue(q, rig, prepare(q, rig))
    if archived:
        q.observe_landed(rig.store, first, read_target=lambda _: first.commit)
        q.hosted_result(first.commit, passed=True)
        q.enqueue(rig.store, successor_entry(rig, lane="duplicate"))
        issue(q, rig, prepare(q, rig, first.commit))
        q.hosted_result(first.commit, passed=False, attempt=1)
    else:
        q.restore_target(rig.store, mq.HostedResult(first.commit, False, 1),
                         read_target=lambda _: first.commit)
    assert q.restore_target(rig.store, mq.HostedResult(first.commit, True, 0),
                            read_target=lambda _: first.commit) == "target-red"


@pytest.mark.parametrize("restart", [True, False])
def test_not_applied_receipt_reconciles_after_unrelated_target_advance(rig, restart):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    if restart:
        q = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert q.reconcile_not_landed(rig.store, published, read_target=lambda _: rig.other,
                                  read_outcome=lambda receipt: "not_applied") == "not_applied"
    assert q.issued is None
    q.restore_target(rig.store, mq.HostedResult(rig.other, True), read_target=lambda _: rig.other)
    assert prepare(q, rig, rig.other).status == "pending"


@pytest.mark.parametrize("ingestion", ["hosted", "restore"])
@pytest.mark.parametrize("failure", ["exception", "invalid"])
def test_archive_read_failure_retains_red_and_faults_publication(rig, ingestion, failure):
    q = queue(rig)
    passing(rig)
    ready = prepare(q, rig)
    backend = rig.backends[q]

    backend.fail = "commit-" + failure
    if ingestion == "hosted":
        refused("state_unavailable", lambda: q.hosted_result(rig.base, passed=False))
    else:
        refused("state_unavailable", lambda: q.restore_target(rig.store,
            mq.HostedResult(rig.base, False), read_target=lambda _: rig.base))
    refused("state_unavailable", lambda: prepare(q, rig))
    refused("state_unavailable", lambda: issue(q, rig, ready))
    backend.fail = None
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    assert restarted.restore_target(rig.store, mq.HostedResult(rig.base, True),
                                     read_target=lambda _: rig.base) == "target-red"
    assert prepare(restarted, rig).status == "target-red"
    refused("stale_candidate", lambda: issue(restarted, rig, ready))


@pytest.mark.parametrize("failure", ["before", "after", "begin", "health", "health-invalid"])
def test_failed_red_persist_cannot_be_cleared_by_stale_restore_after_restart(rig, failure):
    q = queue(rig)
    passing(rig)
    backend = rig.backends[q]
    backend.fail = failure
    refused("state_unavailable", lambda: q.hosted_result(rig.base, passed=False, attempt=1))
    backend.fail = None
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    assert restarted.restore_target(rig.store, mq.HostedResult(rig.base, True, 0),
                                     read_target=lambda _: rig.base) == "target-red"


def test_proven_withdrawal_resolves_a_non_landed_receipt_with_hosted_evidence(rig):
    q = queue(rig)
    passing(rig)
    published = issue(q, rig, prepare(q, rig))
    q.hosted_result(published.commit, passed=False)
    refused("landing_unconfirmed", lambda: q.withdraw("a", expected_head=rig.head,
        store=rig.store, read_target=lambda _: rig.head, read_outcome=lambda receipt: "not_applied"))
    restarted = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert restarted.withdraw("a", expected_head=rig.head, store=rig.store,
        read_target=lambda _: rig.other, read_outcome=lambda receipt: "not_applied") == "released"
    assert restarted.issued is None
    # Settling non-publication never deletes that revision's authenticated RED.
    assert restarted.restore_target(rig.store, mq.HostedResult(rig.head, True),
                                     read_target=lambda _: rig.head) == "target-red"


def test_revision_health_survives_nondescendant_target_changes(rig):
    q = queue(rig)
    q.restore_target(rig.store, mq.HostedResult(rig.head, False, 1), read_target=lambda _: rig.head)
    assert q.restore_target(rig.store, mq.HostedResult(rig.other, True, 1),
                            read_target=lambda _: rig.other) == "green"
    q = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert q.restore_target(rig.store, mq.HostedResult(rig.head, True, 0),
                            read_target=lambda _: rig.head) == "target-red"


@pytest.mark.parametrize("already_issued", [True, False])
def test_other_instance_cannot_publish_through_a_durable_fault(rig, already_issued):
    q = queue(rig)
    passing(rig)
    candidate = prepare(q, rig)
    if already_issued:
        candidate = issue(q, rig, candidate)
    backend = rig.backends[q]
    observer = fresh_queue(rig, backend=backend, initialize=False)
    backend.fail = "before"
    refused("state_unavailable", lambda: observer.hosted_result(rig.base, passed=False))
    backend.fail = None
    if already_issued:
        refused("issued_unresolved", lambda: q.check_issued(rig.store, candidate,
            read_target=lambda _: rig.base, read_mode=lambda *args: "none", now=100))
    else:
        refused("state_unavailable", lambda: issue(q, rig, candidate))


def test_stale_instance_red_is_retained_even_when_its_generation_loses_cas(rig):
    q = queue(rig)
    passing(rig)
    backend = rig.backends[q]
    stale = fresh_queue(rig, backend=backend, initialize=False)
    q.enqueue(rig.store, entry(rig, lane="extra"))
    refused("state_unavailable", lambda: stale.hosted_result(rig.base, passed=False, attempt=1))
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    assert restarted.restore_target(rig.store, mq.HostedResult(rig.base, True),
                                     read_target=lambda _: rig.base) == "target-red"


def test_failed_unknown_result_replays_as_unapplied_after_restart(rig):
    q = queue(rig)
    passing(rig)
    backend = rig.backends[q]
    backend.fail = "before"
    refused("state_unavailable", lambda: q.hosted_result(rig.other, passed=False, attempt=1))
    backend.fail = None
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    restarted.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base)
    assert prepare(restarted, rig).status == "unapplied-results"
    assert restarted.reconcile_result(rig.store, rig.other, read_target=lambda _: rig.base,
        read_outcome=lambda row: "not_applied") == "not_applied"
    assert prepare(restarted, rig).status == "ready"
    assert restarted.restore_target(rig.store, mq.HostedResult(rig.other, True),
        read_target=lambda _: rig.other) == "target-red"


@pytest.mark.parametrize("transition", ["enqueue", "withdraw", "issue", "acknowledge",
    "reconcile", "restore", "hosted", "result"])
@pytest.mark.parametrize("failure", ["before", "after"])
def test_every_transition_storage_fault_survives_restart(rig, transition, failure):
    q = queue(rig)
    passing(rig)
    candidate = prepare(q, rig)
    if transition in ("acknowledge", "reconcile"):
        candidate = issue(q, rig, candidate)
    if transition == "result":
        q.hosted_result(rig.other, passed=False)
    backend = rig.backends[q]
    backend.fail = failure
    actions = {
        "enqueue": lambda: q.enqueue(rig.store, entry(rig, lane="extra")),
        "withdraw": lambda: q.withdraw("a", expected_head=rig.head),
        "issue": lambda: issue(q, rig, candidate),
        "acknowledge": lambda: q.observe_landed(rig.store, candidate, read_target=lambda _: rig.head),
        "reconcile": lambda: q.reconcile_not_landed(rig.store, candidate,
            read_target=lambda _: rig.other, read_outcome=lambda row: "not_applied"),
        "restore": lambda: q.restore_target(rig.store, mq.HostedResult(rig.base, False),
            read_target=lambda _: rig.base),
        "hosted": lambda: q.hosted_result(rig.base, passed=False),
        "result": lambda: q.reconcile_result(rig.store, rig.other,
            read_target=lambda _: rig.base, read_outcome=lambda row: "not_applied"),
    }
    refused("state_unavailable", actions[transition])
    refused("state_unavailable", lambda: prepare(q, rig))
    backend.fail = None
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    observation = restarted.prepare(rig.store, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", identity=IDENTITY, now=100)
    assert observation.status != "ready"
    # Even unrelated queue changes cannot settle the retained recovery marker.
    restarted.enqueue(rig.store, entry(rig, lane="after-fault"))
    assert restarted.prepare(rig.store, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", identity=IDENTITY, now=100).status != "ready"


@pytest.mark.parametrize("restart", [False, True])
def test_withdraw_reenqueue_preserves_candidate_red_at_publication_gates(rig, restart):
    q = queue(rig)
    passing(rig)
    candidate = prepare(q, rig)
    receipt = issue(q, rig, candidate)
    q.hosted_result(receipt.commit, passed=False, attempt=1)
    q.withdraw("a", expected_head=rig.head, store=rig.store,
               read_target=lambda _: rig.base, read_outcome=lambda row: "not_applied")
    if restart:
        q = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    q.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base)
    q.enqueue(rig.store, entry(rig))
    assert prepare(q, rig).status == "target-red"
    refused("target_red", lambda: issue(q, rig, candidate))
    q.hosted_result(rig.head, passed=True, attempt=1)
    q.reconcile_result(rig.store, rig.head, read_target=lambda _: rig.base,
                       read_outcome=lambda row: "not_applied")
    assert prepare(q, rig).status == "target-red"
    q.hosted_result(rig.head, passed=True, attempt=2)
    q.reconcile_result(rig.store, rig.head, read_target=lambda _: rig.base,
                       read_outcome=lambda row: "not_applied")
    receipt = issue(q, rig, prepare(q, rig))
    assert q.check_issued(rig.store, receipt, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", now=100) is True


@pytest.mark.parametrize("gate", ["prepare", "revalidate", "check_issued"])
def test_each_gate_reads_retained_candidate_health(rig, gate):
    q = queue(rig)
    passing(rig)
    candidate = prepare(q, rig)
    if gate == "check_issued":
        candidate = issue(q, rig, candidate)
    # The authenticated port may have a stronger record than this instance's
    # checkpoint/receipt copy (for example, a recovered prior issuance).
    rig.backends[q].healths[rig.head] = mq.HostedResult(rig.head, False, 1)
    if gate == "prepare":
        assert prepare(q, rig).status == "target-red"
    elif gate == "revalidate":
        refused("target_red", lambda: issue(q, rig, candidate))
    else:
        refused("target_red", lambda: q.check_issued(rig.store, candidate,
            read_target=lambda _: rig.base, read_mode=lambda *args: "none", now=100))


def result_subjects(rig):
    return tuple(git(rig.repo, "commit-tree", rig.tree, "-p", rig.base,
                     data=("result-%d\n" % index).encode()).decode().strip()
                 for index in range(mq.MAX_RESULTS + 1))


@pytest.mark.parametrize("ingestion", ["hosted", "restore"])
def test_result_capacity_refuses_before_intent_and_receipt_still_loads(rig, ingestion):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    subjects = result_subjects(rig)
    for subject in subjects[:-1]:
        assert q.hosted_result(subject, passed=False) == "unapplied"
    backend, before = rig.backends[q], rig.backends[q].state
    if ingestion == "hosted":
        refused("state_capacity", lambda: q.hosted_result(subjects[-1], passed=False))
    else:
        refused("state_capacity", lambda: q.restore_target(rig.store,
            mq.HostedResult(subjects[-1], False), read_target=lambda _: rig.base))
    assert backend.state == before and not backend.dirty
    assert subjects[-1] not in backend.healths and not backend.pending
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    assert restarted.reconcile_not_landed(rig.store, receipt, read_target=lambda _: rig.base,
        read_outcome=lambda row: "not_applied") == "not_applied"


@pytest.mark.parametrize("resolution", ["acknowledge", "reconcile", "withdraw"])
def test_over_capacity_replay_loads_and_receipt_is_resolvable(rig, resolution):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    backend = rig.backends[q]
    subjects = result_subjects(rig)
    stale = fresh_queue(rig, backend=backend, initialize=False)
    for subject in subjects[:-1]:
        assert q.hosted_result(subject, passed=False) == "unapplied"
    # A stale authenticated observer loses CAS but must retain its RED, producing
    # an over-capacity recovery replay through the actual public ingestion path.
    refused("state_unavailable", lambda: stale.hosted_result(subjects[-1], passed=False))
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    assert restarted.issued == receipt
    assert prepare(restarted, rig).status == "reconciliation-required"
    if resolution == "acknowledge":
        assert restarted.observe_landed(rig.store, receipt, read_target=lambda _: rig.head) == "done"
    elif resolution == "reconcile":
        assert restarted.reconcile_not_landed(rig.store, receipt, read_target=lambda _: rig.base,
            read_outcome=lambda row: "not_applied") == "not_applied"
    else:
        assert restarted.withdraw("a", expected_head=rig.head, store=rig.store,
            read_target=lambda _: rig.base, read_outcome=lambda row: "not_applied") == "released"
    again = fresh_queue(rig, backend=backend, initialize=False)
    assert again.issued is None
    assert prepare(again, rig).status != "ready"


def cached_merge_candidate(rig):
    passing(rig)
    base_tree = git(rig.repo, "rev-parse", rig.base + "^{tree}").decode().strip()
    tip = git(rig.repo, "commit-tree", base_tree, "-p", rig.base,
              data=b"divergent empty commit\n").decode().strip()
    q = queue(rig)
    git(rig.repo, "update-ref", "refs/heads/main", tip)
    q.restore_target(rig.store, mq.HostedResult(tip, True), read_target=lambda _: tip)
    candidate = prepare(q, rig, tip)
    assert candidate.status == "ready" and candidate.tree == rig.tree
    assert candidate.commit != rig.head
    return q, candidate, tip


@pytest.mark.parametrize("resolution", ["acknowledge", "reconcile", "withdraw"])
def test_cached_merge_issuance_survives_fresh_store_and_gc(rig, resolution):
    q, candidate, tip = cached_merge_candidate(rig)
    receipt = issue(q, rig, candidate)
    retained = git(rig.repo, "for-each-ref", "--format=%(objectname)", "refs/aegis/merge-queue/")
    assert retained.splitlines() == [receipt.commit.encode()]
    git(rig.repo, "gc", "--prune=now")
    with make_store(rig.repo) as fresh:
        assert fresh.scratch != rig.store.scratch
        assert not tuple((fresh.scratch / "objects").iterdir())
        assert fresh.object(receipt.commit, "commit") == rig.store.object(receipt.commit, "commit")
        restarted = fresh_queue(rig, backend=rig.backends[q], initialize=False)
        if resolution == "acknowledge":
            git(rig.repo, "update-ref", "refs/heads/main", receipt.commit)
            assert restarted.observe_landed(fresh, receipt, read_target=lambda _: receipt.commit) == "done"
        elif resolution == "reconcile":
            assert restarted.reconcile_not_landed(fresh, receipt, read_target=lambda _: rig.other,
                read_outcome=lambda row: "not_applied") == "not_applied"
        else:
            assert restarted.withdraw("a", expected_head=rig.head, store=fresh,
                read_target=lambda _: tip, read_outcome=lambda row: "not_applied") == "released"
    assert git(rig.repo, "for-each-ref", "--format=%(objectname)", "refs/aegis/merge-queue/") == b""


@pytest.mark.parametrize("failure", ["cleanup-before", "cleanup-after"])
@pytest.mark.parametrize("resolution", ["acknowledge", "reconcile", "withdraw"])
def test_ref_cleanup_checkpoint_failure_recovers_after_gc(rig, failure, resolution):
    q, candidate, tip = cached_merge_candidate(rig)
    receipt = issue(q, rig, candidate)
    if resolution == "acknowledge":
        git(rig.repo, "update-ref", "refs/heads/main", receipt.commit)
    backend = rig.backends[q]
    backend.fail = failure

    def resolve(instance, store):
        if resolution == "acknowledge":
            return instance.observe_landed(store, receipt, read_target=lambda _: receipt.commit)
        if resolution == "reconcile":
            return instance.reconcile_not_landed(store, receipt, read_target=lambda _: tip,
                read_outcome=lambda row: "not_applied")
        return instance.withdraw("a", expected_head=rig.head, store=store,
            read_target=lambda _: tip, read_outcome=lambda row: "not_applied")

    refused("state_unavailable", lambda: resolve(q, rig.store))
    refused("state_unavailable", lambda: prepare(q, rig))
    backend.fail = None
    git(rig.repo, "gc", "--prune=now")
    if resolution != "acknowledge":
        assert git(rig.repo, "cat-file", "--batch-check", data=(receipt.commit + "\n").encode()) == (
            receipt.commit + " missing\n").encode()
    with make_store(rig.repo) as fresh:
        assert not tuple((fresh.scratch / "objects").iterdir())
        restarted = fresh_queue(rig, backend=backend, initialize=False)
        if restarted.issued is not None:
            assert resolve(restarted, fresh) in ("already", "not_applied", "released")
        assert restarted.issued is None
    assert git(rig.repo, "for-each-ref", "--format=%(objectname)", "refs/aegis/merge-queue/") == b""


def test_lost_ref_delete_reply_keeps_cleanup_reconcilable(rig, monkeypatch):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    real_update, calls = mq.gitsafe.update_ref, []

    def lost(*args, **kwargs):
        calls.append(args)
        real_update(*args, **kwargs)
        raise mq.gitsafe.GitError("private lost deletion reply", code="git_timeout")

    monkeypatch.setattr("aegis_core.gitsafe.update_ref", lost)
    refused("git_failed", lambda: q.reconcile_not_landed(rig.store, receipt,
        read_target=lambda _: rig.base, read_outcome=lambda row: "not_applied"))
    assert len(calls) == 1
    restarted = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert restarted.issued == receipt
    assert restarted.reconcile_not_landed(rig.store, receipt, read_target=lambda _: rig.base,
        read_outcome=lambda row: "not_applied") == "not_applied"
    assert restarted.issued is None
    assert len(calls) == 1


def test_exhausted_issuance_counter_refuses_before_pin_or_intent(rig):
    q = queue(rig)
    passing(rig)
    backend = rig.backends[q]
    backend.state = replace(backend.state, serial=2**63 - 1)
    restarted = fresh_queue(rig, backend=backend, initialize=False)
    restarted.restore_target(rig.store, mq.HostedResult(rig.base, True), read_target=lambda _: rig.base)
    candidate = prepare(restarted, rig)
    refused("state_capacity", lambda: issue(restarted, rig, candidate))
    assert not backend.dirty
    assert git(rig.repo, "for-each-ref", "--format=%(objectname)", "refs/aegis/merge-queue/") == b""


@pytest.mark.parametrize("step,restart,action", tuple(product(
    ("after_intent", "after_pin", "save_failure", "after_acknowledgement"),
    (False, True), ("withdraw", "replace", "reconcile"))))
def test_generated_issuance_failures_leave_no_unowned_pins(rig, monkeypatch, step, restart, action):
    q, candidate, tip = cached_merge_candidate(rig)
    backend = rig.backends[q]
    real_pin, calls = mq.team_git.cas_fast_forward, []

    def assert_owned():
        records = (backend.state.issued, backend.state.cleanup)
        rows = git(rig.repo, "for-each-ref", "--format=%(refname) %(objectname)",
                   "refs/aegis/merge-queue/").decode().splitlines()
        for row in rows:
            ref, oid = row.split()
            assert any(record is not None and getattr(record, "ref", None) == ref
                       and getattr(record, "expected", None) == oid for record in records)

    def pin(store, ref, expected, new, **kwargs):
        if not ref.startswith("refs/aegis/merge-queue/"):
            return real_pin(store, ref, expected, new, **kwargs)
        records = (backend.state.issued, backend.state.cleanup)
        assert any(record is not None and record.landing.commit == new
                   and getattr(record, "ref", None) == ref
                   and getattr(record, "expected", None) == new for record in records), (
                       "exact pin intent must be checkpointed before its effect")
        calls.append(ref)
        if len(calls) == 1 and step == "after_intent":
            raise OSError("injected interruption after durable intent")
        result = real_pin(store, ref, expected, new, **kwargs)
        assert_owned()
        if len(calls) == 1 and step == "after_pin":
            raise OSError("injected lost pin acknowledgement")
        if len(calls) == 1 and step == "save_failure":
            backend.fail = "issue-before"
        return result

    monkeypatch.setattr("aegis_core.team_git.cas_fast_forward", pin)
    if step == "after_acknowledgement":
        receipt = issue(q, rig, candidate)
        assert receipt == q.issued
    else:
        refused("state_unavailable" if step == "save_failure" else "git_failed",
                lambda: issue(q, rig, candidate))
        refused("state_unavailable", lambda: prepare(q, rig, tip))
    assert_owned()
    backend.fail = None
    with ExitStack() as contexts:
        store = contexts.enter_context(make_store(rig.repo)) if restart else rig.store
        if restart:
            assert store.scratch != rig.store.scratch
            assert not tuple((store.scratch / "objects").iterdir())
        recovered = fresh_queue(rig, backend=backend, initialize=False)
        receipt = recovered.issued
        assert receipt is not None
        if action == "reconcile":
            assert recovered.reconcile_not_landed(store, receipt, read_target=lambda _: tip,
                read_outcome=lambda row: "not_applied") == "not_applied"
        else:
            assert recovered.withdraw("a", expected_head=rig.head, store=store,
                read_target=lambda _: tip, read_outcome=lambda row: "not_applied") == "released"
        assert len(calls) == 1  # Recovery observes/cleans; it never retries creation.
        assert_owned()
        if action == "replace":
            head = git(rig.repo, "commit-tree", rig.tree, "-p", rig.head,
                       data=b"replacement head\n").decode().strip()
            git(rig.repo, "update-ref", "refs/heads/lane/replacement", head)
            reviews = tuple(mq.Review(session, head, rig.tree, "ACCEPT", True) for session in ("r1", "r2"))
            recovered.enqueue(store, entry(rig, head=head, reviews=reviews))
            recovered.restore_target(store, mq.HostedResult(tip, True), read_target=lambda _: tip)
            next_candidate = recovered.prepare(store, read_target=lambda _: tip,
                read_mode=lambda *args: "none", identity=IDENTITY, now=100)
            next_receipt = recovered.revalidate(store, next_candidate, read_target=lambda _: tip,
                read_mode=lambda *args: "none", identity=IDENTITY, now=100)
            assert len(calls) == 2 and calls[0] != calls[1]
            assert_owned()
            recovered.reconcile_not_landed(store, next_receipt, read_target=lambda _: tip,
                                           read_outcome=lambda row: "not_applied")
        assert recovered.issued is None
    assert git(rig.repo, "for-each-ref", "--format=%(objectname)", "refs/aegis/merge-queue/") == b""
    git(rig.repo, "gc", "--prune=now")
    assert git(rig.repo, "cat-file", "--batch-check", data=(candidate.commit + "\n").encode()) == (
        candidate.commit + " missing\n").encode()


@pytest.mark.parametrize("restart", [False, True])
def test_full_results_allow_target_restoration_to_reconcile_ancestors(rig, restart):
    q = queue(rig)
    passing(rig)
    subjects = result_subjects(rig)[:-1]
    for subject in subjects:
        assert q.hosted_result(subject, passed=False) == "unapplied"
    args = tuple(arg for subject in subjects for arg in ("-p", subject))
    target = git(rig.repo, "commit-tree", rig.tree, *args, data=b"all results landed\n").decode().strip()
    git(rig.repo, "update-ref", "refs/heads/main", target)
    if restart:
        q = fresh_queue(rig, backend=rig.backends[q], initialize=False)
    assert q.restore_target(rig.store, mq.HostedResult(target, True, 1), read_target=lambda _: target) == "green"
    assert rig.backends[q].state.results == ()
    assert prepare(q, rig, target).status == "ready"


def test_archive_only_hosted_update_is_admitted_at_capacity(rig):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    q.observe_landed(rig.store, receipt, read_target=lambda _: rig.head)
    q.restore_target(rig.store, mq.HostedResult(rig.other, True), read_target=lambda _: rig.other)
    for subject in result_subjects(rig)[:-1]:
        assert q.hosted_result(subject, passed=False) == "unapplied"
    backend = rig.backends[q]
    pending = backend.state.results
    assert q.hosted_result(rig.head, passed=False, attempt=1) == "stale"
    assert backend.state.results == pending
    assert backend.commits[rig.head].result == mq.HostedResult(rig.head, False, 1)
    assert backend.healths[rig.head] == mq.HostedResult(rig.head, False, 1)


@pytest.mark.parametrize("failure", ["commit-exception", "commit-invalid"])
def test_archive_classification_failure_at_capacity_retains_red(rig, failure):
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    q.observe_landed(rig.store, receipt, read_target=lambda _: rig.head)
    q.restore_target(rig.store, mq.HostedResult(rig.other, True), read_target=lambda _: rig.other)
    for subject in result_subjects(rig)[:-1]:
        q.hosted_result(subject, passed=False)
    backend = rig.backends[q]
    backend.fail = failure
    refused("state_unavailable", lambda: q.hosted_result(rig.head, passed=False, attempt=1))
    refused("state_unavailable", lambda: prepare(q, rig, rig.other))
    backend.fail = None
    q = fresh_queue(rig, backend=backend, initialize=False)
    assert q.restore_target(rig.store, mq.HostedResult(rig.head, True),
                            read_target=lambda _: rig.head) == "target-red"


def test_unissued_intent_result_survives_abort_with_empty_scratch(rig, monkeypatch):
    q, candidate, tip = cached_merge_candidate(rig)

    def interrupted(*args, **kwargs):
        raise OSError("interruption before pin creation")

    monkeypatch.setattr("aegis_core.team_git.cas_fast_forward", interrupted)
    refused("git_failed", lambda: issue(q, rig, candidate))
    backend = rig.backends[q]
    observer = fresh_queue(rig, backend=backend, initialize=False)
    backend.fail = "before"
    refused("state_unavailable", lambda: observer.hosted_result(candidate.commit, passed=False, attempt=1))
    backend.fail = None
    with make_store(rig.repo) as fresh:
        restarted = fresh_queue(rig, backend=backend, initialize=False)
        restarted.restore_target(fresh, mq.HostedResult(tip, True), read_target=lambda _: tip)
        assert restarted.issued is None
        assert restarted.prepare(fresh, read_target=lambda _: tip, read_mode=lambda *args: "none",
            identity=IDENTITY, now=100).status == "target-red"
    assert git(rig.repo, "for-each-ref", "--format=%(objectname)", "refs/aegis/merge-queue/") == b""


@pytest.mark.parametrize("prefix", ["initial", "issued", "landed", "descendant-red",
    "duplicate-red", "withdrawn-red", "cached-merge"])
def test_bounded_exhaustive_state_sequences_preserve_i1_i2_i3(rig, monkeypatch, prefix):
    """Every two-event suffix from seven prefixes; I1-I4 checked after each event.

    The independent oracle tracks per-revision attempts, actual target ancestry
    and unresolved storage faults. Real Git/qualification/public queue APIs are
    used; immutable ancestry reads are cached at the Git process boundary after
    their first real read. No repository history or new dependency is needed.
    """
    passing(rig)
    subjects = result_subjects(rig)
    base_tree = git(rig.repo, "rev-parse", rig.base + "^{tree}").decode().strip()
    cached_tip = git(rig.repo, "commit-tree", base_tree, "-p", rig.base,
                     data=b"cached-prefix empty commit\n").decode().strip()
    descendant = git(rig.repo, "commit-tree", rig.tree, "-p", rig.head,
                     data=b"sequence descendant\n").decode().strip()
    real_run, ancestry = mq.gitsafe.run, {}

    def cached_read(args, cwd, **kwargs):
        if args[:2] != ["merge-base", "--is-ancestor"]:
            return real_run(args, cwd, **kwargs)
        key = (tuple(args), cwd)
        if key not in ancestry:
            ancestry[key] = real_run(args, cwd, **kwargs)
        return ancestry[key]

    monkeypatch.setattr("aegis_core.gitsafe.run", cached_read)
    immutable, runners = {}, {}
    real_lane_run = gitsafe_run.LaneRunner.run

    def cached_objects(runner, args, *positional, **kwargs):
        real = real_lane_run.__get__(runner)
        stable_ref = any(arg.startswith("refs/aegis/qual/") for arg in args)
        if (args[:1] not in (["cat-file"], ("cat-file",)) and not stable_ref
                or kwargs.get("_env") is not None or kwargs.get("effect_fds") is not None):
            return real(args, *positional, **kwargs)
        # Cache immutable reads only within one bound process adapter. A fresh
        # GitStore has a distinct runner and must really resolve its first read.
        identity = id(real.__self__)
        runners[identity] = real.__self__
        key = (identity, tuple(args), kwargs.get("stdin"), kwargs.get("stdout_limit"))
        if key not in immutable:
            result = real(args, *positional, **kwargs)
            if result.returncode == 0 and b" missing\n" not in result.stdout:
                immutable[key] = result
            return result
        return immutable[key]

    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", cached_objects)

    def clone(backend):
        result = StateBackend()
        result.state = backend.state
        result.lanes, result.commits = dict(backend.lanes), dict(backend.commits)
        result.healths, result.dirty = dict(backend.healths), backend.dirty
        result.pending = dict(backend.pending)
        return result

    def observe(oracle, subject, passed, attempt):
        old = oracle.get(subject)
        if old is None or attempt > old[0] or attempt == old[0] and not passed:
            oracle[subject] = (attempt, passed)

    def call(action):
        try:
            return action()
        except mq.QueueRefused as exc:
            assert exc.code in mq.REFUSALS
            assert str(exc) == mq.REFUSALS[exc.code]
            return exc.code

    parents = {rig.base: (), rig.head: (rig.base,), rig.other: (rig.base,),
               descendant: (rig.head,), cached_tip: (rig.base,)}

    def landed(ancestor, target):
        pending, seen = [target], set()
        while pending:
            oid = pending.pop()
            if oid == ancestor:
                return True
            if oid not in seen:
                seen.add(oid)
                pending.extend(parents[oid])
        return False

    seeds = []
    for seed_prefix in (prefix,):
        q = fresh_queue(rig)
        q.enqueue(rig.store, entry(rig))
        target = rig.base
        if seed_prefix == "cached-merge":
            target = cached_tip
            q.restore_target(rig.store, mq.HostedResult(target, True), read_target=lambda _: target)
        if seed_prefix != "initial":
            receipt = issue(q, rig, prepare(q, rig, target))
            parents.setdefault(receipt.commit, (receipt.tip, rig.head))
            if seed_prefix in ("landed", "duplicate-red"):
                target = receipt.commit
            elif seed_prefix == "descendant-red":
                target = descendant
                q.restore_target(rig.store, mq.HostedResult(target, False, 1),
                                 read_target=lambda _: target)
            if seed_prefix == "duplicate-red":
                q.observe_landed(rig.store, receipt, read_target=lambda _: target)
                q.hosted_result(target, passed=True)
                q.enqueue(rig.store, successor_entry(rig, lane="duplicate"))
                next_receipt = issue(q, rig, prepare(q, rig, target))
                parents[next_receipt.commit] = (target,)
                q.hosted_result(target, passed=False, attempt=1)
            if seed_prefix == "withdrawn-red":
                q.hosted_result(receipt.commit, passed=False, attempt=1)
                q.withdraw(receipt.lane, expected_head=rig.head, store=rig.store,
                    read_target=lambda _: target, read_outcome=lambda row: "not_applied")
        seeds.append((clone(rig.backends[q]), target))

    events = ("issue", "land", "advance-descendant", "advance-nondescendant",
              "red0", "green0", "red1", "green1", "receipt-red0", "receipt-green1",
              "acknowledge", "restore", "reconcile", "withdraw", "restart", "storage-fault",
              "reenqueue", "at-capacity", "over-capacity", "restart-fresh-store")
    resolved_states = set()
    for seed, initial_target in seeds:
        for sequence in product(events, repeat=2):
            with sequence_stores() as open_store:
                backend, target = clone(seed), initial_target
                store = rig.store
                q = fresh_queue(rig, backend=backend, initialize=False)
                oracle = {oid: (row.attempt, row.passed) for oid, row in backend.healths.items()}
                observe(oracle, target, True, 0)
                q.restore_target(store, mq.HostedResult(target, True), read_target=lambda _: target)
                fault = False
                for event in sequence:
                    receipt = q.issued
                    if event == "issue":
                        candidate = call(lambda: q.prepare(store, read_target=lambda _: target,
                            read_mode=lambda *args: "none", identity=IDENTITY, now=100))
                        if isinstance(candidate, mq.Landing) and candidate.status == "ready":
                            assert not fault and oracle.get(target, (0, True))[1], sequence
                            assert oracle.get(candidate.commit, (0, True))[1], sequence
                            issued = call(lambda: q.revalidate(store, candidate, read_target=lambda _: target,
                                read_mode=lambda *args: "none", identity=IDENTITY, now=100))
                            if isinstance(issued, mq.Landing):
                                parents.setdefault(issued.commit, (issued.tip, rig.head))
                    elif event == "land":
                        if receipt is not None:
                            target = receipt.commit
                    elif event.startswith("advance-"):
                        target = descendant if event == "advance-descendant" else rig.other
                    elif event in ("red0", "green0", "red1", "green1", "receipt-red0", "receipt-green1"):
                        subject = receipt.commit if event.startswith("receipt-") and receipt else target
                        passed, attempt = "green" in event, int(event[-1])
                        outcome = call(lambda: q.hosted_result(subject, passed=passed, attempt=attempt))
                        if outcome not in ("state_unavailable", "state_capacity"):
                            observe(oracle, subject, passed, attempt)
                    elif event == "acknowledge" and receipt is not None:
                        call(lambda: q.observe_landed(store, receipt, read_target=lambda _: target))
                    elif event == "restore":
                        outcome = call(lambda: q.restore_target(store, mq.HostedResult(target, True),
                                                                read_target=lambda _: target))
                        if outcome in ("green", "target-red"):
                            observe(oracle, target, True, 0)
                            fault = False
                    elif event == "reconcile" and receipt is not None:
                        call(lambda: q.reconcile_not_landed(store, receipt,
                            read_target=lambda _: target, read_outcome=lambda row: "not_applied"))
                    elif event == "withdraw" and receipt is not None:
                        record = backend.state.issued or backend.state.cleanup
                        call(lambda: q.withdraw(receipt.lane, expected_head=record.entry.head, store=store,
                            read_target=lambda _: target, read_outcome=lambda row: "not_applied"))
                    elif event == "reenqueue":
                        call(lambda: q.enqueue(store, entry(rig)))
                    elif event == "at-capacity":
                        for subject in subjects[:-1]:
                            outcome = call(lambda: q.hosted_result(subject, passed=False))
                            if outcome not in ("state_unavailable", "state_capacity"):
                                observe(oracle, subject, False, 0)
                    elif event == "over-capacity":
                        for subject in subjects:
                            observe(oracle, subject, False, 0)
                            backend.healths[subject] = mq.HostedResult(subject, oracle[subject][1], oracle[subject][0])
                            backend.pending[subject] = backend.healths[subject]
                        backend.dirty = True
                        q = fresh_queue(rig, backend=backend, initialize=False)
                    elif event == "restart-fresh-store":
                        if prefix == "cached-merge":
                            store = open_store(rig.repo)
                            assert store.scratch != rig.store.scratch
                            assert not tuple((store.scratch / "objects").iterdir())
                            if receipt is not None:
                                assert store.object(receipt.commit, "commit")
                        q = fresh_queue(rig, backend=backend, initialize=False)
                    elif event == "restart":
                        q = fresh_queue(rig, backend=backend, initialize=False)
                    elif event == "storage-fault":
                        backend.fail = "before"
                        assert call(lambda: q.hosted_result(target, passed=False, attempt=1)) == "state_unavailable"
                        observe(oracle, target, False, 1)
                        backend.fail, fault = None, True
                    red = oracle.get(target, (0, True))[1] is False
                    if red or fault:  # I1 / I3: no ordinary publication after RED / uncertainty.
                        observation = call(lambda: q.prepare(store, read_target=lambda _: target,
                            read_mode=lambda *args: "none", identity=IDENTITY, now=100))
                        assert not isinstance(observation, mq.Landing) or observation.status != "ready", sequence
                        if q.issued is not None:
                            assert call(lambda: q.check_issued(store, q.issued,
                                read_target=lambda _: target, read_mode=lambda *args: "none", now=100)) is not True
                    # I2: even with a fault/restart/contradictory hosted result, every
                    # durable receipt has a public authenticated resolution path.
                    fingerprint = (backend.state, target, backend.dirty, tuple(backend.healths.items()),
                                   tuple(backend.lanes.items()), tuple(backend.commits.items()),
                                   tuple(backend.pending.items()))
                    if fingerprint in resolved_states:
                        continue
                    resolved_states.add(fingerprint)
                    probe = fresh_queue(rig, backend=clone(backend), initialize=False)
                    if probe.issued is not None:
                        pending = probe.issued
                        if landed(pending.commit, target):
                            assert probe.observe_landed(store, pending,
                                read_target=lambda _: target) == "done", sequence
                        else:
                            outcome = call(lambda: probe.reconcile_not_landed(store, pending,
                                read_target=lambda _: target, read_outcome=lambda row: "not_applied"))
                            if outcome == "state_conflict":
                                record = backend.state.issued or backend.state.cleanup
                                assert probe.withdraw(pending.lane, expected_head=record.entry.head, store=store,
                                    read_target=lambda _: target, read_outcome=lambda row: "not_applied") == "released"
                            else:
                                assert outcome == "not_applied", sequence
                        assert probe.issued is None, sequence


class _QuietBackend(StateBackend):
    """Counts begin and save. A refusal must do neither and keep the same state."""

    def __init__(self):
        super().__init__()
        self.events = []

    def begin(self, target, expected, observation, recovering):
        self.events.append("begin")
        return super().begin(target, expected, observation, recovering)

    def save(self, target, expected, state, completion):
        self.events.append("save")
        return super().save(target, expected, state, completion)


def _sealed_storage(saved):
    """Holds a saved queue and fails the test if any storage method is called."""

    def fail(op):
        def called(*_args, **_kwargs):
            pytest.fail(op + " called")
            return saved
        return called

    return mq.QueueStorage(*(fail(name) for name in (
        "load", "save", "lane", "commit", "begin", "health")))


def _planted(recorded, entry_legs):
    backend = _QuietBackend()
    backend.state = mq.QueueState(
        "integration", recorded, entry_legs, entries=(_synthetic_entry("lane"),))
    return backend


_POLICY_LISTS = (
    ("unit",),
    ("unit", "audit"),
    LEGS,
    tuple("n%d" % index for index in range(qual.MAX_LEGS)),
)
_SAVED_LISTS = (("unit",), ("unit", "audit"), LEGS)


@pytest.mark.parametrize("names", _POLICY_LISTS)
def test_queue_opens_only_from_the_landing_policy(names):
    """The landing policy is the only source of required tests and the entry name."""
    queue = mq.MergeQueue("integration", landing=landing_policy(names))
    assert queue.required_legs == names
    assert queue.entry_legs == names[:1]


def _invalid_policy(kind):
    if kind == "absent":
        return landing_policy(present=False)
    if kind == "empty":
        return landing_policy(())
    if kind == "twice":
        return landing_policy(("unit", "unit"))
    if kind == "over":
        return landing_policy(tuple("n%d" % index for index in range(qual.MAX_LEGS + 1)))
    if kind == "space":
        return landing_policy(("a b",))
    if kind == "dots":
        return landing_policy(("a..b",))
    policy = dict(landing_policy(("unit",)))
    policy["required_legs"] = ["unit\nmore"]
    return policy


@pytest.mark.parametrize("kind", ["absent", "empty", "twice", "over", "space", "dots", "newline"])
@pytest.mark.parametrize("sealed", [False, True])
def test_invalid_required_tests_refuse_before_storage(kind, sealed):
    """A bad setting refuses twice, with and without a saved queue, before storage."""
    saved = mq.QueueState("integration", LEGS, LEGS[:1], entries=(_synthetic_entry("lane"),))
    port = _sealed_storage(saved) if sealed else None
    for _attempt in (1, 2):
        refusal = refusal_of("required_tests_invalid", lambda: mq.MergeQueue(
            "integration", landing=_invalid_policy(kind), storage=port))
        assert "policy.landing.required_legs" in str(refusal)
        assert saved.required_legs == LEGS


@pytest.mark.parametrize("sealed", [False, True])
def test_landing_that_is_not_a_policy_refuses_before_storage(sealed):
    saved = mq.QueueState("integration", LEGS, LEGS[:1])
    port = _sealed_storage(saved) if sealed else None
    oversized = dict(landing_policy(("unit",)))
    while len(oversized) <= 32:
        oversized["pad%d" % len(oversized)] = "x"
    for landing in (None, oversized):
        for _attempt in (1, 2):
            refused("invalid_request", lambda landing=landing: mq.MergeQueue(
                "integration", landing=landing, storage=port))


def test_one_named_test_enters_and_lands(rig):
    """A repository that names only unit asks for no other test."""
    queue = fresh_queue(rig, landing=landing_policy(("unit",)))
    passing(rig, legs=("unit",))
    assert queue.enqueue(rig.store, entry(rig)) == "queued"
    ready = prepare(queue, rig)
    assert (ready.status, ready.missing_legs) == ("ready", ())
    published = issue(queue, rig, ready)
    assert published.issuance > 0 and published.missing_legs == ()
    assert queue.check_issued(rig.store, published, read_target=lambda _: rig.base,
                              read_mode=lambda *args: "none", now=100) is True


@pytest.mark.parametrize("passed,queued", [("linux-3.12", False), ("linux-3.9", True)])
def test_entry_uses_the_first_name_only(rig, passed, queued):
    """Order is the setting: only the first name admits, and landing waits for the rest."""
    names = ("linux-3.9", "linux-3.12")
    queue = fresh_queue(rig, landing=landing_policy(names))
    assert (queue.required_legs, queue.entry_legs) == (names, names[:1])
    passing(rig, legs=(passed,))
    if not queued:
        for _attempt in (1, 2):
            refused("not_qualified", lambda: queue.enqueue(rig.store, entry(rig)))
        assert rig.backends[queue].state.entries == ()
        return
    assert queue.enqueue(rig.store, entry(rig)) == "queued"
    pending = prepare(queue, rig)
    assert pending.status == "pending" and pending.missing_legs == ("linux-3.12",)


def _other_lists(names):
    rows = [("longer", names + ("extra",)), ("foreign", ("foreign",))]
    if len(names) > 1:
        rows.append(("shorter", names[:1]))
        rows.append(("reordered", names[::-1]))
    return rows


@pytest.mark.parametrize("names", _SAVED_LISTS)
def test_saved_queue_opens_when_the_list_matches(names):
    backend = _planted(names, names[:1])
    original = backend.state
    queue = mq.MergeQueue("integration", landing=landing_policy(names), storage=backend.port())
    assert (queue.required_legs, queue.entry_legs) == (names, names[:1])
    assert queue._state.entries == original.entries
    assert backend.state is original and backend.events == []


@pytest.mark.parametrize("names", _SAVED_LISTS)
def test_saved_list_change_refuses_and_the_old_list_reopens(names):
    """Another name, length or order leaves the record untouched, then the old list reopens."""
    for _label, other in _other_lists(names):
        backend = _planted(names, names[:1])
        original = backend.state
        for _attempt in (1, 2):
            refusal = refusal_of("required_tests_changed", lambda other=other: mq.MergeQueue(
                "integration", landing=landing_policy(other), storage=backend.port()))
            assert "policy.landing.required_legs" in str(refusal)
            assert backend.state is original and backend.events == []
        reopened = mq.MergeQueue(
            "integration", landing=landing_policy(names), storage=backend.port())
        assert reopened._state.entries == original.entries
        assert backend.state is original and backend.events == []


@pytest.mark.parametrize("names", _SAVED_LISTS)
@pytest.mark.parametrize("damage", ["none", "empty", "list", "twice", "entry"])
def test_damaged_saved_list_is_unavailable_and_unwritten(names, damage):
    if damage == "none":
        recorded, entry_legs = None, ()
    elif damage == "empty":
        recorded, entry_legs = (), ()
    elif damage == "list":
        recorded, entry_legs = list(names), names[:1]
    elif damage == "twice":
        recorded, entry_legs = names[:1] * 2, names[:1]
    else:
        recorded, entry_legs = names, ()
    backend = _planted(recorded, entry_legs)
    original = backend.state
    for _attempt in (1, 2):
        refused("state_unavailable", lambda: mq.MergeQueue(
            "integration", landing=landing_policy(names), storage=backend.port()))
        assert backend.state is original and backend.events == []


def test_concurrent_changed_list_writes_nothing():
    backend = _planted(LEGS, LEGS[:1])
    original = backend.state
    other = landing_policy(("linux-3.9", "linux-3.12"))
    barrier = Barrier(2)

    def attempt(_index):
        barrier.wait(timeout=10)
        try:
            mq.MergeQueue("integration", landing=other, storage=backend.port())
        except mq.QueueRefused as exc:
            return exc.code
        return "opened"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(attempt, (0, 1))) == ["required_tests_changed"] * 2
    assert backend.state is original and backend.events == []
    reopened = mq.MergeQueue("integration", landing=landing_policy(), storage=backend.port())
    assert reopened._state.entries == original.entries


def test_check_issued_closes_when_the_stored_list_changes(rig):
    """A list that changes under an open queue takes the normal close path."""
    q = queue(rig)
    passing(rig)
    receipt = issue(q, rig, prepare(q, rig))
    backend = rig.backends[q]
    changed = replace(backend.state, required_legs=("unit",), entry_legs=("unit",))
    backend.state = changed
    refused("required_tests_changed", lambda: q.check_issued(
        rig.store, receipt, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", now=100))
    assert q._faulted is True and backend.state is changed
    refused("state_unavailable", lambda: q.check_issued(
        rig.store, receipt, read_target=lambda _: rig.base,
        read_mode=lambda *args: "none", now=100))
    refused("state_unavailable", lambda: q.enqueue(rig.store, entry(rig, lane="later")))
    assert backend.state.required_legs == ("unit",)


def test_admit_proved_refuses_another_required_list(rig):
    """A proof policy with another list issues nothing and leaves the record."""
    queue, base, tip, landing, rows = _proved_queue(rig)
    _restore_proved_tip(queue, rig, tip)
    proof = _prove(rig, landing, rows, base, tip, "landing/policy@one")
    recorded = list(queue.required_legs)
    policies = (
        ("required_tests_invalid", {key: value for key, value in landing.items() if key != "required_legs"}),
        ("required_tests_changed", dict(landing, required_legs=recorded[:1])),
        ("required_tests_changed", dict(landing, required_legs=recorded + ["extra"])),
        ("required_tests_changed", dict(landing, required_legs=list(reversed(recorded)))),
    )
    backend = rig.backends[queue]
    checkpoint = backend.state
    before = shared_bytes(rig.repo)
    for code, policy in policies:
        for _attempt in (1, 2):
            refusal = refusal_of(code, lambda policy=policy: queue.admit_proved(
                rig.store, proof, landing=policy, rows=rows, read_target=lambda _: tip,
                read_mode=lambda *_args: "none", recorded_attempts=(proof.attempt_id,), now=100))
            assert "policy.landing.required_legs" in str(refusal)
            assert queue.issued is None and backend.state is checkpoint
            assert shared_bytes(rig.repo) == before
