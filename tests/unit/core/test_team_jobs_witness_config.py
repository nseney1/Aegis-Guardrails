"""Owner policy and identity through the public witness methods."""

from concurrent.futures import ThreadPoolExecutor
import os
import sys
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe, team_git
from aegis_core import team_jobs_source as source_module
from aegis_core.team_jobs_witness_config import apply_owner_policy
from tests.helpers_team_git import owned_git as git
from tests.unit.core.test_gitsafe import check_fixture_git_environment
from tests.unit.core.test_team_jobs_source import (
    GitReads, _build_commit, _temporary_environment, make_store, refused,
)
from tests.unit.core.test_team_jobs_source import repo, service, source  # noqa: F401
from tools import hierarchy_jobs as legacy


def test_named_object_read_pins_survive_transport_reordering(source, tmp_path, monkeypatch):
    mandatory = {"GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1"}
    additional = {"GIT_PROTOCOL_FROM_USER": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
    checkout = tmp_path.resolve()
    ref = "refs/heads/example"

    def reader(settings, synchronize=None):
        calls = []

        def environment(_overrides, *, inherit_config):
            assert not inherit_config
            if synchronize is not None:
                synchronize.wait(timeout=5)
            return settings.copy()

        def run(root, argv, env, **_options):
            assert root == checkout and argv == ("symbolic-ref", "-q", "HEAD")
            calls.append(env)
            return 0, ref.encode("ascii") + b"\n"

        api = source.JobSource(run=run, object_read_argv=lambda *args: args, object_read_env=environment,
                               child_environment=lambda env, _: env, program=sys.executable)
        return api, calls

    orders = (source_module._TRANSPORT_PINS, tuple(reversed(source_module._TRANSPORT_PINS)))
    for pins in orders:
        monkeypatch.setattr(source_module, "_TRANSPORT_PINS", pins)
        settings = mandatory.copy()
        api, calls = reader(settings)
        assert api.head_ref(checkout) == ref
        for name, value in mandatory.items():
            del settings[name]
            with refused(source, "invalid_input"):
                api.head_ref(checkout)
            settings[name] = "wrong-value"
            with refused(source, "invalid_input"):
                api.head_ref(checkout, planned=False)
            assert calls == [mandatory]
            settings[name] = value
        assert api.head_ref(checkout, planned=False) == ref
        assert calls == [mandatory, mandatory]

    start = Barrier(2)
    good, accepted = reader(mandatory, start)
    bad, rejected = reader({**mandatory, "GIT_NO_REPLACE_OBJECTS": "wrong-value"}, start)
    with ThreadPoolExecutor(max_workers=2) as pool:
        admit = pool.submit(good.head_ref, checkout)
        reject = pool.submit(bad.head_ref, checkout)
        assert admit.result(timeout=5) == ref
        with refused(source, "invalid_input"):
            reject.result(timeout=5)
    assert accepted == [mandatory]
    assert rejected == []

    full_projection = {**mandatory, **additional}

    def require(condition, reason):
        assert condition, reason

    owner_view = {name: "wrong-value" for name in full_projection}
    owner_view.update(GIT_CONFIG_COUNT="0", GIT_CONFIG_PARAMETERS="")
    projected = apply_owner_policy(owner_view, {}, require=require, read_rows=lambda *_: iter(()))
    assert {name: projected[name] for name in full_projection} == full_projection


def set_fixture_head(checkout, commit):
    git(checkout, "update-ref", "--no-deref", "HEAD", commit)


def test_witness_fixture_git_ignores_launcher_environment(tmp_path):
    check_fixture_git_environment(tmp_path, """
from pathlib import Path
from tests.helpers_team_git import queue_seed_env
from tests.unit.core.test_team_jobs_source import _build_commit, build_job_source_repo
from tests.unit.core.test_team_jobs_witness_config import git, set_fixture_head

repo = build_job_source_repo(Path(sys.argv[2]))
newer, tree = _build_commit(repo.path, [(b'newer', '100644', b'new tree')])
set_fixture_head(repo.path, newer)
assert git(repo.path, 'rev-parse', 'HEAD').decode().strip() == newer
set_fixture_head(repo.path, repo.commit)
assert git(repo.path, 'rev-parse', 'HEAD').decode().strip() == repo.commit
assert not (repo.path / '.git/hooks/pre-commit').exists()
env = queue_seed_env(repo.path)
print(json.dumps([tree, git(repo.path, 'config', '--get-all', 'user.name').decode(),
                  git(repo.path, 'rev-parse', 'HEAD^{tree}', env=env).decode()]))
""")


def test_witness_uses_recorded_commit_after_head_moves(repo, service):
    make_store(repo.path)
    api, reads = service
    newer_commit, newer_tree = _build_commit(repo.path, [(b"newer", "100644", b"new tree")])
    assert newer_tree != repo.tree

    def move_head(checkout, argv):
        if "rev-parse" in argv and argv[-1].endswith("^{tree}"):
            set_fixture_head(checkout, newer_commit)
            os.environ["GIT_CONFIG_PARAMETERS"] = "'core.excludesFile'='" + os.devnull + "'"

    with _temporary_environment("GIT_CONFIG_PARAMETERS"):
        for planned in (True, False):
            for witness, revision_field, tree_field in (
                    (api.source_state, "source_revision", "source_tree"),
                    (api.source_digest, "commit", "tree")):
                os.environ["GIT_CONFIG_PARAMETERS"] = "'core.excludesFile='"
                set_fixture_head(repo.path, repo.commit)
                reads.commands.clear()
                reads.environments.clear()
                reads.timeouts.clear()
                reads.override = move_head
                result = witness(repo.path, planned=planned)
                record = result if witness == api.source_state else result[1]
                assert record[revision_field] == repo.commit
                assert record[tree_field] == repo.tree
                assert git(repo.path, "rev-parse", "HEAD").decode().strip() == newer_commit
                assert [(argv[-1], timeout) for argv, timeout in zip(reads.commands, reads.timeouts)
                        if "rev-parse" in argv] == [("HEAD", 5), (repo.commit + "^{tree}", 5)]
                status_views = [env["GIT_CONFIG_VALUE_0"] for argv, env in zip(reads.commands, reads.environments)
                                if "status" in argv]
                assert status_views == (["", os.devnull] if witness == api.source_state else [""])


@pytest.mark.parametrize("planned", [True, False])
def test_late_status_uses_changed_owner_policy(repo, service, planned):
    make_store(repo.path)
    api, reads = service
    ignores = repo.parent / "late-ignores"
    ignores.write_bytes(b"late-input\n")
    (repo.path / "late-input").write_bytes(b"untracked data\n")
    def change_policy(_, argv):
        if argv[-2:] == ["rev-parse", repo.commit + "^{tree}"]:
            quoted = str(ignores).replace("'", "'\\''")
            os.environ["GIT_CONFIG_PARAMETERS"] = "'core.excludesFile'='" + quoted + "'"

    with _temporary_environment("GIT_CONFIG_PARAMETERS"):
        os.environ["GIT_CONFIG_PARAMETERS"] = "'core.excludesFile='"
        initial = api.source_state(repo.path, planned=planned)
        reads.override = change_policy
        reread = api.source_state(repo.path, planned=planned)
        digest, count = api.uncommitted_content(repo.path, planned=planned)
    assert initial["dirty_entries"] == 1
    assert count == 0
    assert reread["dirty_entries"] == initial["dirty_entries"]
    assert reread["dirty_state_sha256"] == initial["dirty_state_sha256"]
    assert reread["dirty_content_sha256"] == digest != initial["dirty_content_sha256"]


class _OwnerHome:
    """Point Git at a test-owned home, then put the process environment back."""

    _CLEAR = ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM")
    _KEYS = ("HOME", "USERPROFILE", "XDG_CONFIG_HOME") + _CLEAR

    def __init__(self, home, xdg=None, drop_xdg=False):
        self._home = str(home)
        self._xdg = None if xdg is None else str(xdg)
        self._drop_xdg = drop_xdg
        self._saved = None

    def __enter__(self):
        self._saved = {key: os.environ.get(key) for key in self._KEYS}
        for key in self._CLEAR:
            os.environ.pop(key, None)
        os.environ["HOME"] = self._home
        os.environ["USERPROFILE"] = self._home
        if self._drop_xdg or self._xdg is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        if self._xdg is not None:
            os.environ["XDG_CONFIG_HOME"] = self._xdg
        return self

    def __exit__(self, *_exc):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        return False


def test_witnesses_keep_owner_ignore_view_and_transport_pins(source, repo):
    make_store(repo.path)
    reads = GitReads(source)
    from aegis_core import team_host_registry
    api = source.JobSource(run=reads.run, object_read_argv=team_git.object_read_argv,
                           object_read_env=team_git.object_read_env,
                           child_environment=team_host_registry.child_environment, program=reads.program)
    home = repo.parent / "global-config-home"
    home.mkdir()
    ignores = home / "ignore"
    ignores.write_text("global-hidden\n")
    (home / ".gitconfig").write_text("[core]\n\texcludesFile = " + str(ignores) + "\n")
    # Default excludes survive a config-suppression view even when global config is nulled.
    default_ignore = home / ".config" / "git" / "ignore"
    default_ignore.parent.mkdir(parents=True)
    default_ignore.write_text("global-hidden\n")
    (repo.path / "global-hidden").write_text("ignored worktree data\n")
    with _OwnerHome(home, drop_xdg=True):
        for planned in (None, False):
            assert api.source_digest(repo.path, planned=planned) == legacy.source_digest(str(repo.path), planned=planned)
            assert api.uncommitted_content(repo.path, planned=planned)[1] == 0
            assert api.source_state(repo.path, planned=planned) == legacy.source_state(None, repo.path, planned=planned)
        suppressed = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        assert legacy.uncommitted_content(repo.path, suppressed)[1] == 0
        assert api.uncommitted_content(repo.path, suppressed)[1] == 0
        assert api.uncommitted_content(repo.path, suppressed, planned=False)[1] == 0
        assert api.source_state(repo.path, suppressed)["dirty_entries"] == 0
        assert api.source_state(repo.path, suppressed, planned=False)["dirty_entries"] == 0
        # Caller home and config locations are not a witness view. The owner excludes stay.
        assert api.uncommitted_content(repo.path, legacy.MERGE_VIEW_ENV)[1] == 0
        assert api.source_state(repo.path, legacy.MERGE_VIEW_ENV, planned=False)["dirty_entries"] == 0
    empty = repo.parent / "empty-home"
    empty.mkdir()
    xdg = repo.parent / "xdg"
    (xdg / "git").mkdir(parents=True)
    (xdg / "git" / "config").write_text("[core]\n\texcludesFile = " + str(ignores) + "\n")
    with _OwnerHome(empty, xdg=xdg):
        assert api.source_digest(repo.path)[1]["dirty_entries"] == 0
        assert api.uncommitted_content(repo.path, planned=False)[1] == 0
        assert api.source_state(repo.path, planned=False)["dirty_entries"] == 0
        hostile = {"GIT_ALLOW_PROTOCOL": "https", "GIT_NO_LAZY_FETCH": "0", "GIT_NO_REPLACE_OBJECTS": "0",
                   "HOME": str(empty), "XDG_CONFIG_HOME": str(xdg)}
        assert api.uncommitted_content(repo.path, hostile)[1] == 0
        status_envs = [env for argv, env in zip(reads.commands, reads.environments) if "status" in argv]
        assert status_envs
        for env in status_envs:
            assert env.get("GIT_ALLOW_PROTOCOL") == ""
            assert env.get("GIT_NO_LAZY_FETCH") == "1"
            assert env.get("GIT_NO_REPLACE_OBJECTS") == "1"
        assert status_envs[-1].get("HOME") == str(empty)
        assert status_envs[-1].get("XDG_CONFIG_HOME") == str(xdg)


def test_owner_excludes_file_survives_a_caller_config_view(source, repo):
    make_store(repo.path)
    reads = GitReads(source)
    from aegis_core import team_host_registry
    api = source.JobSource(run=reads.run, object_read_argv=team_git.object_read_argv,
                           object_read_env=team_git.object_read_env,
                           child_environment=team_host_registry.child_environment, program=reads.program)
    home = repo.parent / "excludes-home"
    home.mkdir()
    excludes = home / "excludes"
    excludes.write_text("env-hidden\n")
    (repo.path / "env-hidden").write_text("hidden by owner policy\n")
    caller_config = repo.parent / "caller.gitconfig"
    caller_config.write_text("[core]\n\texcludesFile = %s\n" % os.devnull, encoding="utf-8")
    (repo.path / "dir/file").write_bytes(b"changed-for-filter\n")
    keys = ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0")
    saved = {key: os.environ.get(key) for key in keys}
    try:
        with _OwnerHome(home, drop_xdg=True):
            os.environ["GIT_CONFIG_COUNT"] = "1"
            os.environ["GIT_CONFIG_KEY_0"] = "core.excludesFile"
            os.environ["GIT_CONFIG_VALUE_0"] = str(excludes)
            for planned in (None, False):
                assert api.uncommitted_content(repo.path, planned=planned)[1] == 1
                assert api.source_digest(repo.path, planned=planned)[1]["dirty_entries"] == 1
                assert api.source_state(repo.path, planned=planned)["dirty_entries"] == 1
                assert legacy.uncommitted_content(repo.path, planned=planned)[1] == 1
            view = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.excludesFile",
                    "GIT_CONFIG_VALUE_0": os.devnull, "GIT_CONFIG_GLOBAL": str(caller_config),
                    "GIT_CONFIG_NOSYSTEM": "1", "HOME": os.devnull}
            assert api.uncommitted_content(repo.path, view)[1] == 1
            assert api.source_state(repo.path, view, planned=False)["dirty_entries"] == 1
            status_envs = [env for argv, env in zip(reads.commands, reads.environments) if "status" in argv]
            assert status_envs
            assert status_envs[-1].get("GIT_CONFIG_VALUE_0") == str(excludes)
            assert status_envs[-1].get("GIT_CONFIG_GLOBAL") != str(caller_config)
            assert status_envs[-1].get("HOME") == str(home)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


@pytest.mark.parametrize("planned", [True, False])
@pytest.mark.parametrize("malformed", [False, True])
def test_witness_owner_git_parameters_match_legacy(source, repo, service, planned, malformed):
    make_store(repo.path)
    api, _ = service
    ignores = repo.parent / "owner's ignores"
    ignores.write_bytes(b"hidden\n")
    (repo.path / "hidden").write_bytes(b"only the owner excludes this\n")
    git(repo.path, "config", "core.excludesFile", os.devnull)
    parameters = "'core.excludesFile'='" + str(ignores).replace("'", "'\\''") + "'"
    settings = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.excludesFile",
                "GIT_CONFIG_VALUE_0": os.devnull,
                "GIT_CONFIG_PARAMETERS": "malformed" if malformed else parameters}
    saved = {name: os.environ.get(name) for name in settings}
    try:
        os.environ.update(settings)
        pairs = (
            (lambda: api.uncommitted_content(repo.path, planned=planned),
             lambda: legacy.uncommitted_content(repo.path, planned=planned), "^could not read the status of "),
            (lambda: api.source_digest(repo.path, planned=planned),
             lambda: legacy.source_digest(str(repo.path), planned=planned), "^could not read the status of "),
            (lambda: api.source_state(repo.path, planned=planned),
             lambda: legacy.source_state(None, repo.path, planned=planned), "^git identity check failed$"),
        )
        for core, old, legacy_reason in pairs:
            if malformed:
                with pytest.raises(ValueError, match=legacy_reason):
                    old()
                with refused(source, "git_failed"):
                    core()
            else:
                assert core() == old()
        if malformed:
            os.environ["GIT_CONFIG_PARAMETERS"] = parameters
            for core, old, _ in pairs:
                assert core() == old()
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


@pytest.mark.parametrize("planned", [True, False])
@pytest.mark.parametrize("channel", [
    "parameters", "numbered", "mixed-parameters", "mixed-numbered", "batched", "batched-mixed",
])
@pytest.mark.parametrize("include_key", ["INCLUDE.Path", "includeIf.onbranch:no-such-branch.PATH"],
                         ids=["unconditional", "conditional"])
def test_witness_refuses_owner_command_config_includes(source, repo, service, planned, channel, include_key):
    make_store(repo.path)
    api, reads = service
    home = repo.parent / "owner-config"
    home.mkdir()
    include = home / "owner.cfg"
    include.write_text("[core]\nexcludesFile = ~/ignores\n", encoding="utf-8")
    (home / "ignores").write_text("include-hidden\n", encoding="utf-8")
    (repo.path / "include-hidden").write_bytes(b"excluded by the direct policy\n")
    git(repo.path, "config", "core.excludesFile", os.devnull)
    count = {"parameters": 0, "numbered": 2, "mixed-parameters": 1,
             "mixed-numbered": 1, "batched": 64, "batched-mixed": 64}[channel]
    index = count - 2 if count == 64 and include_key.startswith("includeIf") else 0
    numbered_keys = [f"GIT_CONFIG_{kind}_{idx}" for idx in range(count) for kind in ("KEY", "VALUE")]
    key = f"GIT_CONFIG_KEY_{index}"
    value = f"GIT_CONFIG_VALUE_{index}"
    direct = "'core.excludesFile=~/ignores'"
    include_parameter = f"'{include_key}'='" + str(include).replace("'", "'\\''") + "'"

    def configure(with_include):
        if channel in ("numbered", "batched"):
            os.environ.pop("GIT_CONFIG_PARAMETERS", None)
            os.environ[f"GIT_CONFIG_VALUE_{count - 1}"] = "~/ignores"
        else:
            os.environ["GIT_CONFIG_PARAMETERS"] = direct
        if channel in ("parameters", "mixed-parameters"):
            if with_include:
                os.environ["GIT_CONFIG_PARAMETERS"] = include_parameter + " " + direct
        else:
            os.environ[key] = include_key if with_include else "core.excludesFile"
            os.environ[value] = str(include) if with_include else os.devnull

    pairs = (
        (lambda: api.uncommitted_content(repo.path, planned=planned),
         lambda: legacy.uncommitted_content(repo.path, planned=planned)),
        (lambda: api.source_digest(repo.path, planned=planned),
         lambda: legacy.source_digest(str(repo.path), planned=planned)),
        (lambda: api.source_state(repo.path, planned=planned),
         lambda: legacy.source_state(None, repo.path, planned=planned)),
    )
    with _OwnerHome(home, drop_xdg=True), _temporary_environment(
            "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", *numbered_keys):
        os.environ["GIT_CONFIG_COUNT"] = str(count)
        for idx in range(count):
            os.environ[f"GIT_CONFIG_KEY_{idx}"] = "core.excludesFile"
            os.environ[f"GIT_CONFIG_VALUE_{idx}"] = os.devnull
        for core, old in pairs:
            configure(True)
            reads.commands.clear()
            with refused(source, "git_failed"):
                core()
            assert reads.commands == []
            configure(False)
            assert core() == old()


@pytest.mark.parametrize("planned", [True, False])
@pytest.mark.parametrize("malformed", ["invalid-key", "missing-key", "missing-value"])
def test_witness_refuses_malformed_numbered_config_then_retries(source, repo, service, planned, malformed):
    make_store(repo.path)
    api, reads = service
    pairs = (
        (lambda: api.uncommitted_content(repo.path, planned=planned),
         lambda: legacy.uncommitted_content(repo.path, planned=planned), "^could not read the status of "),
        (lambda: api.source_digest(repo.path, planned=planned),
         lambda: legacy.source_digest(str(repo.path), planned=planned), "^could not read the status of "),
        (lambda: api.source_state(repo.path, planned=planned),
         lambda: legacy.source_state(None, repo.path, planned=planned), "^git identity check failed$"),
    )
    key, value = "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"
    with _temporary_environment("GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", key, value):
        os.environ.pop("GIT_CONFIG_PARAMETERS", None)
        os.environ["GIT_CONFIG_COUNT"] = "1"
        for core, old, legacy_reason in pairs:
            os.environ[key] = "malformed" if malformed == "invalid-key" else "core.filemode"
            os.environ[value] = "false"
            if malformed != "invalid-key":
                os.environ.pop(key if malformed == "missing-key" else value)
            with pytest.raises(ValueError, match=legacy_reason):
                old()
            reads.commands.clear()
            with refused(source, "git_failed"):
                core()
            assert reads.commands == []
            os.environ.update(GIT_CONFIG_KEY_0="core.excludesFile", GIT_CONFIG_VALUE_0=os.devnull)
            assert core() == old()


def test_witness_reuses_one_unchanged_projection_and_preserves_identity_timeout(repo, service, monkeypatch):
    make_store(repo.path)
    api, reads = service
    projections = []

    def run(argv, cwd, **options):
        projections.append((tuple(argv), cwd))
        return gitsafe.run(argv, cwd, **options)

    monkeypatch.setattr(source_module, "gitsafe", SimpleNamespace(
        run=run, custody=gitsafe.custody, GitError=gitsafe.GitError))
    with _temporary_environment("GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
                                "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"):
        os.environ.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="core.excludesFile",
                          GIT_CONFIG_VALUE_0=os.devnull, GIT_CONFIG_PARAMETERS="'core.excludesFile='")
        for witness in (api.source_digest, api.source_state, api.uncommitted_content):
            projections.clear()
            reads.commands.clear()
            reads.timeouts.clear()
            witness(repo.path)
            assert len(projections) == 1
            args, cwd = projections[0]
            assert "--no-includes" in args and cwd == repo.path
            identity_timeouts = [timeout for argv, timeout in zip(reads.commands, reads.timeouts)
                                 if "rev-parse" in argv]
            assert identity_timeouts == ([] if witness == api.uncommitted_content else [5, 5])


@pytest.mark.parametrize("planned", [True, False])
@pytest.mark.parametrize("channel", ["parameters", "numbered"])
@pytest.mark.parametrize("order", ["only", "first", "last"])
@pytest.mark.parametrize("late", [False, True], ids=["initial-status", "content-status"])
def test_valueless_owner_excludes_refuses_then_retries(source, repo, service, planned, channel, order, late):
    make_store(repo.path)
    api, reads = service
    (repo.path / "valueless-fixture").write_bytes(b"untracked data\n")
    key = "core.excludesFile"

    def configure(valueless):
        values = [None if valueless else ""]
        if order == "first":
            values.append("")
        elif order == "last":
            values.insert(0, "")
        if channel == "parameters":
            os.environ["GIT_CONFIG_COUNT"] = "0"
            os.environ["GIT_CONFIG_PARAMETERS"] = " ".join(
                f"'{key}'" if value is None else f"'{key}={value}'" for value in values)
        else:
            os.environ.pop("GIT_CONFIG_PARAMETERS", None)
            os.environ["GIT_CONFIG_COUNT"] = str(len(values))
            for index, value in enumerate(values):
                os.environ[f"GIT_CONFIG_KEY_{index}"] = key
                name = f"GIT_CONFIG_VALUE_{index}"
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    def after_identity(_, argv):
        if argv[-2:] == ["rev-parse", repo.commit + "^{tree}"]:
            # The identity read already holds its own replacement environment.
            configure(True)

    pairs = [(lambda: api.source_state(repo.path, planned=planned),
              lambda: legacy.source_state(None, repo.path, planned=planned), "^git identity check failed$")]
    if not late:
        pairs.extend([
            (lambda: api.uncommitted_content(repo.path, planned=planned),
             lambda: legacy.uncommitted_content(repo.path, planned=planned), "^could not read the status of "),
            (lambda: api.source_digest(repo.path, planned=planned),
             lambda: legacy.source_digest(str(repo.path), planned=planned), "^could not read the status of "),
        ])
    with _temporary_environment("GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_KEY_0",
                                "GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_VALUE_1"):
        for core, old, legacy_reason in pairs:
            configure(True)
            with pytest.raises(ValueError, match=legacy_reason):
                old()
            reads.commands.clear()
            if late:
                configure(False)
                reads.override = after_identity
            with refused(source, "git_failed"):
                core()
            if late:
                assert [argv[-1] for argv in reads.commands] == [
                    "--untracked-files=all", "HEAD", repo.commit + "^{tree}",
                ]
            reads.override = None
            configure(False)
            assert core() == old()


@pytest.mark.parametrize("planned", [True, False])
def test_owner_system_config_applies_to_status_and_identity(repo, service, planned):
    make_store(repo.path)
    api, reads = service
    ignores = repo.parent / "system-ignore"
    ignores.write_bytes(b"system-hidden\n")
    system = repo.parent / "owner.gitconfig"
    system.write_text("[core]\n\texcludesFile = " + str(ignores) + "\n", encoding="utf-8")
    (repo.path / "system-hidden").write_bytes(b"ignored by the owner system config\n")
    with _temporary_environment("GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"):
        os.environ.update(GIT_CONFIG_SYSTEM=str(system), GIT_CONFIG_NOSYSTEM="0")
        expected = legacy.source_state(None, repo.path, planned=planned)
        assert expected["dirty_entries"] == 0
        assert api.source_state(repo.path, planned=planned) == expected
    for command, count in (("status", 2), ("rev-parse", 2)):
        scopes = [env for argv, env in zip(reads.commands, reads.environments) if command in argv]
        assert len(scopes) == count
        assert all(env.get("GIT_CONFIG_SYSTEM") == str(system) for env in scopes)
        assert all(env.get("GIT_CONFIG_NOSYSTEM") == "0" for env in scopes)


@pytest.mark.parametrize("name,value", [
    ("HOME", 65537),
    ("XDG_CONFIG_HOME", 65537),
    ("GIT_CONFIG_GLOBAL", 65537),
    ("GIT_CONFIG_COUNT", "invalid"),
    ("GIT_CONFIG_COUNT", "²"),
    ("GIT_CONFIG_KEY_0", 257),
    ("GIT_CONFIG_VALUE_0", 65537),
], ids=["home", "xdg", "global", "count", "unicode-count", "key", "value"])
def test_owner_ignore_policy_refuses_invalid_environment_then_retries(
        source, repo, service, name, value):
    make_store(repo.path)
    api, reads = service
    baseline = api.uncommitted_content(repo.path)
    settings = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.excludesFile",
                "GIT_CONFIG_VALUE_0": os.devnull, name: "x" * value if type(value) is int else value}
    saved = {key: os.environ.get(key) for key in settings}
    try:
        os.environ.update(settings)
        reads.commands.clear()
        for witness in (api.uncommitted_content, api.source_state, api.source_digest):
            with refused(source, "invalid_input"):
                witness(repo.path, planned=False)
        assert reads.commands == []
    finally:
        for key, initial in saved.items():
            if initial is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = initial
    assert api.uncommitted_content(repo.path) == baseline


def test_witness_view_locations_never_reach_the_owner_policy(source, repo):
    make_store(repo.path)
    home = repo.parent / "owner-home"
    (home / ".config" / "git").mkdir(parents=True)
    (home / ".config" / "git" / "ignore").write_text("owner-hidden\n", encoding="utf-8")
    (repo.path / "owner-hidden").write_bytes(b"ignored fixture\n")
    supplied = []
    owner_home = str(home)

    def owner_policy(view, *, inherit_config):
        supplied.append(view)
        env = team_git.object_read_env(inherit_config=inherit_config)
        return {**env, "HOME": owner_home, "XDG_CONFIG_HOME": str(home / ".config"), **(view or {})}

    reads = GitReads(source)
    api = source.JobSource(run=reads.run, object_read_argv=team_git.object_read_argv,
                           object_read_env=owner_policy, child_environment=lambda env, _: env,
                           program=reads.program)
    caller = {"GIT_CONFIG_GLOBAL": str(repo.parent / "caller.gitconfig"), "HOME": os.devnull}
    assert api.uncommitted_content(repo.path, caller, planned=False)[1] == 0
    assert api.source_state(repo.path, caller)["dirty_entries"] == 0
    assert supplied and all(view is None for view in supplied)
    owner_home = None
    with refused(source, "invalid_input"):
        api.uncommitted_content(repo.path, caller)
