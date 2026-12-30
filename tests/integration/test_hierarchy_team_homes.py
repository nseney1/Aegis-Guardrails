"""hierarchy_team.py's per-host homes, login, billing guard and loop environment (T2(a) PR 5), on fixtures.

These reuse test_hierarchy_team.py's harness: a sealed PATH of fakes only and a temporary HOME, with the fake `claude`
(hierarchy_fake_claude.py) installed beside the fake codex for a plan that uses claude-code. The real ~/.claude is never
touched: the refusals that need an owner folder replace the password database and HOME in this process.

`root` and `up` refuse a Claude plan until T2(a) PR 6, so no `up` can start the loop for one. The loop's environment is
checked by calling start_loop in this process after a real init (the same function `up` calls), then read back through
/proc, loop-environ.txt and `status`, and the loop is stopped with `down`.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
import types
import uuid

import pytest

from tests.conftest import symlink_or_skip
from tests.integration.hierarchy_fake_claude import BILLING, HERE as FAKE_CLAUDE, install, require_fake
from tests.integration.test_hierarchy_mailbox import ROOT
from tests.integration.test_hierarchy_team import (
    REVIEWER, ROLE_ORDER, TEAM, Run, cli_json, command_bytes, expect_child_argv, expect_child_environment,
    expect_cli, expect_receipts, expected_no_plan_environment, git, historical_prefix, in_process, no_plan_cli,
    no_plan_main, no_plan_parent_environment, no_plan_tool, prepare_no_plan, role_turn_result, sha,
)


pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"),
                                reason="the loop and run-open read /proc and the wake supports POSIX process groups only")
CLAUDE, CODEX = "claude-code", "codex-cli"
V2 = "aegis.team-run/v2"
MARK = ".aegis-team-run"
INIT_RAN = ["codex-home", "recipes", "workspace", "provision", "front-door", "policy", "lifecycle", "slots", "worktrees",
            "leases", "checkouts", "preflight"]
MANAGED_SETTINGS = Path("/etc/claude-code/managed-settings.json")
# The fake's account values: evidence must never hold them.
IDENTITY = (b"fake@example.invalid", b"fake-org-id", b"Fake Org (test fake)", b"fake-subscription")
NOT_TRUSTED = "claude auth status does not show this run's claude.ai login: "
CLEANED = "; removed credentials written by this login"
# A `claude` that runs the test fake, then plays what a real login could leave behind: a credentials file looser than
# 0600, or a stored API key that the status call sees although the guard saw none in the owner's shell.
WRAPPER = r'''#!%(python)s
import json, os, select, subprocess, sys, time
from pathlib import Path
argv = sys.argv[1:]
env = dict(os.environ)
home = Path(env["CLAUDE_CONFIG_DIR"])
credentials = home / ".credentials.json"
if argv[:2] == ["auth", "login"] and env.get("WRAP_GATE"):
    with open(env["WRAP_GATE"] + "-ready", "wb", buffering=0) as stream:
        stream.write(b"1")
    with open(env["WRAP_GATE"] + "-release", "rb", buffering=0) as stream:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not select.select([stream], [], [], 0.2)[0]:
            pass
        if time.monotonic() >= deadline or stream.read(1) != b"1":
            sys.exit(89)
if argv[:2] == ["auth", "login"] and env.get("WRAP_KEEP_CREDENTIALS"):
    sys.exit(0)
if argv[:2] == ["auth", "status"] and os.environ.get("WRAP_STATUS_API_KEY"):
    env["ANTHROPIC_API_KEY"] = "sk-ant-fixture"
refresh_fault = env.get("WRAP_REFRESH_FAULT")
if argv[:2] == ["auth", "status"]:
    if refresh_fault == "foreign_pin":
        state_path = home.parent / "team-state.json"
        state = json.loads(state_path.read_text())
        state["logins"]["claude-code"]["credentials_sha256"] = "6" * 64
        state_path.write_text(json.dumps(state))
    if refresh_fault in ("stdout", "stderr"):
        stream = sys.stdout if refresh_fault == "stdout" else sys.stderr
        stream.write(" " * 262145)
        stream.flush()
        time.sleep(15)
if argv[:2] == ["auth", "status"] and env.get("WRAP_STATUS"):
    mode = env["WRAP_STATUS"]
    if mode == "timeout":
        time.sleep(0.5)
    proc = subprocess.run([sys.executable, %(fake)r, *argv], env=env, capture_output=True, text=True)
    answer = json.loads(proc.stdout)
    if mode == "method":
        answer["authMethod"] = "api_key"
    if mode == "nul":
        answer["configDirectory"] = "/fixture/\0"
    if mode == "unicode":
        sys.stdout.buffer.write(b"\xff")
        sys.exit(0)
    if mode == "replaced-credential":
        credentials.write_text("credential changed after login", encoding="utf-8")
    if mode == "changed-during-probe":
        credentials.write_text("credential changed during status", encoding="utf-8")
    if mode == "rehome":
        alias = Path(env["WRAP_HOME_ALIAS"])
        alias.unlink()
        alias.symlink_to(env["WRAP_OWNER_HOME"])
    print("{" if mode == "malformed" else json.dumps(answer))
    sys.exit(7 if mode in ("exit", "replaced-credential") else proc.returncode)
code = subprocess.call([sys.executable, %(fake)r, *argv], env=env)
if "--resume" in argv and refresh_fault == "home":
    previous = home.with_name("previous-claude-home")
    home.rename(previous)
    home.symlink_to(previous, target_is_directory=True)
if argv[:2] == ["auth", "login"]:
    if env.get("WRAP_REMOVE_EXECUTABLE"):
        Path(sys.argv[0]).unlink()
    if env.get("WRAP_REHOME_AFTER_LOGIN"):
        alias = Path(env["WRAP_HOME_ALIAS"])
        alias.unlink()
        alias.symlink_to(env["WRAP_OWNER_HOME"])
    mode = env.get("WRAP_CREDENTIALS")
    if mode in ("missing", "symlink", "hard-link", "fifo"):
        credentials.unlink()
        if mode == "symlink":
            credentials.symlink_to(env["WRAP_TARGET"])
        elif mode == "hard-link":
            os.link(env["WRAP_TARGET"], credentials)
        elif mode == "fifo":
            os.mkfifo(credentials, 0o600)
    if mode in ("group-readable", "world-readable") or env.get("WRAP_LOOSE_CREDENTIALS"):
        credentials.chmod({"group-readable": 0o640, "world-readable": 0o604}.get(mode, 0o644))
sys.exit(code)
'''


class HomesRun(Run):
    """test_hierarchy_team's run on an aegis.team-run/v2 plan, with the fake claude on its sealed PATH and an owner
    shell that has no CLAUDE_CONFIG_DIR and no Claude billing variable unless a test sets one."""

    def __init__(self, tmp_path, monkeypatch, root, team):
        super().__init__(tmp_path, monkeypatch)
        install(self.bin)
        require_fake(str(self.bin))
        for name in BILLING + ("CLAUDE_CONFIG_DIR",):
            monkeypatch.delenv(name, raising=False)
        self.claude_home = self.run / "claude-home"
        self.claude_log = tmp_path / "fake-claude.log"
        self.config.update(schema=V2, hosts={"root": root, "team": team})
        if team == CLAUDE:
            # Provision makes tmpdir Codex-only, so init refuses one in a Claude team (ADR T2(a) section 1).
            del self.config["lanes"][0]["tmpdir"]
        self.save()

    def env(self, **extra):
        env = super().env(FAKE_CLAUDE_LOG=str(self.claude_log), **extra)
        if "CLAUDE_CONFIG_DIR" not in extra:
            del env["CLAUDE_CONFIG_DIR"]
        return env

    def claude_calls(self):
        if not self.claude_log.exists():
            return []
        return [json.loads(line) for line in self.claude_log.read_text().splitlines()]

    def wrap_claude(self):
        path = self.bin / "claude"
        path.write_text(WRAPPER % {"python": sys.executable, "fake": str(FAKE_CLAUDE)}, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        require_fake(str(self.bin))


@pytest.fixture
def make(tmp_path, monkeypatch):
    built = []

    def factory(root=CODEX, team=CLAUDE, v1=False, *, tmp_path=tmp_path):
        run = Run(tmp_path, monkeypatch) if v1 else HomesRun(tmp_path, monkeypatch, root, team)
        built.append(run)
        return run

    yield factory
    for run in built:
        # A loop left by a failed test would keep running against a deleted folder.
        pid_file = run.run / "loop.pid"
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text().strip()), signal.SIGKILL)
            except (ValueError, ProcessLookupError):
                pass


def team_module():
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_team
    return hierarchy_team


def proc_environ(pid):
    raw = Path("/proc/%d/environ" % pid).read_bytes().decode("utf-8", "replace")
    return dict(item.split("=", 1) for item in raw.split("\0") if "=" in item)


def files(folder):
    """Every file under the run folder with its sha256, less the command log every command appends to."""
    return {str(path.relative_to(folder)): sha(path) for path in sorted(folder.rglob("*"))
            if path.is_file() and not path.is_symlink() and path.name != "team-commands.jsonl"}


def state(run):
    return json.loads((run.run / "team-state.json").read_text(encoding="utf-8"))


def assert_home(run, home):
    assert stat.S_IMODE(os.lstat(home).st_mode) == 0o700 and not home.is_symlink()
    mark = json.loads((home / MARK).read_text(encoding="utf-8"))
    assert set(mark) == {"run", "initiative", "created_at"}
    assert (mark["run"], mark["initiative"]) == (str(run.run), "pilot")


def assert_no_secrets(run, credentials_sha256):
    for path in run.evidence.rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            assert path.name != ".credentials.json" and sha(path) != credentials_sha256, path
            assert not any(value in raw for value in IDENTITY), path


# -- init and the homes ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("root,team", [(CODEX, CLAUDE), (CLAUDE, CLAUDE), (CLAUDE, CODEX)])
def test_init_makes_each_home_the_plan_uses_with_this_runs_mark(make, root, team):
    run = make(root, team)
    claude_only = CODEX not in (root, team)
    if claude_only:
        # A Claude-only plan needs no codex, and may name its claude_home anywhere safe.
        (run.bin / "codex").unlink()
        run.claude_home = run.tmp / "claude-run-home"
        run.config["claude_home"] = str(run.claude_home)
        run.save()

    answer = run.team("init")

    assert answer["init"] == "complete" and answer["ran"] == INIT_RAN
    assert_home(run, run.claude_home)
    detail = state(run)["init"]["steps"]["codex-home"]
    assert detail["claude_home"] == str(run.claude_home)
    if claude_only:
        assert not run.codex_home.exists() and set(detail) == {"at", "claude_home"}
    else:
        assert_home(run, run.codex_home)
        assert set(detail) == {"at", "codex_home", "claude_home"} and detail["codex_home"] == str(run.codex_home)
    plan = json.loads((run.base_dir / "host-plan.json").read_text(encoding="utf-8"))
    assert (plan["root"], plan["team"]) == (root, team)
    assert run.team("status")["init"] == {"complete": True, "next_step": None}
    if claude_only:
        run.config["claude_home"] = str(run.tmp / "another-home")
        run.save()
        assert run.team("login", expect=2) == {"error": "run custody changed since init; restore the recorded "
                                                        "configuration"}


def test_init_refuses_an_existing_claude_home(make):
    run = make()
    run.claude_home.mkdir(parents=True)
    assert run.team("init", expect=2) == {"error": "claude_home %s already exists; init needs a new folder"
                                                   % run.claude_home}
    assert list(run.claude_home.iterdir()) == [] and not (run.run / "team-state.json").exists()


def test_claude_only_init_refuses_an_existing_codex_home(make):
    run = make(CLAUDE, CLAUDE)
    run.codex_home.mkdir(parents=True)
    transcript = run.codex_home / "sessions" / "prior.jsonl"
    transcript.parent.mkdir()
    transcript.write_bytes(b"prior run\n")
    before = files(run.run)
    assert run.team("init", expect=2) == {
        "error": "codex_home %s already exists; init needs a new folder" % run.codex_home}
    assert files(run.run) == before and not run.claude_home.exists()


@pytest.mark.parametrize("root,team", [(CLAUDE, CLAUDE), (CLAUDE, CODEX), (CODEX, CLAUDE)])
@pytest.mark.parametrize("tree", [".claude", ".codex"])
@pytest.mark.parametrize("where", ["exact", "inside", "ancestor-alias", "owner-alias"])
def test_run_destination_in_either_owner_tree_is_refused_without_writes(make, root, team, tree, where):
    run = make(root, team)
    owner = run.home / tree
    owner.mkdir()
    (owner / "owner.txt").write_bytes(b"owner bytes\n")
    alias = run.tmp / "alias"
    alias.symlink_to(owner)
    if where == "owner-alias":
        backing = run.tmp / "owner-backing"
        owner.rename(backing)
        owner.symlink_to(backing)
        destination = backing / "run"
    else:
        destination = {"exact": alias, "inside": alias / "run", "ancestor-alias": alias / "new" / "run"}[where]
    run.config.update(run=str(destination), codex_home=str(run.tmp / "isolated-codex"),
                      claude_home=str(run.tmp / "isolated-claude"))
    run.save()
    before = files(owner)
    for words in (("init",), ("login",), ("down",), ("status",)):
        assert run.team(*words, expect=2) == {
            "error": "run folder %s is inside ~/%s (%s); a team run uses its own folder" %
                     (destination, tree, owner)}
    assert files(owner) == before and not (owner / "team-commands.jsonl").exists()
    assert not (run.tmp / "isolated-codex").exists() and not (run.tmp / "isolated-claude").exists()


@pytest.mark.parametrize("tree", [".claude", ".codex"])
def test_run_destination_checks_the_password_database_home(make, capsys, tree):
    run = make()
    import pwd
    password_home = run.tmp / "password-home"
    owner = password_home / tree
    owner.mkdir(parents=True)
    alias = run.tmp / "password-alias"
    alias.symlink_to(password_home)
    run.monkeypatch.setattr(pwd, "getpwuid", lambda uid: types.SimpleNamespace(pw_dir=str(alias)))
    run.config.update(run=str(owner / "run"), codex_home=str(run.tmp / "isolated-codex"),
                      claude_home=str(run.tmp / "isolated-claude"))
    run.save()
    assert in_process(run, "init", capsys=capsys) == (2, {
        "error": "run folder %s is inside ~/%s (%s); a team run uses its own folder" %
                 (owner / "run", tree, alias / tree)})
    assert list(owner.iterdir()) == []


def test_a_safe_symlink_ancestor_of_the_run_still_works(make):
    run = make(CLAUDE, CLAUDE)
    backing = run.tmp / "private-tmp"
    backing.mkdir()
    alias = run.tmp / "tmp-alias"
    alias.symlink_to(backing)
    run.run = alias / "run"
    run.claude_home = run.run / "claude-home"
    run.codex_home = run.run / "codex-home"
    run.config["run"] = str(run.run)
    run.save()
    assert run.team("init")["init"] == "complete"
    assert run.team("login")["logins"][CLAUDE]["credentials_sha256"] == sha(run.claude_home / ".credentials.json")
    assert run.team("down", "--purge-claude-home")["claude_home"] == "purged"


@pytest.mark.parametrize("source", ["HOME", "password database"])
@pytest.mark.parametrize("field,tree,variable", [("claude_home", ".codex", "CLAUDE_CONFIG_DIR"),
                                                ("codex_home", ".claude", "CODEX_HOME"),
                                                ("codex_home", ".codex", "CODEX_HOME")])
@pytest.mark.parametrize("where", ["exact", "inside", "alias", "owner-alias"])
def test_both_homes_exclude_both_owner_trees_on_claude_plans(make, capsys, source, field, tree, variable, where):
    run = make()
    import pwd
    password_home = run.tmp / "password-home"
    password_home.mkdir()
    run.monkeypatch.setattr(pwd, "getpwuid", lambda uid: types.SimpleNamespace(pw_dir=str(password_home)))
    owner = (run.home if source == "HOME" else password_home) / tree
    owner.mkdir()
    home = owner if where == "exact" else owner / "run-home"
    if where == "alias":
        alias = run.tmp / "home-alias"
        alias.symlink_to(owner)
        home = alias / "run-home"
    elif where == "owner-alias":
        backing = run.tmp / "owner-backing"
        owner.rename(backing)
        owner.symlink_to(backing)
        home = backing / "run-home"
    run.config[field] = str(home)
    run.save()
    for words in (("init",), ("login",), ("down",), ("status",)):
        assert in_process(run, *words, capsys=capsys) == (2, {
            "error": "%s %s is inside ~/%s (%s); a team run uses its own folder" % (variable, home, tree, owner)})
    assert list(owner.iterdir()) == [] and not run.run.exists()


def test_init_refuses_an_implementer_tmpdir_in_a_claude_team_and_writes_nothing(make):
    run = make(CODEX, CLAUDE)
    run.config["lanes"][0]["tmpdir"] = "target/aegis-tmp"
    run.save()
    assert run.team("init", expect=2) == {"error": "lane f2: tmpdir is only for a Codex writer, and this run's team host "
                                                   "is claude-code"}
    assert not run.run.exists()


@pytest.mark.parametrize("source", ["password database", "HOME"])
@pytest.mark.parametrize("where", ["exact", "inside", "symlink"])
def test_claude_home_in_the_owners_claude_folder_is_refused_by_every_subcommand(make, capsys, source, where):
    run = make()
    # The password database names a home other than the test's HOME, as a test HOME would hide the real one.
    real_home = run.tmp / "real-home"
    real_home.mkdir()
    import pwd
    run.monkeypatch.setattr(pwd, "getpwuid", lambda uid: types.SimpleNamespace(pw_dir=str(real_home)))
    owner = (real_home if source == "password database" else run.home) / ".claude"
    owner.mkdir()
    if where == "exact":
        home = owner
    elif where == "inside":
        home = owner / "team"
    else:
        home = run.tmp / "alias"
        home.symlink_to(owner)
    run.config["claude_home"] = str(home)
    run.save()
    for words in (("init",), ("status",), ("login",), ("down",)):
        assert in_process(run, *words, capsys=capsys) == (2, {
            "error": "CLAUDE_CONFIG_DIR %s is inside ~/.claude (%s); a team run uses its own folder" % (home, owner)})
    assert not run.run.exists() and list(owner.iterdir()) == []


def test_a_user_missing_from_the_password_database_is_refused(make, capsys):
    run = make()
    import pwd

    def missing(uid):
        raise KeyError("getpwuid(): uid not found: %d" % uid)

    run.monkeypatch.setattr(pwd, "getpwuid", missing)
    assert in_process(run, "status", capsys=capsys) == (2, {
        "error": "cannot find this user's home folder in the password database, so ~/.claude cannot be kept out"})


@pytest.mark.parametrize("case", ["codex-same", "codex-inside", "codex-around", "symlink", "run", "home", "project",
                                  "source", "evidence"])
def test_an_unsafe_claude_home_is_refused_before_anything_is_written(make, capsys, case):
    run = make()
    if case == "codex-same":
        home, error = run.codex_home, "it overlaps codex_home %s" % run.codex_home
    elif case == "codex-inside":
        home, error = run.codex_home / "claude", "it overlaps codex_home %s" % run.codex_home
    elif case == "codex-around":
        codex_home = run.run / "homes" / "codex"
        run.config["codex_home"] = str(codex_home)
        home, error = run.run / "homes", "it overlaps codex_home %s" % codex_home
    elif case == "symlink":
        (run.tmp / "target").mkdir()
        home = run.tmp / "alias"
        home.symlink_to(run.tmp / "target")
        error = "it is a symlink"
    elif case in ("run", "home"):
        home = run.run if case == "run" else run.home
        error = "it contains %s" % home
    else:
        home = {"project": run.project, "source": run.source, "evidence": run.run / "evidence"}[case]
        error = "it overlaps %s" % home.resolve()
    run.config["claude_home"] = str(home)
    run.save()
    assert in_process(run, "init", capsys=capsys) == (2, {"error": "unsafe claude_home: " + error})
    assert not run.run.exists() or case == "run"
    assert not (home / MARK).exists() and not run.codex_home.exists()


def test_a_v1_config_takes_no_claude_home(make, capsys):
    run = make(v1=True)
    run.config["claude_home"] = str(run.tmp / "claude-run-home")
    run.save()
    assert in_process(run, "status", capsys=capsys) == (2, {"error": "claude_home needs schema aegis.team-run/v2"})


# -- the guard ------------------------------------------------------------------------------------------------------------

def test_a_shell_claude_config_dir_other_than_the_runs_is_refused(make):
    run = make()
    elsewhere = run.tmp / "elsewhere"
    assert run.team("status", expect=2, CLAUDE_CONFIG_DIR=str(elsewhere)) == {
        "error": "CLAUDE_CONFIG_DIR in this shell is %s, not this run's claude_home %s; unset it or export the run's"
                 % (elsewhere, run.claude_home)}
    exported = run.team("status", CLAUDE_CONFIG_DIR=str(run.claude_home))
    assert exported["init"] == {"complete": False, "next_step": "codex-home"}


@pytest.mark.parametrize("words", [("login",), ("up",)])
@pytest.mark.parametrize("names", [("ANTHROPIC_API_KEY",), ("CLAUDE_CODE_OAUTH_TOKEN",),
                                   ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY")])
def test_a_command_that_spends_turns_refuses_claude_billing_variables(make, words, names):
    run = make()
    # Presence counts, even empty: an empty key can still change a CLI's credential precedence.
    answer = run.team(*words, expect=2, **{name: "" if index else "fixture" for index, name in enumerate(names)})
    assert answer == {"error": "unset %s: claude could bill this run to them instead of the run's login"
                               % ", ".join(sorted(names))}
    assert run.claude_calls() == [] and not run.run.exists()


@pytest.mark.parametrize("root,team,missing,error", [
    (CODEX, CLAUDE, "claude", "required tool not found on PATH: claude"),
    (CODEX, CLAUDE, "codex", "required tool not found on PATH: codex"),
    (CLAUDE, CLAUDE, "codex", None),
    (CODEX, CODEX, "claude", None),
])
def test_each_host_tool_is_required_only_by_a_plan_that_uses_it(make, root, team, missing, error):
    run = make(root, team)
    (run.bin / missing).unlink()
    # login passes the guard and then needs a completed init, so its refusal says which check stopped it.
    assert run.team("login", expect=2) == {"error": error or "init has not completed; run init first"}


# -- login ----------------------------------------------------------------------------------------------------------------

def test_login_logs_claude_in_to_the_runs_home_and_records_no_identity(make):
    run = make(CLAUDE, CLAUDE)
    run.team("init")

    answer = run.team("login")

    record = json.loads((run.evidence / "login-claude.json").read_text(encoding="utf-8"))
    assert answer == {"logins": {CLAUDE: record}}
    credentials = run.claude_home / ".credentials.json"
    assert record == {"claude_home": str(run.claude_home),
                      "auth": {"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty",
                               "configDirectory": str(run.claude_home),
                               "projectsDirectory": str(run.claude_home / "projects"), "loginExpiresAt": None},
                      "credentials_sha256": sha(credentials),
                      "entries": [MARK, ".claude.json", ".credentials.json"],
                      "managed_settings": MANAGED_SETTINGS.exists()}
    assert [(call["argv"], call["config_dir"], call["billing"]) for call in run.claude_calls()] == [
        (["auth", "login", "--claudeai"], str(run.claude_home), []),
        (["auth", "status", "--json"], str(run.claude_home), [])]
    assert state(run)["logins"][CLAUDE]["credentials_sha256"] == sha(credentials)
    index = json.loads((run.evidence / "index.json").read_text(encoding="utf-8"))["files"]
    assert index["login-claude.json"]["sha256"] == sha(run.evidence / "login-claude.json")
    assert stat.S_IMODE(credentials.stat().st_mode) == 0o600
    assert_no_secrets(run, sha(credentials))
    assert run.calls("login") == [] and not (run.evidence / "login.json").exists(), "no codex login in this plan"


def test_login_logs_in_each_host_the_plan_uses(make):
    run = make(CODEX, CLAUDE)
    run.team("init")

    answer = run.team("login")

    assert set(answer) == {"logins"} and set(answer["logins"]) == {CODEX, CLAUDE}
    codex = json.loads((run.evidence / "login.json").read_text(encoding="utf-8"))
    assert answer["logins"][CODEX] == codex == {"codex_home": str(run.codex_home),
                                                "auth_sha256": sha(run.codex_home / "auth.json"),
                                                "entries": [MARK, "auth.json", "log"]}
    assert answer["logins"][CLAUDE] == json.loads((run.evidence / "login-claude.json").read_text(encoding="utf-8"))
    [call] = run.calls("login")
    assert call["codex_home"] == str(run.codex_home)
    assert [call["config_dir"] for call in run.claude_calls()] == [str(run.claude_home)] * 2


def test_login_refuses_a_claude_login_the_run_cannot_trust(make):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    credentials = run.claude_home / ".credentials.json"

    failed = run.team("login", expect=3, stderr="fake claude: login failed\n", FAKE_CLAUDE_LOGIN="fail")
    assert failed == {"error": "claude auth login exited 1"}
    assert not credentials.exists()

    elsewhere = run.tmp / "other-claude-home"
    answer = run.team("login", expect=2, FAKE_CLAUDE_STATUS_DIR=str(elsewhere))
    assert answer == {"error": NOT_TRUSTED + "config directory is not the run's claude home" + CLEANED}
    assert not credentials.exists()

    # A key the owner's shell does not hold, which the guard cannot see: the auth method still catches it.
    answer = run.team("login", expect=2, WRAP_STATUS_API_KEY="1")
    assert answer == {"error": NOT_TRUSTED + "auth method 'api_key' is not claude.ai" + CLEANED}
    assert not credentials.exists()
    assert run.claude_calls()[-1]["billing"] == ["ANTHROPIC_API_KEY"]

    answer = run.team("login", expect=2, WRAP_LOOSE_CREDENTIALS="1")
    assert answer == {"error": ".credentials.json in claude_home has mode 0644, not 0600: %s" % credentials + CLEANED}
    assert not (run.evidence / "login-claude.json").exists()

    assert run.team("login")["logins"][CLAUDE]["auth"]["authMethod"] == "claude.ai"


def credential_cases():
    return [
        ("symlink", ".credentials.json in claude_home is a symlink: {credentials}"),
        ("hard-link", ".credentials.json in claude_home has 2 hard links: {credentials}"),
        ("fifo", ".credentials.json in claude_home is not a regular file: {credentials}"),
        ("directory", ".credentials.json in claude_home is not a regular file: {credentials}"),
        ("group-readable", ".credentials.json in claude_home has mode 0640, not 0600: {credentials}"),
        ("world-readable", ".credentials.json in claude_home has mode 0604, not 0600: {credentials}"),
    ]


@pytest.mark.parametrize("case,error", credential_cases())
def test_existing_unsafe_credentials_refuse_before_auth_and_preserve_link_targets(make, case, error):
    run = make(CLAUDE, CLAUDE)
    run.team("init")
    credentials = run.claude_home / ".credentials.json"
    target = run.tmp / "owner-credentials"
    target.write_bytes(b"untouched owner credentials\n")
    target.chmod(0o600)
    if case == "symlink":
        credentials.symlink_to(target)
    elif case == "hard-link":
        os.link(target, credentials)
    elif case == "fifo":
        os.mkfifo(credentials, 0o600)
        # A stand-in login leaves the FIFO alone, so a missing precheck fails promptly rather than blocking open().
        run.wrap_claude()
    elif case == "directory":
        credentials.mkdir()
    else:
        credentials.write_bytes(b"old credentials\n")
        credentials.chmod(0o640 if case == "group-readable" else 0o604)
    assert run.team("login", expect=2, WRAP_KEEP_CREDENTIALS="1" if case == "fifo" else "") == {
        "error": error.format(credentials=credentials)}
    assert target.read_bytes() == b"untouched owner credentials\n" and run.claude_calls() == []
    assert not (run.evidence / "login-claude.json").exists()


def test_existing_credentials_owned_by_another_user_are_refused_before_auth(make, capsys):
    run = make(CLAUDE, CLAUDE)
    run.team("init")
    credentials = run.claude_home / ".credentials.json"
    credentials.write_bytes(b"other user's credentials\n")
    credentials.chmod(0o600)
    original = os.lstat

    def other_owner(path, *args, **kwargs):
        info = original(path, *args, **kwargs)
        if Path(path) == credentials:
            values = list(info)
            values[4] = os.getuid() + 1
            return os.stat_result(values)
        return info

    run.monkeypatch.setattr(os, "lstat", other_owner)
    assert in_process(run, "login", capsys=capsys) == (2, {
        "error": ".credentials.json in claude_home is not owned by this user: %s" % credentials})
    assert credentials.read_bytes() == b"other user's credentials\n" and run.claude_calls() == []


@pytest.mark.parametrize("case,error", [("missing", "claude_home has no .credentials.json after claude auth login")]
                         + [row for row in credential_cases() if row[0] != "directory"])
def test_credentials_are_checked_again_before_status(make, case, error):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    target = run.tmp / "owner-credentials"
    target.write_bytes(b"owner bytes\n")
    target.chmod(0o600)
    answer = run.team("login", expect=2, WRAP_CREDENTIALS=case, WRAP_TARGET=str(target))
    suffix = CLEANED if case in ("group-readable", "world-readable") else ""
    assert answer == {"error": error.format(credentials=run.claude_home / ".credentials.json") + suffix}
    assert [call["argv"] for call in run.claude_calls()] == [["auth", "login", "--claudeai"]]
    assert target.read_bytes() == b"owner bytes\n"
    assert not (run.evidence / "login-claude.json").exists()


@pytest.mark.parametrize("mode,error", [
    ("malformed", "claude auth status printed no JSON object"),
    ("exit", "claude auth status exited 7"),
    ("method", "auth method 'api_key' is not claude.ai"),
])
@pytest.mark.parametrize("existing", [False, True])
def test_status_refusals_remove_only_credentials_written_by_this_login(make, mode, error, existing):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    credentials = run.claude_home / ".credentials.json"
    if existing:
        run.team("login")
        # A failed re-login must invalidate the previously accepted state digest too.
        assert state(run)["logins"][CLAUDE]["credentials_sha256"] == sha(credentials)
    answer = run.team("login", expect=2, WRAP_STATUS=mode)
    assert answer == {"error": NOT_TRUSTED + error + CLEANED}
    assert not os.path.lexists(credentials) and CLAUDE not in state(run).get("logins", {})


def test_status_refusal_preserves_a_credential_the_login_did_not_change(make):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    run.team("login")
    credentials = run.claude_home / ".credentials.json"
    before = credentials.read_bytes()
    assert run.team("login", expect=2, WRAP_KEEP_CREDENTIALS="1", WRAP_STATUS="method") == {
        "error": NOT_TRUSTED + "auth method 'api_key' is not claude.ai"}
    assert credentials.read_bytes() == before and CLAUDE not in state(run).get("logins", {})


def test_status_timeout_is_a_cli_failure_and_removes_the_new_credential(make):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    answer = run.team("login", expect=3, WRAP_STATUS="timeout", AEGIS_CLAUDE_AUTH_STATUS_TIMEOUT="0.1")
    assert "timed out after 0.1 seconds" in answer["error"]
    assert not (run.claude_home / ".credentials.json").exists()
    assert CLAUDE not in state(run).get("logins", {})


# -- review round 2: login custody and path revalidation -----------------------------------------------------------------

def cli_environment(run, **extra):
    """Use the subprocess CLI's fake-host environment when exercising main() with an OS boundary hook."""
    for name, value in run.env(**extra).items():
        run.monkeypatch.setenv(name, value)


def home_alias(run, kind):
    """An ancestor alias initially pointing to an isolated host home, plus a temporary owner's untouched credentials."""
    folder, field = (".claude", "claude_home") if kind == CLAUDE else (".codex", "codex_home")
    backing = run.tmp / (field + "-backing")
    backing.mkdir()
    alias = run.tmp / (field + "-alias")
    alias.symlink_to(backing)
    configured = alias / folder
    setattr(run, field, configured)
    run.config[field] = str(configured)
    run.save()
    owner = run.home / folder
    owner.mkdir(mode=0o700)
    credential = owner / (".credentials.json" if kind == CLAUDE else "auth.json")
    credential.write_bytes(b"untouched owner credential\n")
    credential.chmod(0o600)
    return alias, backing / folder, owner, credential


@pytest.mark.parametrize("outcome", ["success", "refused", "failed"])
def test_round2_a_second_login_is_refused_without_affecting_the_first(make, outcome):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    gate = str(run.tmp / "login-gate")
    for suffix in ("-ready", "-release"):
        os.mkfifo(gate + suffix, 0o600)
    ready = os.open(gate + "-ready", os.O_RDWR | os.O_NONBLOCK)
    release = os.open(gate + "-release", os.O_RDWR | os.O_NONBLOCK)
    first = subprocess.Popen([sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), "login"],
                             env=run.env(WRAP_GATE=gate, WRAP_STATUS="method" if outcome == "refused" else "",
                                         FAKE_CLAUDE_LOGIN="fail" if outcome == "failed" else ""),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert select.select([ready], [], [], 2)[0], "the first auth child did not reach the gate"
        assert os.read(ready, 1) == b"1"
        before = files(run.run), (run.run / "team-commands.jsonl").read_bytes()
        extra = {"AEGIS_CLAUDE_AUTH_STATUS_TIMEOUT": "0"} if outcome == "refused" else {}
        answer = run.team("login", expect=2, **extra)
        assert answer == {"error": "another login is running for this run"}
        assert files(run.run) == before[0]
        assert (run.run / "team-commands.jsonl").read_bytes() == before[1]
        assert not run.claude_calls() and not (run.claude_home / ".credentials.json").exists()
    finally:
        os.write(release, b"1")
        try:
            stdout, stderr = first.communicate(timeout=2)
        finally:
            if first.poll() is None:
                first.kill()
                first.communicate(timeout=2)
            os.close(ready)
            os.close(release)
    assert stderr == ("fake claude: login failed\n" if outcome == "failed" else "")
    answer = json.loads(stdout.splitlines()[-1])
    credentials = run.claude_home / ".credentials.json"
    if outcome == "success":
        assert first.returncode == 0
        assert answer["logins"][CLAUDE]["credentials_sha256"] == sha(credentials)
        assert state(run)["logins"][CLAUDE]["credentials_sha256"] == sha(credentials)
    elif outcome == "refused":
        assert first.returncode == 2
        assert answer == {"error": NOT_TRUSTED + "auth method 'api_key' is not claude.ai" + CLEANED}
        assert not credentials.exists() and CLAUDE not in state(run).get("logins", {})
    else:
        assert first.returncode == 3 and answer == {"error": "claude auth login exited 1"}
        assert not credentials.exists() and CLAUDE not in state(run).get("logins", {})
    # A completed or refused login releases its lock.
    assert run.team("login")["logins"][CLAUDE]["credentials_sha256"] == sha(credentials)


@pytest.mark.parametrize("case", ["timeout-zero", "timeout-invalid", "hard-link", "home-symlink"])
def test_round2_mixed_plan_claude_prechecks_run_before_codex_login(make, case):
    run = make()
    run.team("init")
    credentials = run.claude_home / ".credentials.json"
    extra = {}
    if case.startswith("timeout"):
        extra["AEGIS_CLAUDE_AUTH_STATUS_TIMEOUT"] = "0" if case == "timeout-zero" else "invalid"
        error = ("AEGIS_CLAUDE_AUTH_STATUS_TIMEOUT must be greater than 0 and at most 60 seconds"
                 if case == "timeout-zero" else "could not convert string to float: 'invalid'")
    elif case == "hard-link":
        target = run.tmp / "owner-credential"
        target.write_bytes(b"unchanged owner\n")
        target.chmod(0o600)
        os.link(target, credentials)
        error = ".credentials.json in claude_home has 2 hard links: %s" % credentials
    else:
        backing = run.tmp / "moved-claude-home"
        run.claude_home.rename(backing)
        run.claude_home.symlink_to(backing)
        error = "unsafe claude_home: it is a symlink"
    before = files(run.run)
    assert run.team("login", expect=2, **extra) == {"error": error}
    assert not run.calls("login") and not run.claude_calls()
    assert not (run.codex_home / "auth.json").exists()
    after = files(run.run)
    # The persistent lock is bookkeeping, never login evidence or an accepted credential.
    assert {name: digest for name, digest in after.items() if name != ".login.lock"} == before
    if case == "hard-link":
        assert target.read_bytes() == b"unchanged owner\n"


@pytest.mark.parametrize("mode,code,error", [
    ("unicode", 2, "'utf-8' codec can't decode byte 0xff"),
    ("nul", 2, "embedded null byte"),
    ("missing-executable", 3, "No such file or directory"),
])
def test_round2_every_status_exception_cleans_up_the_login_credential(make, mode, code, error):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    extra = {"WRAP_REMOVE_EXECUTABLE": "1"} if mode == "missing-executable" else {"WRAP_STATUS": mode}
    answer = run.team("login", expect=code, **extra)
    assert error in answer["error"]
    assert not (run.claude_home / ".credentials.json").exists()
    assert CLAUDE not in state(run).get("logins", {})
    run.wrap_claude()
    assert run.team("login")["logins"][CLAUDE]["auth"]["loggedIn"] is True


@pytest.mark.parametrize("stage", ["evidence", "state"])
def test_round2_errors_saving_login_evidence_or_state_also_clean_up(make, capsys, stage):
    run = make(CLAUDE, CLAUDE)
    run.team("init")
    cli_environment(run)
    original = os.replace

    def cannot_save(source, destination, *args, **kwargs):
        path = Path(destination)
        if ((stage == "evidence" and path == run.evidence / "login-claude.json") or
                (stage == "state" and path == run.run / "team-state.json" and
                 CLAUDE in json.loads(Path(source).read_text()).get("logins", {}))):
            raise OSError("fixture: login %s write failed" % stage)
        return original(source, destination, *args, **kwargs)

    run.monkeypatch.setattr(os, "replace", cannot_save)
    assert in_process(run, "login", capsys=capsys) == (3, {"error": "fixture: login %s write failed" % stage})
    assert not (run.claude_home / ".credentials.json").exists()
    assert CLAUDE not in state(run).get("logins", {})


def test_round2_cleanup_keeps_a_credential_changed_after_the_login_observation(make):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    assert run.team("login", expect=2, WRAP_STATUS="replaced-credential") == {
        "error": NOT_TRUSTED + "claude auth status exited 7"}
    assert (run.claude_home / ".credentials.json").read_text() == "credential changed after login"
    assert CLAUDE not in state(run).get("logins", {})


@pytest.mark.parametrize("kind", [CLAUDE, CODEX])
def test_round2_a_home_swap_after_the_initial_check_refuses_before_any_host_spawn(make, capsys, kind):
    run = make()
    alias, home, owner, credential = home_alias(run, kind)
    run.team("init")
    cli_environment(run)
    original = shutil.disk_usage

    def rehome(path):
        result = original(path)
        alias.unlink()
        alias.symlink_to(run.home)
        return result

    run.monkeypatch.setattr(shutil, "disk_usage", rehome)
    code, answer = in_process(run, "login", capsys=capsys)
    assert code == 2 and "inside ~/%s" % owner.name in answer["error"]
    assert credential.read_bytes() == b"untouched owner credential\n"
    assert not run.calls("login") and not run.claude_calls()


@pytest.mark.parametrize("kind", [CLAUDE, CODEX])
def test_round2_a_home_swap_after_codex_login_is_caught_before_evidence_or_claude_spawn(make, capsys, kind):
    run = make()
    alias, home, owner, credential = home_alias(run, kind)
    run.team("init")
    cli_environment(run)
    original = subprocess.run

    def rehome(argv, *args, **kwargs):
        result = original(argv, *args, **kwargs)
        if list(argv[:2]) == ["codex", "login"]:
            alias.unlink()
            alias.symlink_to(run.home)
        return result

    run.monkeypatch.setattr(subprocess, "run", rehome)
    code, answer = in_process(run, "login", capsys=capsys)
    assert code == 2 and "inside ~/%s" % owner.name in answer["error"]
    assert credential.read_bytes() == b"untouched owner credential\n" and not run.claude_calls()
    assert not (run.evidence / "login.json").exists()


@pytest.mark.parametrize("stage", ["login", "status", "state"])
def test_round2_a_claude_home_swap_is_caught_before_status_or_state_save(make, capsys, stage):
    run = make(CLAUDE, CLAUDE)
    alias, home, owner, credential = home_alias(run, CLAUDE)
    run.wrap_claude()
    run.team("init")
    extra = {"WRAP_HOME_ALIAS": str(alias), "WRAP_OWNER_HOME": str(run.home)}
    if stage == "state":
        cli_environment(run)
        original = os.replace

        def rehome(source, destination, *args, **kwargs):
            result = original(source, destination, *args, **kwargs)
            if Path(destination) == run.evidence / "login-claude.json":
                alias.unlink()
                alias.symlink_to(run.home)
            return result

        run.monkeypatch.setattr(os, "replace", rehome)
        code, answer = in_process(run, "login", capsys=capsys)
    else:
        extra.update({"WRAP_REHOME_AFTER_LOGIN": "1"} if stage == "login" else {"WRAP_STATUS": "rehome"})
        code, answer = 2, run.team("login", expect=2, **extra)
    assert code == 2 and "inside ~/.claude" in answer["error"]
    assert credential.read_bytes() == b"untouched owner credential\n"
    assert not (home / ".credentials.json").exists()
    assert CLAUDE not in state(run).get("logins", {})
    assert not (run.evidence / "login-claude.json").exists()
    assert "login-claude.json" not in json.loads((run.evidence / "index.json").read_text())["files"]
    if stage == "login":
        assert [call["argv"][:2] for call in run.claude_calls()] == [["auth", "login"]]


def test_round2_child_environments_use_the_validated_canonical_homes(make):
    run = make()
    _, claude_home, _, _ = home_alias(run, CLAUDE)
    _, codex_home, _, _ = home_alias(run, CODEX)
    run.team("init")
    run.team("login")
    assert [call["config_dir"] for call in run.claude_calls()] == [str(claude_home)] * 2
    assert run.calls("login")[0]["codex_home"] == str(codex_home)


@pytest.mark.parametrize("field", ["run", "claude_home", "codex_home"])
@pytest.mark.parametrize("tree", [".claude", ".codex"])
def test_round2_owner_inode_aliases_are_refused_for_every_existing_ancestor(make, capsys, field, tree):
    run = make()
    owner = run.home / tree
    owner.mkdir()
    identity = owner.stat()
    alias = run.tmp / "inode-alias"
    alias.mkdir()
    run.config[field] = str(alias / "not-created" / "candidate")
    run.save()
    original = os.stat

    # CPython 3.9/3.10 pathlib retains the os.stat callable it saw at import time.
    run.monkeypatch.setattr(Path, "stat", lambda path, **kwargs: original(path, **kwargs))

    def same_directory(path, *args, **kwargs):
        info = original(path, *args, **kwargs)
        if str(path) == str(alias):
            values = list(info)
            values[1:3] = [identity.st_ino, identity.st_dev]
            return os.stat_result(values)
        return info

    # A bind mount or a case-insensitive alias has the owner's directory identity without a symlink.
    run.monkeypatch.setattr(os, "stat", same_directory)
    code, answer = in_process(run, "init", capsys=capsys)
    assert code == 2 and "inside ~/%s" % tree in answer["error"]
    assert list(alias.iterdir()) == [] and list(owner.iterdir()) == [] and not run.run.exists()


def test_round2_codex_only_owner_checks_do_not_gain_inode_alias_handling(make, capsys):
    run = make(CODEX, CODEX)
    owner = run.home / ".codex"
    owner.mkdir()
    identity = owner.stat()
    alias = run.tmp / "inode-alias"
    alias.mkdir()
    run.config["codex_home"] = str(alias / "candidate")
    run.save()
    original = os.stat

    def same_directory(path, *args, **kwargs):
        info = original(path, *args, **kwargs)
        if str(path) == str(alias):
            values = list(info)
            values[1:3] = [identity.st_ino, identity.st_dev]
            return os.stat_result(values)
        return info

    run.monkeypatch.setattr(os, "stat", same_directory)
    code, answer = in_process(run, "status", capsys=capsys)
    assert code == 0 and answer["init"]["complete"] is False


def test_round2_init_rechecks_the_run_destination_immediately_before_its_first_write(make, capsys):
    run = make()
    run.run.mkdir()
    owner = run.home / ".claude"
    owner.mkdir()
    (owner / "owner.txt").write_bytes(b"owner bytes\n")
    before = files(owner)
    original = subprocess.run

    def redirect_after_git(argv, *args, **kwargs):
        result = original(argv, *args, **kwargs)
        if "--verify" in argv and any(str(word).startswith("refs/heads/") for word in argv):
            run.run.rename(run.tmp / "original-run")
            run.run.symlink_to(owner)
        return result

    run.monkeypatch.setattr(subprocess, "run", redirect_after_git)
    code, answer = in_process(run, "init", capsys=capsys)
    assert code == 2 and answer["error"].startswith("run folder ")
    assert files(owner) == before and sorted(path.name for path in owner.iterdir()) == ["owner.txt"]


# -- review round 3: portable imports, loop homes, and concurrent state writers -------------------------------------------

@contextmanager
def paused_claude_login(run):
    """Pause the real CLI's fake auth child using FIFOs; always release and reap it, including on assertion failure."""
    gate = str(run.tmp / "round3-gate")
    for suffix in ("-ready", "-release"):
        os.mkfifo(gate + suffix, 0o600)
    ready = os.open(gate + "-ready", os.O_RDWR | os.O_NONBLOCK)
    release = os.open(gate + "-release", os.O_RDWR | os.O_NONBLOCK)
    process = subprocess.Popen([sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), "login"],
                               env=run.env(WRAP_GATE=gate), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    result = {}
    try:
        assert select.select([ready], [], [], 2)[0], "the auth child did not reach the gate"
        assert os.read(ready, 1) == b"1"
        yield result
    finally:
        os.write(release, b"1")
        try:
            stdout, stderr = process.communicate(timeout=2)
            result.update(code=process.returncode, stdout=stdout, stderr=stderr)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=2)
            os.close(ready)
            os.close(release)


def test_round3_the_team_module_imports_when_fcntl_is_unavailable(make):
    run = make()
    script = ("import sys; sys.modules['fcntl'] = None; sys.path.insert(0, sys.argv[1]); "
              "import hierarchy_team; print(hierarchy_team.SCHEMA)")
    proc = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT / "tools")],
                          capture_output=True, text=True, timeout=2, env=run.env())
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "aegis.team-run/v1"


def test_round3_up_keeps_the_loop_with_both_homes_under_safe_ancestor_aliases(make):
    run = make(CLAUDE, CODEX)
    _, claude_home, _, _ = home_alias(run, CLAUDE)
    _, codex_home, _, _ = home_alias(run, CODEX)
    run.team("init")
    run.team("login")
    try:
        answer = run.team("up")
        assert [row["endpoint"] for row in answer["roles"]] == ROLE_ORDER
        assert answer["loop"]["state"] == "started"
        env = proc_environ(answer["loop"]["pid"])
        assert env["CODEX_HOME"] == str(codex_home)
        assert env["CLAUDE_CONFIG_DIR"] == str(claude_home)
        assert run.team("status")["loop"]["pid_alive"] is True
    finally:
        run.team("down")


def test_round3_a_root_binding_saved_during_login_is_preserved(make):
    run = make()
    run.wrap_claude()
    run.team("init")
    with paused_claude_login(run) as login:
        bound = run.team("root", "--session", "root-during-login")
        root_record = state(run)["root"]
        assert root_record["session"] == bound["session"] == "root-during-login"
    assert login["code"] == 0 and login["stderr"] == ""
    assert state(run)["root"] == root_record
    assert state(run)["logins"][CLAUDE]["credentials_sha256"] == sha(run.claude_home / ".credentials.json")


def test_round3_down_during_login_refuses_without_writing_or_releasing_resources(make):
    run = make(CLAUDE, CLAUDE)
    run.wrap_claude()
    run.team("init")
    with paused_claude_login(run) as login:
        before = files(run.run), (run.run / "team-commands.jsonl").read_bytes()
        assert run.team("down", expect=2) == {"error": "a login is in progress"}
        assert files(run.run) == before[0]
        assert (run.run / "team-commands.jsonl").read_bytes() == before[1]
        assert (run.run / "worktrees" / "f2").is_dir()
    assert login["code"] == 0 and login["stderr"] == ""
    assert not state(run)["down"].get("started_at")
    assert run.team("down")["claude_home"] == "kept"


def test_round3_a_login_finishing_after_a_completed_down_refuses_and_keeps_teardown_state(make, capsys):
    run = make(CLAUDE, CLAUDE)
    run.team("init")
    state_path = run.run / "team-state.json"
    initialized = state_path.read_bytes()
    run.team("down")
    completed = state_path.read_bytes()
    assert state(run)["down"]["done"]["last"]
    # Replay a down completed by an older command without the login lock while the browser login was active.
    state_path.write_bytes(initialized)
    cli_environment(run)
    original = subprocess.run
    after_down = {}

    def finish_down_after_auth(argv, *args, **kwargs):
        result = original(argv, *args, **kwargs)
        if list(argv[:3]) == ["claude", "auth", "login"]:
            state_path.write_bytes(completed)
            after_down.update(files=files(run.run), commands=(run.run / "team-commands.jsonl").read_bytes())
        return result

    run.monkeypatch.setattr(subprocess, "run", finish_down_after_auth)
    code, answer = in_process(run, "login", capsys=capsys)
    assert code == 2 and answer == {"error": "teardown has started; a new run needs a new run folder" + CLEANED}
    assert state_path.read_bytes() == completed
    assert not (run.claude_home / ".credentials.json").exists()
    expected = {name: digest for name, digest in after_down["files"].items()
                if name != "claude-home/.credentials.json"}
    assert files(run.run) == expected
    assert (run.run / "team-commands.jsonl").read_bytes() == after_down["commands"]


@pytest.mark.parametrize("existing_lock", [False, True])
def test_round3_codex_only_login_preserves_the_legacy_lock_file_behaviour(make, existing_lock):
    run = make(v1=True)
    run.team("init")
    lock = run.run / ".login.lock"
    if existing_lock:
        lock.write_bytes(b"unrelated legacy file\n")
        lock.chmod(0o644)
    answer = run.team("login")
    assert answer["auth_sha256"] == sha(run.codex_home / "auth.json")
    if existing_lock:
        assert lock.read_bytes() == b"unrelated legacy file\n" and stat.S_IMODE(lock.stat().st_mode) == 0o644
    else:
        assert not lock.exists()


# -- review round 4: serialize state reload/mutate/save without blocking browser or model work ----------------------------

# Run ROOT through the public CLI. Report either a completed legacy write or contention on the new state lock,
# so login's test hook can resume without a sleep or a deadlock while it holds the transaction lock.
ROOT_TRANSACTION = r'''
import fcntl, os, runpy, sys
# Python 3.9's pathlib accessor must capture native os.open, before the hook becomes a bound method.
from pathlib import Path
team, config, state, event = sys.argv[1:]
lock = os.path.join(os.path.dirname(state), ".state.lock")
state_descriptors = set()
open_file, flock, replace = os.open, fcntl.flock, os.replace

def signal(value):
    with open(event, "wb", buffering=0) as stream:
        stream.write(value)

def opened(path, *args, **kwargs):
    descriptor = open_file(path, *args, **kwargs)
    if str(path) == lock:
        state_descriptors.add(descriptor)
    return descriptor

def locked(descriptor, operation):
    if descriptor in state_descriptors and operation == fcntl.LOCK_EX:
        try:
            return flock(descriptor, operation | fcntl.LOCK_NB)
        except BlockingIOError:
            signal(b"B")
    return flock(descriptor, operation)

def replaced(source, destination, *args, **kwargs):
    result = replace(source, destination, *args, **kwargs)
    if str(destination) == state:
        signal(b"S")
    return result

os.open, fcntl.flock, os.replace = opened, locked, replaced
sys.argv = [team, "--config", config, "root", "--session", "root-after-login-read"]
runpy.run_path(team, run_name="__main__")
'''


@pytest.mark.parametrize("fail_login_save", [False, True])
def test_round4_root_competing_after_logins_final_reload_keeps_both_bindings(make, capsys, fail_login_save):
    run = make()
    run.team("init")
    cli_environment(run)
    state_path = run.run / "team-state.json"
    event_path = run.tmp / "root-state-event"
    os.mkfifo(event_path, 0o600)
    event = os.open(event_path, os.O_RDWR | os.O_NONBLOCK)
    original = os.replace
    roots = []
    signals = []
    child_evidence = run.tmp / "root-child-evidence"
    child_evidence.mkdir(mode=0o700)
    (child_evidence / ".keep").touch(mode=0o600)
    stdout_path, stderr_path = child_evidence / "stdout", child_evidence / "stderr"
    diagnostic_path = child_evidence / "diagnostics.json"
    diagnostic_path.touch(mode=0o600)
    observations = []

    def child_diagnostic(process, phase):
        detail = {"phase": phase, "pid": process.pid, "exit_status": process.poll(),
                  "signals": [value.decode("ascii") for value in signals]}
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            # A separate reader leaves the live child's output descriptor offset untouched.
            with path.open("rb") as stream:
                stream.seek(0, os.SEEK_END)
                stream.seek(max(0, stream.tell() - 4096))
                detail[name + "_tail"] = stream.read(4096).decode("utf-8", "replace")
        observations.append(detail)
        diagnostic_path.write_text(json.dumps(observations, indent=2), encoding="utf-8")
        return json.dumps(detail, sort_keys=True)

    def root_after_reload(source, destination, *args, **kwargs):
        if (Path(destination) == state_path and not roots and
                CLAUDE in json.loads(Path(source).read_text()).get("logins", {})):
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            with os.fdopen(os.open(stdout_path, flags, 0o600), "wb") as stdout, \
                    os.fdopen(os.open(stderr_path, flags, 0o600), "wb") as stderr:
                process = subprocess.Popen([sys.executable, "-I", "-B", "-c", ROOT_TRANSACTION,
                                            str(TEAM), str(run.config_path), str(state_path), str(event_path)],
                                           env=run.env(), stdout=stdout, stderr=stderr, text=True)
            roots.append(process)
            assert select.select([event], [], [], 2)[0], (
                "ROOT neither saved nor reached the state lock; " + child_diagnostic(process, "readiness"))
            signals.append(os.read(event, 1))
            assert signals[-1] in (b"B", b"S")
            if fail_login_save:
                raise OSError("fixture: final login state write failed")
        return original(source, destination, *args, **kwargs)

    run.monkeypatch.setattr(os, "replace", root_after_reload)
    try:
        code, answer = in_process(run, "login", capsys=capsys)
        assert roots, "login did not reach its final state write"
        try:
            roots[0].wait(timeout=2)
        except subprocess.TimeoutExpired:
            pytest.fail("ROOT did not finish within two seconds; " + child_diagnostic(roots[0], "completion-timeout"))
        detail = child_diagnostic(roots[0], "completed")
        stdout, stderr = stdout_path.read_text(encoding="utf-8"), stderr_path.read_text(encoding="utf-8")
        assert roots[0].returncode == 0 and stderr == "", detail
        assert json.loads(stdout.splitlines()[-1])["session"] == "root-after-login-read"
    finally:
        for process in roots:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)
            child_diagnostic(process, "cleanup")
        os.close(event)
    current = state(run)
    assert current["root"] is not None, "login overwrote the ROOT binding saved after its final state reload"
    assert current["root"]["session"] == "root-after-login-read"
    if fail_login_save:
        assert code == 3 and answer == {"error": "fixture: final login state write failed"}
        assert CLAUDE not in current.get("logins", {})
        assert not (run.claude_home / ".credentials.json").exists()
        assert not (run.evidence / "login-claude.json").exists()
    else:
        assert code == 0
        assert current["logins"][CLAUDE]["credentials_sha256"] == sha(run.claude_home / ".credentials.json")
        assert answer["logins"][CLAUDE]["credentials_sha256"] == current["logins"][CLAUDE]["credentials_sha256"]


@pytest.mark.parametrize("existing_lock", [False, True])
def test_round4_codex_only_commands_do_not_create_or_consult_a_state_lock(make, existing_lock):
    run = make(v1=True)
    run.team("init")
    lock = run.run / ".state.lock"
    if existing_lock:
        lock.write_bytes(b"unrelated legacy state file\n")
        lock.chmod(0o644)
    answer = run.team("login")
    assert answer == {"codex_home": str(run.codex_home), "auth_sha256": sha(run.codex_home / "auth.json"),
                      "entries": [MARK, "auth.json", "log"]}
    assert run.team("root", "--session", "legacy-root")["session"] == "legacy-root"
    assert state(run)["root"]["session"] == "legacy-root"
    assert run.team("down")["codex_home"] == "kept"
    assert not (run.run / ".login.lock").exists()
    if existing_lock:
        assert lock.read_bytes() == b"unrelated legacy state file\n" and stat.S_IMODE(lock.stat().st_mode) == 0o644
    else:
        assert not lock.exists()


# -- child processes and the loop -----------------------------------------------------------------------------------------

def test_child_processes_and_the_loop_get_the_runs_claude_home(make):
    run = make(CODEX, CLAUDE)
    run.team("init")
    team = team_module()
    parsed = team.Run(str(run.config_path))
    env = team.child_env(parsed)
    assert (env["CLAUDE_CONFIG_DIR"], env["CODEX_HOME"]) == (str(run.claude_home), str(run.codex_home))

    # A loop whose CLAUDE_CONFIG_DIR is not the run's is stopped, not left running.
    working = team.child_env
    run.monkeypatch.setattr(team, "child_env", lambda *a, **k: {
        key: value for key, value in working(*a, **k).items() if key != "CLAUDE_CONFIG_DIR"})
    with pytest.raises(team.Stop) as stopped:
        team.start_loop(parsed)
    pid = int((run.run / "loop.pid").read_text())
    assert str(stopped.value) == "the loop (pid %d) was stopped: its CLAUDE_CONFIG_DIR is None, not %s" % (
        pid, run.claude_home)
    assert not team.process_alive(pid)
    # Only this patch: undo() would also drop the sealed PATH and HOME the harness set.
    run.monkeypatch.setattr(team, "child_env", working)

    loop = team.start_loop(parsed)

    environ = proc_environ(loop["pid"])
    assert (environ["CLAUDE_CONFIG_DIR"], environ["CODEX_HOME"]) == (str(run.claude_home), str(run.codex_home))
    assert (run.evidence / "loop-environ.txt").read_text() == "CODEX_HOME=%s\nCLAUDE_CONFIG_DIR=%s\nPATH=%s\n" % (
        run.codex_home, run.claude_home, environ["PATH"])
    status = run.team("status")
    assert status["loop"]["pid"] == loop["pid"] and status["loop"]["pid_alive"] is True
    down = run.team("down")
    assert down["loop"] == {"state": "stopped", "pid": loop["pid"]} and down["roles"] == []
    assert down["claude_home"] == "kept" and down["codex_home"] == "kept"


# -- root and up ----------------------------------------------------------------------------------------------------------

@pytest.mark.skipif(os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"),
                    reason="requires descriptor-relative opens without symlink following")
def test_claude_pin_before_root_or_role(make, capsys, monkeypatch):
    import fcntl

    run = make(CLAUDE, CLAUDE)
    run.config["lanes"] = [{"id": "review", "kind": "reviewer"}]
    run.config["preflight"] = {"recipes": [], "expect": {}}
    run.save()
    run.team("init")
    run.team("login")
    endpoint, session = "pilot/lane/review", str(uuid.uuid4())
    request = run.write("role.json", {"base": str(run.base_dir), "endpoint": endpoint, "host": CLAUDE,
                                      "session": session, "cwd": str(run.project)})
    provision = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tools/hierarchy_provision.py"),
                                "add-role", "--request", str(request)], env=run.env(), capture_output=True,
                               text=True, timeout=60)
    assert provision.returncode == 0, provision.stdout + provision.stderr
    slug = re.sub(r"[^A-Za-z0-9]", "-", str(run.project))
    transcript = run.claude_home / "projects" / slug / (session + ".jsonl")
    transcript.parent.mkdir(parents=True)
    transcript.touch()
    cli_environment(run)

    root = ("root", "--session", str(uuid.uuid4()))
    role = ("turn", endpoint, "Check in.")
    credentials = run.claude_home / ".credentials.json"
    original = credentials.read_bytes()
    failures = []

    def refusal(case, expected, *, reason=None):
        marker = run.mailbox().wake_marker(endpoint)
        log = run.run / "team-commands.jsonl"
        before = files(run.run), log.read_bytes(), run.claude_calls()
        for words in (root, role):
            code, answer = in_process(run, *words, capsys=capsys)
            after = files(run.run), log.read_bytes(), run.claude_calls()
            if (code != 2 or expected not in answer.get("error", "") or marker.exists() or before != after or
                    (reason is not None and answer.get("custody_problem", {}).get("reason") != reason)):
                failures.append((case, words[0], code, answer.get("error"), before == after, marker.exists()))

    assert in_process(run, *role, capsys=capsys)[0] == 0
    assert in_process(run, *root, capsys=capsys) == (
        2, {"error": "this team command binds a claude-code ROOT from T2(a) PR 6"})
    credentials.write_bytes(b"changed login")
    refusal("changed", "the run's Claude login changed since `login`")
    credentials.write_bytes(original + b" " * (1 << 20))
    refusal("oversized", "byte budget", reason="byte budget")
    credentials.write_bytes(original)

    link = run.claude_home / "linked-history"
    symlink_or_skip(run.project, link, target_is_directory=True)
    refusal("linked history", "claude_home contains a symlink")
    link.unlink()
    alternate = run.tmp / "alternate-credentials"
    credentials.rename(alternate)
    symlink_or_skip(alternate, credentials)
    refusal("linked credential", "symlink")
    credentials.unlink()
    os.link(alternate, credentials)
    refusal("hard-linked credential", "hard link")
    alternate.unlink()

    # The same bytes in another directory do not carry the recorded home identity.
    previous = run.tmp / "previous-claude-home"
    run.claude_home.rename(previous)
    shutil.copytree(previous, run.claude_home)
    refusal("replaced home", "Claude home changed since `login`")
    run.claude_home.rename(run.tmp / "replacement")
    previous.rename(run.claude_home)

    with (run.run / ".login.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refusal("concurrent login", "a login is in progress")

    team_module()
    import hierarchy_claude_pin

    supported = hierarchy_claude_pin.claude_descriptor_supported
    monkeypatch.setattr("hierarchy_claude_pin.claude_descriptor_supported", lambda: False)
    refusal("unsupported", "secure Claude login checks are unavailable on this platform")
    monkeypatch.setattr("hierarchy_claude_pin.claude_descriptor_supported", supported)

    check_tree = hierarchy_claude_pin.ClaudeLoginPin.check_claude_tree

    def replace_home_after_scan(pin, directory, remaining, depth=0):
        left = check_tree(pin, directory, remaining, depth)
        if depth == 0:
            run.claude_home.rename(previous)
            symlink_or_skip(previous, run.claude_home, target_is_directory=True)
        return left

    before = files(run.run), (run.run / "team-commands.jsonl").read_bytes(), run.claude_calls()
    monkeypatch.setattr("hierarchy_claude_pin.ClaudeLoginPin.check_claude_tree", replace_home_after_scan)
    assert in_process(run, *role, capsys=capsys) == (2, {"error": "Claude credentials changed or are unavailable"})
    monkeypatch.setattr("hierarchy_claude_pin.ClaudeLoginPin.check_claude_tree", check_tree)
    run.claude_home.unlink()
    previous.rename(run.claude_home)
    assert (files(run.run), (run.run / "team-commands.jsonl").read_bytes(), run.claude_calls()) == before
    assert in_process(run, *role, capsys=capsys)[0] == 0
    assert not failures


REFRESH_ENDPOINT = "pilot/lane/review"
REFRESH_TURN = ("turn", REFRESH_ENDPOINT, "Check in.")


@pytest.fixture
def refresh_run(make):
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("requires descriptor-relative opens without symlink following")
    run = make(CODEX, CLAUDE)
    run.config["lanes"] = [{"id": "review", "kind": "reviewer"}]
    run.config["preflight"] = {"recipes": [], "expect": {}}
    run.save()
    run.team("init")
    run.team("login")
    session = str(uuid.uuid4())
    request = run.write("role.json", {"base": str(run.base_dir), "endpoint": REFRESH_ENDPOINT, "host": CLAUDE,
                                      "session": session, "cwd": str(run.project)})
    provision = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tools/hierarchy_provision.py"),
                                "add-role", "--request", str(request)], env=run.env(), capture_output=True,
                               text=True, timeout=60)
    assert provision.returncode == 0, provision.stdout + provision.stderr
    slug = re.sub(r"[^A-Za-z0-9]", "-", str(run.project))
    transcript = run.claude_home / "projects" / slug / (session + ".jsonl")
    transcript.parent.mkdir(parents=True)
    transcript.touch()
    return run


def refresh_pin(run):
    return state(run)["logins"][CLAUDE]["credentials_sha256"]


def test_fix13_owned_claude_refresh_repins_but_external_change_refuses(refresh_run, make, tmp_path, capsys):
    run = refresh_run
    credentials = run.claude_home / ".credentials.json"
    old = refresh_pin(run)
    for _ in range(2):
        assert run.team(*REFRESH_TURN, FAKE_CLAUDE_REFRESH="1")["exit_code"] == 0
        assert refresh_pin(run) == sha(credentials) != old
        old = refresh_pin(run)
    assert sum(call["argv"] == ["auth", "status", "--json"] for call in run.claude_calls()) == 3
    assert_no_secrets(run, old)
    credentials.write_bytes(b"external change")
    before = files(run.run), run.claude_calls()
    assert run.team(*REFRESH_TURN, expect=2) == {"error": "the run's Claude login changed since `login`"}
    assert (files(run.run), run.claude_calls()) == before

    control_path = tmp_path / "control"
    control_path.mkdir()
    control = make(v1=True, tmp_path=control_path)
    control.config["lanes"] = [{"id": "review", "kind": "reviewer"}]
    control.config["preflight"] = {"recipes": [], "expect": {}}
    control.save()
    prepare_no_plan(control, capsys)
    assert team_module().hierarchy_hosts.governing_plan(control.base_dir, control.mailbox().root, "pilot") is None
    answer = control.team(*REFRESH_TURN, FAKE_CLAUDE_REFRESH="1", AEGIS_CLAUDE_AUTH_STATUS_TIMEOUT="invalid")
    assert answer["endpoint"] == REFRESH_ENDPOINT and answer["exit_code"] == 0
    assert answer["items"][-1] == {"type": "agent_message", "text": "DONE"}
    assert CLAUDE not in state(control).get("logins", {})


@pytest.mark.parametrize("fault,expected", [
    ("home", "the run's Claude home changed during its invocation"),
    ("auth", "Claude refreshed credentials could not be validated"),
    ("foreign_pin", "the run's Claude login changed during its invocation"),
    ("changed-during-probe", "Claude refreshed credentials could not be validated"),
    ("malformed", "Claude refreshed credentials could not be validated"),
    ("deadline", "Claude refresh auth status timed out"),
])
def test_fix13_refresh_never_accepts_changed_home_untrusted_auth_or_foreign_pin(refresh_run, fault, expected):
    run = refresh_run
    if fault == "home":
        link = run.tmp / "test-link"
        symlink_or_skip(run.claude_home, link, target_is_directory=True)
        link.unlink()
    run.wrap_claude()
    before = refresh_pin(run)
    extra = {"FAKE_CLAUDE_REFRESH": "1", "WRAP_REFRESH_FAULT": fault}
    if fault == "auth":
        extra["FAKE_CLAUDE_STATUS_DIR"] = str(run.tmp / "foreign-home")
    if fault == "deadline":
        extra.update(WRAP_STATUS="timeout", AEGIS_CLAUDE_AUTH_STATUS_TIMEOUT="0.1")
    if fault in ("changed-during-probe", "malformed"):
        extra["WRAP_STATUS"] = fault
    assert run.team(*REFRESH_TURN, expect=3, **extra) == {"error": expected}
    assert refresh_pin(run) == ("6" * 64 if fault == "foreign_pin" else before)
    assert run.mailbox().wake_marker(REFRESH_ENDPOINT).exists()
    assert sum("--resume" in call["argv"] for call in run.claude_calls()) == 1
    if fault == "home":
        run.claude_home.unlink()
        run.claude_home.with_name("previous-claude-home").rename(run.claude_home)
    assert "a wake is running" in run.team(*REFRESH_TURN, expect=2)["error"]
    assert sum("--resume" in call["argv"] for call in run.claude_calls()) == 1


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_fix13b_refresh_auth_output_is_bounded_before_parsing(refresh_run, stream):
    run = refresh_run
    run.wrap_claude()
    before = refresh_pin(run)
    answer = run.team(*REFRESH_TURN, expect=3, FAKE_CLAUDE_REFRESH="1", WRAP_REFRESH_FAULT=stream,
                      AEGIS_CLAUDE_AUTH_STATUS_TIMEOUT="5")
    assert answer == {"error": "Claude refresh auth status exceeds its byte budget"}
    assert refresh_pin(run) == before
    assert run.mailbox().wake_marker(REFRESH_ENDPOINT).exists()
    assert sum("--resume" in call["argv"] for call in run.claude_calls()) == 1


def test_incomplete_claude_refresh_leaves_the_previous_pin(refresh_run):
    run = refresh_run
    credentials = run.claude_home / ".credentials.json"
    before = refresh_pin(run)
    calls = run.claude_calls()
    with subprocess.Popen([sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), *REFRESH_TURN],
                          env=run.env(FAKE_CLAUDE_REFRESH="1", FAKE_CLAUDE_MODE="hang"),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True) as caller:
        try:
            deadline = time.monotonic() + 15
            while sha(credentials) == before and caller.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            assert sha(credentials) != before
            assert run.team("login", expect=2) == {"error": "another login is running for this run"}
            os.killpg(caller.pid, signal.SIGKILL)
            assert caller.wait(timeout=5) == -signal.SIGKILL
        finally:
            if caller.returncode is None:
                try:
                    os.killpg(caller.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
    assert refresh_pin(run) == before
    assert run.mailbox().wake_marker(REFRESH_ENDPOINT).exists()
    [call] = run.claude_calls()[len(calls):]
    assert "--resume" in call["argv"]


def drop_fixture_codex_auth(run):
    """The sealed codex fake creates auth.json with O_CREAT|O_EXCL. A mixed plan runs that login before
    `claude auth login`, so a later team login exits before the Claude child and never writes the login gate.
    Drop only this fixture file. It is not the Claude credential pin."""
    auth = run.codex_home / "auth.json"
    if auth.is_symlink():
        raise AssertionError("refusing to remove a symlinked codex auth.json")
    if auth.is_file():
        auth.unlink()


def wait_for_gate(predicate, process=None, result=None):
    deadline = time.monotonic() + 15
    while not predicate():
        if process is not None and process.poll() is not None:
            result["stdout"], result["stderr"] = process.communicate(timeout=5)
            result["code"] = process.returncode
            raise AssertionError("the command exited %s before the gate: stdout=%r stderr=%r" % (
                result["code"], result["stdout"][-1500:], result["stderr"][-1500:]))
        assert time.monotonic() < deadline, "the fake did not reach the expected gate"
        time.sleep(0.01)


@contextmanager
def gated_refresh_command(run, words, variable, *, new_session=False):
    gate = run.tmp / variable
    release = gate.with_suffix(".release")
    result = {}
    argv = [sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), *words]
    with subprocess.Popen(argv, env=run.env(**{variable: str(gate)}), text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=new_session) as caller:
        try:
            wait_for_gate(gate.with_suffix(".ready").is_file, caller, result)
            yield caller, release, result
        finally:
            release.touch()
            if "code" not in result:
                result["stdout"], result["stderr"] = caller.communicate(timeout=35)
                result["code"] = caller.returncode


def test_orphan_claude_login_cannot_supply_an_observed_turn_pin(refresh_run):
    run = refresh_run
    credentials = run.claude_home / ".credentials.json"
    original = credentials.read_bytes()
    drop_fixture_codex_auth(run)
    with gated_refresh_command(run, ("login",), "FAKE_CLAUDE_LOGIN_GATE") as (caller, release, orphan):
        assert run.team("login", expect=2) == {"error": "another login is running for this run"}
        caller.kill()
        assert caller.wait(timeout=5) == -signal.SIGKILL
        drop_fixture_codex_auth(run)
        retry = subprocess.run([sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), "login"],
                               env=run.env(), capture_output=True, text=True, timeout=30)
        answer = json.loads(retry.stdout.splitlines()[-1])
        if retry.returncode == 0:
            accepted = refresh_pin(run)
            assert accepted == sha(credentials)
            with gated_refresh_command(run, REFRESH_TURN, "FAKE_CLAUDE_TURN_GATE") as (turn, _, result):
                assert turn.poll() is None
                release.touch()
                wait_for_gate(lambda: credentials.read_bytes() == original + b" ")
            assert (result["code"], refresh_pin(run)) == (3, accepted), result
            assert json.loads(result["stdout"].splitlines()[-1]) == {
                "error": "Claude refreshed credentials could not be validated"}
        else:
            assert (retry.returncode, answer) == (2, {"error": "another login is running for this run"})
            calls = run.claude_calls()
            assert run.team(*REFRESH_TURN, expect=2) == {"error": "a login is in progress"}
            assert run.claude_calls() == calls
            assert credentials.read_bytes() == original and CLAUDE not in state(run).get("logins", {})
    assert orphan["code"] == -signal.SIGKILL
    assert "Login successful." in orphan["stdout"] and credentials.read_bytes() == original + b" "
    assert run.team(*REFRESH_TURN, expect=2) == {"error": "Claude login must be recorded again with login"}
    run.team("login")
    before = refresh_pin(run)
    assert run.team(*REFRESH_TURN, FAKE_CLAUDE_REFRESH="1")["exit_code"] == 0
    assert refresh_pin(run) == sha(credentials) != before


def pending_login_pid(run):
    pids = [call["pid"] for call in run.claude_calls() if call["argv"][:2] == ["auth", "login"]]
    assert pids, "the login child did not start"
    return pids[-1]


def test_parent_only_login_loss_cannot_replace_the_observed_pin(refresh_run):
    """Kill only the login caller. Its child stays in that group and must not become the next pin."""
    run = refresh_run
    credentials = run.claude_home / ".credentials.json"
    original = credentials.read_bytes()
    drop_fixture_codex_auth(run)
    with gated_refresh_command(run, ("login",), "FAKE_CLAUDE_LOGIN_GATE", new_session=True) as (caller, release, orphan):
        group = os.getpgid(caller.pid)
        child = pending_login_pid(run)
        assert os.getpgid(child) == group
        os.kill(caller.pid, signal.SIGKILL)
        assert caller.wait(timeout=5) == -signal.SIGKILL
        assert os.getpgid(child) == group, "the login child died with the caller"
        drop_fixture_codex_auth(run)
        retry = subprocess.run([sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), "login"],
                               env=run.env(), capture_output=True, text=True, timeout=30)
        if retry.returncode == 0:
            accepted = refresh_pin(run)
            with gated_refresh_command(run, REFRESH_TURN, "FAKE_CLAUDE_TURN_GATE") as (turn, _, result):
                assert turn.poll() is None
                release.touch()
                wait_for_gate(lambda: credentials.read_bytes() == original + b" ")
            answer = json.loads(result["stdout"].splitlines()[-1])
            assert (result["code"], refresh_pin(run), answer.get("error")) == (
                3, accepted, "Claude refreshed credentials could not be validated"), (
                    result["code"], refresh_pin(run), accepted, sha(credentials), answer)
            assert refresh_pin(run) != sha(credentials)
        else:
            answer = json.loads(retry.stdout.splitlines()[-1])
            assert (retry.returncode, answer) == (2, {"error": "another login is running for this run"})
            assert run.team(*REFRESH_TURN, expect=2) == {"error": "a login is in progress"}
            assert credentials.read_bytes() == original and CLAUDE not in state(run).get("logins", {})
    assert orphan["code"] == -signal.SIGKILL
    if retry.returncode != 0:
        assert "Login successful." in orphan["stdout"] and credentials.read_bytes() == original + b" "
        assert run.team(*REFRESH_TURN, expect=2) == {"error": "Claude login must be recorded again with login"}
        run.team("login")
        before = refresh_pin(run)
        assert run.team(*REFRESH_TURN, FAKE_CLAUDE_REFRESH="1")["exit_code"] == 0
        assert refresh_pin(run) == sha(credentials) != before


@pytest.mark.skipif(os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"),
                    reason="requires descriptor-relative opens without symlink following")
def test_claude_login_lock_survives_first_import_with_wrapped_stat(tmp_path):
    script = """
import os
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, sys.argv[1])
original = os.stat
def wrapped_stat(*args, **kwargs):
    return original(*args, **kwargs)

os.stat = wrapped_stat
from hierarchy_claude_pin import ClaudeLoginPin

def refuse(message, **kwargs):
    raise ValueError(message)

pin = ClaudeLoginPin(refuse, ValueError, str)
run = SimpleNamespace(run=Path(sys.argv[2]))
def attempt():
    try:
        with pin.login_lock(run, lambda run: None):
            print("locked")
    except ValueError as exc:
        print(exc)

attempt()
os.stat = original
attempt()
"""
    child = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT / "tools"), str(tmp_path)],
                           capture_output=True, text=True, timeout=30)
    assert (child.returncode, child.stderr) == (0, "")
    assert child.stdout.splitlines() == ["locked", "locked"]


def test_claude_refresh_admission_refuses_without_descriptor_support(refresh_run, monkeypatch, capsys):
    run = refresh_run
    team_module()
    cli_environment(run, FAKE_CLAUDE_REFRESH="1")
    before = files(run.run), run.claude_calls()
    monkeypatch.setattr("hierarchy_claude_pin.claude_descriptor_supported", lambda: False)
    assert in_process(run, *REFRESH_TURN, capsys=capsys) == (
        2, {"error": "secure Claude login checks are unavailable on this platform"})
    assert (files(run.run), run.claude_calls()) == before


def test_root_refuses_a_claude_root_without_writing_and_up_still_starts_a_codex_team(make):
    run = make(CLAUDE, CODEX)
    run.team("init")
    before = files(run.run)

    answer = run.team("root", "--session", "root-session", expect=2)

    assert answer == {"error": "this team command binds a claude-code ROOT from T2(a) PR 6"}
    assert files(run.run) == before and run.mailbox().status()["bindings"]["pilot/root"] is None
    started = run.team("up", "--no-loop")
    assert [row["endpoint"] for row in started["roles"]] == ROLE_ORDER
    down = run.team("down")
    assert {row["endpoint"]: row["state"] for row in down["roles"]} == {e: "not_running" for e in ROLE_ORDER}


def test_up_refuses_a_claude_team_without_writing_and_root_binds_a_codex_root(make):
    run = make(CODEX, CLAUDE)
    run.team("init")
    assert run.team("root", "--session", "root-session")["endpoint"] == "pilot/root"
    before = files(run.run)

    for words in (("up",), ("up", "--no-loop")):
        assert run.team(*words, expect=2) == {"error": "this team command starts claude-code team roles from "
                                                       "T2(a) PR 6"}
    assert files(run.run) == before and not (run.base_dir / "team.json").exists()
    assert state(run)["up"] is None


# -- down -----------------------------------------------------------------------------------------------------------------

def test_down_purges_the_claude_home_only_with_this_runs_mark_and_copies_no_credentials(make):
    run = make(CLAUDE, CLAUDE)
    run.team("init")
    run.team("login")
    credentials = sha(run.claude_home / ".credentials.json")

    kept = run.team("down")
    assert kept["roles"] == [] and kept["claude_home"] == "kept" and "codex_home" not in kept

    mark = run.claude_home / MARK
    original = mark.read_bytes()
    mark.write_text(json.dumps({"run": str(run.tmp / "other"), "initiative": "other"}))
    assert run.team("down", "--purge-claude-home", expect=2) == {
        "error": "claude_home was kept: ownership record does not match this run"}
    mark.unlink()
    assert run.team("down", "--purge-claude-home", expect=2) == {
        "error": "claude_home was kept: it has no .aegis-team-run mark, so this run did not make it"}
    mark.write_bytes(original)
    transcript = run.claude_home / "projects" / "-tmp-project" / "session.jsonl"
    transcript.parent.mkdir(parents=True)
    transcript.write_text("{}\n")
    assert run.team("down", "--purge-claude-home", expect=2) == {
        "error": "claude_home was kept: projects/ holds transcripts, which down copies to evidence from T2(a) PR 6"}
    assert transcript.is_file()
    shutil.rmtree(run.claude_home / "projects")

    purged = run.team("down", "--purge-claude-home")
    assert purged["claude_home"] == "purged" and not run.claude_home.exists()
    assert run.team("down", "--purge-claude-home")["claude_home"] == "already_purged"
    assert_no_secrets(run, credentials)


@pytest.mark.parametrize("case,error", [
    ("claude-mark", "claude_home was kept: ownership record does not match this run"),
    ("claude-projects", "claude_home was kept: projects/ holds transcripts, which down copies to evidence from T2(a) PR 6"),
    ("codex-mark", "codex_home was kept: ownership record does not match this run"),
    ("codex-sessions", "codex_home was kept: the copy of sessions/session.jsonl in evidence/codex-sessions does not match it"),
])
def test_both_purges_are_validated_before_either_home_is_deleted(make, case, error):
    run = make()
    run.team("init")
    if case.endswith("mark"):
        home = run.claude_home if case.startswith("claude") else run.codex_home
        (home / MARK).write_text(json.dumps({"run": "other", "initiative": "pilot"}))
    elif case == "claude-projects":
        projects = run.claude_home / "projects"
        projects.mkdir()
        (projects / "session.jsonl").write_bytes(b"transcript\n")
    else:
        sessions = run.codex_home / "sessions"
        sessions.mkdir()
        (sessions / "session.jsonl").write_bytes(b"transcript\n")
        run.team("down")
        (run.evidence / "codex-sessions" / "session.jsonl").write_bytes(b"bad copy\n")
    before = files(run.codex_home), files(run.claude_home)
    assert run.team("down", "--purge-codex-home", "--purge-claude-home", expect=2) == {"error": error}
    assert run.codex_home.is_dir() and run.claude_home.is_dir()
    assert (files(run.codex_home), files(run.claude_home)) == before


@pytest.mark.parametrize("host,flag", [(CLAUDE, "--purge-codex-home"), (CODEX, "--purge-claude-home")])
def test_a_purge_flag_for_an_unused_host_is_refused_before_teardown(make, host, flag):
    run = make(host, host)
    run.team("init")
    before = files(run.run)
    assert run.team("down", flag, expect=2) == {"error": "%s requires a plan that uses %s" %
                                               (flag, CODEX if host == CLAUDE else CLAUDE)}
    assert files(run.run) == before


def test_both_homes_are_purged_when_both_preconditions_pass(make):
    run = make()
    run.team("init")
    answer = run.team("down", "--purge-codex-home", "--purge-claude-home")
    assert answer["codex_home"] == answer["claude_home"] == "purged"
    assert not run.codex_home.exists() and not run.claude_home.exists()


# -- Codex-only runs ------------------------------------------------------------------------------------------------------

@pytest.mark.xfail(strict=True, reason="T2(a) follow-up: Codex-only run folder destination check")
def test_codex_only_run_destinations_must_not_write_into_an_owner_tree(make):
    run = make(CODEX, CODEX)
    owner = run.home / ".claude"
    owner.mkdir()
    run.run.symlink_to(owner)
    run.config["codex_home"] = str(run.tmp / "isolated-codex")
    run.save()
    answer = run.team("init", expect=2)
    assert list(owner.iterdir()) == []
    assert "error" in answer


@pytest.mark.parametrize("schema", ["v1", "v2"])
def test_a_codex_only_run_ignores_claude_and_writes_what_it_wrote_before(make, schema):
    run = make(v1=True)
    if schema == "v2":
        run.config.update(schema=V2, hosts={"root": CODEX, "team": CODEX})
        run.save()
    # No claude on PATH, every Claude billing variable set, and a CLAUDE_CONFIG_DIR that is not <run>/claude-home.
    for name in BILLING:
        run.monkeypatch.setenv(name, "fixture")
    elsewhere = str(run.tmp / "elsewhere")
    run.monkeypatch.setenv("CLAUDE_CONFIG_DIR", elsewhere)

    assert run.team("init", CLAUDE_CONFIG_DIR=elsewhere)["ran"] == INIT_RAN
    detail = state(run)["init"]["steps"]["codex-home"]
    assert set(detail) == {"at", "codex_home"} and detail["codex_home"] == str(run.codex_home)
    assert not (run.run / "claude-home").exists()

    login = run.team("login", CLAUDE_CONFIG_DIR=elsewhere)
    assert login == json.loads((run.evidence / "login.json").read_text(encoding="utf-8")) == {
        "codex_home": str(run.codex_home), "auth_sha256": sha(run.codex_home / "auth.json"),
        "entries": [MARK, "auth.json", "log"]}
    assert not (run.evidence / "login-claude.json").exists()

    team = team_module()
    parsed = team.Run(str(run.config_path))
    assert team.child_env(parsed)["CLAUDE_CONFIG_DIR"] == elsewhere, "left as the shell has it"
    loop = team.start_loop(parsed)
    environ = proc_environ(loop["pid"])
    assert environ["CLAUDE_CONFIG_DIR"] == elsewhere
    assert (run.evidence / "loop-environ.txt").read_text() == "CODEX_HOME=%s\nPATH=%s\n" % (run.codex_home,
                                                                                           environ["PATH"])
    down = run.team("down", CLAUDE_CONFIG_DIR=elsewhere)
    assert down["loop"]["state"] == "stopped" and down["codex_home"] == "kept" and "claude_home" not in down


def expected_root_probe_argv(run):
    return [run.config["recipes"]["python"], "-I", "-B", str(run.base_dir / "runtime-source.py"), "--provision",
            str(run.base_dir / "provision.json"), "--entry", str(run.source / "tools/hierarchy_mailbox_mcp.py"),
            "--", "--root", str(run.base_dir / "mailbox"), "serve", "--endpoint", "pilot/root",
            "--host", "codex-cli", "--session", "root-session", "--generation", "1", "--lifecycle",
            str(run.run / "lifecycle"), "--actor", "root-1", "--loop-state", str(run.run / "loop"),
            "--evidence", str(run.evidence)]


def expected_no_plan_root(run):
    """ROOT's measured result, with the fixture's own paths."""
    tools = ["root_decide", "team_status", "team_pending", "team_request"]
    python, *args = expected_root_probe_argv(run)
    settings = ",".join('%s={approval_mode="approve"}' % name for name in tools)
    config = ("mcp_servers={aegis_decision={command=%s,args=%s,required=true,enabled_tools=%s,tools={%s}}}"
              % (json.dumps(python), json.dumps(args), json.dumps(tools), settings))
    return {"connection": str(run.base_dir / "connections/pilot%2Froot-g1.json"), "endpoint": "pilot/root",
            "generation": 1, "mcp_config": config, "session": "root-session", "tools": tools}


def expect_child_path(actual, expected):
    matches = actual.get("PATH") == expected.get("PATH")
    assert matches, "child PATH differs from the fixture PATH"


def test_no_plan_path_oracle_detects_stripped_entry():
    parent = {"PATH": os.pathsep.join(("/fixture/bin", "."))}
    child = {"PATH": "/fixture/bin"}
    expect_child_path(parent, parent)
    with pytest.raises(AssertionError, match="child PATH differs from the fixture PATH"):
        expect_child_path(child, parent)


def observe_root_git(run):
    directory = run.tmp / "historical-git"
    directory.mkdir()
    executable, log = directory / "git", directory / "argv.jsonl"
    original = str((run.bin / "git").resolve())
    executable.write_text(
        "#!%s\nimport json, os, sys\nfrom pathlib import Path\n"
        "with Path(%r).open('a', encoding='utf-8') as stream:\n    stream.write(json.dumps(sys.argv) + '\\n')\n"
        "os.execv(%r, [%r, *sys.argv[1:]])\n" % (sys.executable, str(log), original, original), encoding="utf-8")
    executable.chmod(0o777)
    source = git(run.source, "rev-parse", "HEAD")
    prefix = [str(executable), "--no-optional-locks", "--no-replace-objects",
              "-c", "core.fsmonitor=false", "-c", "protocol.allow=never"]
    commands = [
        ["rev-parse", "--show-toplevel", "HEAD", "HEAD^{tree}"], ["ls-files", "-v", "-z"],
        ["diff-index", "--cached", "--name-only", source, "--"], ["ls-files", "--others", "-z"],
        ["ls-tree", "-r", "-z", source], ["cat-file", "--batch"],
    ]
    return executable, log, [prefix + command for command in commands] * 3


@pytest.mark.parametrize("condition", ["ordinary", "dot-path", "missing-path", "project-source", "git-trust",
                                       "default-path", "probe-failure"])
def test_no_plan_root_bytes_and_path_lookup(make, capsys, condition):
    run = make(v1=True)
    if condition == "project-source":
        target = run.source / "tests/test_app.py"
        target.parent.mkdir()
        shutil.copyfile(run.project / "tests/test_app.py", target)
        git(run.source, "add", "tests/test_app.py")
        git(run.source, "commit", "-qm", "fixture project and source")
        run.project = run.source
        run.base = git(run.project, "rev-parse", "HEAD")
        run.config.update(project=str(run.project), base=run.base)
        run.save()
    prepare_no_plan(run, capsys, ready=False)
    env = no_plan_parent_environment(run)
    tool = no_plan_tool()
    observed = []
    if condition == "dot-path":
        env["PATH"] += os.pathsep + "."
    elif condition == "missing-path":
        env["PATH"] += os.pathsep + str(run.tmp / "absent")
    elif condition == "git-trust":
        executable, git_log, git_argv = observe_root_git(run)
        env["PATH"] = str(executable.parent) + os.pathsep + env["PATH"]
    for name, value in env.items():
        run.monkeypatch.setenv(name, value)
    if condition == "default-path":
        env.pop("PATH")
        fixture_default = os.pathsep.join((str(run.bin), os.defpath))
        tool.os = types.SimpleNamespace(**{**vars(os), "environ": env, "defpath": fixture_default})
    git_lookups = []

    def which(program, path=None, **options):
        if condition == "default-path" and path is None:
            path = fixture_default
        found = shutil.which(program, path=path, **options)
        if program == "git":
            git_lookups.append(found)
        return found

    tool.shutil = types.SimpleNamespace(**{**vars(shutil), "which": which})
    expected_env = expected_no_plan_environment(run, env)

    def execute(argv, **kwargs):
        frames = kwargs.get("input")
        if isinstance(frames, str) and "tools/list" in frames:
            observed.append("PATH" in kwargs["env"])
            expect_child_argv(argv, expected_root_probe_argv(run))
            expect_child_path(kwargs["env"], env)
            expect_child_environment(kwargs["env"], expected_env)
            if condition == "probe-failure":
                raise OSError("fixture: ROOT tool probe refused")
        return subprocess.run(argv, **kwargs)

    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    before = command_bytes(run)
    result = no_plan_main(tool, run, capsys, "root", "--session", "root-session")
    if condition == "probe-failure":
        assert result == (3, cli_json({"error": "fixture: ROOT tool probe refused"}), b"")
        assert state(run)["root"] is None
        expect_receipts(run, before, ("root", 3))
    else:
        assert result == (0, cli_json(expected_no_plan_root(run)), b"")
        assert run.mailbox().current_binding("pilot/root")["session"] == "root-session"
        expect_receipts(run, before, ("root", 0))
    assert observed == [condition != "default-path"]
    assert git_lookups == [str(executable if condition == "git-trust" else run.bin / "git")]
    if condition == "git-trust":
        assert [json.loads(row) for row in git_log.read_text(encoding="utf-8").splitlines()] == git_argv


def test_no_plan_status_keeps_json_bytes_with_malformed_pid(make, capsys):
    run = make(v1=True)
    prepare_no_plan(run, capsys)
    (run.run / "loop.pid").write_bytes(b"garbage\n")
    roles = {}
    for endpoint in ROLE_ORDER:
        [record] = (run.base_dir / "launches" / endpoint.replace("/", "%2F")).glob("*.json")
        launch = json.loads(record.read_bytes())
        roles[endpoint] = {
            "binding": {"host": "codex-cli", "generation": 1, "session": launch["session"]},
            "last": {"action": "start", "state": "bound", "at": launch["at"]}, "records": 1,
        }
    root = expected_no_plan_root(run)
    del root["endpoint"]
    root["at"] = state(run)["root"]["at"]
    # The genuine historical prefix leaves 21 evidence files after up.
    expected = {
        "schema": "aegis.team-run-status/v1", "run": str(run.run), "initiative": "pilot",
        "init": {"complete": True, "next_step": None}, "root": root, "roles": roles,
        "loop": {"state": "not_running", "pid": None, "pid_alive": False}, "pending": [],
        "team": {
            "schema": "aegis.team-status/v1", "content_trust": "untrusted_data", "execution_enabled": False,
            "requests": [], "pending": [], "delegated_decisions": [],
            "holds_by_act": {"owner": [], "root": [], "router": []},
            "evidence": {"directory": str(run.evidence), "files": 21, "present": True, "sha256sums": None, "listed": None},
            "loop": {"state": "absent", "pass_id": None, "interval": None, "finished_at": None,
                     "current_step": None, "step_started_at": None},
        },
    }
    before = command_bytes(run)
    expect_cli(no_plan_cli(run, "status"), 0, expected)
    expect_receipts(run, before)


def test_no_plan_turn_keeps_inherited_environment(make, capsys):
    run = make(v1=True)
    prepare_no_plan(run, capsys)
    inherited = {"HTTPS_PROXY": "http://fixture.invalid:8080", "SSL_CERT_FILE": "/fixture-ca.pem",
                 "LEGACY_OWNER_SETTING": "fixture-value", "AWS_PROFILE": "fixture-profile",
                 "AWS_REGION": "fixture-region", "CLAUDECODE": "fixture", "CLAUDE_PID": "1234",
                 "CLAUDE_CODE_SESSION_TOKEN": "fixture", "GROQ_API_KEY": "fixture", "SSH_AUTH_SOCK": "/fixture.sock",
                 "WRAP_SECRET": "fixture"}
    for key, value in run.env(**inherited).items():
        run.monkeypatch.setenv(key, value)
    expected = dict(os.environ, CODEX_HOME=str(run.codex_home), PYTHONDONTWRITEBYTECODE="1")
    tool = no_plan_tool()
    observed = []

    def execute(argv, **kwargs):
        received = kwargs["env"]
        # Report differences by variable name so a failure never prints inherited values.
        observed.append(sorted(key for key in expected.keys() | received.keys() if received.get(key) != expected.get(key)))
        return subprocess.run(argv, **kwargs, timeout=30)

    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    before = command_bytes(run)
    assert no_plan_main(tool, run, capsys, "turn", REVIEWER, "Check in.") == (
        0, cli_json(role_turn_result(run)), b"")
    assert observed == [[]]
    expect_receipts(run, before, ("turn", 0))


def test_no_plan_turn_below_symlinked_parent(make, capsys):
    run = make(v1=True)
    run.config["lanes"] = [{"id": "review", "kind": "reviewer"}]
    run.save()
    prepare_no_plan(run, capsys)
    alias = run.tmp / "temporary-alias"
    symlink_or_skip(run.tmp, alias, target_is_directory=True)
    saved = state(run)
    state_path = run.run / "team-state.json"
    marker = run.mailbox().wake_marker(REVIEWER)
    expected = role_turn_result(run)
    log = Path(expected["log"])
    child_log = run.tmp / "alias-turn.jsonl"
    words = ("turn", REVIEWER, "Check in.")

    run.config["run"] = str(alias / run.run.name)
    run.save()
    saved["custody"]["run"] = run.config["run"]
    state_path.write_bytes(cli_json(saved))
    before = command_bytes(run)
    expect_cli(no_plan_cli(run, *words, FAKE_CODEX_LOG=str(child_log)), 2,
               {"error": "symlink paths are not supported: " + str(alias)})
    expect_receipts(run, before, ("turn", 2))
    assert state_path.read_bytes() == cli_json(saved)
    assert not child_log.exists() and not log.exists() and not marker.exists()

    # Keep control files on their canonical path and alias only the Codex home.
    run.config.update(run=str(run.run), codex_home=str(alias / run.codex_home.relative_to(run.tmp)))
    run.save()
    saved["custody"].update(run=run.config["run"], codex_home=run.config["codex_home"])
    state_path.write_bytes(cli_json(saved))
    before = command_bytes(run)
    expect_cli(no_plan_cli(run, *words, FAKE_CODEX_LOG=str(child_log)), 0, expected)
    expect_receipts(run, before, ("turn", 0))
    [call] = child_log.read_text(encoding="utf-8").splitlines()
    assert Path(run.config["codex_home"]) in Path(json.loads(call)["rollout"]).parents
    assert log.is_file() and not marker.exists()
    assert not (run.run / ".state.lock").exists()


@pytest.mark.parametrize("name", ["custody", "claude-tree", "passwd-tree", "missing-passwd"])
def test_no_plan_historical_home_names(make, capsys, name):
    run = make(v1=True)
    homes = {"custody": run.run / ".owner-custody", "claude-tree": run.home / ".claude" / "legacy-codex",
             "passwd-tree": run.tmp / "passwd-home" / ".codex" / "legacy-codex"}
    if name in homes and name != "custody":
        run.codex_home = homes[name]
        run.config["codex_home"] = str(run.codex_home)
        run.save()
    prepare_no_plan(run, capsys, ready=False)
    if name == "custody":
        run.codex_home = run.codex_home.rename(homes[name])
        run.config["codex_home"] = str(run.codex_home)
        run.save()
        saved = state(run)
        saved["custody"]["codex_home"] = str(run.codex_home)
        (run.run / "team-state.json").write_bytes(cli_json(saved))
    tool = no_plan_tool()
    if name == "missing-passwd":
        tool.os = types.SimpleNamespace(**{**vars(os), "getuid": lambda: 2147483646})
    elif name == "passwd-tree":
        tool.owner_homes = lambda _kind: [run.home / ".codex", run.tmp / "passwd-home" / ".codex"]
    before = command_bytes(run)
    expected = ("team pilot at %s\ninit: complete\nloop: not_running\npending ROOT decisions: none\n" % run.run).encode()
    assert no_plan_main(tool, run, capsys, "status", "--text") == (0, expected, b"")
    expect_receipts(run, before)
    assert run.team("down")["codex_home"] == "kept"
    assert run.codex_home.is_dir() and not (run.codex_home / "plan-issued.json").exists()


@pytest.mark.parametrize("condition", ["ordinary", "dot-path", "project-source", "project-controls"])
def test_no_plan_historical_front_door_can_continue_init(make, capsys, condition):
    run = make(v1=True)
    if condition == "project-source":
        target = run.source / "tests/test_app.py"
        target.parent.mkdir()
        shutil.copyfile(run.project / "tests/test_app.py", target)
        git(run.source, "add", "tests/test_app.py")
        git(run.source, "commit", "-qm", "fixture project and source")
        run.project = run.source
        run.base = git(run.project, "rev-parse", "HEAD")
        run.config.update(project=str(run.project), base=run.base)
    elif condition == "project-controls":
        (run.project / ".gitignore").write_text("run/\n", encoding="utf-8")
        git(run.project, "add", ".gitignore")
        git(run.project, "commit", "-qm", "fixture ignored run directory")
        run.run = run.project / "run"
        run.codex_home = run.tmp / "historical-codex-home"
        run.base = git(run.project, "rev-parse", "HEAD")
        run.config.update(run=str(run.run), codex_home=str(run.codex_home), base=run.base)
    run.save()
    tool = historical_prefix(run, capsys)
    profile = run.base_dir / "profiles/pilot%2Ffront-door-g1.wake.json"
    front = profile.read_bytes()
    assert json.loads(front)["cwd"] == str(run.run)
    phase = ["policy", "lifecycle", "slots", "worktrees", "leases", "checkouts", "preflight"]
    path = os.environ["PATH"] + os.pathsep + "." if condition == "dot-path" else os.environ["PATH"]
    env = run.env(PATH=path)
    calls = []

    def execute(argv, **kwargs):
        child_env = kwargs.get("env")
        expect_child_path(os.environ if child_env is None else child_env, env)
        calls.append(argv[0])
        return subprocess.run(argv, **kwargs)

    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    before = command_bytes(run)
    with run.monkeypatch.context() as parent:
        for name, value in env.items():
            parent.setenv(name, value)
        observed = no_plan_main(tool, run, capsys, "init", "--continue")
    expected = {"init": "complete", "ran": phase, "run": str(run.run), "evidence": str(run.evidence),
                "next": "login, then root --session <your ROOT session>, then up"}
    assert observed == (0, cli_json(expected), b"")
    assert calls
    expect_receipts(run, before, ("init", 0))
    assert profile.read_bytes() == front
    assert not (run.base_dir / "host-plan.json").exists()
    expect_cli(no_plan_cli(run, "login"), 0, {
        "auth_sha256": "419f41d32974a39a5c8135b509db4f998e55d6e8eca10f7d542deac6eef10db1",
        "codex_home": str(run.codex_home), "entries": [MARK, "auth.json", "log"],
    }, prefix=b"Successfully logged in\n")
    expect_cli(no_plan_cli(run, "root", "--session", "root-session"), 0, expected_no_plan_root(run))


# -- owner-state saves keep concurrent work in another slot -------------------------------------------------------------

BUSY = "another team command is running for this run"


def install_hierarchy_subprocess(monkeypatch, run):
    """Point hierarchy_team at one subprocess stand-in. The process-wide module is left in place."""
    monkeypatch.setattr("hierarchy_team.subprocess", types.SimpleNamespace(
        run=run, Popen=subprocess.Popen, DEVNULL=subprocess.DEVNULL, STDOUT=subprocess.STDOUT,
        PIPE=subprocess.PIPE, SubprocessError=subprocess.SubprocessError,
        TimeoutExpired=subprocess.TimeoutExpired, CalledProcessError=subprocess.CalledProcessError))


def install_hierarchy_write(monkeypatch, write):
    """Point hierarchy_team at one state writer. The writer still publishes through os.replace."""
    monkeypatch.setattr("hierarchy_team.write_atomic", write)


def public_result(run, *words, **extra):
    """Run one public command in a child and return its exit, JSON object and stderr."""
    proc = subprocess.run([sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), *words],
                          capture_output=True, text=True, timeout=600, env=run.env(**extra))
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    answer = json.loads(lines[-1]) if lines else {}
    return proc.returncode, answer, proc.stderr


def failed_claude_login(result):
    code, answer, errors = result
    assert (code, errors) == (3, "fake claude: login failed\n"), answer
    assert answer["error"] == "claude auth login exited 1"
    return answer


# A concurrent command can finish on the old implementation or block on the publishing
# writer's lock. Observe lock contention in the child without replacing process globals.
COMPETING_WRITER = r'''
import fcntl, runpy, sys
from pathlib import Path
_, event, *sys.argv = sys.argv
def observe(name, args):
    if name == "fcntl.flock" and args[1] == fcntl.LOCK_EX:
        try:
            fcntl.flock(args[0], fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            Path(event).touch()
sys.addaudithook(observe)
runpy.run_path(sys.argv[0], run_name="__main__")
'''


def up_with_writer(run, monkeypatch, capsys, phase, words, check, **extra):
    cli_environment(run)
    children = []

    def compete():
        event = run.tmp / "writer-blocked"
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", COMPETING_WRITER, str(event),
                                  str(TEAM), "--config", str(run.config_path), *words],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=run.env(**extra))
        children.append(child)
        deadline = time.monotonic() + 30
        while child.poll() is None and not event.exists():
            assert time.monotonic() < deadline, "writer neither finished nor reached the state lock"
            time.sleep(0.02)

    if phase in ("pid", "start"):
        injected = after_first_launcher(monkeypatch, lambda: check(public_result(run, *words, **extra)))
    else:
        injected = on_state_write(monkeypatch, run.run / "team-state.json", compete, require_up=True)
    try:
        code, answer = in_process(run, "up", "--no-loop", capsys=capsys)
        for child in children:
            stdout, errors = child.communicate(timeout=30)
            assert stdout, errors
            check((child.returncode, json.loads(stdout.splitlines()[-1]), errors))
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=10)
    return injected, code, answer


def after_first_launcher(monkeypatch, action):
    """Run action once, after the first launcher start returns and before up saves state."""
    original, injected = team_module().subprocess.run, []

    def launched(argv, *args, **kwargs):
        result = original(argv, *args, **kwargs)
        words = [str(word) for word in argv]
        if (not injected and "start" in words and
                any(word.endswith("hierarchy_launcher.py") for word in words)):
            injected.append(True)
            action()
        return result

    install_hierarchy_subprocess(monkeypatch, launched)
    return injected


def on_state_write(monkeypatch, state_path, action, require_up=False):
    """Run action once, inside the state write and before that write lands."""
    original, injected = team_module().write_atomic, []

    def write(path, raw):
        if Path(path) == state_path and not injected:
            payload = json.loads(raw)
            if (not require_up) or (isinstance(payload, dict) and payload.get("up")):
                injected.append(True)
                action()
        return original(path, raw)

    install_hierarchy_write(monkeypatch, write)
    return injected


@pytest.mark.parametrize("phase", ["pid", "finish"])
def test_model_state_saves_preserve_a_concurrent_failed_login(make, monkeypatch, capsys, phase):
    """A startup or completion save must not put a login back after that login has failed."""
    run = make(CLAUDE, CODEX)
    run.team("init")
    run.team("login")
    assert CLAUDE in state(run)["logins"]
    # The fake Codex login creates its own fixture exclusively on every mixed login.
    (run.codex_home / "auth.json").unlink()
    injected, code, answer = up_with_writer(run, monkeypatch, capsys, phase, ("login",), failed_claude_login,
                                            FAKE_CLAUDE_LOGIN="fail")
    assert injected == [True]
    assert code == 0, answer
    assert CLAUDE not in state(run).get("logins", {}), "a model state save restored the rejected login"
    assert [row["endpoint"] for row in answer["roles"]] == ROLE_ORDER


@pytest.mark.parametrize("phase", ["start", "final_reload"])
def test_up_keeps_root_bound_during_role_start(make, monkeypatch, capsys, phase):
    """ROOT bound while roles start, or while up publishes state, is still bound afterwards."""
    run = make(CODEX, CODEX)
    run.team("init")
    run.team("login")
    session = "root-during-up"

    def bind(result):
        code, answer, errors = result
        assert (code, errors) == (0, ""), answer
        assert answer["session"] == session

    injected, code, answer = up_with_writer(run, monkeypatch, capsys, phase, ("root", "--session", session), bind)
    assert injected == [True]
    assert code == 0, answer
    current = state(run)
    assert current["root"] is not None, "up overwrote the ROOT binding saved during role startup"
    assert current["root"]["session"] == session
    assert current["up"]["roles"] == [row["endpoint"] for row in answer["roles"]]
    assert not (run.run / ".state.lock").exists()


@pytest.mark.parametrize("changed", ["id", "pid", "session"])
def test_completion_never_discards_a_different_unresolved_operation(make, monkeypatch, capsys, changed):
    """Completion may publish its own slot. A different slot changed underneath it stays as changed."""
    run = make(CODEX, CODEX)
    run.team("init")
    run.team("login")
    original = run.team("root", "--session", "root-original")
    assert original["session"] == "root-original"
    replacement = "root-" + changed
    cli_environment(run)

    def rebind():
        import hierarchy_handoff
        mailbox = run.mailbox()
        brief = mailbox.root.parent / "brief.md"
        brief.write_bytes(b"Continue the ROOT session during role startup.\n")
        entry = {"root": str(mailbox.root), "endpoint": "pilot/root",
                 "briefs": [{"path": str(brief), "sha256": sha(brief)}], "completed_checks": ["outgoing stopped"]}
        spec = run.write("handoff.json", {
            "schema": hierarchy_handoff.SPEC_SCHEMA, "host": CODEX, "session": replacement,
            "outgoing_stopped": True, "entries": [entry]})
        result = hierarchy_handoff.run(spec)
        assert result["ok"], result
        assert mailbox.acknowledge_handoff(result["entries"][0]["acknowledge"])["ready"]
        code, answer, errors = public_result(run, "root", "--session", replacement)
        assert (code, errors) == (0, ""), answer
        assert answer["session"] == replacement

    injected = after_first_launcher(monkeypatch, rebind)
    code, answer = in_process(run, "up", "--no-loop", capsys=capsys)
    assert injected == [True]
    assert code == 0, answer
    current = state(run)
    assert current["root"]["session"] == replacement
    assert current["root"]["session"] != "root-original"
    assert current["up"]["roles"] == [row["endpoint"] for row in answer["roles"]]


@pytest.mark.parametrize("phase", ["intent", "pid"])
def test_codex_up_cannot_overwrite_an_owner_operation(make, monkeypatch, capsys, phase):
    """While a governed owner command is in its model call, up is refused and the ROOT slot stays."""
    run = make(CODEX, CODEX)
    run.ready("--no-loop")
    run.team("request", "feature-1", "--file", str(run.write("request.json", run.request())))
    assert state(run)["root"]["session"] == "root-session"
    cli_environment(run)
    module = team_module()
    original, competing = module.subprocess.run, []

    def compete(argv, *args, **kwargs):
        words = [str(word) for word in argv]
        owner = words[:1] == ["codex"] and "exec" in words and "resume" in words
        if owner and phase == "intent" and not competing:
            competing.append(public_result(run, "up", "--no-loop"))
        result = original(argv, *args, **kwargs)
        if owner and phase == "pid" and not competing:
            competing.append(public_result(run, "up", "--no-loop"))
        return result

    install_hierarchy_subprocess(monkeypatch, compete)
    code, answer = in_process(run, "approve", "feature-1", "--reason", "agreed", capsys=capsys)
    assert code == 0, answer
    assert len(competing) == 1
    up_code, up_answer, up_errors = competing[0]
    assert (up_code, up_answer, up_errors) == (2, {"error": BUSY}, "")
    assert state(run)["root"]["session"] == "root-session"
    assert not (run.run / ".state.lock").exists()


def test_initial_codex_state_writer_also_holds_the_operation_lock(make, monkeypatch, capsys):
    """The first governed state save excludes a second init, and it does not leave a state lock file."""
    run = make(CODEX, CODEX)
    competing = []

    def compete():
        competing.append(public_result(run, "init"))

    injected = on_state_write(monkeypatch, run.run / "team-state.json", compete)
    code, answer = in_process(run, "init", capsys=capsys)
    assert injected == [True]
    assert len(competing) == 1
    init_code, init_answer, init_errors = competing[0]
    assert (init_code, init_answer, init_errors) == (2, {"error": BUSY}, "")
    assert code == 0, answer
    assert not (run.run / ".state.lock").exists()


def test_down_preserves_concurrent_root_with_plan_but_no_issued_marker(make, monkeypatch, capsys):
    """A valid plan still governs teardown when the completed state lacks its issuance marker."""
    run = make(CODEX, CLAUDE)
    assert run.team("init")["init"] == "complete"
    initial = state(run)
    assert initial["root"] is None
    assert initial["host_plan_issued"] is True
    del initial["host_plan_issued"]
    (run.run / "team-state.json").write_bytes(cli_json(initial))
    assert (run.base_dir / "host-plan.json").is_file()
    cli_environment(run)
    original = team_module().claude_state_lock
    competing = []

    def before_lock(owner):
        # down has loaded its snapshot but has yet to publish started_at.
        if not competing:
            result = public_result(run, "root", "--session", "root-during-down")
            competing.append((result, state(run)["root"]))
        return original(owner)

    monkeypatch.setattr("hierarchy_team.claude_state_lock", before_lock)
    code, answer = in_process(run, "down", capsys=capsys)
    assert code == 0, answer
    assert len(competing) == 1
    (root_code, binding, errors), published = competing[0]
    saved = state(run)
    assert saved["down"]["done"]["last"]
    if root_code == 0:
        assert errors == "" and binding["session"] == "root-during-down"
        assert published is not None
        assert published["session"] == binding["session"]
        assert published["generation"] == binding["generation"]
        assert saved["root"] == published, "down discarded the ROOT binding published before its first state save"
    else:
        assert (root_code, binding, errors) == (2, {"error": BUSY}, "")
        assert published is None and saved["root"] is None
        assert not run.mailbox().bindings("pilot/root")
        assert not (run.evidence / "root-binding.json").exists()


def init_after_entry(make, monkeypatch, capsys, *, historical=False):
    """Finish public init after the first read, leaving the caller its actual absent snapshot."""
    from aegis_core import storage_confined

    if not storage_confined.descriptor_supported():
        pytest.skip("requires descriptor-relative opens without symlink following")
    run = make(CODEX, CODEX, v1=historical)
    run.config["lanes"] = [{"id": "review", "kind": "reviewer"}]
    run.config["preflight"] = {"recipes": [], "expect": {}}
    run.save()
    cli_environment(run)
    original, initialized = team_module().load_state, []

    def load(owner):
        snapshot = original(owner)
        if not initialized:
            assert snapshot is None
            if historical:
                prepare_no_plan(run, capsys, ready=False)
                assert "host_plan_issued" not in state(run)
            else:
                assert run.team("init")["init"] == "complete"
                plan = json.loads((run.base_dir / "host-plan.json").read_bytes())
                assert (plan["root"], plan["team"], plan["config_sha256"]) == (CODEX, CODEX, sha(run.config_path))
                assert state(run)["host_plan_issued"] is True
            initialized.append(files(run.run))
        return snapshot

    monkeypatch.setattr("hierarchy_team.load_state", load)
    return run, initialized


def assert_published_slot(command, answer, saved):
    slot = saved[command]
    assert slot, f"{command} succeeded but its state was lost"
    if command == "down":
        assert slot["started_at"] and slot["done"]["last"]
        assert answer["codex_home"] == "kept"
    elif command == "root":
        assert slot["session"] == answer["session"] == "root-after-init"
        assert slot["at"] and {**slot, "endpoint": "pilot/root"} == {**answer, "at": slot["at"]}
    else:
        assert slot["at"] and slot["loop"] == answer["loop"] == {"state": "not_started", "reason": "--no-loop"}
        assert slot["roles"] == [row["endpoint"] for row in answer["roles"]] == ROLE_ORDER[:-1]


def check_writer_after_init(make, monkeypatch, capsys, command):
    """Let a second public command finish or reach lock contention before the first save lands."""
    from concurrent.futures import ThreadPoolExecutor

    run, initialized = init_after_entry(make, monkeypatch, capsys)
    words = {"root": ("root", "--session", "root-after-init"), "up": ("up", "--no-loop"), "down": ("down",)}
    other = "up" if command == "root" else "root"
    blocked = run.tmp / "writer-blocked"
    observations = []

    def compete():
        before = files(run.run)
        current = state(run)
        assert current[other] is None and "started_at" not in current["down"]
        argv = [sys.executable, "-I", "-B", "-c", COMPETING_WRITER, str(blocked),
                str(TEAM), "--config", str(run.config_path), *words[other]]
        competing = pool.submit(subprocess.run, argv, capture_output=True, text=True, env=run.env(), timeout=60)
        deadline = time.monotonic() + 60
        while not competing.done() and not blocked.exists():
            assert time.monotonic() < deadline, "writer neither finished nor reached the state lock"
            time.sleep(0.02)
        published = None
        if competing.done():
            result = competing.result()
            if result.returncode == 0:
                current = state(run)
                assert_published_slot(other, json.loads(result.stdout), current)
                published = current[other]
            else:
                assert files(run.run) == before
        observations.append((competing, published))

    with ThreadPoolExecutor(max_workers=1) as pool:
        injected = on_state_write(monkeypatch, run.run / "team-state.json", compete)
        code, answer = in_process(run, *words[command], capsys=capsys)
    assert len(initialized) == 1
    if code == 2:
        assert answer in ({"error": BUSY}, {"error": "init has not completed; run init first"})
        assert not injected and files(run.run) == initialized[0]
        return
    assert code == 0, answer
    assert injected == [True]
    saved = state(run)
    assert_published_slot(command, answer, saved)
    [(competing, published)] = observations
    result = competing.result()
    if result.returncode == 2:
        assert (json.loads(result.stdout), result.stderr) == ({"error": BUSY}, "")
        assert saved[other] is None
        endpoints = ["pilot/root"] if other == "root" else ROLE_ORDER[:-1]
        assert all(not run.mailbox().bindings(endpoint) for endpoint in endpoints)
        assert not (run.evidence / ("root-binding.json" if other == "root" else "up-roles.json")).exists()
    else:
        assert (result.returncode, result.stderr) == (0, ""), result.stdout
        if published is not None:
            assert saved[other] == published, f"{command} discarded the concurrent {other} save"
        assert_published_slot(other, json.loads(result.stdout), saved)


def test_down_keeps_concurrent_root_when_init_completes_after_entry(make, monkeypatch, capsys):
    check_writer_after_init(make, monkeypatch, capsys, "down")


def test_root_keeps_concurrent_up_when_init_completes_after_entry(make, monkeypatch, capsys):
    check_writer_after_init(make, monkeypatch, capsys, "root")


def test_up_keeps_concurrent_root_when_init_completes_after_entry(make, monkeypatch, capsys):
    check_writer_after_init(make, monkeypatch, capsys, "up")


def test_no_plan_codex_down_after_concurrent_init_keeps_historical_path(make, monkeypatch, capsys):
    run, initialized = init_after_entry(make, monkeypatch, capsys, historical=True)
    observed = no_plan_main(team_module(), run, capsys, "down")
    assert len(initialized) == 1
    assert observed[0] == 0, observed
    manifest = run.evidence / "SHA256SUMS"
    original = manifest.read_bytes()
    assert len(original.splitlines()) == 24
    expected = {
        "loop": {"state": "already_stopped"}, "roles": [], "codex_home": "kept",
        "evidence": {"files": 24, "tokens": 0, "turns": 0}, "sha256sums": 24,
        "jobs": {"cleaned": 0, "not_finished": []}, "review_copies": [], "leases": [], "slots": [], "worktrees": [],
    }
    assert observed == (0, cli_json(expected), b"")
    saved = state(run)
    assert saved["init"]["complete_at"] and saved["down"]["done"]["last"]
    assert saved["root"] is None and saved["up"] is None
    expected["evidence"] = "already_collected"
    assert no_plan_main(team_module(), run, capsys, "down") == (0, cli_json(expected), b"")
    assert manifest.read_bytes() == original
    assert not (run.base_dir / "host-plan.json").exists() and not (run.run / ".state.lock").exists()
    expect_receipts(run, b"", ("init", 3), ("init", 0), ("down", 0), ("down", 0))


# -- Owner state when plan issuance or publication races a command ------------------------------------------------------

OWNER_COMMANDS = {"down": ("down",), "root": ("root", "--session", "root-after-init"), "up": ("up", "--no-loop")}


def codex_state_run(make, capsys, *, historical):
    from aegis_core import storage_confined

    if not storage_confined.descriptor_supported():
        pytest.skip("requires descriptor-relative opens without symlink following")
    run = make(CODEX, CODEX, v1=True)
    run.config["lanes"] = [{"id": "review", "kind": "reviewer"}]
    run.config["preflight"] = {"recipes": [], "expect": {}}
    run.save()
    cli_environment(run)
    if historical:
        prepare_no_plan(run, capsys, ready=False)
        assert "host_plan_issued" not in state(run)
    else:
        assert run.team("init")["init"] == "complete"
        assert state(run)["host_plan_issued"] is True
        assert (run.base_dir / "host-plan.json").is_file()
    return run


def issue_codex_plan(run):
    """Use the same late publication as the no-plan approval refusal."""
    hosts = team_module().hierarchy_hosts
    path = run.base_dir / hosts.PLAN_FILE
    assert not path.exists()
    plan = hosts.plan_record(hierarchy="pilot", root=CODEX, team=CODEX, stand_ins={"pilot/front-door": CLAUDE},
                             config_sha256=sha(run.config_path))
    path.write_bytes(cli_json(plan))


def before_first_state_save(monkeypatch, action):
    """Pause after the command has taken its snapshot, before transaction and snapshot selection."""
    original = team_module().update_state

    def save(owner, *args, **kwargs):
        monkeypatch.setattr("hierarchy_team.update_state", original)
        action()
        return original(owner, *args, **kwargs)

    monkeypatch.setattr("hierarchy_team.update_state", save)


def during_state_read(monkeypatch, run, action):
    """Pause only the checked state descriptor, after reading data and before verifying its generation."""
    initial = (run.run / "team-state.json").stat()

    def read(fd, size):
        data = os.read(fd, size)
        if data and os.path.samestat(initial, os.fstat(fd)):
            monkeypatch.setattr("aegis_core.storage_confined.os", os)
            action()
        return data

    monkeypatch.setattr("aegis_core.storage_confined.os", types.SimpleNamespace(**{**vars(os), "read": read}))


def start_state_writer(pool, run, command):
    """Resume the held command only after the peer exits or reports actual lock contention."""
    before = files(run.run)
    blocked = run.tmp / "state-writer-blocked"
    argv = [sys.executable, "-I", "-B", "-c", COMPETING_WRITER, str(blocked),
            str(TEAM), "--config", str(run.config_path), *OWNER_COMMANDS[command]]
    future = pool.submit(subprocess.run, argv, capture_output=True, text=True, env=run.env(), timeout=60)
    deadline = time.monotonic() + 60
    while not future.done() and not blocked.exists():
        assert time.monotonic() < deadline, "writer neither finished nor reached the state lock"
        time.sleep(0.02)
    if not future.done():
        return future, None
    result = future.result()
    if result.returncode == 2:
        assert (json.loads(result.stdout), result.stderr) == ({"error": BUSY}, "")
        assert files(run.run) == before
        return future, None
    assert (result.returncode, result.stderr) == (0, ""), result.stdout
    published = state(run)
    assert_published_slot(command, json.loads(result.stdout), published)
    return future, published[command]


def assert_no_owner_publication(run, command):
    if command == "down":
        assert not (run.evidence / "SHA256SUMS").exists()
        return
    endpoints = ["pilot/root"] if command == "root" else ROLE_ORDER[:-1]
    assert all(not run.mailbox().bindings(endpoint) for endpoint in endpoints)
    assert not (run.evidence / ("root-binding.json" if command == "root" else "up-roles.json")).exists()


def check_state_race(make, monkeypatch, capsys, command, *, late=False, admission=False):
    from concurrent.futures import ThreadPoolExecutor

    run = codex_state_run(make, capsys, historical=late)
    initial = state(run)
    other = "up" if command == "root" else "root"
    observations = []

    def compete():
        if late:
            issue_codex_plan(run)
        assert state(run) == initial
        observations.append(start_state_writer(pool, run, other))

    with ThreadPoolExecutor(max_workers=1) as pool:
        if admission:
            during_state_read(monkeypatch, run, compete)
        else:
            before_first_state_save(monkeypatch, compete)
        code, raw, errors = no_plan_main(team_module(), run, capsys, *OWNER_COMMANDS[command])
    [(future, published)] = observations
    result = future.result()
    saved = state(run)
    if code == 2:
        assert (raw, errors) == (cli_json({"error": BUSY}), b"")
        assert saved[command] == initial[command]
        assert_no_owner_publication(run, command)
    else:
        assert (code, errors) == (0, b""), raw
        assert_published_slot(command, json.loads(raw), saved)
    if result.returncode == 2:
        assert (json.loads(result.stdout), result.stderr) == ({"error": BUSY}, "")
        assert saved[other] is None
        assert_no_owner_publication(run, other)
    else:
        assert (result.returncode, result.stderr) == (0, ""), result.stdout
        if published is not None:
            assert saved[other] == published, f"{command} discarded the {other} publication"
        assert_published_slot(other, json.loads(result.stdout), saved)
    assert saved == {**initial, command: saved[command], other: saved[other]}
    if code == 2:
        retry = run.team(*OWNER_COMMANDS[command])
        final = state(run)
        assert_published_slot(command, retry, final)
        assert final[other] == saved[other]


def test_down_keeps_root_published_after_late_plan_issuance(make, monkeypatch, capsys):
    check_state_race(make, monkeypatch, capsys, "down", late=True)


def test_root_keeps_up_published_after_late_plan_issuance(make, monkeypatch, capsys):
    check_state_race(make, monkeypatch, capsys, "root", late=True)


def test_up_keeps_root_published_after_late_plan_issuance(make, monkeypatch, capsys):
    check_state_race(make, monkeypatch, capsys, "up", late=True)


@pytest.mark.parametrize("command", ["down", "up"])
def test_admission_read_reports_busy_during_state_replacement(make, monkeypatch, capsys, command):
    # v1 teardown checks history under a shared lock. Startup reads under shared slot admission.
    check_state_race(make, monkeypatch, capsys, command, admission=True)


@pytest.mark.parametrize("command", OWNER_COMMANDS)
def test_plan_at_entry_preserves_other_writer(make, monkeypatch, capsys, command):
    check_state_race(make, monkeypatch, capsys, command)


@pytest.mark.parametrize("command", OWNER_COMMANDS)
@pytest.mark.parametrize("issuance", ["initial", "late"])
def test_codex_state_save_without_competing_writer(make, monkeypatch, capsys, command, issuance):
    run = codex_state_run(make, capsys, historical=issuance == "late")
    initial = state(run)
    if issuance == "late":
        before_first_state_save(monkeypatch, lambda: issue_codex_plan(run))
    code, raw, errors = no_plan_main(team_module(), run, capsys, *OWNER_COMMANDS[command])
    assert (run.base_dir / "host-plan.json").is_file()
    saved = state(run)
    if issuance == "late" and code == 2:
        assert (raw, errors) == (cli_json({"error": BUSY}), b"")
        assert saved == initial
        assert_no_owner_publication(run, command)
    else:
        assert (code, errors) == (0, b""), raw
        assert_published_slot(command, json.loads(raw), saved)
        assert saved == {**initial, command: saved[command]}


@pytest.mark.parametrize("command", OWNER_COMMANDS)
def test_no_plan_codex_run_without_issuance_keeps_historical_path(make, monkeypatch, capsys, command):
    from tests.integration.test_hierarchy_team import expected_no_plan_up

    run = codex_state_run(make, capsys, historical=True)
    expected = state(run)
    before = command_bytes(run)
    now = "2026-01-02T03:04:05.000000Z"
    tool = team_module()
    monkeypatch.setattr("hierarchy_team.timestamp", lambda: now)
    words = ("root", "--session", "root-session") if command == "root" else OWNER_COMMANDS[command]
    observed = no_plan_main(tool, run, capsys, *words)
    assert observed[0] == 0, observed
    if command == "root":
        answer = expected_no_plan_root(run)
        expected["root"] = {"at": now, **{k: v for k, v in answer.items() if k != "endpoint"}}
    elif command == "up":
        answer = expected_no_plan_up(run)
        expected["up"] = {"at": now, "roles": ROLE_ORDER[:-1], "loop": answer["loop"]}
    else:
        evidence = {"files": 24, "tokens": 0, "turns": 0}
        answer = {"loop": {"state": "already_stopped"}, "roles": [], "codex_home": "kept",
                  "evidence": evidence, "sha256sums": 24, "jobs": {"cleaned": 0, "not_finished": []},
                  "review_copies": [], "leases": [], "slots": [], "worktrees": []}
        expected["down"] = {"started_at": now, "done": {"evidence": {"at": now, **evidence}, "last": now}}
    assert observed == (0, cli_json(answer), b"")
    expected_bytes = (json.dumps(expected, indent=1, sort_keys=True) + "\n").encode("utf-8")
    assert (run.run / "team-state.json").read_bytes() == expected_bytes
    assert not (run.base_dir / "host-plan.json").exists() and not (run.run / ".state.lock").exists()
    expect_receipts(run, before, (command, 0))


# -- Publication and same-slot races across late plan issuance ----------------------------------------------------------

PAUSED_OWNER = r'''
import fcntl, runpy, sys, time
from pathlib import Path
_, reached, release, kind, *sys.argv = sys.argv
def observe(name, args):
    if kind == "loop":
        pause = (name == "subprocess.Popen" and "run" in args[1]
                 and any(str(word).endswith("hierarchy_loop.py") for word in args[1]))
    else:
        pause = name == "fcntl.flock" and args[1] == fcntl.LOCK_EX
    if pause and not Path(reached).exists():
        Path(reached).touch()
        deadline = time.monotonic() + 60
        while not Path(release).exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("teardown never released the peer")
            time.sleep(0.02)
sys.addaudithook(observe)
runpy.run_path(sys.argv[0], run_name="__main__")
'''


def start_peer(pool, run, words, *, pause=None):
    """Wait only for exit, lock contention, or the requested publication barrier."""
    event = run.tmp / "peer-event"
    script = [COMPETING_WRITER, str(event)] if pause is None else [
        PAUSED_OWNER, str(event), str(run.tmp / "release"), pause]
    argv = [sys.executable, "-I", "-B", "-c", *script, str(TEAM), "--config", str(run.config_path), *words]
    future = pool.submit(subprocess.run, argv, capture_output=True, text=True, env=run.env(), timeout=120)
    deadline = time.monotonic() + 60
    while not future.done() and not event.exists():
        assert time.monotonic() < deadline, "peer neither exited nor reached its barrier"
        time.sleep(0.02)
    return future


def peer_answer(future):
    result = future.result()
    assert result.returncode in (0, 2) and not result.stderr, (result.returncode, result.stdout, result.stderr)
    answer = json.loads(result.stdout.splitlines()[-1])
    if result.returncode == 2:
        assert answer == {"error": BUSY}
        return None
    return answer


def assert_live_up(run, answer, slot):
    loop = run.team("status")["loop"]
    assert loop["pid_alive"] and loop["pid"] == answer["loop"]["pid"]
    assert answer["loop"]["state"] == "started"
    assert slot["at"] and slot["roles"] == [row["endpoint"] for row in answer["roles"]] == ROLE_ORDER[:-1]
    assert slot["loop"] == answer["loop"]


@pytest.mark.parametrize("peer", ["root", "up", "loop"])
def test_down_never_strands_a_late_plan_publication(make, monkeypatch, capsys, peer):
    from concurrent.futures import ThreadPoolExecutor

    run = codex_state_run(make, capsys, historical=True)
    initial = state(run)
    command = "root" if peer == "root" else "up"
    record = run.evidence / ("root-binding.json" if command == "root" else "up-roles.json")
    observations = []

    def publish():
        issue_codex_plan(run)
        words = ("up",) if peer == "loop" else OWNER_COMMANDS[command]
        future = start_peer(pool, run, words, pause=peer)
        observations.append((future, record.exists()))

    with ThreadPoolExecutor(max_workers=1) as pool:
        before_first_state_save(monkeypatch, publish)
        try:
            code, raw, errors = no_plan_main(team_module(), run, capsys, "down")
        finally:
            (run.tmp / "release").touch()
    [(future, published)] = observations
    result = future.result()
    detail = {"published_at_gate": published, "peer_exit": result.returncode, "peer": result.stdout, "down": raw}
    saved = state(run)
    if peer == "loop" and code == 0:
        loop = run.team("status")["loop"]
        assert not loop["pid_alive"], (loop, detail)
    if result.returncode == 2:
        assert not record.exists(), detail
        assert_no_owner_publication(run, command)
        assert peer_answer(future) is None and saved[command] is None
        assert (code, errors) == (0, b""), detail
        assert_published_slot("down", json.loads(raw), saved)
        assert saved == {**initial, "down": saved["down"]}
    else:
        answer = peer_answer(future)
        assert (code, raw, errors) == (2, cli_json({"error": BUSY}), b""), detail
        assert saved == {**initial, command: saved[command]}
        assert_no_owner_publication(run, "down")
        if peer == "loop":
            assert_live_up(run, answer, saved["up"])
        else:
            assert_published_slot(command, answer, saved)
        retry = run.team("down")
        assert_published_slot("down", retry, state(run))
        assert state(run)[command] == saved[command]
        if peer == "loop":
            assert retry["loop"]["state"] == "stopped" and not run.team("status")["loop"]["pid_alive"]


def race_same_slot(run, monkeypatch, capsys, held, peer, snapshot, handoff=None):
    """Record a peer's publication while the first writer is held, unless the peer needs the first to finish."""
    from concurrent.futures import ThreadPoolExecutor

    observations = []

    def compete():
        if handoff:
            handoff()
        issue_codex_plan(run)
        before = files(run.run)
        future = start_peer(pool, run, peer)
        published = None
        if future.done():
            if peer_answer(future) is None:
                assert files(run.run) == before
            else:
                published = snapshot()
        observations.append((future, published))

    with ThreadPoolExecutor(max_workers=1) as pool:
        before_first_state_save(monkeypatch, compete)
        code, raw, errors = no_plan_main(team_module(), run, capsys, *held)
    [(future, published)] = observations
    answer = peer_answer(future)
    if held[0] == "down" and code == 2:
        assert (raw, errors) == (cli_json({"error": BUSY}), b"")
        assert answer is not None
        return None, answer, published
    assert (code, errors) == (0, b""), raw
    return json.loads(raw), answer, published


@pytest.mark.parametrize("home", ["kept", "purged"])
def test_down_keeps_a_teardown_finished_after_late_plan_issuance(make, monkeypatch, capsys, home):
    run = codex_state_run(make, capsys, historical=True)
    initial = state(run)
    session = run.codex_home / "sessions" / "retained.txt"
    session.parent.mkdir(exist_ok=True)
    content = b"retained historical session\n"
    session.write_bytes(content)
    copied = run.evidence / "codex-sessions" / session.name
    manifest = run.evidence / "SHA256SUMS"

    def snapshot():
        assert copied.is_file(), "teardown lost the collected session"
        assert copied.read_bytes() == content
        return state(run)["down"], manifest.read_bytes(), copied.read_bytes()

    peer = ("down", "--purge-codex-home") if home == "purged" else ("down",)
    first, second, published = race_same_slot(run, monkeypatch, capsys, ("down",), peer, snapshot)
    slot, sums, retained = snapshot()
    assert state(run) == {**initial, "down": slot}
    assert slot["started_at"] and slot["done"]["evidence"] and slot["done"]["last"]
    if second is not None:
        assert second["codex_home"] == home
        assert run.codex_home.exists() == (home == "kept")
    if first is not None:
        assert_published_slot("down", first, state(run))
    if published is not None:
        prior, prior_sums, prior_copy = published
        if first is not None:
            assert first["evidence"] == "already_collected"
            prior["done"]["last"] = slot["done"]["last"]
        assert (slot, sums, retained) == (prior, prior_sums, prior_copy)
    elif second is not None and first is not None:
        assert "already_collected" in (first["evidence"], second["evidence"])


def test_root_keeps_a_newer_root_after_late_plan_issuance(make, monkeypatch, capsys):
    run = codex_state_run(make, capsys, historical=True)
    initial = state(run)
    replacement = "root-after-init"

    def handoff():
        import hierarchy_handoff
        mailbox = run.mailbox()
        brief = mailbox.root.parent / "brief.md"
        brief.write_bytes(b"Continue the ROOT session.\n")
        entry = {"root": str(mailbox.root), "endpoint": "pilot/root",
                 "briefs": [{"path": str(brief), "sha256": sha(brief)}], "completed_checks": ["outgoing stopped"]}
        spec = run.write("handoff.json", {
            "schema": hierarchy_handoff.SPEC_SCHEMA, "host": CODEX, "session": replacement,
            "outgoing_stopped": True, "entries": [entry]})
        result = hierarchy_handoff.run(spec)
        assert result["ok"], result
        assert mailbox.acknowledge_handoff(result["entries"][0]["acknowledge"])["ready"]

    first, second, published = race_same_slot(run, monkeypatch, capsys, ("root", "--session", "root-original"),
                                              OWNER_COMMANDS["root"], lambda: state(run)["root"], handoff)
    assert (first["session"], first["generation"]) == ("root-original", 1)
    if second is None:
        assert state(run)["root"]["session"] == first["session"]
        second = run.team(*OWNER_COMMANDS["root"])
    saved = state(run)
    assert (second["session"], second["generation"]) == (replacement, 2)
    if published is not None:
        assert saved["root"] == published
    assert_published_slot("root", second, saved)
    assert saved == {**initial, "root": saved["root"]}
    assert run.mailbox().current_binding("pilot/root")["session"] == replacement


def test_up_keeps_a_newer_up_after_late_plan_issuance(make, monkeypatch, capsys):
    run = codex_state_run(make, capsys, historical=True)
    initial = state(run)
    first, second, published = race_same_slot(run, monkeypatch, capsys, OWNER_COMMANDS["up"], ("up",),
                                              lambda: state(run)["up"])
    assert first["loop"] == {"state": "not_started", "reason": "--no-loop"}
    if second is None:
        assert_published_slot("up", first, state(run))
        second = run.team("up")
    try:
        saved = state(run)
        assert saved == {**initial, "up": saved["up"]}
        assert_live_up(run, second, saved["up"])
        if published is not None:
            assert saved["up"] == published
    finally:
        stopped = run.team("down")
        assert stopped["loop"] == {"state": "stopped", "pid": second["loop"]["pid"]}
        assert not run.team("status")["loop"]["pid_alive"]


@pytest.mark.parametrize("command", ["root", "up"])
def test_down_is_busy_behind_a_held_late_plan_writer(make, monkeypatch, capsys, command):
    from concurrent.futures import ThreadPoolExecutor

    run = codex_state_run(make, capsys, historical=True)
    initial = state(run)
    attempts = []

    def compete():
        issue_codex_plan(run)
        future, published = start_state_writer(pool, run, "down")
        assert future.done() and future.result().returncode == 2
        assert published is None and state(run)["down"] == initial["down"]
        attempts.append(True)

    with ThreadPoolExecutor(max_workers=1) as pool:
        before_first_state_save(monkeypatch, compete)
        code, raw, errors = no_plan_main(team_module(), run, capsys, *OWNER_COMMANDS[command])
    assert attempts == [True]
    assert (code, errors) == (0, b""), raw
    saved = state(run)
    assert_published_slot(command, json.loads(raw), saved)
    assert saved == {**initial, command: saved[command]}
    retry = run.team("down")
    assert_published_slot("down", retry, state(run))
    assert state(run)[command] == saved[command]



def mixed_login_run(make, *, claude_root=False):
    from aegis_core import storage_confined

    if not storage_confined.descriptor_supported():
        pytest.skip("requires descriptor-relative opens without symlink following")
    run = make(CLAUDE, CODEX) if claude_root else make(CODEX, CLAUDE)
    run.config["lanes"] = [{"id": "review", "kind": "reviewer"}]
    run.config["preflight"] = {"recipes": [], "expect": {}}
    run.save()
    cli_environment(run)
    return run


def check_competing_login(run, attempts, before):
    [future] = attempts
    answer = peer_answer(future)
    assert answer is not None and set(answer["logins"]) == {CLAUDE, CODEX}
    digest = sha(run.claude_home / ".credentials.json")
    assert answer["logins"][CLAUDE]["credentials_sha256"] == digest
    home = run.claude_home.stat()
    assert state(run)["logins"] == {CLAUDE: {"credentials_sha256": digest, "home": [home.st_dev, home.st_ino]}}
    after = command_bytes(run)
    assert after.startswith(before)
    rows = [json.loads(line) for line in after[len(before):].splitlines()]
    receipts = [(row["command"], row["exit"]) for row in rows]
    assert receipts.count(("login", 0)) == 1
    return receipts


@pytest.mark.parametrize("command", ["turn", "approve"])
def test_owner_wake_read_is_busy_or_consistent_during_login(make, monkeypatch, capsys, command):
    from concurrent.futures import ThreadPoolExecutor

    run = mixed_login_run(make, claude_root=command == "turn")
    assert run.team("init")["init"] == "complete"
    if command == "turn":
        assert run.team("up", "--no-loop")["loop"]["state"] == "not_started"
        endpoint, words = REVIEWER, ("turn", REVIEWER, "Check in.")
        expected = role_turn_result(run)
    else:
        assert run.team("root", "--session", "root-session")["session"] == "root-session"
        draft = run.request(paths=[str(run.project / "src")])
        published = run.team("request", "feature-1", "--file", str(run.write("draft.json", draft)))
        endpoint, words = "pilot/root", ("approve", "feature-1", "--reason", "agreed")
        expected = {"request_id": "feature-1", "decision": "approve", "request_sha256": published["sha256"],
                    "event_id": "root-feature-1-approve", "root_last_message": "Recorded."}
    tool = team_module()
    marker = run.mailbox().wake_marker(endpoint)
    attempts = []
    initial, before = state(run), command_bytes(run)

    def login():
        attempts.append(start_peer(pool, run, ("login",)))

    def opening(path, flags, *args, **kwargs):
        if path == marker and flags & os.O_EXCL:
            monkeypatch.setattr("hierarchy_wake.os", os)
            during_state_read(monkeypatch, run, login)
        return os.open(path, flags, *args, **kwargs)

    with ThreadPoolExecutor(max_workers=1) as pool:
        monkeypatch.setattr("hierarchy_wake.os", types.SimpleNamespace(**{**vars(os), "open": opening}))
        code, raw, errors = no_plan_main(tool, run, capsys, *words)
    receipts = check_competing_login(run, attempts, before)
    assert not marker.exists()
    saved = state(run)
    for key in ("root", "up", "down"):
        assert saved[key] == initial[key]
    if code == 2:
        assert not run.calls("root") and not run.host_log.exists()
        if command == "turn":
            assert receipts.count(("turn", 2)) == 1
        assert (raw, errors) == (cli_json({"error": BUSY}), b""), (json.loads(raw), receipts)
        assert run.team(*words) == expected
        assert not marker.exists() and state(run)["logins"] == saved["logins"]
    else:
        assert (code, raw, errors) == (0, cli_json(expected), b"")


def test_init_continue_read_is_busy_or_stale_during_login(make, monkeypatch, capsys):
    from concurrent.futures import ThreadPoolExecutor

    run = mixed_login_run(make)
    tool = no_plan_tool()

    def interrupt(_owner, _state):
        tool.fail("fixture: init interrupted")

    final_step = tool.INIT_STEPS[-1]
    tool.STEPS = {**tool.STEPS, final_step: interrupt}
    assert no_plan_main(tool, run, capsys, "init") == (
        3, cli_json({"error": "fixture: init interrupted", "step": final_step}), b"")
    assert (run.base_dir / "host-plan.json").is_file()
    original = team_module().load_state
    completed, attempts = [], []

    def login():
        attempts.append(start_peer(pool, run, ("login",)))

    def load(owner):
        incomplete = original(owner)
        monkeypatch.setattr("hierarchy_team.load_state", original)
        assert incomplete["init"]["failed"]["step"] == final_step
        answer = run.team("init", "--continue")
        assert answer["init"] == "complete" and answer["ran"] == [final_step]
        completed.append(state(run))
        during_state_read(monkeypatch, run, login)
        return incomplete

    before = command_bytes(run)
    with ThreadPoolExecutor(max_workers=1) as pool:
        monkeypatch.setattr("hierarchy_team.load_state", load)
        code, raw, errors = no_plan_main(team_module(), run, capsys, "init", "--continue")
    [prior] = completed
    check_competing_login(run, attempts, before)
    saved = state(run)
    assert saved == {**prior, "logins": saved["logins"]}
    assert run.team("init", "--continue", expect=2) == {
        "error": "init already completed at %s; a new run needs a new run folder" % prior["init"]["complete_at"]}
    assert state(run) == saved
    assert (code, errors) == (2, b""), raw
    assert json.loads(raw) in ({"error": BUSY}, {"error": "init state changed; retry init"})
