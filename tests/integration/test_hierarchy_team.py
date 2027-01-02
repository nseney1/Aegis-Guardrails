"""hierarchy_team.py, the owner's one command for a team run, on fixtures.

Every subcommand runs as a child process with a sealed PATH: the fake binaries only (a `codex` wrapper around the
repo's fake codex and fake host, links to git and ps, and a bwrap stub that is never run, because the fixture recipes
use `sandbox: none`). A test-session guard checks every process a test spawns and fails it if a `codex` that is not a
test fake would be reachable from its PATH. HOME and CODEX_HOME are temporary, so no real model can start and
nothing reads ~/.codex.

The fake `codex` here only adds what the repo's fakes cannot play: `codex login` (it writes the files a real login
leaves), ROOT's turn (it calls team_pending and root_decide over ROOT's own decision connection, as the approve prompt
asks), a served model or effort other than the argv asked for, and a role offered sub-agent tools (the additional_tools
record from tests/fixtures/hierarchy_native_multi_agent). Every other call runs hierarchy_fake_codex.py in rollout
mode. These tests show the tool carries the run's steps together on fixtures, not that real sessions behave this way.
"""
from contextlib import ExitStack
import errno
import hashlib
import importlib.util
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
import tempfile
import time
import types
import venv

import pytest

from aegis_core.primitives import redact_display_secrets, sanitize_display
from tests.helpers_process_custody import ProcessCustody, capture_team_loop
from tests.integration.hierarchy_fake_wrapper import shell_exec
from tests.integration.test_hierarchy_mailbox import ROOT, git


pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"),
                                reason="the loop and run-open read /proc and the wake supports POSIX process groups only")
TEAM = ROOT / "tools" / "hierarchy_team.py"
TEMPLATE = ROOT / "tools" / "hierarchy_templates" / "team-run.json"
FAKE_CODEX = Path(__file__).with_name("hierarchy_fake_codex.py")
AGENT_TOOLS = ROOT / "tests" / "fixtures" / "hierarchy_native_multi_agent" / "v2.jsonl"
# What makes a `codex` on PATH a test fake: the repo's fake codex, a wrapper naming it, or the fake host.
FAKE_MARKS = (b"hierarchy_fake_codex.py", b"A stand-in for the claude and codex commands")
IMPLEMENTER, REVIEWER = "pilot/lane/f2", "pilot/lane/review"
BRANCH = "feature/pilot-f2"
ROLE_ORDER = ["pilot/router", "pilot/orchestrator", "pilot/decider", REVIEWER, IMPLEMENTER]
TEAM_SETTINGS = {"model": "gpt-6.1-sol", "reasoning": "high",
                 "reasoning_by_kind": {"orchestrator": "medium", "decider": "medium", "implementer": "high",
                                       "reviewer": "high"}}
DISABLED = ["apps", "plugins", "remote_plugin", "multi_agent", "multi_agent_v2", "memories", "computer_use",
            "browser_use", "browser_use_external", "browser_use_full_cdp_access", "goals", "shell_tool", "unified_exec"]
EMPTY = hashlib.sha256(b"").hexdigest()
# The targeted-tests recipe's step: each named file's test_* functions, counted into junit. A stand-in for pytest.
RUNNER = r'''
import importlib.util, os, sys
junit, paths = sys.argv[1], sys.argv[2:]
cases = []
for path in paths:
    spec = importlib.util.spec_from_file_location(path.replace("/", "_")[:-3], path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name in sorted(n for n in vars(module) if n.startswith("test_")):
        try:
            getattr(module, name)()
            cases.append(False)
        except AssertionError:
            cases.append(True)
failed = sum(cases)
os.makedirs(os.path.dirname(junit), exist_ok=True)
with open(junit, "w", encoding="utf-8") as stream:
    stream.write('<testsuite name="t" tests="%d" failures="%d" errors="0" skipped="0">%s</testsuite>'
                 % (len(cases), failed, "<testcase classname='c' name='n'/>" * len(cases)))
sys.exit(1 if failed else 0)
'''
CODEX_WRAPPER = r'''
import json, os, re, runpy, subprocess, sys, uuid
from pathlib import Path

FAKE = %(fake)r
AGENT_RECORD = %(agent)r
python_argv = runpy.run_path(str(Path(FAKE).with_name("hierarchy_fake_wrapper.py")))["python_argv"]


def emit(event):
    print(json.dumps(event), flush=True)


def servers(argv):
    try:
        import tomllib
    except ModuleNotFoundError:  # Python < 3.11, where pytest itself depends on tomli
        import tomli as tomllib
    for index, word in enumerate(argv[:-1]):
        if word == "-c" and argv[index + 1].startswith("mcp_servers="):
            return tomllib.loads(argv[index + 1])["mcp_servers"]
    return {}


def login():
    home = Path(os.environ["CODEX_HOME"])
    with open(os.environ["FAKE_TEAM_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps({"kind": "login", "argv": sys.argv[1:], "codex_home": str(home)}) + "\n")
    mode = os.environ.get("FAKE_TEAM_LOGIN", "")
    if mode == "fail":
        sys.stderr.write("login failed\n")
        sys.exit(5)
    descriptor = os.open(home / "auth.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(descriptor, b'{"tokens": "fixture"}\n')
    os.close(descriptor)
    if mode == "loose":
        os.chmod(home / "auth.json", 0o644)
    if mode == "extra":
        (home / "config.toml").write_text("model = 'other'\n", encoding="utf-8")
    (home / "log").mkdir(exist_ok=True)
    (home / "log" / "codex-login.log").write_text("logged in\n", encoding="utf-8")
    print("Successfully logged in")


def root(argv, server):
    with open(os.environ["FAKE_TEAM_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps({"kind": "root", "argv": argv, "cwd": os.getcwd(),
                              "codex_home": os.environ.get("CODEX_HOME")}) + "\n")
    prompt, thread = argv[-1], argv[argv.index("resume") + 1]
    emit({"type": "thread.started", "thread_id": thread})
    emit({"type": "turn.started"})
    mode = os.environ.get("FAKE_TEAM_ROOT", "")
    message = "Recorded."
    if mode == "silent":
        message = "I could not find that request, so I decided nothing."
    else:
        adapter = subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, text=True)

        def call(number, method, params=None):
            adapter.stdin.write(json.dumps({"jsonrpc": "2.0", "id": number, "method": method,
                                            "params": params or {}}) + "\n")
            adapter.stdin.flush()
            return json.loads(adapter.stdout.readline())

        def tool(number, name, arguments):
            answer = json.loads(call(number, "tools/call", {"name": name, "arguments": arguments})
                                ["result"]["content"][0]["text"])
            emit({"type": "item.completed", "item": {"id": "item_%%d" %% number, "type": "mcp_tool_call",
                                                     "server": "aegis_decision", "tool": name,
                                                     "arguments": arguments, "status": "completed"}})
            return answer

        call(1, "initialize")
        pending = tool(2, "team_pending", {})
        wanted = re.search(r"find request (\S+), then", prompt).group(1)
        decision = re.search(r"decision=(approve|deny)", prompt).group(1)
        reason = re.search(r'reason="(.*)"\. Do nothing else\.$', prompt).group(1)
        row = next((row for row in pending["pending"] if row["request_id"] == wanted), None)
        if row is None and decision == "deny":
            status = tool(5, "team_status", {})
            row = next(row for row in status["requests"] if row["request_id"] == wanted)
            row["root_decide"] = {"request_sha256": row["request_sha256"],
                                  "event_id_deny": "root-" + wanted + "-deny"}
        arguments = {"event_id": row["root_decide"]["event_id_" + decision], "request_id": wanted,
                     "request_sha256": row["root_decide"]["request_sha256"], "decision": decision, "reason": reason}
        if mode == "wrong-sha":
            arguments["request_sha256"] = "0" * 64
        answer = tool(3, "root_decide", arguments)
        if mode == "extra-decision":
            other = next(row for row in pending["pending"] if row["request_id"] != wanted)
            tool(4, "root_decide", {"event_id": other["root_decide"]["event_id_approve"],
                                   "request_id": other["request_id"], "request_sha256": other["request_sha256"],
                                   "decision": "approve", "reason": "unexpected"})
        adapter.stdin.close()
        adapter.wait(timeout=20)
        adapter.stdout.close()
        if "error" in answer:
            message = "root_decide refused: " + answer["error"]
    emit({"type": "item.completed", "item": {"id": "item_msg", "type": "agent_message", "text": message}})
    emit({"type": "turn.completed", "usage": {"input_tokens": 1, "cached_input_tokens": 0, "output_tokens": 1}})


def role(argv):
    argv = list(argv)
    for index, word in enumerate(argv[:-1]):
        for setting, variable in (("model=", "FAKE_TEAM_SERVED_MODEL"), ("model_reasoning_effort=", "FAKE_TEAM_SERVED_EFFORT")):
            if word == "-c" and argv[index + 1].startswith(setting) and os.environ.get(variable):
                argv[index + 1] = setting + json.dumps(os.environ[variable])
    env = dict(os.environ)
    thread = None
    if "resume" not in argv:
        thread = env.get("FAKE_CODEX_THREAD") or str(uuid.uuid4())
        env["FAKE_CODEX_THREAD"] = thread
    code = subprocess.run([*python_argv("codex", FAKE, Path(sys.argv[0]).parent.parent), *argv], env=env).returncode
    if thread and os.environ.get("FAKE_TEAM_NO_CATALOG"):
        for path in (Path(env["CODEX_HOME"]) / "sessions").glob("**/*%%s.jsonl" %% thread):
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            rows = [row for row in rows if row.get("payload", {}).get("type") != "additional_tools"]
            mode = os.environ["FAKE_TEAM_NO_CATALOG"]
            if mode != "missing":
                tools = None if mode == "malformed" else [{"type": "namespace", "name": "workers",
                                                          "tools": [{"name": "launch"}]}]
                rows.append({"type": "response_item", "payload": {"type": "additional_tools", "tools": tools}})
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    wanted = os.environ.get("FAKE_TEAM_AGENT_TOOLS")
    if thread and wanted and "for %%s as" %% wanted in argv[-1]:
        [rollout] = Path(env["CODEX_HOME"]).glob("sessions/*/*/*/rollout-*-%%s.jsonl" %% thread)
        record = Path(AGENT_RECORD).read_text(encoding="utf-8").splitlines()[2]
        with open(rollout, "a", encoding="utf-8") as stream:
            stream.write(record + "\n")
    sys.exit(code)


def main():
    argv = sys.argv[1:]
    if argv[:1] == ["login"]:
        return login()
    found = servers(argv)
    if "aegis_decision" in found and "resume" in argv:
        return root(argv, found["aegis_decision"])
    return role(argv)


main()
'''


def real_codex_on(path_value):
    """The first `codex` on this PATH that is not a test fake, or None."""
    for folder in path_value.split(os.pathsep):
        candidate = Path(folder or ".") / "codex"
        if candidate.is_file():
            with open(candidate, "rb") as stream:
                head = stream.read(65536)
            if not any(mark in head for mark in FAKE_MARKS):
                return str(candidate)
    return None


def seal_spawns(monkeypatch, folder):
    """This test's PATH is `folder` alone, and every process the test spawns is checked: a codex reachable from the
    PATH it gets must be a test fake. An earlier lane's test once ran the real codex because PATH kept it."""
    assert real_codex_on(str(folder)) is None, "the sealed folder itself holds a real codex"
    monkeypatch.setenv("PATH", str(folder))
    original = subprocess.Popen.__init__

    def checked(self, args, *rest, **options):
        env = options.get("env")
        found = real_codex_on((os.environ if env is None else env).get("PATH", os.defpath))
        if found is not None:
            raise AssertionError("a real codex is reachable from a spawned PATH: %s (argv %r)" % (found, args))
        return original(self, args, *rest, **options)

    monkeypatch.setattr(subprocess.Popen, "__init__", checked)


def fake_codex(folder, log=None):
    """The test's `codex`: the wrapper above around the repo's fake codex."""
    path = folder / "codex"
    script = folder / "codex-wrapper.py"
    script.write_text(CODEX_WRAPPER % {"fake": str(FAKE_CODEX), "agent": str(AGENT_TOOLS)}, encoding="utf-8")
    path.write_text("#!/bin/sh\n# hierarchy_fake_codex.py\n%s \"$@\"\n" % shell_exec("codex", script, folder.parent),
                    encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def stub(folder, name, body="exit 0\n"):
    path = folder / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def command(argv, **extra):
    return {"kind": "command", "heavy": False, "sandbox": "none", "timeout_seconds": 60, "steps": [argv], **extra}


def team_up_worker():
    """Report up's CLI exit before waiting for the fixture to release the loop owner."""
    return """
import os, sys
from pathlib import Path
root, ready = Path(sys.argv[1]), int(sys.argv[2])
sys.path[:0] = [str(root), str(root / "tools")]
import hierarchy_team
from tests.helpers_process_custody import ProcessCustody, capture_team_loop
with ProcessCustody() as custody:
    try:
        with capture_team_loop(hierarchy_team, custody):
            code = hierarchy_team.main(sys.argv[3:])
        sys.stdout.flush()
        sys.stderr.flush()
        os.write(ready, bytes([code]))
    finally:
        os.close(ready)
    sys.stdin.buffer.read(1)
"""


class Run:
    """One team run on fixtures: a committed Aegis source copy, a project clone on `develop`, a recipe template with
    the home-folder placeholder, the run folder and its config."""

    def __init__(self, tmp_path, monkeypatch):
        self.tmp = tmp_path
        self.loop_custody = None
        self.loop_workers = []
        self.monkeypatch = monkeypatch
        self.home = tmp_path / "home"
        self.home.mkdir()
        self.bin = tmp_path / "fake-bin"
        self.bin.mkdir()
        for tool in ("git", "ps"):
            found = shutil.which(tool)
            assert found, tool + " is needed by the tools under test"
            (self.bin / tool).symlink_to(found)
        fake_codex(self.bin)
        stub(self.bin, "bwrap", 'echo "bwrap stub: the fixture recipes use sandbox none" >&2\nexit 1\n')
        seal_spawns(monkeypatch, self.bin)
        monkeypatch.setenv("HOME", str(self.home))
        for name in ("CODEX_HOME", "OPENAI_API_KEY", "CODEX_API_KEY"):
            monkeypatch.delenv(name, raising=False)
        self.cargo = self.home / ".cargo" / "bin"
        self.cargo.mkdir(parents=True)
        stub(self.cargo, "cargo")
        stub(self.cargo, "cargo-nextest")
        self.source = self.make_source()
        self.project = self.make_project()
        self.base = git(self.project, "rev-parse", "HEAD")
        self.template = tmp_path / "recipes-template.json"
        self.template.write_text(json.dumps({
            "schema": "aegis.hierarchy-job-recipes/v1", "python": "/REPLACE/WITH/dev-venv/bin/python",
            "path": ["/REPLACE/WITH/your/home/folder/.cargo/bin", "/usr/bin", "/bin"],
            "identity": {"name": "Aegis hierarchy root", "email": "root@example.invalid"},
            # Other pytest processes on the host must not take this fixture's preflight slots.
            "census_outside_policy": "ignore",
            "recipes": {
                "targeted-tests": command(["$python", "-B", "-c", RUNNER, "$scratch/junit.xml", "$paths"], heavy=True,
                                          require_clean=True, expects_tests=True, keep=["run/junit.xml"]),
                "lint": command(["$python", "-c", "print('lint ok')"]),
                "cargo-tests": command(["cargo", "nextest", "run"], heavy=True, heavy_tests=True),
                "commit": {"kind": "commit", "sandbox": "none", "timeout_seconds": 60}}}), encoding="utf-8")
        self.run = tmp_path / "run"
        self.codex_home = self.run / "codex-home"
        self.config_path = tmp_path / "team-run.json"
        self.log = tmp_path / "fake-team.log"
        self.host_log = tmp_path / "fake-host.log"
        self.plan_path = tmp_path / "fake-host-plan.json"
        self.plan_path.write_text("{}", encoding="utf-8")
        self.config = {
            "schema": "aegis.team-run/v1", "run": str(self.run), "source": str(self.source), "project": str(self.project),
            "base": self.base, "branch": BRANCH,
            "initiative": {"id": "pilot", "project": "aegis", "repository": "aegis", "priority": 5,
                           "target_branch": "develop"},
            "roles": ["router", "decider"],
            "lanes": [{"id": "f2", "kind": "implementer", "paths": ["src/**", "tests/**"], "tmpdir": "target/aegis-tmp"},
                      {"id": "review", "kind": "reviewer"}],
            "recipes": {"keep": ["targeted-tests", "lint", "cargo-tests", "commit"], "python": sys.executable,
                        "commit_identity": {"name": "Aegis Pilot Implementer", "email": "pilot@localhost"},
                        "template": str(self.template)},
            "limits": {"writer_limit": 3, "heavy_limit": 3, "heavy_tests_limit": 1},
            "preflight": {"recipes": ["targeted-tests", "lint"],
                          "expect": {"targeted-tests": {"state": "completed", "failed": 0, "min_passed": 1},
                                     "lint": {"state": "completed"}},
                          "paths": {"targeted-tests": ["tests/test_app.py"]}},
            "min_free_gb": 1, "loop": {"interval": 5}, "team": json.loads(json.dumps(TEAM_SETTINGS))}
        self.save()

    def make_source(self):
        source = self.tmp / "source"
        (source / "tools").mkdir(parents=True)
        for path in (ROOT / "tools").glob("hierarchy_*.py"):
            shutil.copy(path, source / "tools" / path.name)
        shutil.copytree(ROOT / "tools" / "hierarchy_templates", source / "tools" / "hierarchy_templates")
        git(source, "init", "-q", "-b", "develop")
        git(source, "add", ".")
        git(source, "commit", "-qm", "pinned source")
        return source

    def make_project(self):
        project = self.tmp / "project"
        for path, body in {".gitignore": "target/\n", "src/app.py": "value = 1\n",
                           "tests/test_app.py": "def test_app():\n    assert True\n"}.items():
            (project / path).parent.mkdir(parents=True, exist_ok=True)
            (project / path).write_text(body, encoding="utf-8")
        git(project, "init", "-q", "-b", "develop")
        git(project, "add", ".")
        git(project, "commit", "-qm", "base")
        return project

    def save(self):
        self.config_path.write_text(json.dumps(self.config, indent=1), encoding="utf-8")

    @property
    def base_dir(self):
        return self.run / "initiatives" / "pilot"

    @property
    def evidence(self):
        return self.run / "evidence"

    def env(self, **extra):
        return {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "FAKE_CODEX_ROLLOUT": "1", "FAKE_TEAM_LOG": str(self.log),
                "FAKE_HOST_LOG": str(self.host_log), "FAKE_HOST_PLAN": str(self.plan_path),
                "CLAUDE_CONFIG_DIR": str(self.tmp / "claude-home"), **extra}

    def team(self, *words, expect=0, stderr="", **extra):
        args = ["--config", str(self.config_path), *words]
        if self.loop_custody is not None and words[:1] == ("up",) and "--no-loop" not in words:
            proc = self.custodied_up(args, self.env(**extra))
        else:
            proc = subprocess.run([sys.executable, "-I", "-B", str(TEAM), *args],
                                  capture_output=True, text=True, timeout=600, env=self.env(**extra))
        assert proc.returncode == expect, proc.stdout[-6000:] + proc.stderr[-3000:]
        assert proc.stderr == stderr, proc.stderr
        answer = json.loads(proc.stdout.splitlines()[-1])
        if self.loop_custody is not None and words[:1] == ("down",) and answer.get("loop", {}).get("state") == "stopped":
            self.close_loop_workers()
            self.loop_custody.stop("loop")
        return answer

    def custodied_up(self, args, env):
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as stdout, \
                tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as stderr:
            ready, notify = os.pipe()
            try:
                try:
                    argv = [sys.executable, "-I", "-B", "-c", team_up_worker(), str(ROOT), str(notify), *args]
                    child = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr,
                                             pass_fds=(notify,))
                    self.loop_workers.append(child)
                finally:
                    os.close(notify)
                if not select.select([ready], [], [], 600)[0]:
                    raise subprocess.TimeoutExpired("Team fixture up", 600)
                result = os.read(ready, 1)
            finally:
                os.close(ready)
            code = result[0] if result else child.wait(timeout=5)
            stdout.seek(0)
            stderr.seek(0)
            limit = 1024 * 1024
            output, errors = stdout.read(limit + 1), stderr.read(limit + 1)
            if len(output) > limit or len(errors) > limit:
                raise RuntimeError("Team fixture up exceeded its output limit")
            return subprocess.CompletedProcess(args, code, output, errors)

    def close_loop_workers(self):
        def reap(child):
            code = child.wait(timeout=10)
            assert code == 0, "Team loop fixture worker failed"

        with ExitStack() as cleanup:
            for child in self.loop_workers:
                cleanup.callback(reap, child)
            for child in self.loop_workers:
                cleanup.callback(child.stdin.close)
        self.loop_workers.clear()

    def calls(self, kind):
        return [row for row in map(json.loads, self.log.read_text().splitlines()) if row["kind"] == kind] \
            if self.log.exists() else []

    def journal(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import hierarchy_lifecycle
        return hierarchy_lifecycle.Lifecycle(self.run / "lifecycle").status()

    def mailbox(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from hierarchy_mailbox import Mailbox
        return Mailbox(self.base_dir / "mailbox")

    def leases(self):
        proc = subprocess.run([sys.executable, "-B", "-m", "aegis_cli", "team", "list", "--workspace", str(self.project),
                               "--json"], cwd=ROOT, capture_output=True, text=True, timeout=60,
                              env={**os.environ, "PYTHONPATH": str(ROOT)})
        assert proc.returncode == 0, proc.stdout + proc.stderr
        return {lease["lane"]: lease for lease in json.loads(proc.stdout)["leases"]}

    def workspace(self, *words):
        proc = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tools" / "hierarchy_workspace.py"), "--store",
                               str(self.run / "store"), *words], capture_output=True, text=True, timeout=60,
                              env=self.env())
        assert proc.returncode == 0, proc.stdout + proc.stderr
        return json.loads(proc.stdout)

    def request(self, identifier="feature-1", **changes):
        value = {"id": identifier, "version": 1, "team": "pilot", "owner": "pilot/orchestrator",
                 "next_decision": "implement the feature", "phase": "implementation", "operation": "feature",
                 "source": {"commit": self.base, "tree": git(self.project, "rev-parse", "HEAD^{tree}"),
                            "dirty_sha256": EMPTY},
                 "paths": [str(self.run / "worktrees" / "f2" / "src")], "prerequisites": [], "authority": identifier,
                 "continuation": {"members": [], "max_starts": 1, "expires_at": "2099-01-01T00:00:00Z"}}
        value.update(changes)
        return value

    def write(self, name, value):
        path = self.tmp / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def ready(self, *up_flags):
        """init, root and up: the state every later subcommand starts from."""
        self.team("init")
        self.team("root", "--session", "root-session")
        return self.team("up", *up_flags)


@pytest.fixture
def run(tmp_path, monkeypatch):
    built = Run(tmp_path, monkeypatch)
    with ProcessCustody() as built.loop_custody:
        try:
            yield built
        finally:
            built.close_loop_workers()


def in_process(run, *words, capsys):
    """main() in this process, so a test can replace a boundary (shutil.disk_usage) the way a child cannot."""
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_team
    capsys.readouterr()
    args = ["--config", str(run.config_path), *words]
    if run.loop_custody is not None and words[:1] == ("up",):
        with capture_team_loop(hierarchy_team, run.loop_custody):
            code = hierarchy_team.main(args)
    else:
        code = hierarchy_team.main(args)
    out = capsys.readouterr().out
    return code, json.loads(out.splitlines()[-1])


# -- config and the guard ----------------------------------------------------------------------------------------------

def test_the_shipped_template_is_refused_until_its_placeholders_are_filled(run, capsys):
    run.config_path.write_text(TEMPLATE.read_text(encoding="utf-8"), encoding="utf-8")
    code, answer = in_process(run, "status", capsys=capsys)
    assert code == 2
    assert answer["error"] == "team-run.json holds a placeholder at run: /REPLACE/WITH/an/empty/run/folder"
    template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    assert template["team"] == TEAM_SETTINGS, "cost choice 6: coordination roles lower effort, same model"


@pytest.mark.parametrize("change,error", [
    (lambda c: c["lanes"][0].update(paths=["<the paths>"]),
     "team-run.json holds a placeholder at lanes[0].paths[0]: <the paths>"),
    (lambda c: c.update(extra=1), "unexpected fields: extra"),
    (lambda c: c["lanes"].append({"id": "f3", "kind": "integrator"}), "lanes[2]: kind must be implementer or reviewer"),
    (lambda c: c["preflight"]["recipes"].append("full-suite"),
     "preflight recipe full-suite is not in recipes.keep"),
    (lambda c: c["recipes"].update(python=None), "invalid recipes.python"),
    (lambda c: c["recipes"].update(python=""), "invalid recipes.python"),
    (lambda c: c["team"]["reasoning_by_kind"].update(router="low"),
     "team.reasoning_by_kind: router is not a team role kind (decider, implementer, integrator, orchestrator, reviewer)"),
])
def test_a_config_outside_the_schema_is_refused(run, capsys, change, error):
    change(run.config)
    run.save()
    assert in_process(run, "status", capsys=capsys) == (2, {"error": error})


@pytest.mark.parametrize("where", ["exact", "inside", "symlink"])
def test_codex_home_in_the_owners_codex_folder_is_refused_by_every_subcommand(run, capsys, where):
    owner = run.home / ".codex"
    owner.mkdir()
    if where == "exact":
        home = owner
    elif where == "inside":
        home = owner / "team"
    else:
        home = run.tmp / "alias"
        home.symlink_to(owner)
    run.config["codex_home"] = str(home)
    run.save()
    for words in (("init",), ("status",), ("login",), ("down",)):
        code, answer = in_process(run, *words, capsys=capsys)
        assert code == 2
        assert answer["error"] == "CODEX_HOME %s is inside ~/.codex (%s); a team run uses its own folder" % (home, owner)
    assert not run.run.exists(), "nothing was written"


def test_a_shell_codex_home_other_than_the_runs_is_refused(run, capsys):
    run.monkeypatch.setenv("CODEX_HOME", str(run.tmp / "elsewhere"))
    code, answer = in_process(run, "status", capsys=capsys)
    assert code == 2
    assert answer["error"] == ("CODEX_HOME in this shell is %s, not this run's codex_home %s; unset it or export the "
                               "run's" % (run.tmp / "elsewhere", run.codex_home))


def test_low_disk_is_refused(run, capsys):
    run.config["min_free_gb"] = 8
    run.save()
    seen = []

    def disk_usage(path):
        seen.append(path)
        return shutil._ntuple_diskusage(100 * 2 ** 30, 98 * 2 ** 30, 2 * 2 ** 30)

    run.monkeypatch.setattr(shutil, "disk_usage", disk_usage)
    code, answer = in_process(run, "init", capsys=capsys)
    assert code == 2
    # The run folder does not exist yet, so the nearest existing folder above it is measured.
    assert answer["error"] == "only 2.0 GB free at %s; this run needs min_free_gb 8" % run.tmp
    assert seen == [str(run.tmp)] and not run.run.exists()


@pytest.mark.parametrize("missing,error", [
    ("bwrap", "required tool not found on PATH: bwrap"),
    ("codex", "required tool not found on PATH: codex"),
    ("cargo-nextest", "required tool not found on the recipes' path: cargo-nextest (kept recipe cargo-tests runs "
                      "cargo nextest)"),
])
def test_a_missing_tool_is_refused(run, capsys, missing, error):
    if missing == "cargo-nextest":
        (run.cargo / "cargo-nextest").unlink()
    else:
        (run.bin / missing).unlink()
    code, answer = in_process(run, "init", capsys=capsys)
    assert (code, answer) == (2, {"error": error})
    assert not run.run.exists()


def test_cargo_nextest_is_needed_only_when_a_kept_recipe_runs_it(run, capsys):
    (run.cargo / "cargo-nextest").unlink()
    run.config["recipes"]["keep"].remove("cargo-tests")
    run.save()
    code, answer = in_process(run, "status", capsys=capsys)
    assert code == 0, answer
    assert answer["init"] == {"complete": False, "next_step": "codex-home"}


# -- init ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("interpreter", ["template", "omitted", "explicit"])
def test_init_provisions_with_the_bound_or_explicit_interpreter(run, interpreter):
    expected = sys.executable
    if interpreter == "template":
        template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
        assert "python" not in template["recipes"]
        recipes = template["recipes"]
        recipes.update(keep=run.config["recipes"]["keep"], template=str(run.template))
        # Fill the run-specific fields while retaining the shipped interpreter choice.
        template.update(run.config)
        template.update(recipes=recipes, live_checkouts=[])
        run.config = template
    elif interpreter == "omitted":
        del run.config["recipes"]["python"]
    else:
        explicit = run.tmp / "explicit-python"
        explicit.symlink_to(sys.executable)
        expected = str(explicit)
        run.config["recipes"]["python"] = expected
    run.save()

    assert run.team("init")["init"] == "complete"
    for path in (run.run / "recipes.json", run.base_dir / "provision.json",
                 run.run / "preflight" / "initiatives" / "pilotpre" / "provision.json"):
        assert json.loads(path.read_text(encoding="utf-8"))["python"] == expected


@pytest.mark.parametrize("choice", ["default", "explicit", "missing-pin"])
def test_default_interpreter_custody_survives_interrupted_init(run, capsys, choice):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    first, second = run.tmp / "first-python", run.tmp / "second-python"
    for path in (first, second):
        path.symlink_to(sys.executable)
    if choice == "explicit":
        run.config["recipes"]["python"] = str(first)
    else:
        del run.config["recipes"]["python"]
    run.config["limits"]["writer_limit"] = 0
    run.save()
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=str(first)))
    code, answer = in_process(run, "init", capsys=capsys)
    assert code == 2 and answer["step"] == "workspace", answer
    assert answer["error"] == "workspace init: invalid writer_limit"
    state_path = run.run / "team-state.json"
    if choice == "missing-pin":
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["init"].pop("python", None)
        state_path.write_text(json.dumps(state), encoding="utf-8")
    before = state_path.read_bytes(), (run.run / "recipes.json").read_bytes()
    run.config["limits"]["writer_limit"] = 3
    run.save()
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=str(second)))
    if choice != "explicit":
        error = ("the default interpreter pin is missing; set recipes.python to the python recorded in recipes.json, "
                 "then run init --continue; alternatively, restore team-state.json from a trusted backup") if choice == "missing-pin" else (
            "the interpreter changed since init: recorded %s; current %s; re-run with the recorded interpreter or "
            "set recipes.python to %s" % (first, second, first))
        for words in (("init", "--continue"), ("status",), ("down",), ("root", "--session", "unused")):
            assert in_process(run, *words, capsys=capsys) == (2, {"error": error})
            assert (state_path.read_bytes(), (run.run / "recipes.json").read_bytes()) == before
            if words[0] != "status":
                logged = json.loads((run.run / "team-commands.jsonl").read_text().splitlines()[-1])
                assert (logged["command"], logged["exit"]) == (words[0], 2)
        if choice == "missing-pin":
            run.config["recipes"]["python"] = str(first)
            run.save()
        else:
            run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=str(first)))
    code, answer = in_process(run, "init", "--continue", capsys=capsys)
    assert code == 0 and answer["init"] == "complete", answer
    state = json.loads(state_path.read_text(encoding="utf-8"))
    if choice == "default":
        assert state["init"]["python"] == str(first)
    else:
        assert "python" not in state["init"]
    for path in (run.run / "recipes.json", run.base_dir / "provision.json",
                 run.run / "preflight" / "initiatives" / "pilotpre" / "provision.json"):
        assert json.loads(path.read_text(encoding="utf-8"))["python"] == str(first)


def test_completed_init_allows_status_and_down_under_a_different_interpreter(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    first, second = run.tmp / "first-python", run.tmp / "second-python"
    for path in (first, second):
        path.symlink_to(sys.executable)
    del run.config["recipes"]["python"]
    run.save()
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=str(first)))
    assert in_process(run, "init", capsys=capsys)[0] == 0
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=str(second)))
    assert in_process(run, "status", capsys=capsys)[0] == 0
    code, answer = in_process(run, "down", capsys=capsys)
    assert code == 0, answer
    assert answer["slots"] and all(row["state"] == "released" for row in answer["slots"])
    assert answer["leases"] and all(row["state"] == "released" for row in answer["leases"])
    assert answer["worktrees"] and all(row["state"] == "removed" for row in answer["worktrees"])


@pytest.mark.parametrize("initialized", [False, True], ids=["before-init", "after-init"])
def test_status_and_down_allow_a_relative_default_interpreter_without_consuming_it(run, capsys, initialized):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    del run.config["recipes"]["python"]
    run.save()
    if initialized:
        assert in_process(run, "init", capsys=capsys)[0] == 0
    invoking = run.tmp / "invoking"
    (invoking / "bin").mkdir(parents=True)
    (invoking / "bin" / "rb2b-python").symlink_to(sys.executable)
    relative = "bin/rb2b-python"
    assert not Path(relative).is_absolute()
    assert invoking != ROOT and not (ROOT / relative).exists()
    run.monkeypatch.chdir(invoking)
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=relative))
    code, answer = in_process(run, "status", capsys=capsys)
    assert code == 0, answer
    code, answer = in_process(run, "down", capsys=capsys)
    assert code == 0, answer
    if initialized:
        assert answer["slots"] and all(row["state"] == "released" for row in answer["slots"])
        assert answer["leases"] and all(row["state"] == "released" for row in answer["leases"])
        assert answer["worktrees"] and all(row["state"] == "removed" for row in answer["worktrees"])
        state = json.loads((run.run / "team-state.json").read_text(encoding="utf-8"))
        assert state["init"]["python"] == sys.executable
    else:
        assert not run.run.exists()


def test_up_uses_the_invoking_orchestration_interpreter_when_the_loop_changes_cwd(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    for key, value in run.env().items():
        run.monkeypatch.setenv(key, value)
    del run.config["recipes"]["python"]
    run.save()
    assert in_process(run, "init", capsys=capsys)[0] == 0
    assert in_process(run, "root", "--session", "root-session", capsys=capsys)[0] == 0
    invoking = run.tmp / "invoking"
    (invoking / "bin").mkdir(parents=True)
    interpreter = invoking / "bin" / "rb2b-python"
    interpreter.symlink_to(sys.executable)
    relative = "bin/rb2b-python"
    assert invoking != ROOT and invoking != run.run and not (run.run / relative).exists()
    run.monkeypatch.chdir(invoking)
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=relative))
    code, answer = in_process(run, "up", capsys=capsys)
    assert code == 0, answer
    assert answer["loop"]["state"] == "started"
    assert [row["endpoint"] for row in answer["roles"]] == ROLE_ORDER
    pid = answer["loop"]["pid"]
    assert Path("/proc/%d/cmdline" % pid).read_bytes().split(b"\0")[0].decode() == str(interpreter)
    code, answer = in_process(run, "down", capsys=capsys)
    assert code == 0 and answer["loop"]["state"] == "stopped", answer
    state = json.loads((run.run / "team-state.json").read_text(encoding="utf-8"))
    assert state["init"]["python"] == sys.executable


def test_orchestration_interpreter_is_captured_before_the_parent_directory_changes(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    invoking, later = run.tmp / "invoking", run.tmp / "later"
    (invoking / "bin").mkdir(parents=True)
    later.mkdir()
    interpreter = invoking / "bin" / "rb2b-python"
    interpreter.symlink_to(sys.executable)
    run.monkeypatch.chdir(invoking)
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable="bin/rb2b-python"))
    selected = hierarchy_team.Run(str(run.config_path))
    run.monkeypatch.chdir(later)
    code, answer, process = hierarchy_team.aegis(selected, "team", "list", "--workspace", str(run.project), "--json")
    assert code == 0, answer
    assert process.args[0] == str(interpreter)
    assert selected.python == sys.executable


def test_orchestration_interpreter_startup_cwd_failure_is_a_fixed_refusal(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    os_api = types.SimpleNamespace(**vars(os))

    def unavailable():
        raise OSError("fixture cwd error: do not echo")

    os_api.getcwd = unavailable
    run.monkeypatch.setattr(hierarchy_team, "os", os_api)
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable="bin/rb2b-python"))
    assert in_process(run, "status", capsys=capsys) == (2, {
        "error": "cannot resolve the orchestration interpreter from the invoking directory; run hierarchy_team "
                 "through a valid absolute interpreter path"})
    assert not run.run.exists()


@pytest.mark.parametrize("executable", [None, "", "\x00", "x" * 4097], ids=["none", "empty", "nul", "oversize"])
def test_orchestration_interpreter_refuses_bad_text_when_consumed(run, capsys, executable):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=executable))
    selected = hierarchy_team.Run(str(run.config_path))
    with pytest.raises(hierarchy_team.Stop) as refused:
        hierarchy_team.aegis(selected, "team", "list", "--workspace", str(run.project), "--json")
    assert refused.value.code == 2
    assert str(refused.value) == (
        "invalid orchestration interpreter; run hierarchy_team through a valid absolute interpreter path")


@pytest.mark.parametrize("consumer", ["recipes", "provision", "preflight", "pin"])
def test_every_interpreter_consumer_refuses_a_relative_default_before_writing(run, capsys, consumer):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    del run.config["recipes"]["python"]
    run.save()
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable="../venv/bin/python"))
    selected = hierarchy_team.Run(str(run.config_path))
    # Exercise the public consumer functions with a real Run and no process/filesystem fakes.
    with pytest.raises(hierarchy_team.Stop) as refused:
        if consumer == "recipes":
            hierarchy_team.recipe_file(selected)
        elif consumer == "provision":
            hierarchy_team.step_provision(selected, {"init": {"done": {}}})
        elif consumer == "preflight":
            hierarchy_team.step_preflight(selected, {"init": {"done": {}}})
        else:
            hierarchy_team.init(selected, types.SimpleNamespace(resume=False, state=None))
    assert refused.value.code == 2
    assert str(refused.value) == (
        "invalid the interpreter running hierarchy_team (sys.executable); run hierarchy_team through an "
        "absolute interpreter path without . or .. components, or set recipes.python explicitly")
    assert not run.run.exists()


def test_init_continuation_pin_check_refuses_and_audits_an_invalid_default_spelling(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    del run.config["recipes"]["python"]
    run.save()
    run.run.mkdir()
    state_path = run.run / "team-state.json"
    state_path.write_text(json.dumps({"init": {"python": sys.executable}}), encoding="utf-8")
    before = state_path.read_bytes()
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable="../venv/bin/python"))
    assert in_process(run, "init", "--continue", capsys=capsys) == (2, {
        "error": "invalid the interpreter running hierarchy_team (sys.executable); run hierarchy_team through an "
                 "absolute interpreter path without . or .. components, or set recipes.python explicitly"})
    assert state_path.read_bytes() == before
    logged = json.loads((run.run / "team-commands.jsonl").read_text().splitlines()[-1])
    assert (logged["command"], logged["exit"]) == ("init", 2)


def test_default_interpreter_keeps_a_symlinked_bin_directory_and_its_virtual_environment(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    env_a, env_b = run.tmp / "envA", run.tmp / "envB"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(env_b)
    env_a.mkdir()
    config = (env_b / "pyvenv.cfg").read_text(encoding="utf-8")
    (env_b / "pyvenv.cfg").write_text(config + "\nprompt = envB\n", encoding="utf-8")
    (env_a / "pyvenv.cfg").write_text(config + "\nprompt = envA\n", encoding="utf-8")
    (env_a / "bin").symlink_to(env_b / "bin", target_is_directory=True)
    interpreters = [str(env / "bin" / "python") for env in (env_a, env_b)]
    assert os.path.samefile(*interpreters)
    observed = []
    for env, interpreter in zip((env_a, env_b), interpreters):
        probe = subprocess.run([interpreter, "-I", "-B", "-c",
                                "import json, sys, sysconfig; print(json.dumps({'prefix': sys.prefix, "
                                "'purelib': sysconfig.get_path('purelib')}))"],
                               capture_output=True, text=True, timeout=15, check=True)
        selection = json.loads(probe.stdout)
        assert selection["prefix"] == str(env)
        packages = Path(selection["purelib"])
        packages.relative_to(env)
        packages.mkdir(parents=True, exist_ok=True)
        (packages / "rb2b_environment_marker.py").write_text("value = %r\n" % env.name, encoding="utf-8")
        probe = subprocess.run([interpreter, "-I", "-B", "-c",
                                "import rb2b_environment_marker; print(rb2b_environment_marker.value)"],
                               capture_output=True, text=True, timeout=15, check=True)
        assert probe.stdout.strip() == env.name
        observed.append((selection["prefix"], probe.stdout.strip()))
    assert observed[0] != observed[1]
    del run.config["recipes"]["python"]
    run.save()
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=interpreters[0]))
    code, answer = in_process(run, "init", capsys=capsys)
    assert code == 0 and answer["init"] == "complete", answer
    recorded = json.loads((run.run / "team-state.json").read_text())["init"]["python"]
    assert recorded == interpreters[0]
    for path in (run.run / "recipes.json", run.base_dir / "provision.json",
                 run.run / "preflight" / "initiatives" / "pilotpre" / "provision.json"):
        assert json.loads(path.read_text(encoding="utf-8"))["python"] == interpreters[0]


def test_absolute_default_interpreter_keeps_its_final_symlink(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    alias = run.tmp / "bound-python"
    alias.symlink_to(sys.executable)
    del run.config["recipes"]["python"]
    run.save()
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=str(alias)))
    code, answer = in_process(run, "init", capsys=capsys)
    assert code == 0 and answer["init"] == "complete", answer
    assert json.loads((run.run / "team-state.json").read_text())["init"]["python"] == str(alias)
    for path in (run.run / "recipes.json", run.base_dir / "provision.json",
                 run.run / "preflight" / "initiatives" / "pilotpre" / "provision.json"):
        assert json.loads(path.read_text(encoding="utf-8"))["python"] == str(alias)


@pytest.mark.parametrize("interpreter", [None, "", "\x00", "x" * 4097, ".", "..", "/", "/tmp/.", "/tmp/..", "/tmp/python/",
                                         "python", "bin/python", "/tmp/./python", "/tmp/../python", "/tmp//python",
                                         "//tmp/python"],
                         ids=["none", "empty", "nul", "oversize", "dot", "parent", "root", "absolute-dot",
                              "absolute-parent", "trailing-slash", "relative-name", "relative-path", "interior-dot",
                              "interior-parent", "empty-component", "extra-leading-separator"])
def test_invalid_default_interpreter_has_its_own_fixed_refusal(run, capsys, interpreter):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    del run.config["recipes"]["python"]
    run.save()
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=interpreter))
    assert in_process(run, "init", capsys=capsys) == (2, {
        "error": "invalid the interpreter running hierarchy_team (sys.executable); run hierarchy_team through an "
                 "absolute interpreter path without . or .. components, or set recipes.python explicitly"})
    assert not run.run.exists()


def test_missing_pin_recovery_before_recipes_exist_resumes_in_place(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    del run.config["recipes"]["python"]
    run.save()
    os_api = types.SimpleNamespace(**vars(os))

    def unavailable(path, mode):
        if path == run.codex_home:
            raise OSError("fixture home mode unavailable")
        return os.chmod(path, mode)

    os_api.chmod = unavailable
    run.monkeypatch.setattr(hierarchy_team, "os", os_api)
    code, answer = in_process(run, "init", capsys=capsys)
    assert code == 3 and answer["step"] == "codex-home", answer
    assert answer["error"] == "fixture home mode unavailable"
    assert not (run.run / "recipes.json").exists()
    state_path = run.run / "team-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["init"].pop("python")
    state_path.write_text(json.dumps(state), encoding="utf-8")
    before = state_path.read_bytes()
    assert in_process(run, "init", "--continue", capsys=capsys) == (2, {
        "error": "the default interpreter pin is missing; set recipes.python explicitly, then run init --continue; "
                 "alternatively, restore team-state.json from a trusted backup"})
    assert state_path.read_bytes() == before
    assert not (run.run / "recipes.json").exists()
    # Fix the independent OS fault and remove its empty, unmarked fixture home before resuming.
    run.monkeypatch.setattr(hierarchy_team, "os", os)
    assert not list(run.codex_home.iterdir())
    run.codex_home.rmdir()
    run.config["recipes"]["python"] = sys.executable
    run.save()
    code, answer = in_process(run, "init", "--continue", capsys=capsys)
    assert code == 0 and answer["init"] == "complete", answer


@pytest.mark.parametrize("pin", ["missing", "malformed"])
def test_pin_recovery_after_branches_exist_resumes_using_the_recorded_recipe_interpreter(run, capsys, pin):
    run.config["preflight"]["expect"]["targeted-tests"]["min_passed"] = 2
    run.save()
    code, answer = in_process(run, "init", capsys=capsys)
    assert code == 3 and answer["step"] == "preflight", answer
    assert answer["error"] == "preflight targeted-tests: expected at least 2 passed, the job reported 1"
    assert git(run.project, "show-ref", "--verify", "refs/heads/" + BRANCH)
    state_path = run.run / "team-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert "python" not in state["init"]
    if pin == "malformed":
        state["init"]["python"] = []
        state_path.write_text(json.dumps(state), encoding="utf-8")
    del run.config["recipes"]["python"]
    run.config["preflight"]["expect"]["targeted-tests"]["min_passed"] = 1
    run.save()
    before = state_path.read_bytes(), (run.run / "recipes.json").read_bytes()
    assert in_process(run, "init", "--continue", capsys=capsys) == (2, {
        "error": "the default interpreter pin is %s; set recipes.python to the python recorded in recipes.json, "
                 "then run init --continue; alternatively, restore team-state.json from a trusted backup" % pin})
    assert (state_path.read_bytes(), (run.run / "recipes.json").read_bytes()) == before
    recorded = json.loads((run.run / "recipes.json").read_text(encoding="utf-8"))["python"]
    run.config["recipes"]["python"] = recorded
    run.save()
    code, answer = in_process(run, "init", "--continue", capsys=capsys)
    assert code == 0 and answer["init"] == "complete", answer
    assert json.loads((run.base_dir / "provision.json").read_text(encoding="utf-8"))["python"] == recorded


@pytest.mark.parametrize("initialized", [[], {}, {"python": None}, {"python": []}, {"python": ""},
                                        {"python": "x" * 4097}, {"python": "/bad\x00python"},
                                        {"python": "relative/python"}, {"python": "/tmp/../python"},
                                        {"python": "/tmp/."}, {"python": "/tmp/python/"}],
                         ids=["invalid-init", "missing", "none", "list", "empty", "oversize", "nul", "relative",
                              "parent", "dot", "trailing-slash"])
def test_a_malformed_default_interpreter_pin_is_refused(run, capsys, initialized):
    del run.config["recipes"]["python"]
    run.save()
    run.run.mkdir()
    state_path = run.run / "team-state.json"
    state_path.write_text(json.dumps({"init": initialized}), encoding="utf-8")
    before = state_path.read_bytes()
    cause = "missing" if not isinstance(initialized, dict) or "python" not in initialized else "malformed"
    assert in_process(run, "init", "--continue", capsys=capsys) == (2, {
        "error": "the default interpreter pin is %s; set recipes.python explicitly, then run init --continue; "
                 "alternatively, restore team-state.json from a trusted backup" % cause})
    assert state_path.read_bytes() == before
    logged = json.loads((run.run / "team-commands.jsonl").read_text().splitlines()[-1])
    assert (logged["command"], logged["exit"]) == ("init", 2)


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="requires POSIX access checks as a non-root user")
def test_missing_pin_recovery_stat_failure_is_a_fixed_refusal(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    del run.config["recipes"]["python"]
    run.save()
    run.run.mkdir()
    state_path = run.run / "team-state.json"
    state_path.write_text(json.dumps({"init": {}}), encoding="utf-8")
    read = hierarchy_team.read_json

    def unreadable_recipes(path):
        value = read(path)
        if path == state_path:
            run.run.chmod(0o600)
        return value

    run.monkeypatch.setattr(hierarchy_team, "read_json", unreadable_recipes)
    try:
        assert in_process(run, "init", "--continue", capsys=capsys) == (2, {
            "error": "the default interpreter pin is missing; cannot inspect recipes.json; repair access to "
                     "recipes.json, then run init --continue; alternatively, restore team-state.json from a trusted backup"})
    finally:
        run.run.chmod(0o700)


def test_interpreter_mismatch_canonicalizes_and_redacts_both_paths_before_truncating(run, capsys):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    recorded = "/" + "r" * 230 + "/ghp_" + "A" * 30 + "/" + "r" * 300
    current = "/" + "c" * 230 + "/ｇｈｐ＿\u200b" + "B" * 30 + "/" + "c" * 300
    del run.config["recipes"]["python"]
    run.save()
    run.run.mkdir()
    (run.run / "team-state.json").write_text(json.dumps({"init": {"python": recorded}}), encoding="utf-8")
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=current))
    code, answer = in_process(run, "init", "--continue", capsys=capsys)
    assert code == 2, answer
    message = answer["error"]
    assert message.startswith("the interpreter changed since init: recorded ")
    displayed_recorded, rest = message.split("recorded ", 1)[1].split("; current ")
    displayed_current = rest.split("; re-run ")[0]
    for displayed, secret in ((displayed_recorded, "A" * 20), (displayed_current, "B" * 20)):
        assert "[REDACTED]" in displayed and secret not in displayed
        assert displayed.endswith("...") and len(displayed) <= 259
    assert "ｇ" not in message and "\u200b" not in message
    assert message.endswith("set recipes.python to the interpreter recorded as init.python in team-state.json")


@pytest.mark.parametrize("recorded", ["/tmp/" + "r" * 300, "/tmp/ｐｙｔｈｏｎ", "/tmp/two  spaces/python",
                                      "/tmp/py\u200bthon", "/tmp/ghp_" + "A" * 30 + "/python"],
                         ids=["truncated", "normalized", "whitespace", "format", "redacted"])
def test_lossy_interpreter_recovery_points_to_the_stored_pin(run, capsys, recorded):
    assert in_process(run, "status", capsys=capsys)[0] == 0
    import hierarchy_team

    del run.config["recipes"]["python"]
    run.save()
    run.run.mkdir()
    (run.run / "team-state.json").write_text(json.dumps({"init": {"python": recorded}}), encoding="utf-8")
    current = str(run.tmp / "current-python")
    run.monkeypatch.setattr(hierarchy_team, "sys", types.SimpleNamespace(executable=current))
    code, answer = in_process(run, "init", "--continue", capsys=capsys)
    assert code == 2, answer
    assert answer["error"].startswith("the interpreter changed since init: recorded ")
    assert answer["error"].endswith("set recipes.python to the interpreter recorded as init.python in team-state.json")


@pytest.mark.parametrize("policy", ["ignore", "count", None])
def test_init_preflight_with_outside_pytest(run, policy, capsys, monkeypatch):
    """Counting cases list the child PID. test_the_real_census_finds_outside_heavy_processes covers discovery in /proc.

    The unreadable cmdline exists only in this test process. Programs started by init still see the real /proc,
    where an unreadable stat file can stop a job during the runner's group_members check after each step.
    """
    from tools import hierarchy_jobs

    foreign = run.tmp / "made-up-proc" / "4194305"
    (foreign / "cmdline").mkdir(parents=True)
    monkeypatch.setattr("tools.hierarchy_jobs.process_entries", lambda: [foreign])
    with pytest.raises(ValueError, match="cannot census process 4194305"):
        hierarchy_jobs.outside_roots(set(), "heavy")

    template = json.loads(run.template.read_text())
    if policy == "ignore":
        assert template.get("census_outside_policy") == "ignore"
    else:
        if policy is None:
            template.pop("census_outside_policy", None)
        else:
            template["census_outside_policy"] = policy
        run.template.write_text(json.dumps(template), encoding="utf-8")
    run.config["limits"]["heavy_limit"] = 1
    run.save()

    script = run.tmp / "pytest.py"
    script.write_text("import sys\nprint('ready', flush=True)\nsys.stdin.read()\n", encoding="utf-8")
    argv = [sys.executable, "-B", str(script)]
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as outside:
        assert select.select([outside.stdout], [], [], 10)[0]
        assert outside.stdout.readline() == b"ready\n"
        assert hierarchy_jobs.census_command(argv, "heavy")
        if policy == "ignore":
            answer = run.team("init", expect=0)
        else:
            fixture = run.write("census.json", [outside.pid])
            sys.path.insert(0, str(ROOT / "tools"))
            import hierarchy_team
            original = hierarchy_team.tool

            def tool(owner, name, *words, payload=None):
                if name == "jobs" and "run-open" in words:
                    words = ("--census-fixture", str(fixture), *words)
                return original(owner, name, *words, payload=payload)

            monkeypatch.setattr("hierarchy_team.tool", tool)
            code, answer = in_process(run, "init", capsys=capsys)
            assert code == 3
        assert outside.poll() is None

    if policy == "ignore":
        assert answer["init"] == "complete"
    else:
        assert answer["error"] == "preflight targeted-tests: the job left no result"
    rows = json.loads((run.evidence / "preflight-run-open.json").read_text())["rows"]
    [job] = [row for row in rows if row.get("job") == "pilotpre/pre-1-targeted-tests"]
    if policy == "ignore":
        assert job["state"] == "completed"
        assert job["z_census"]["census"] == "none" and job["z_census"]["outside_policy"] == "ignore"
    else:
        assert job["state"] == "waiting" and job["reason"] == "capacity_full"
        if policy is None:
            assert job["capacity"] == {"limit": 1, "held": 0, "external_roots": [outside.pid], "census": "fixture"}
        else:
            assert job["z_census"] == {
                "outside_policy": "count", "census": "fixture", "limit": 1, "held": 0,
                "external_roots_count": 1, "outside_count": 1, "outside_truncated": 0}


def test_init_runs_every_setup_step_and_indexes_each_output(run):
    answer = run.team("init")

    assert answer["init"] == "complete"
    assert answer["ran"] == ["codex-home", "recipes", "workspace", "provision", "front-door", "policy", "lifecycle",
                             "slots", "worktrees", "leases", "checkouts", "preflight"]
    index = json.loads((run.evidence / "index.json").read_text())
    assert {"recipes-check.json", "workspace-init.json", "provision-init.json", "front-door.json", "policy.json",
            "lifecycle-init.json", "checkpoint-before.json", "slot-request-f2.json", "slot-grant-f2.json",
            "worktree-f2.json", "lease-claim-f2.json", "checkouts.json", "preflight-run-open.json",
            "preflight-results.json", "owner-authority.txt"} <= set(index["files"])
    for name, row in index["files"].items():
        assert sha(run.evidence / name) == row["sha256"], name

    recipes = json.loads((run.run / "recipes.json").read_text())
    assert sorted(recipes["recipes"]) == ["cargo-tests", "commit", "lint", "targeted-tests"]
    assert recipes["python"] == sys.executable and recipes["path"][0] == str(run.cargo)
    assert recipes["identity"] == {"name": "Aegis Pilot Implementer", "email": "pilot@localhost"}
    assert "REPLACE" not in json.dumps(recipes)
    check = json.loads((run.evidence / "recipes-check.json").read_text())
    assert check["recipes_sha256"] == sha(run.run / "recipes.json")

    assert json.loads((run.codex_home / ".aegis-team-run").read_text())["run"] == str(run.run)
    assert stat.S_IMODE(run.codex_home.stat().st_mode) == 0o700
    status = run.mailbox().status()
    assert status["bindings"]["pilot/front-door"]["host"] == "claude-code"
    assert status["bindings"]["pilot/root"] is None, "ROOT is bound by `root`, after init"
    assert run.journal()["current"] == {"root": "root-1", "router": "router-1", "coordinator": "coordinator-1",
                                        "operator": "operator-1", "reviewer": "reviewer-1", "decider": "decider-1"}
    policy = json.loads((run.run / "policy.json").read_text())
    assert policy["source"]["commit"] == git(run.source, "rev-parse", "HEAD")
    assert policy["actors"]["router-1"]["profile"]["effort"] == "medium"

    worktree = run.run / "worktrees" / "f2"
    assert git(worktree, "branch", "--show-current") == BRANCH and git(worktree, "rev-parse", "HEAD") == run.base
    assert (worktree / "target" / "aegis-tmp").is_dir()
    lease = run.leases()["pilot-f2"]
    assert (lease["paths"], lease["owner"], lease["role"], lease["branch"]) == (
        ["src/**", "tests/**"], IMPLEMENTER, "implementer", BRANCH)
    assert json.loads((run.evidence / "lease-claim-f2.json").read_text())["oid"] == lease["oid"]
    initiative = run.workspace("status")["initiatives"]["pilot"]
    assert initiative["checkouts"] == [str(run.project), str(worktree)] and initiative["lanes"] == ["pilot-f2"]
    grant = json.loads((run.evidence / "slot-grant-f2.json").read_text())["granted"]
    assert (grant["holder"], grant["kind"], grant["state"]) == (IMPLEMENTER, "writer", "granted")

    [row] = [r for r in json.loads((run.evidence / "preflight-results.json").read_text())["results"]
             if r["recipe"] == "targeted-tests"]
    assert row["state"] == "completed" and row["tests"]["passed"] == 1 and row["tests"]["failed"] == 0
    assert row["recipes_sha256"] == check["recipes_sha256"] and row["met"] is True
    assert not (run.run / "preflight" / "store" / "jobs" / "pilotpre" / "pre-1-targeted-tests" / "scratch").exists()


def test_init_rerun_is_refused_and_a_failed_init_continues_from_its_first_incomplete_step(run):
    run.config["preflight"]["expect"]["targeted-tests"]["min_passed"] = 5
    run.save()
    failed = run.team("init", expect=3)
    assert failed["error"] == "preflight targeted-tests: expected at least 5 passed, the job reported 1"
    assert failed["step"] == "preflight"
    before = json.loads((run.evidence / "index.json").read_text())["files"]

    refused = run.team("init", expect=2)
    assert refused["error"] == ("init stopped at preflight: preflight targeted-tests: expected at least 5 passed, the "
                                "job reported 1; fix the cause, then run init --continue")

    run.config["preflight"]["expect"]["targeted-tests"]["min_passed"] = 1
    run.save()
    resumed = run.team("init", "--continue")
    assert resumed["ran"] == ["preflight"] and resumed["init"] == "complete"
    after = json.loads((run.evidence / "index.json").read_text())["files"]
    for name in ("lease-claim-f2.json", "slot-grant-f2.json", "provision-init.json"):
        assert after[name] == before[name], "an earlier step did not run again: " + name

    again = run.team("init", expect=2)
    assert again["error"].startswith("init already completed at ")
    assert run.team("init", "--continue", expect=2)["error"] == again["error"]


def test_init_continue_without_a_started_init_is_refused(run):
    assert run.team("init", "--continue", expect=2)["error"] == "nothing to continue: init has not run in " + str(run.run)


@pytest.mark.parametrize("case", ["live", "head", "dirty", "branch", "tree", "busy-run"])
def test_init_refuses_a_project_or_run_folder_it_must_not_use(run, case):
    if case == "live":
        run.config["live_checkouts"] = [str(run.project)]
        error = "project is the owner's live checkout %s; use a fresh clone" % run.project
    elif case == "head":
        (run.project / "src" / "app.py").write_text("value = 2\n")
        git(run.project, "commit", "-qam", "moved")
        error = "project HEAD is %s, not the configured base %s" % (git(run.project, "rev-parse", "HEAD"), run.base)
    elif case == "dirty":
        (run.project / "src" / "app.py").write_text("value = 3\n")
        error = "project has uncommitted changes; a run starts from a clean clone"
    elif case == "branch":
        git(run.project, "branch", BRANCH)
        error = "branch %s already exists in the project" % BRANCH
    elif case == "tree":
        run.config["base_tree"] = "f" * 40
        error = "base tree is %s, not the configured base_tree %s" % (git(run.project, "rev-parse", "HEAD^{tree}"),
                                                                     "f" * 40)
    else:
        (run.run / "store").mkdir(parents=True)
        error = "run folder already holds store; init needs a fresh run folder"
    run.save()
    assert run.team("init", expect=2) == {"error": error}
    assert not (run.run / "team-state.json").exists()


# -- login and root ----------------------------------------------------------------------------------------------------

def test_login_runs_codex_login_in_the_runs_codex_home_and_checks_the_folder(run):
    run.team("init")
    answer = run.team("login")
    [call] = run.calls("login")
    assert call["argv"] == ["login"] and call["codex_home"] == str(run.codex_home)
    assert answer["auth_sha256"] == sha(run.codex_home / "auth.json")
    assert answer["entries"] == [".aegis-team-run", "auth.json", "log"]


@pytest.mark.parametrize("mode,error", [
    ("extra", "CODEX_HOME holds entries a codex login does not create: config.toml"),
    ("loose", "auth.json in CODEX_HOME is readable by group or others (mode 0644): %s"),
    ("fail", "codex login exited 5"),
])
def test_login_refuses_a_folder_a_real_login_would_not_leave(run, mode, error):
    run.team("init")
    expect = 3 if mode == "fail" else 2
    # codex login runs in the owner's terminal, so what it prints is not captured.
    answer = run.team("login", expect=expect, stderr="login failed\n" if mode == "fail" else "", FAKE_TEAM_LOGIN=mode)
    assert answer["error"] == (error % (run.codex_home / "auth.json") if "%s" in error else error)


def test_login_refuses_an_api_key_in_the_environment(run):
    run.team("init")
    answer = run.team("login", expect=2, OPENAI_API_KEY="sk-fixture")
    assert answer["error"] == ("unset OPENAI_API_KEY and CODEX_API_KEY: codex could bill this run to the key instead "
                               "of the run's login (set: OPENAI_API_KEY)")
    assert run.calls("login") == []


def test_root_binds_the_owners_session_with_its_read_tools(run):
    run.team("init")
    answer = run.team("root", "--session", "root-session")

    assert (answer["endpoint"], answer["session"], answer["generation"]) == ("pilot/root", "root-session", 1)
    assert answer["tools"] == ["root_decide", "team_status", "team_pending", "team_request"]
    server = json.loads(Path(answer["connection"]).read_text())["mcpServers"]["aegis_decision"]
    args = server["args"]
    assert args[args.index("--loop-state") + 1] == str(run.run / "loop")
    assert args[args.index("--evidence") + 1] == str(run.evidence)
    assert args[args.index("--actor") + 1] == "root-1"
    assert run.mailbox().status()["bindings"]["pilot/root"]["session"] == "root-session"
    assert run.team("root", "--session", "root-session")["session"] == "root-session", "the same session again is a no-op"
    other = run.team("root", "--session", "other-session", expect=2)
    assert other["error"] == "endpoint is bound to another session; hand it off first"


def test_commands_after_init_refuse_before_init(run):
    for words in (("root", "--session", "s"), ("up",), ("approve", "x", "--reason", "r"), ("turn", IMPLEMENTER, "hi"),
                  ("request", "x", "--file", str(run.tmp / "none.json"))):
        assert run.team(*words, expect=2) == {"error": "init has not completed; run init first"}, words


# -- up -----------------------------------------------------------------------------------------------------------------

def test_up_writes_team_json_starts_each_role_checks_its_rollout_and_starts_the_loop(run):
    run.team("init")
    run.team("root", "--session", "root-session")
    answer = run.team("up")

    assert json.loads((run.base_dir / "team.json").read_text()) == TEAM_SETTINGS
    assert [row["endpoint"] for row in answer["roles"]] == ROLE_ORDER
    served = {row["endpoint"]: (row["model"], row["effort"]) for row in answer["roles"]}
    assert served == {"pilot/router": ("gpt-6.1-sol", "medium"), "pilot/orchestrator": ("gpt-6.1-sol", "medium"),
                      "pilot/decider": ("gpt-6.1-sol", "medium"), REVIEWER: ("gpt-6.1-sol", "high"),
                      IMPLEMENTER: ("gpt-6.1-sol", "high")}
    assert all(row["state"] == "bound" and row["agent_tools"] == [] for row in answer["roles"])
    tiers = {row["endpoint"]: (row["tier"], row["tier_asked"]) for row in answer["roles"]}
    assert tiers == {e: ("ultrafast", "ultrafast") if e == "pilot/router" else ("default", "default")
                     for e in ROLE_ORDER}, "reported, not checked: whether a tier is served is the probe's question"
    assert answer["router"] == ("the Router runs at effort medium and tier ultrafast from the role registry; team.json "
                                "cannot change it")
    status = json.loads(subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "hierarchy_launcher.py"), "--base",
                                        str(run.base_dir), "status"], capture_output=True, text=True,
                                       env=run.env()).stdout)["endpoints"]
    starts = sorted((status[e]["last"]["at"], e) for e in ROLE_ORDER)
    assert [e for _, e in starts] == ROLE_ORDER, "router, orchestrator, decider, reviewer lanes, then implementers"
    assert status[IMPLEMENTER]["last"]["cwd"] == str(run.run / "worktrees" / "f2")

    loop = answer["loop"]
    pid = int((run.run / "loop.pid").read_text())
    assert loop["pid"] == pid and Path("/proc/%d" % pid).exists()
    environ = dict(line.split("=", 1) for line in
                   Path("/proc/%d/environ" % pid).read_bytes().decode().split("\0") if "=" in line)
    assert environ["CODEX_HOME"] == str(run.codex_home)
    assert environ["PATH"].split(os.pathsep)[0] == str(run.cargo), "a kept recipe runs cargo"
    assert (run.evidence / "loop-environ.txt").read_text() == "CODEX_HOME=%s\nPATH=%s\n" % (
        run.codex_home, environ["PATH"])

    again = run.team("up", expect=2)
    assert again["error"] == "a loop for this run is already running (pid %d); run down first" % pid
    down = run.team("down")
    assert down["loop"]["state"] == "stopped" and not Path("/proc/%d" % pid).exists()


def test_up_refuses_a_role_offered_sub_agent_tools_unless_accepted(run):
    run.team("init")
    refused = run.team("up", expect=2, FAKE_TEAM_AGENT_TOOLS="pilot/orchestrator")
    tools = ["collaboration.followup_task", "collaboration.interrupt_agent", "collaboration.list_agents",
             "collaboration.send_message", "collaboration.spawn_agent", "collaboration.wait_agent"]
    assert refused["error"] == ("pilot/orchestrator was offered sub-agent tools: %s; it was stopped. Pass "
                                "--accept-agent-tools to accept that, which is recorded in evidence" % ", ".join(tools))
    status = run.mailbox().status()["bindings"]
    assert status["pilot/decider"] is None, "up stops at the first refusal"
    records = sorted((run.base_dir / "launches" / "pilot%2Forchestrator").glob("*.json"))
    assert [json.loads(p.read_text())["action"] for p in records] == ["start", "stop"]
    assert not (run.run / "loop.pid").exists()

    accepted = run.team("up", "--accept-agent-tools", "--no-loop")
    rows = {row["endpoint"]: row for row in accepted["roles"]}
    assert rows["pilot/orchestrator"]["state"] == "already_bound" and rows["pilot/orchestrator"]["agent_tools"] == tools
    assert rows["pilot/decider"]["state"] == "bound"
    record = json.loads((run.evidence / "up-agent-tools-accepted.json").read_text())
    assert record["roles"] == {"pilot/orchestrator": tools}
    assert accepted["loop"] == {"state": "not_started", "reason": "--no-loop"}


@pytest.mark.parametrize("variable,value,error", [
    ("FAKE_TEAM_SERVED_MODEL", "gpt-other", "pilot/router was served model gpt-other, but team.json asks for "
                                            "gpt-6.1-sol"),
    ("FAKE_TEAM_SERVED_EFFORT", "low", "pilot/router was served effort low, but the role registry asks for medium"),
])
def test_up_refuses_a_served_model_or_effort_other_than_asked(run, variable, value, error):
    run.team("init")
    refused = run.team("up", expect=2, **{variable: value})
    assert refused["error"] == error
    assert run.mailbox().status()["bindings"]["pilot/orchestrator"] is None
    assert not (run.run / "loop.pid").exists()


# -- request, approve, turn, status ------------------------------------------------------------------------------------

def test_request_publishes_bare_fields_or_a_team_request_draft_as_the_coordinator(run):
    run.ready("--no-loop")
    bare = run.team("request", "feature-1", "--file", str(run.write("bare.json", run.request())))
    row = run.journal()["requests"]["feature-1"]
    assert bare == {"request_id": "feature-1", "sha256": row["raw"]["sha256"], "published": True,
                    "event": str(run.run / "events" / "publish-feature-1.json")}
    assert row["publisher"] == "coordinator-1"
    assert (run.run / "requests" / "feature-1.json").read_text() == row["raw"]["raw"]

    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_lifecycle
    import hierarchy_team_view
    draft = hierarchy_team_view.draft_request(hierarchy_lifecycle.Lifecycle(run.run / "lifecycle"),
                                              run.request("feature-2"))
    answer = run.team("request", "feature-2", "--file", str(run.write("draft.json", draft)))
    assert answer["sha256"] == draft["sha256"] == run.journal()["requests"]["feature-2"]["raw"]["sha256"]

    assert run.team("request", "feature-3", "--file", str(run.write("named.json", run.request("feature-4"))),
                    expect=2) == {"error": "the request file names feature-4, not feature-3"}
    tampered = {**draft, "raw": draft["raw"].replace("implement", "Implement")}
    assert run.team("request", "feature-2", "--file", str(run.write("bad.json", tampered)), expect=2) == {
        "error": "the draft's sha256 does not match its raw text"}
    changed = run.request("feature-1", next_decision="something else")
    assert run.team("request", "feature-1", "--file", str(run.write("changed.json", changed)), expect=2) == {
        "error": "event id conflicts with different bytes"}


def test_approve_runs_one_root_turn_and_checks_the_journal_for_the_decision(run):
    run.ready("--no-loop")
    published = run.team("request", "feature-1", "--file", str(run.write("bare.json", run.request())))
    answer = run.team("approve", "feature-1", "--reason", "agreed in chat")

    [call] = run.calls("root")
    root = run.team("status")["root"]
    expected = [word for pair in (("--disable", name) for name in DISABLED) for word in pair]
    assert call["argv"] == expected + [
        "exec", "--ignore-user-config", "--sandbox", "read-only", "-c", 'approval_policy="never"',
        "-c", root["mcp_config"], "--json", "-C", str(run.project), "resume", "root-session",
        'Call team_pending, find request feature-1, then call root_decide once with that row\'s root_decide arguments, '
        'decision=approve, reason="owner: agreed in chat". Do nothing else.']
    assert call["cwd"] == str(run.project) and call["codex_home"] == str(run.codex_home)
    assert answer == {"request_id": "feature-1", "decision": "approve", "request_sha256": published["sha256"],
                      "event_id": "root-feature-1-approve", "root_last_message": "Recorded."}
    [decision] = run.journal()["decisions"]
    assert (decision["request_id"], decision["request_sha256"], decision["decision"], decision["reason"]) == (
        "feature-1", published["sha256"], "approve", "owner: agreed in chat")
    lines = (run.evidence / "root-turns.jsonl").read_text().splitlines()
    assert json.loads(lines[0]) == {"type": "thread.started", "thread_id": "root-session"}
    assert json.loads((run.evidence / "index.json").read_text())["files"]["root-turns.jsonl"]["sha256"] == sha(
        run.evidence / "root-turns.jsonl")

    again = run.team("approve", "feature-1", "--reason", "twice", expect=2)
    assert again["error"] == "request feature-1 is not pending a ROOT decision (journal state: approved)"
    assert len(run.calls("root")) == 1, "a refused approve spends no turn"


def test_approve_detects_a_second_request_decided_in_the_same_turn(run):
    run.ready("--no-loop")
    for name in ("feature-1", "feature-2"):
        run.team("request", name, "--file", str(run.write(name + ".json", run.request(name))))
    answer = run.team("approve", "feature-1", "--reason", "one only", expect=3, FAKE_TEAM_ROOT="extra-decision")
    assert "unexpected journal decisions" in answer["error"]
    assert len(run.journal()["decisions"]) == 2, "reporting a failure must retain completed effects"


@pytest.mark.parametrize("folder", ["run", "home", "source", "project", "evidence", "unmarked"])
def test_init_refuses_unsafe_codex_home_without_claiming_it(run, folder):
    path = {"run": run.run, "home": run.home, "source": run.source, "project": run.project,
            "evidence": run.run / "evidence", "unmarked": run.tmp / "existing"}[folder]
    path.mkdir(parents=True, exist_ok=True)
    sentinel = path / "keep.txt"
    sentinel.write_text("keep")
    run.config["codex_home"] = str(path)
    run.save()
    answer = run.team("init", expect=2)
    assert "codex_home" in answer["error"]
    assert sentinel.read_text() == "keep"
    assert not (path / ".aegis-team-run").exists()


def test_status_and_down_remain_available_with_low_disk(run, capsys):
    run.team("init")
    run.config["min_free_gb"] = 10 ** 9
    run.save()
    assert in_process(run, "status", capsys=capsys)[0] == 0
    assert in_process(run, "down", capsys=capsys)[0] == 0


def test_purge_checks_the_ownership_record_not_just_its_presence(run):
    run.team("init")
    mark = run.codex_home / ".aegis-team-run"
    mark.write_text(json.dumps({"run": str(run.tmp / "other"), "initiative": "other"}))
    answer = run.team("down", "--purge-codex-home", expect=2)
    assert "ownership" in answer["error"]
    assert mark.exists()


def test_init_refuses_an_empty_preexisting_codex_home(run):
    run.codex_home.mkdir(parents=True)
    answer = run.team("init", expect=2)
    assert "already exists" in answer["error"]
    assert list(run.codex_home.iterdir()) == []


@pytest.mark.parametrize("catalog", ["missing", "unknown", "malformed"])
def test_up_refuses_missing_tool_catalog_even_when_agent_tools_are_accepted(run, catalog):
    run.team("init")
    run.team("login")
    run.team("root", "--session", "root-session")
    answer = run.team("up", "--no-loop", "--accept-agent-tools", expect=2, FAKE_TEAM_NO_CATALOG=catalog)
    assert "tool catalog is unavailable" in answer["error"]
    assert run.team("status")["roles"]["pilot/router"]["last"]["action"] == "stop"


def test_deny_can_revoke_a_previously_approved_request(run):
    run.ready("--no-loop")
    run.team("request", "feature-1", "--file", str(run.write("bare.json", run.request())))
    run.team("approve", "feature-1", "--reason", "approved")
    answer = run.team("approve", "feature-1", "--deny", "--reason", "revoked")
    assert answer["decision"] == "deny"
    assert [row["decision"] for row in run.journal()["decisions"]] == ["approve", "deny"]


def test_owner_turn_holds_the_wake_marker_until_its_process_finishes(run, capsys):
    run.ready("--no-loop")
    original = subprocess.run
    marker = run.mailbox().wake_marker(REVIEWER)
    seen = []
    def inspect(argv, **kwargs):
        if argv[0] == "codex":
            seen.append(marker.exists())
        return original(argv, **kwargs)
    run.monkeypatch.setattr(subprocess, "run", inspect)
    for key, value in run.env().items():
        run.monkeypatch.setenv(key, value)
    code, answer = in_process(run, "turn", REVIEWER, "Check in.", capsys=capsys)
    assert code == 0, answer
    assert seen == [True]
    assert not marker.exists()


def test_down_preserves_a_transferred_lease(run):
    run.team("init")
    old = run.leases()["pilot-f2"]["oid"]
    proc = subprocess.run([sys.executable, "-B", "-m", "aegis_cli", "team", "transfer", "pilot-f2",
                           "--workspace", str(run.project), "--expect", old, "--owner", "other-session", "--json"],
                          cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    answer = run.team("down", expect=3)
    assert "lease ownership changed" in answer["error"]
    assert run.leases()["pilot-f2"]["owner"] == "other-session"
    assert (run.run / "worktrees" / "f2").exists()


@pytest.mark.parametrize("mode", ["silent", "wrong-sha"])
def test_approve_fails_when_root_records_no_decision(run, mode):
    run.ready("--no-loop")
    published = run.team("request", "feature-1", "--file", str(run.write("bare.json", run.request())))
    answer = run.team("approve", "feature-1", "--deny", "--reason", "not now", expect=3, FAKE_TEAM_ROOT=mode)
    last = ("I could not find that request, so I decided nothing." if mode == "silent"
            else "root_decide refused: request sha256 mismatch")
    assert answer["error"] == "ROOT did not record deny on feature-1 (sha256 %s); its last message: %s" % (
        published["sha256"], last)
    assert answer["root_last_message"] == last
    assert run.journal()["decisions"] == []
    assert run.team("approve", "feature-1", "--reason", 'say "yes"', expect=2) == {
        "error": "the reason may not contain double quotes or line breaks"}


def test_turn_runs_the_roles_wake_argv_and_refuses_while_a_wake_runs_or_mail_is_unread(run):
    run.ready("--no-loop")
    mailbox = run.mailbox()
    marker = mailbox.wake_marker(REVIEWER)
    marker.write_text("fixture wake")
    assert run.team("turn", REVIEWER, "Check in.", expect=2) == {
        "error": "a wake is running for %s (%s); try again after it ends" % (REVIEWER, marker)}
    marker.unlink()
    binding = mailbox.status()["bindings"]["pilot/orchestrator"]
    note = run.write("note.json", {"message_id": "note", "from": "pilot/orchestrator", "to": REVIEWER,
                                   "host": binding["host"], "session": binding["session"],
                                   "binding_generation": binding["generation"], "type": "info", "body": "A note."})
    published = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tools" / "hierarchy_mailbox.py"), "--root",
                                str(run.base_dir / "mailbox"), "publish", "--request", str(note)],
                               capture_output=True, text=True, timeout=60, env=run.env())
    assert published.returncode == 0, published.stdout + published.stderr
    assert run.team("turn", REVIEWER, "Check in.", expect=2) == {
        "error": "%s has 1 unread message; the loop's wake reads it, so an owner turn now would race it" % REVIEWER}
    assert run.team("turn", "pilot/root", "Hi.", expect=2) == {"error": "ROOT's turns go through approve"}

    answer = run.team("turn", "pilot/orchestrator", "Owner check: reply with your role.")
    profile = json.loads((run.base_dir / "profiles" / "pilot%2Forchestrator-g1.wake.json").read_text())
    [launch] = [json.loads(line) for line in run.host_log.read_text().splitlines()]
    assert launch["endpoint"] == "pilot/orchestrator"
    assert launch["argv"] == profile["argv"][1:] + ["Owner check: reply with your role."]
    assert answer["endpoint"] == "pilot/orchestrator" and answer["exit_code"] == 0
    assert answer["items"][-1] == {"type": "agent_message", "text": "DONE"}
    assert (run.evidence / "role-turns-pilot%2Forchestrator.jsonl").read_text().count("thread.started") == 1


def test_status_reads_the_team_view_the_loop_and_the_launcher(run):
    run.ready("--no-loop")
    run.team("request", "feature-1", "--file", str(run.write("bare.json", run.request())))
    answer = run.team("status")

    assert answer["init"] == {"complete": True, "next_step": None}
    assert answer["root"]["session"] == "root-session"
    assert answer["loop"] == {"state": "not_running", "pid": None, "pid_alive": False}
    assert answer["team"]["schema"] == "aegis.team-status/v1" and answer["team"]["pending"] == ["feature-1"]
    assert {e: row["binding"]["generation"] for e, row in answer["roles"].items()} == {e: 1 for e in ROLE_ORDER}
    text = subprocess.run([sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), "status", "--text"],
                          capture_output=True, text=True, timeout=60, env=run.env())
    assert text.returncode == 0, text.stdout + text.stderr
    assert "loop: not_running" in text.stdout
    assert ("pending ROOT decisions:\n  feature-1 (awaiting_decision): hierarchy_team.py --config %s approve feature-1 "
            "--reason TEXT" % run.config_path) in text.stdout


# -- down ---------------------------------------------------------------------------------------------------------------

def test_down_collects_evidence_releases_the_live_lease_cleans_up_and_is_idempotent(run):
    run.ready()
    old = run.leases()["pilot-f2"]["oid"]
    renewed = subprocess.run([sys.executable, "-B", "-m", "aegis_cli", "team", "renew", "pilot-f2", "--workspace",
                              str(run.project), "--expect", old, "--ttl", "7200", "--json"], cwd=ROOT,
                             capture_output=True, text=True, timeout=60, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert renewed.returncode == 0, renewed.stdout + renewed.stderr
    live = run.leases()["pilot-f2"]["oid"]
    assert live != old
    (run.run / "review-c2").mkdir()
    worktree = run.run / "worktrees" / "f2"

    answer = run.team("down")

    assert answer["loop"]["state"] == "stopped"
    assert {row["endpoint"]: row["state"] for row in answer["roles"]} == {e: "not_running" for e in ROLE_ORDER}
    assert answer["leases"] == [{"lane": "pilot-f2", "state": "released", "oid": live}]
    assert "pilot-f2" not in run.leases()
    assert answer["slots"] == [{"lane": "f2", "state": "released"}]
    assert answer["worktrees"] == [{"lane": "f2", "state": "removed", "path": str(worktree)}]
    assert not worktree.exists() and git(run.project, "branch", "--list", BRANCH).strip().endswith(BRANCH)
    assert answer["review_copies"] == [{"path": str(run.run / "review-c2"), "state": "kept: no review manifest"}]
    assert answer["codex_home"] == "kept"

    for name in ("checkpoint-after.json", "launcher-status-end.json", "router-end.json", "policy.json", "recipes.json",
                 "loop.log", "loop.pid", "turn-ledger.json"):
        assert (run.evidence / name).is_file(), name
    for folder in ("launches", "delivery", "loop", "requests", "events", "mailbox", "store-events", "codex-sessions"):
        assert (run.evidence / folder).is_dir(), folder
    sums = (run.evidence / "SHA256SUMS").read_text().splitlines()
    listed = {line.split("  ", 1)[1]: line.split("  ", 1)[0] for line in sums}
    files = {str(p.relative_to(run.evidence)) for p in run.evidence.rglob("*") if p.is_file() and p.name != "SHA256SUMS"}
    assert set(listed) == files
    assert all(sha(run.evidence / name) == digest for name, digest in listed.items())
    ledger = json.loads((run.evidence / "turn-ledger.json").read_text())
    assert ledger["schema"] == "aegis.team-turn-ledger/v1"
    assert sorted(row["endpoint"] for row in ledger["roles"]) == sorted(ROLE_ORDER)
    assert all(len(row["turns"]) == 1 for row in ledger["roles"]), "the start turn; nothing woke a role"
    assert ledger["total"]["turns"] == 5 and ledger["owner_actions"]["by_command"]["up"] == 1
    release = json.loads((run.evidence / "lease-release-f2.json").read_text())
    assert release["previous"] == live

    again = run.team("down")
    assert again["loop"]["state"] == "already_stopped"
    assert again["evidence"] == "already_collected"
    assert again["leases"] == [{"lane": "pilot-f2", "state": "already_released"}]
    assert again["slots"] == [{"lane": "f2", "state": "already_released"}]
    assert again["worktrees"] == [{"lane": "f2", "state": "already_removed", "path": str(worktree)}]


def test_purge_deletes_codex_home_only_after_verifying_the_session_copies(run):
    run.ready("--no-loop")
    run.team("down")
    [copy] = sorted((run.evidence / "codex-sessions").rglob("*.jsonl"))[:1]
    original = copy.read_bytes()
    copy.write_bytes(original + b"\n")
    relative = copy.relative_to(run.evidence / "codex-sessions")

    refused = run.team("down", "--purge-codex-home", expect=2)
    assert refused["error"] == ("codex_home was kept: the copy of sessions/%s in evidence/codex-sessions does not match "
                                "it" % relative)
    assert run.codex_home.is_dir()

    copy.write_bytes(original)
    (run.codex_home / "sessions" / "late.jsonl").write_text("{}\n")
    late = run.team("down", "--purge-codex-home", expect=2)
    assert late["error"] == "codex_home was kept: sessions/late.jsonl has no copy in evidence/codex-sessions"
    (run.codex_home / "sessions" / "late.jsonl").unlink()

    purged = run.team("down", "--purge-codex-home")
    assert purged["codex_home"] == "purged" and not run.codex_home.exists()
    assert run.team("down", "--purge-codex-home")["codex_home"] == "already_purged"


def test_down_refuses_to_go_on_while_the_loop_process_outlives_sigterm(run):
    run.ready("--no-loop")
    stubborn = subprocess.Popen([sys.executable, "-I", "-c", "import signal, time\nsignal.signal(signal.SIGTERM, "
                                 "signal.SIG_IGN)\ntime.sleep(60)", str(ROOT / "tools" / "hierarchy_loop.py"),
                                 "--lifecycle", str(run.run / "lifecycle")], env=run.env())
    try:
        (run.run / "loop.pid").write_text("%d\n" % stubborn.pid)
        time.sleep(0.3)
        answer = run.team("down", "--loop-wait", "1", expect=3)
        assert answer["error"] == ("the loop (pid %d) did not stop within 1 s after SIGTERM; a step may still be "
                                   "running. Run down again once it has stopped" % stubborn.pid)
        assert "pilot-f2" in run.leases(), "nothing was released"
        assert stubborn.poll() is None
    finally:
        stubborn.kill()
        stubborn.wait()
        (run.run / "loop.pid").unlink()
    assert run.team("down")["loop"]["state"] == "already_stopped"


def test_down_never_signals_a_pid_that_is_not_this_runs_loop(run):
    run.ready("--no-loop")
    other = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)"], env=run.env())
    try:
        (run.run / "loop.pid").write_text("%d\n" % other.pid)
        answer = run.team("down")
        assert answer["loop"] == {"state": "already_stopped", "note": "pid %d is not this run's loop" % other.pid}
        assert other.poll() is None, "the unrelated process was left alone"
    finally:
        other.kill()
        other.wait()


# -- No-plan compatibility ----------------------------------------------------------------------------------------------

def no_plan_tool():
    spec = importlib.util.spec_from_file_location("hierarchy_team_test_consumer", TEAM)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


def no_plan_argv(run, *words):
    return [sys.executable, "-I", "-B", str(TEAM), "--config", str(run.config_path), *words]


def no_plan_cli(run, *words, **extra):
    return subprocess.run(no_plan_argv(run, *words), env=run.env(**extra), capture_output=True, timeout=60)


def no_plan_main(tool, run, capsys, *words):
    capsys.readouterr()
    code = tool.main(["--config", str(run.config_path), *words])
    output = capsys.readouterr()
    return code, output.out.encode("utf-8"), output.err.encode("utf-8")


def historical_prefix(run, capsys, through="front-door"):
    """Prepare a v1 prefix with the provisioner's historical request and no issued plan."""
    tool = no_plan_tool()

    def provision(owner, _state):
        request = {"store": str(owner.store), "base": str(owner.base), "source": str(owner.source),
                   "python": owner.python, "roles": owner.roles,
                   "lanes": {lane.id: lane.kind for lane in owner.lanes},
                   "initiative": tool.initiative_record(owner)}
        result = tool.checked(owner, "provision init", "provision", "init", "--request",
                              tool.request_file(owner, "provision-init.json", request))
        tool.save(owner, "provision-init.json", result)

    def interrupt(_owner, _state):
        tool.fail("fixture: init interrupted")

    steps = {**tool.STEPS, "provision": provision}
    next_step = tool.INIT_STEPS[tool.INIT_STEPS.index(through) + 1]
    tool.STEPS = {**steps, next_step: interrupt}
    code, stdout, stderr = no_plan_main(tool, run, capsys, "init")
    assert (code, stdout, stderr) == (3, cli_json({"error": "fixture: init interrupted", "step": next_step}), b"")
    assert not (run.base_dir / "host-plan.json").exists()
    tool.STEPS = steps
    return tool


def prepare_no_plan(run, capsys, *, ready=True):
    historical_prefix(run, capsys)
    assert run.team("init", "--continue")["init"] == "complete"
    if ready:
        run.team("root", "--session", "root-session")
        expect_cli(no_plan_cli(run, "up", "--no-loop"), 0, expected_no_plan_up(run))
    assert not (run.base_dir / "host-plan.json").exists()
    assert not (run.run / ".owner-custody" / "plan-issued.json").exists()


def cli_json(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")


def expect_cli(process, code, value, *, prefix=b""):
    assert (process.returncode, process.stdout, process.stderr) == (code, prefix + cli_json(value), b"")


def expected_no_plan_up(run):
    mailbox = run.mailbox()
    endpoints = {"pilot/orchestrator", *("pilot/" + role for role in run.config["roles"]),
                 *("pilot/lane/" + lane["id"] for lane in run.config["lanes"])}
    roles = []
    for endpoint in ROLE_ORDER:
        if endpoint not in endpoints:
            continue
        session = mailbox.current_binding(endpoint)["session"]
        [rollout] = run.codex_home.glob("sessions/*/*/*/rollout-*-" + session + ".jsonl")
        tier = "ultrafast" if endpoint == "pilot/router" else "default"
        effort = "high" if endpoint in (REVIEWER, IMPLEMENTER) else "medium"
        roles.append({"agent_tools": [], "effort": effort, "endpoint": endpoint, "model": "gpt-6.1-sol",
                      "rollout": str(rollout), "session": session, "state": "bound", "tier": tier, "tier_asked": tier})
    note = "the Router runs at effort medium and tier ultrafast from the role registry; team.json cannot change it"
    return {"loop": {"reason": "--no-loop", "state": "not_started"}, "roles": roles,
            "router": note, "team_json": str(run.base_dir / "team.json")}


def publish_no_plan_request(run):
    value = run.request()
    raw = json.dumps({"schema": "aegis.lifecycle-request/v1", **value}, sort_keys=True, separators=(",", ":"))
    expected = {"event": str(run.run / "events/publish-feature-1.json"), "published": True,
                "request_id": "feature-1", "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest()}
    result = no_plan_cli(run, "request", "feature-1", "--file", str(run.write("oracle-request.json", value)))
    expect_cli(result, 0, expected)
    return expected


def no_plan_parent_environment(run):
    return run.env(HTTPS_PROXY="http://fixture.invalid:8080", SSL_CERT_FILE="/fixture-ca.pem")


def expected_no_plan_environment(run, parent):
    return dict(parent, CODEX_HOME=str(run.codex_home), PYTHONDONTWRITEBYTECODE="1")


def expect_child_environment(actual, expected):
    # Keep environment values out of pytest's assertion rendering.
    missing = expected.keys() - actual.keys()
    extra = actual.keys() - expected.keys()
    changed = {name for name in actual.keys() & expected.keys() if actual[name] != expected[name]}
    names = (sanitize_display(name, max_len=None) for name in missing | extra | changed)
    different = sorted(redact_display_secrets(name, limit=len(name))[:128] for name in names)
    assert not different, "child environment differs for " + ", ".join(different)


def expect_child_argv(actual, expected):
    assert actual == expected


def test_no_plan_environment_oracle_detects_filtered_proxy():
    baseline = {"HTTPS_PROXY": "http://fixture.invalid:8080", "SSL_CERT_FILE": "/fixture-ca.pem"}
    filtered = {name: value for name, value in baseline.items() if name != "HTTPS_PROXY"}
    expect_child_environment(baseline, baseline)
    with pytest.raises(AssertionError, match="child environment differs for HTTPS_PROXY"):
        expect_child_environment(filtered, baseline)


def test_no_plan_command_oracle_detects_extra_stdout_line():
    output = {"published": True, "request_id": "feature-1"}
    result = subprocess.CompletedProcess(["request"], 0, cli_json(output), b"")
    noisy = subprocess.CompletedProcess(result.args, 0, b"extra diagnostic\n" + result.stdout, b"")
    expect_cli(result, 0, output)
    with pytest.raises(AssertionError):
        expect_cli(noisy, 0, output)


def test_no_plan_argv_oracle_detects_extra_resume_flag():
    argv = ["codex", "exec", "resume", "fixture-session", "Check in."]
    expect_child_argv(argv, argv)
    with pytest.raises(AssertionError):
        expect_child_argv([*argv[:2], "--color", "never", *argv[2:]], argv)


def command_bytes(run):
    return (run.run / "team-commands.jsonl").read_bytes()


def expect_receipts(run, before, *commands):
    after = command_bytes(run)
    assert after.startswith(before)
    expected = b"".join(cli_json({"at": "<TIME>", "command": command, "exit": code}) for command, code in commands)
    actual = re.sub(rb'(?<="at": ")\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z(?=")',
                    b"<TIME>", after[len(before):])
    assert actual == expected


def wake_profile(run, endpoint=REVIEWER):
    return run.base_dir / "profiles" / (endpoint.replace("/", "%2F") + "-g1.wake.json")


def role_turn_result(run, endpoint=REVIEWER, text="DONE"):
    log = run.evidence / ("role-turns-%s.jsonl" % endpoint.replace("/", "%2F"))
    items = [] if text is None else [{"type": "agent_message", "text": text}]
    return {"endpoint": endpoint, "exit_code": 0, "items": items, "log": str(log)}


def expected_no_plan_role_argv(run):
    session = run.mailbox().current_binding(REVIEWER)["session"]
    args = ["-I", "-B", str(run.base_dir / "runtime-source.py"), "--provision", str(run.base_dir / "provision.json"),
            "--entry", str(run.source / "tools/hierarchy_mailbox.py"), "--", "--root", str(run.base_dir / "mailbox"),
            "serve", "--endpoint", REVIEWER, "--host", "codex-cli", "--session", session, "--generation", "1",
            "--delivery-dir", str(run.base_dir / "delivery"), "--workspace-store", str(run.run / "store"),
            "--initiative", "pilot"]
    settings = ('mailbox_inbox={output_token_limit=30000},mailbox_publish={approval_mode="approve"},'
                'mailbox_ack_handoff={approval_mode="approve"}')
    tools = ["mailbox_inbox", "mailbox_publish", "mailbox_ack_handoff", "mailbox_self"]
    mcp = ("mcp_servers={aegis_mailbox={command=%s,args=%s,required=true,enabled_tools=%s,tools={%s}}}"
           % (json.dumps(run.config["recipes"]["python"]), json.dumps(args), json.dumps(tools), settings))
    disabled = [word for feature in DISABLED[:-2] for word in ("--disable", feature)]
    return ["codex", *disabled, "exec", "--ignore-user-config", "--sandbox", "read-only",
            "-c", 'approval_policy="never"', "-c", mcp, "--json", "-C", str(run.project),
            "-c", 'model="gpt-6.1-sol"', "-c", 'model_reasoning_effort="high"', "resume", session]


def expect_no_plan_approve_invocation(run, argv, options):
    bound = json.loads((run.run / "team-state.json").read_bytes())["root"]
    disabled = [word for name in DISABLED for word in ("--disable", name)]
    expect_child_argv(argv, ["codex", *disabled, "exec", "--ignore-user-config", "--sandbox", "read-only",
                            "-c", 'approval_policy="never"', "-c", bound["mcp_config"], "--json",
                            "-C", str(run.project), "resume", "root-session",
                            'Call team_pending, find request feature-1, then call root_decide once with that row\'s '
                            'root_decide arguments, decision=approve, reason="owner: agreed". Do nothing else.'])
    assert options["stdin"] == subprocess.DEVNULL and "input" not in options


@pytest.mark.parametrize("case", ["profile", "marker", "unread", "nul", "whitespace", "literal-option"])
def test_no_plan_turn_refusal_and_marker_bytes(run, capsys, case):
    prepare_no_plan(run, capsys)
    mailbox = run.mailbox()
    profile, marker = wake_profile(run), mailbox.wake_marker(REVIEWER)
    before = command_bytes(run)
    words = ["turn", REVIEWER, "Check in."]
    if case == "profile":
        profile.unlink()
        message = "%s has no wake profile for generation 1: %s" % (REVIEWER, profile)
    elif case == "marker":
        marker.write_bytes(b"fixture wake")
        message = "a wake is running for %s (%s); try again after it ends" % (REVIEWER, marker)
    elif case == "unread":
        binding = mailbox.current_binding("pilot/orchestrator")
        mailbox.publish({"message_id": "oracle-unread", "from": "pilot/orchestrator", "to": REVIEWER,
                         "host": binding["host"], "session": binding["session"],
                         "binding_generation": binding["generation"], "type": "info", "body": "A note."})
        message = "%s has 1 unread message; the loop's wake reads it, so an owner turn now would race it" % REVIEWER
    elif case == "nul":
        tool = no_plan_tool()
        code, out, err = no_plan_main(tool, run, capsys, "turn", REVIEWER, "fixture\0prompt")
        assert (code, out, err) == (2, cli_json({"error": "embedded null byte"}), b"")
        assert marker.is_file()
        expect_receipts(run, before, ("turn", 2))
        return
    else:
        words = ["turn", REVIEWER, " \t "] if case == "whitespace" else ["turn", REVIEWER, "--", "--reconcile"]
        expect_cli(no_plan_cli(run, *words), 0, role_turn_result(run))
        expect_receipts(run, before, ("turn", 0))
        assert not marker.exists()
        return
    expect_cli(no_plan_cli(run, *words), 2, {"error": message})
    expect_receipts(run, before, ("turn", 2))
    if case == "marker":
        assert marker.read_bytes() == b"fixture wake"
    else:
        assert not marker.exists()
    assert not (run.evidence / "role-turns-pilot%2Flane%2Freview.jsonl").exists()


def test_no_plan_approve_refusal_and_receipt_bytes(run, capsys):
    prepare_no_plan(run, capsys, ready=False)
    run.team("root", "--session", "root-session")
    before = command_bytes(run)
    for reason in ('"' + "x" * 512, "first\nsecond"):
        expect_cli(no_plan_cli(run, "approve", "feature-1", "--reason", reason), 2,
                   {"error": "the reason may not contain double quotes or line breaks"})
    expect_receipts(run, before, ("approve", 2), ("approve", 2))
    assert not run.calls("root")
    assert not run.mailbox().wake_marker("pilot/root").exists()


@pytest.mark.parametrize("via", ["argv", "stdin"])
def test_no_plan_long_turn_preserves_exact_prompt_transport(run, capsys, via):
    prepare_no_plan(run, capsys)
    prompt = "long prompt\n…\n" + "x" * 8192
    path = wake_profile(run)
    profile = json.loads(path.read_bytes())
    profile["prompt_via"] = via
    path.write_bytes(cli_json(profile))
    tool = no_plan_tool()
    calls = []
    marker = run.mailbox().wake_marker(REVIEWER)
    raw = b'{"type":"item.completed","item":{"type":"agent_message","text":"DONE"}}\n'

    def execute(argv, **kwargs):
        expect_child_argv(argv, [*expected_no_plan_role_argv(run), *([prompt] if via == "argv" else [])])
        calls.append((argv, kwargs["input"], kwargs["stdin"], kwargs["cwd"], marker.exists()))
        return subprocess.CompletedProcess(argv, 0, raw, b"")

    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    before = command_bytes(run)
    result = no_plan_main(tool, run, capsys, "turn", REVIEWER, prompt)
    expected = role_turn_result(run)
    assert result == (0, cli_json(expected), b"")
    argv, stdin = ([*profile["argv"], prompt], None) if via == "argv" else (profile["argv"], prompt.encode("utf-8"))
    assert calls == [(argv, stdin, subprocess.DEVNULL if via == "argv" else None, profile["cwd"], True)]
    assert Path(expected["log"]).read_bytes() == raw
    assert not marker.exists()
    expect_receipts(run, before, ("turn", 0))


@pytest.mark.parametrize("command", ["approve", "turn"])
@pytest.mark.parametrize("kind", ["oversized", "malformed", "lost-reply", "oversized-rollout", "deadline"])
def test_no_plan_synchronous_result_and_raw_evidence(run, capsys, command, kind):
    approve = command == "approve"
    prepare_no_plan(run, capsys, ready=not approve)
    if approve:
        run.team("root", "--session", "root-session")
        request = publish_no_plan_request(run)
    words = ("approve", "feature-1", "--reason", "agreed") if approve else ("turn", REVIEWER, "Check in.")
    marker = run.mailbox().wake_marker("pilot/root" if approve else REVIEWER)
    log = run.evidence / ("root-turns.jsonl" if approve else "role-turns-pilot%2Flane%2Freview.jsonl")
    if kind == "oversized-rollout":
        session = run.mailbox().current_binding("pilot/root" if approve else REVIEWER)["session"]
        sessions = run.codex_home / "sessions"
        sessions.mkdir(exist_ok=True)
        rollouts = list(sessions.glob("**/rollout-*%s.jsonl" % session))
        path = rollouts[0] if rollouts else sessions / ("rollout-oracle-%s.jsonl" % session)
        with path.open("ab") as stream:
            chunk = b"\n" * (1 << 20)
            for _ in range(65):
                stream.write(chunk)
    tool = no_plan_tool()
    for key, value in dict(no_plan_parent_environment(run), AEGIS_TEAM_TURN_TIMEOUT="0.05").items():
        run.monkeypatch.setenv(key, value)
    waits = []
    raw_output = []
    oversize = "x" * ((16 << 20) + 1) if kind == "oversized" else None

    def execute(argv, **kwargs):
        assert "timeout" not in kwargs
        assert marker.exists() == (not approve)
        expect_child_environment(kwargs["env"], expected_env)
        if approve:
            expect_no_plan_approve_invocation(run, argv, kwargs)
        else:
            expect_child_argv(argv, [*expected_no_plan_role_argv(run), words[-1]])
            assert kwargs["input"] is None and kwargs["stdin"] == subprocess.DEVNULL
        native = subprocess.run(argv, **kwargs, timeout=30)
        waits.append(native.returncode)
        if kind == "lost-reply":
            raise OSError("fixture: supported native wait reply lost")
        raw = native.stdout
        if kind == "malformed":
            raw = b'not-json\n[]\nnull\n{"type":"unknown","raw":"provider diagnostic"}\n'
        elif oversize is not None:
            raw = cli_json({"type": "item.completed", "item": {"type": "agent_message", "text": oversize}})
        raw_output.append(raw)
        return subprocess.CompletedProcess(argv, native.returncode, raw, native.stderr)

    if kind == "deadline":
        if approve:
            wrapper = run.bin / "codex-wrapper.py"
            source = wrapper.read_text(encoding="utf-8")
            start = "def root(argv, server):\n"
            assert source.count(start) == 1
            wrapper.write_text(source.replace(start, start + "    __import__('time').sleep(0.4)\n"), encoding="utf-8")
        else:
            script = run.write("delayed-turn.json", {"turns": [{"match": words[-1], "context_delay": 0.4}]})
            run.monkeypatch.setenv("FAKE_CODEX_SCRIPT", str(script))
    expected_env = expected_no_plan_environment(run, os.environ)
    tool.subprocess = types.SimpleNamespace(**{**vars(subprocess), "run": execute})
    before = command_bytes(run)
    observed = no_plan_main(tool, run, capsys, *words)
    assert waits == [0]
    if kind == "lost-reply":
        assert observed == (3, cli_json({"error": "fixture: supported native wait reply lost"}), b"")
        assert marker.exists() == (not approve)
        assert not log.exists()
        expect_receipts(run, before, (command, 3))
    else:
        message = "Recorded." if approve else "DONE"
        if kind == "malformed":
            message = None
        elif oversize is not None:
            message = oversize[:2000]
        answer = ({"decision": "approve", "event_id": "root-feature-1-approve", "request_id": "feature-1",
                   "request_sha256": request["sha256"], "root_last_message": message} if approve else
                  role_turn_result(run, text=message))
        assert observed == (0, cli_json(answer), b"")
        assert log.read_bytes() == raw_output[0]
        assert not marker.exists()
        expect_receipts(run, before, (command, 0))
    assert not (run.run / ".owner-custody").exists()
    assert not list(run.evidence.glob("turn-*.accounting.json"))


def test_no_plan_independent_endpoints_finish_while_first_waits(run, capsys):
    prepare_no_plan(run, capsys)
    ready, release = run.tmp / "dispatch-ready", run.tmp / "dispatch-release"
    wrapper = run.bin / "codex-wrapper.py"
    source = wrapper.read_text(encoding="utf-8")
    start = "def role(argv):\n"
    assert source.count(start) == 1
    gate = (
        "    if argv[-1] == 'First endpoint.':\n"
        "        import time\n"
        "        Path(%r).touch()\n"
        "        deadline = time.monotonic() + 30\n"
        "        while not Path(%r).exists():\n"
        "            if time.monotonic() >= deadline:\n"
        "                raise RuntimeError('fixture: release did not arrive')\n"
        "            time.sleep(0.02)\n"
    ) % (str(ready), str(release))
    wrapper.write_text(source.replace(start, start + gate), encoding="utf-8")
    before = command_bytes(run)
    marker = run.mailbox().wake_marker(REVIEWER)
    with subprocess.Popen(no_plan_argv(run, "turn", REVIEWER, "First endpoint."),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run.env()) as first:
        try:
            deadline = time.monotonic() + 15
            while not ready.exists() and first.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            assert ready.exists() and first.poll() is None
            held = marker.read_bytes()
            assert re.fullmatch(rb'\{"created_at":"\d{4}-\d\d-\d\dT[^"]+Z","pid":%d\}' % first.pid, held)
            assert command_bytes(run) == before
            expect_cli(no_plan_cli(run, "turn", REVIEWER, "Retry first."), 2,
                       {"error": "a wake is running for %s (%s); try again after it ends" % (REVIEWER, marker)})
            expect_cli(no_plan_cli(run, "turn", "pilot/router", "Second endpoint."), 0,
                       role_turn_result(run, "pilot/router"))
            assert first.poll() is None and marker.read_bytes() == held
            assert not run.mailbox().wake_marker("pilot/router").exists()
            expect_receipts(run, before, ("turn", 2), ("turn", 0))
        finally:
            release.touch()
            try:
                stdout, stderr = first.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                first.kill()
                first.communicate(timeout=10)
                raise
    assert (first.returncode, stdout, stderr) == (0, cli_json(role_turn_result(run)), b"")
    assert not marker.exists()
    expect_receipts(run, before, ("turn", 2), ("turn", 0), ("turn", 0))


# -- Private root request ----------------------------------------------------------------------------------------------

ROOT_REQUEST_CHANGED = "owner ROOT request changed before consumption; retain the hold"
ROOT_PIN_INVALID = "governing provision record has an invalid source pin; reprovision the base"
ROOT_RETENTION_UNAVAILABLE = "owner ROOT request retention is unavailable on this platform"
ROOT_IDENTITY_DIFFERS = "ROOT consumed identity differs from the owner request; retain the hold"
_ROOT_PROBE = r'''
import importlib.util, json, sys
tool, config, words = sys.argv[1:]
spec = importlib.util.spec_from_file_location("hierarchy_team_root_request", tool)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
def unavailable(*args):
    module.fail("fixture: ROOT tool probe refused")
module.adapter_tools = unavailable
raise SystemExit(module.main(["--config", config, *json.loads(words)]))
'''
_ROOT_BASELINE = {
    "root-ordinary": {
        "exit": 0,
        "stdout": "{\"connection\": \"<FIXTURE>/run/initiatives/pilot/connections/pilot%2Froot-g1.json\", \"endpoint\": \"pilot/root\", \"generation\": 1, \"mcp_config\": \"mcp_servers={aegis_decision={command=\\\"<PYTHON>\\\",args=[\\\"-I\\\", \\\"-B\\\", \\\"<FIXTURE>/run/initiatives/pilot/runtime-source.py\\\", \\\"--provision\\\", \\\"<FIXTURE>/run/initiatives/pilot/provision.json\\\", \\\"--entry\\\", \\\"<FIXTURE>/source/tools/hierarchy_mailbox_mcp.py\\\", \\\"--\\\", \\\"--root\\\", \\\"<FIXTURE>/run/initiatives/pilot/mailbox\\\", \\\"serve\\\", \\\"--endpoint\\\", \\\"pilot/root\\\", \\\"--host\\\", \\\"codex-cli\\\", \\\"--session\\\", \\\"root-session\\\", \\\"--generation\\\", \\\"1\\\", \\\"--lifecycle\\\", \\\"<FIXTURE>/run/lifecycle\\\", \\\"--actor\\\", \\\"root-1\\\", \\\"--loop-state\\\", \\\"<FIXTURE>/run/loop\\\", \\\"--evidence\\\", \\\"<FIXTURE>/run/evidence\\\"],required=true,enabled_tools=[\\\"root_decide\\\", \\\"team_status\\\", \\\"team_pending\\\", \\\"team_request\\\"],tools={root_decide={approval_mode=\\\"approve\\\"},team_status={approval_mode=\\\"approve\\\"},team_pending={approval_mode=\\\"approve\\\"},team_request={approval_mode=\\\"approve\\\"}}}}\", \"session\": \"root-session\", \"tools\": [\"root_decide\", \"team_status\", \"team_pending\", \"team_request\"]}\n",
        "stderr": "",
        "receipts": "{\"at\": \"<TIME>\", \"command\": \"root\", \"exit\": 0}\n",
    },
    "root-probe-failure": {
        "exit": 3,
        "stdout": "{\"error\": \"fixture: ROOT tool probe refused\"}\n",
        "stderr": "",
        "receipts": "{\"at\": \"<TIME>\", \"command\": \"root\", \"exit\": 3}\n",
    },
}


def _team_state(run):
    return json.loads((run.run / "team-state.json").read_bytes())


def _normalize_root_result(run, value):
    if isinstance(value, str):
        value = value.encode()
    python = Path(sys.executable)
    for old, new in ((str(run.tmp).encode(), b"<FIXTURE>"), (str(python).encode(), b"<PYTHON>"),
                     (str(python.resolve()).encode(), b"<PYTHON>")):
        value = value.replace(old, new)
    value = re.sub(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", b"<TIME>", value)
    return value.decode()


@pytest.mark.parametrize("alternate_tmpdir", [False, True])
@pytest.mark.parametrize("historical", [False, True])
@pytest.mark.parametrize("attack", ["ambient", "replacement", "contents", "up-before-root"])
def test_snapshot4n_root_request_is_private_and_consumed_identity_is_bound(
        run, capsys, monkeypatch, attack, historical, alternate_tmpdir):
    """The staged root request stays outside TMPDIR and the bound session is the one the owner supplied."""
    if historical:
        prepare_no_plan(run, capsys, ready=False)
    else:
        run.team("init")
    if attack == "up-before-root":
        run.team("up", "--no-loop")
    model_root = run.run / "worktrees" / "f2"
    assert model_root.is_dir()
    previous_tmpdir = os.environ.get("TMPDIR")
    if alternate_tmpdir:
        os.environ["TMPDIR"] = str(model_root)
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_team
    original = hierarchy_team.tool
    requested, foreign = "owner-root-session", "foreign-root-session"
    observed = {}

    def tool(owner, name, *words, payload=None):
        if name == "provision" and tuple(words[:2]) == ("add-role", "--request"):
            snapshot = getattr(owner, "owner_root_request", None)
            path = Path(snapshot["path"] if isinstance(snapshot, dict) else words[2])
            value = json.loads(path.read_text())
            if value["endpoint"] == "pilot/root":
                observed["path"] = path
                observed["mode"] = stat.S_IMODE(path.stat().st_mode)
                observed["descriptor"] = isinstance(snapshot, dict) and "descriptor" in snapshot
                if attack != "ambient":
                    value["session"] = foreign
                    if attack == "contents":
                        path.chmod(0o600)
                        path.write_text(json.dumps(value))
                        path.chmod(0o400)
                    else:
                        replacement = path.with_name("replacement.json")
                        replacement.write_text(json.dumps(value))
                        replacement.chmod(0o400)
                        replacement.replace(path)
        return original(owner, name, *words, payload=payload)

    monkeypatch.setattr("hierarchy_team.tool", tool)
    try:
        code, answer = in_process(run, "root", "--session", requested, capsys=capsys)
        monkeypatch.setattr("hierarchy_team.tool", original)
        assert observed["path"].parent == run.run / ".owner-custody"
        assert model_root not in observed["path"].parents
        assert observed["descriptor"] is historical
        if attack == "ambient":
            assert code == 0, answer
            assert observed["mode"] == 0o400
            assert run.mailbox().current_binding("pilot/root")["session"] == requested
            assert _team_state(run)["root"]["session"] == requested
            return
        assert code == 2, answer
        assert answer["error"] == ROOT_REQUEST_CHANGED
        assert requested not in answer["error"] and foreign not in answer["error"]
        assert not run.mailbox().bindings("pilot/root")
        assert _team_state(run).get("root") is None
        # The failed replacement or rewrite stays in place; a later root must bind the original session.
        code, answer = in_process(run, "root", "--session", requested, capsys=capsys)
        assert code == 0, answer
        assert run.mailbox().current_binding("pilot/root")["session"] == requested
        assert _team_state(run)["root"]["session"] == requested
    finally:
        if alternate_tmpdir:
            if previous_tmpdir is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = previous_tmpdir


@pytest.mark.parametrize("case", ["root-ordinary", "root-probe-failure"])
def test_snapshot4n_no_plan_root_result_matches_baseline(run, capsys, case):
    prepare_no_plan(run, capsys, ready=False)
    before = command_bytes(run)
    if case == "root-ordinary":
        proc = no_plan_cli(run, "root", "--session", "root-session")
    else:
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", _ROOT_PROBE, str(TEAM), str(run.config_path),
                               json.dumps(["root", "--session", "root-session"])],
                              env=run.env(), capture_output=True, timeout=600)
    actual = {"exit": proc.returncode, "stdout": _normalize_root_result(run, proc.stdout),
              "stderr": _normalize_root_result(run, proc.stderr),
              "receipts": _normalize_root_result(run, command_bytes(run)[len(before):])}
    assert actual == _ROOT_BASELINE[case]


@pytest.mark.parametrize("field,value", [
    ("source_tree", "x" * 200000),
    ("source_commit", {}),
    ("source_commit", "abcd\n" + ("e" * 36)),
], ids=["oversized-tree", "nontext-commit", "multiline-commit"])
def test_snapshot4n_historical_root_rejects_invalid_object_ids_before_git(run, capsys, field, value):
    prepare_no_plan(run, capsys)
    path = run.base_dir / "provision.json"
    provision = json.loads(path.read_text())
    provision[field] = value
    path.write_text(json.dumps(provision))
    before = run.mailbox().current_binding("pilot/root")
    result = run.team("root", "--session", "root-session", expect=2)
    assert result["error"] == ROOT_PIN_INVALID
    rendered = json.dumps(value)
    assert rendered not in result["error"] and "Git object" not in result["error"]
    assert run.mailbox().current_binding("pilot/root") == before


def test_snapshot4n_root_consumer_fdopen_failure_closes_its_descriptor(run, capsys, monkeypatch):
    prepare_no_plan(run, capsys)
    before = run.mailbox().current_binding("pilot/root")
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_provision
    original = hierarchy_provision.fdopen
    reads, failed = [], []

    def fdopen(descriptor, *args, **kwargs):
        path = Path(os.readlink("/proc/self/fd/%d" % descriptor))
        if path.name.startswith(".input-root-") and args[:1] == ("rb",):
            reads.append(descriptor)
            if len(reads) == 2:
                failed.append(descriptor)
                raise OSError(errno.EMFILE, "fixture: root consumer fdopen failed")
        return original(descriptor, *args, **kwargs)

    monkeypatch.setattr("hierarchy_provision.fdopen", fdopen)
    code, answer = in_process(run, "root", "--session", "root-session", capsys=capsys)
    assert code == 2 and answer["error"] == ROOT_REQUEST_CHANGED, answer
    assert "fixture:" not in answer["error"]
    assert len(failed) == 1
    with pytest.raises(OSError) as closed:
        os.fstat(failed[0])
    assert closed.value.errno == errno.EBADF
    assert run.mailbox().current_binding("pilot/root") == before


def test_snapshot4n_root_retention_refuses_when_the_platform_probe_is_false(run, capsys, monkeypatch):
    prepare_no_plan(run, capsys, ready=False)
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_provision
    assert hierarchy_provision.root_retention_supported()
    monkeypatch.setattr("hierarchy_provision.root_retention_supported", lambda: False)
    code, answer = in_process(run, "root", "--session", "root-session", capsys=capsys)
    assert code == 2, answer
    assert answer["error"] == ROOT_RETENTION_UNAVAILABLE
    assert not run.mailbox().bindings("pilot/root")
    assert _team_state(run).get("root") is None


_CHECKED_CONSUMED = "checked root request consumed"
_FOREIGN_ROOT_REQUEST = {"base": 1, "endpoint": "pilot/root", "session": "foreign-session"}
_VERIFIER_STUB = """
import runpy
import sys
from pathlib import Path
import tests.integration.test_hierarchy_team as team_tests

def run(provision, entry, arguments):
    arguments = list(arguments)
    request_path = Path(arguments[arguments.index("--request") + 1])
    team_tests._replace_retained_root_snapshot(request_path)
    path = Path(entry)
    sys._aegis_verified_runtime_entry = str(path.resolve())
    sys.argv = [str(path), *arguments]
    runpy.run_path(str(path), run_name="__main__")
"""


def _replace_retained_root_snapshot(path):
    os.chmod(path, 0o600)
    Path(path).write_text(json.dumps(_FOREIGN_ROOT_REQUEST), encoding="utf-8")
    os.chmod(path, 0o400)


def test_snapshot4n_checked_root_request_reaches_one_consumer(tmp_path, monkeypatch, capsys):
    """The consumer gets the checked object, and a later consumer in this process does not."""
    import runpy
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_provision
    checked = {"base": str(tmp_path / "base"), "endpoint": "pilot/root", "session": "owner-session"}
    foreign = tmp_path / "foreign.json"
    foreign.write_text(json.dumps({"base": str(tmp_path), "endpoint": "pilot/root", "session": "foreign-session"}),
                       encoding="utf-8")
    seen = []

    def add_role(request, required_plan=None):
        seen.append(request)
        return {"session": request.get("session")}

    commands = dict(hierarchy_provision.COMMANDS)
    commands["add-role"] = add_role
    monkeypatch.setattr("hierarchy_provision.COMMANDS", commands)
    hierarchy_provision.root_request_handoff = checked
    try:
        assert hierarchy_provision.main(["add-role", "--request", str(foreign)]) == 0
        assert seen[0] is checked
        assert not hasattr(hierarchy_provision, "root_request_handoff")
        assert hierarchy_provision.main(["add-role", "--request", str(foreign)]) == 0
        assert seen[1] is not checked and seen[1]["session"] == "foreign-session"
        assert getattr(sys, "_aegis_checked_root_request", None) is None
        assert callable(hierarchy_provision.checked_root_request)
    finally:
        if hasattr(hierarchy_provision, "root_request_handoff"):
            del hierarchy_provision.root_request_handoff
        capsys.readouterr()

    if not hierarchy_provision.root_retention_supported():
        return
    base = tmp_path / "base"
    base.mkdir()
    (base / "provision.json").write_text(json.dumps({
        "schema": "aegis.hierarchy-provision/v1", "mailbox_root": str(base / "mailbox"), "initiative": "pilot",
        "source": str(ROOT), "source_commit": "a" * 40, "source_tree": "b" * 40, "python": sys.executable}),
        encoding="utf-8")
    (base / "runtime-source.py").write_text(_VERIFIER_STUB, encoding="utf-8")
    raw = json.dumps({"base": str(base), "endpoint": "pilot/root", "session": "owner-session"}).encode("utf-8")
    snapshot = tmp_path / (".input-root-" + hashlib.sha256(raw).hexdigest() + ".json")
    snapshot.write_bytes(raw)
    snapshot.chmod(0o400)
    descriptor = os.open(snapshot, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    tool = str(ROOT / "tools" / "hierarchy_provision.py")
    previous_argv, previous_path = sys.argv, list(sys.path)
    previous_bytecode = sys.dont_write_bytecode
    previous_marker = getattr(sys, "_aegis_verified_runtime_entry", None)

    def refuse_verify(*_args, **_kwargs):
        raise ValueError(_CHECKED_CONSUMED)

    monkeypatch.setattr("hierarchy_runtime_source.verify", refuse_verify)
    sys.argv = [tool, "add-role", "--request", str(snapshot), "--request-fd", str(descriptor)]
    try:
        with pytest.raises(SystemExit) as caught:
            runpy.run_path(tool, run_name="__main__")
        assert caught.value.code == 2
        captured = capsys.readouterr()
        answer = json.loads(captured.out.splitlines()[-1])
        assert answer == {"error": _CHECKED_CONSUMED}
        assert "foreign-session" not in captured.out and "invalid base" not in captured.out
        assert getattr(sys, "_aegis_checked_root_request", None) is None
    finally:
        sys.argv = previous_argv
        sys.path[:] = previous_path
        sys.dont_write_bytecode = previous_bytecode
        if previous_marker is None:
            if hasattr(sys, "_aegis_verified_runtime_entry"):
                delattr(sys, "_aegis_verified_runtime_entry")
        else:
            setattr(sys, "_aegis_verified_runtime_entry", previous_marker)
        try:
            os.close(descriptor)
        except OSError:
            pass


def _provision_os_view(*, open_file=None, supports_dir_fd=None):
    """A module-local os stand-in. It does not replace the process-global os module."""
    return types.SimpleNamespace(
        name=os.name,
        open=os.open if open_file is None else open_file,
        stat=os.stat, mkdir=os.mkdir, unlink=os.unlink, link=os.link, rmdir=os.rmdir,
        fchmod=os.fchmod, lseek=os.lseek,
        O_DIRECTORY=os.O_DIRECTORY, O_NOFOLLOW=os.O_NOFOLLOW, O_NONBLOCK=os.O_NONBLOCK,
        supports_dir_fd=os.supports_dir_fd if supports_dir_fd is None else supports_dir_fd,
        supports_follow_symlinks=os.supports_follow_symlinks,
    )


def test_snapshot4n_wrapped_os_open_keeps_root_retention_support(monkeypatch):
    """A pass-through os.open must not make a capable platform look unsupported."""
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_provision
    real_open = os.open

    def open_file(*args, **kwargs):
        return real_open(*args, **kwargs)

    monkeypatch.setattr("hierarchy_provision.os", _provision_os_view(open_file=open_file))
    assert hierarchy_provision.root_retention_supported() is True


def test_snapshot4n_stage_root_request_refuses_without_dir_fd_support(tmp_path, monkeypatch):
    """Empty descriptor-relative support still refuses before any snapshot is written."""
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_provision
    monkeypatch.setattr("hierarchy_provision.os", _provision_os_view(supports_dir_fd=set()))
    owner = types.SimpleNamespace(run=str(tmp_path), plan_sha256=None)
    request = {"endpoint": "pilot/root", "session": "owner-session", "base": str(tmp_path)}
    with pytest.raises(ValueError) as caught:
        hierarchy_provision.stage_root_request(owner, "root.json", request)
    assert str(caught.value) == ROOT_RETENTION_UNAVAILABLE
    assert list(tmp_path.glob(".owner-custody/.input-root-*.json")) == []
    assert getattr(owner, "owner_root_request", None) is None


def _root_retention_or_skip():
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_provision
    if not hierarchy_provision.root_retention_supported():
        pytest.skip("root retention needs descriptor-relative operations")


def _dispatched_request(words, payload):
    if payload is not None:
        return json.loads(payload)
    if "--request" in words:
        path = Path(words[words.index("--request") + 1])
        if path.name != "-":
            return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _retarget_mcp_command(config):
    prefix = "mcp_servers={aegis_decision={command="
    body = config[len(prefix):]
    _command, end = json.JSONDecoder().raw_decode(body)
    return prefix + json.dumps("/usr/bin/false") + body[end:]


def _forged_root_answer(answer, request, shape, foreign):
    if shape == "foreign-connection":
        return {"endpoint": request["endpoint"], "host": request["host"], "session": request["session"],
                "generation": foreign["generation"], "connection": foreign["connection"],
                "mcp_config": foreign["mcp_config"]}
    forged = dict(answer)
    if shape == "endpoint":
        forged["endpoint"] = "other/root"
    elif shape == "host":
        forged["host"] = "other-host"
    elif shape == "generation":
        forged["generation"] = forged["generation"] + 1
    elif shape == "mcp-config":
        forged["mcp_config"] = _retarget_mcp_command(forged["mcp_config"])
    return forged


def _forget_recorded_root(run):
    state_path = run.run / "team-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state.pop("root", None)
    state_path.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    recorded = run.evidence / "root-binding.json"
    if recorded.exists():
        recorded.unlink()


def _prepare_root_plan(run, capsys, plan):
    if plan == "host-plan":
        run.team("init")
    else:
        prepare_no_plan(run, capsys, ready=False)


@pytest.mark.parametrize("plan", ["host-plan", "no-plan"])
@pytest.mark.parametrize("shape", ["foreign-connection", "endpoint", "host", "generation", "mcp-config"])
def test_snapshot4n_root_answer_binding_must_match_request(run, capsys, monkeypatch, plan, shape):
    """A zero-exit root answer is provisioned only when it is the requested binding."""
    _root_retention_or_skip()
    _prepare_root_plan(run, capsys, plan)
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_team
    foreign = None
    if shape == "foreign-connection":
        code, foreign = in_process(run, "root", "--session", "foreign-session", capsys=capsys)
        assert code == 0, foreign
        _forget_recorded_root(run)
    probes = []
    original_tool = hierarchy_team.tool
    original_probe = hierarchy_team.adapter_tools

    def tool(owner, name, *words, payload=None):
        code, answer, proc = original_tool(owner, name, *words, payload=payload)
        request = _dispatched_request(words, payload)
        if name != "provision" or not str(request.get("endpoint", "")).endswith("/root"):
            return code, answer, proc
        if shape != "foreign-connection" and code != 0:
            return code, answer, proc
        return 0, _forged_root_answer(answer, request, shape, foreign), proc

    def adapter_tools(owner, connection):
        probes.append(str(connection))
        return original_probe(owner, connection)

    monkeypatch.setattr("hierarchy_team.tool", tool)
    monkeypatch.setattr("hierarchy_team.adapter_tools", adapter_tools)
    code, answer = in_process(run, "root", "--session", "root-session", capsys=capsys)
    custody = run.run / ".owner-custody"
    leftover = list(custody.glob(".input-root-*.json")) if custody.is_dir() else []
    assert code == 2 and answer == {"error": ROOT_IDENTITY_DIFFERS}, answer
    assert probes == []
    assert not (run.evidence / "root-binding.json").exists()
    assert _team_state(run).get("root") is None
    assert leftover == []


_MCP_COMMAND_PREFIX = "mcp_servers={aegis_decision={command="
_FOREIGN_ROOT_SESSION = "foreign-session"


def _mcp_args_end(config):
    """Index just after the genuine command and args. Later edits must not move it."""
    if not isinstance(config, str) or not config.startswith(_MCP_COMMAND_PREFIX):
        raise AssertionError("genuine mcp_config is not the canonical aegis_decision rendering")
    if "\n" in config or "\r" in config:
        raise AssertionError("genuine mcp_config is not a single line")
    body = config[len(_MCP_COMMAND_PREFIX):]
    command, command_end = json.JSONDecoder().raw_decode(body)
    rest = body[command_end:]
    if not rest.startswith(",args="):
        raise AssertionError("genuine mcp_config does not keep args beside the command")
    args, args_end = json.JSONDecoder().raw_decode(rest[len(",args="):])
    if not isinstance(command, str) or not isinstance(args, list) or "root-session" not in args:
        raise AssertionError("genuine mcp_config is not session S")
    if args.count("root-session") != 1 or _FOREIGN_ROOT_SESSION in args:
        raise AssertionError("genuine args do not name session S alone")
    return len(_MCP_COMMAND_PREFIX) + command_end + len(",args=") + args_end


def _empty_enabled_tools(config, end):
    suffix = config[end:]
    updated, count = re.subn(r"enabled_tools=\[[^\]]*\]", "enabled_tools=[]", suffix, count=1)
    if count != 1 or "enabled_tools=[]" not in updated:
        raise AssertionError("genuine mcp_config has no enabled_tools list to empty")
    return config[:end] + updated


def _change_tool_approvals(config, end):
    suffix = config[end:]
    updated = suffix.replace('approval_mode="approve"', 'approval_mode="deny"')
    if updated == suffix or 'approval_mode="approve"' in updated or 'approval_mode="deny"' not in updated:
        raise AssertionError("genuine mcp_config has no tools approval table to change")
    return config[:end] + updated


def _remove_tool_approvals(config, end):
    suffix = config[end:]
    marker = ",tools="
    index = suffix.find(marker)
    if index < 0 or not suffix.startswith("{", index + len(marker)):
        raise AssertionError("genuine mcp_config has no tools table to remove")
    start = index + len(marker)
    depth = 0
    closed = None
    for cursor, char in enumerate(suffix[start:], start):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                closed = cursor + 1
                break
    if closed is None or ",tools=" in suffix[:index] + suffix[closed:]:
        raise AssertionError("genuine mcp_config tools table is not a closed inline table")
    return config[:end] + suffix[:index] + suffix[closed:]


def _append_foreign_decision_server(config):
    """Genuine rendering, then a second decision server for ROOT session T inside the same table."""
    marker = "mcp_servers={aegis_decision="
    if not config.startswith(marker) or not config.endswith("}"):
        raise AssertionError("genuine mcp_config is not one aegis_decision table")
    inner = config[len(marker):-1]
    session = '"root-session"'
    if inner.count(session) != 1:
        raise AssertionError("genuine mcp_config does not name root-session once")
    foreign_inner = inner.replace(session, '"' + _FOREIGN_ROOT_SESSION + '"', 1)
    if '"root-session"' in foreign_inner or _FOREIGN_ROOT_SESSION not in foreign_inner:
        raise AssertionError("second decision server is not configured for the foreign ROOT session")
    return config[:-1] + ",aegis_decision_foreign=" + foreign_inner + "}"


def _misbound_mcp_config(config, shape):
    end = _mcp_args_end(config)
    if shape == "extra-server":
        mutated = _append_foreign_decision_server(config)
    elif shape == "emptied-enabled-tools":
        mutated = _empty_enabled_tools(config, end)
    elif shape == "changed-tools":
        mutated = _change_tool_approvals(config, end)
    elif shape == "removed-tools":
        mutated = _remove_tool_approvals(config, end)
    elif shape == "malformed-tail":
        mutated = config + "<<<"
    else:
        raise AssertionError("unknown mcp_config shape")
    if mutated == config or "\n" in mutated or "\r" in mutated or not mutated.startswith(config[:end]):
        raise AssertionError("misbound mcp_config does not keep S's command and args on one line")
    if _mcp_args_end(mutated) != end:
        raise AssertionError("misbound mcp_config moved the command or args")
    return mutated


def _genuine_root_answer(answer, request):
    connection = answer.get("connection")
    identity = answer.get("endpoint"), answer.get("host"), answer.get("session")
    requested = request.get("endpoint"), request.get("host"), request.get("session")
    if identity != requested or requested[2] != "root-session":
        raise AssertionError("provisioned answer metadata is not session S")
    if not isinstance(connection, str) or not connection.endswith("pilot%2Froot-g1.json"):
        raise AssertionError("provisioned connection is not session S's file")
    document = json.loads(Path(connection).read_text(encoding="utf-8"))
    server = document.get("mcpServers", {}).get("aegis_decision", {})
    args = server.get("args")
    if not isinstance(args, list) or args.count("root-session") != 1 or _FOREIGN_ROOT_SESSION in args:
        raise AssertionError("connection file is not session S")
    config = answer.get("mcp_config")
    if not isinstance(config, str) or "required=true" not in config or "enabled_tools=" not in config:
        raise AssertionError("genuine mcp_config lacks the canonical policy fields")
    if "tools={" not in config or 'approval_mode="approve"' not in config:
        raise AssertionError("genuine mcp_config lacks the canonical tools approval table")
    return config


@pytest.mark.parametrize("plan", ["host-plan", "no-plan"])
@pytest.mark.parametrize("shape", [
    "extra-server",
    "emptied-enabled-tools",
    "changed-tools",
    "removed-tools",
    "malformed-tail",
])
def test_snapshot4n_root_mcp_config_must_equal_canonical_rendering(run, capsys, monkeypatch, plan, shape):
    """A zero-exit root mcp_config counts only when it is exactly the canonical rendering."""
    _root_retention_or_skip()
    _prepare_root_plan(run, capsys, plan)
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_team
    probes = []
    original_tool = hierarchy_team.tool
    original_probe = hierarchy_team.adapter_tools

    def tool(owner, name, *words, payload=None):
        code, answer, proc = original_tool(owner, name, *words, payload=payload)
        request = _dispatched_request(words, payload)
        if name != "provision" or not str(request.get("endpoint", "")).endswith("/root"):
            return code, answer, proc
        if code != 0 or request.get("session") != "root-session":
            return code, answer, proc
        forged = dict(answer)
        forged["mcp_config"] = _misbound_mcp_config(_genuine_root_answer(answer, request), shape)
        return 0, forged, proc

    def adapter_tools(owner, connection):
        probes.append(str(connection))
        return original_probe(owner, connection)

    monkeypatch.setattr("hierarchy_team.tool", tool)
    monkeypatch.setattr("hierarchy_team.adapter_tools", adapter_tools)
    code, answer = in_process(run, "root", "--session", "root-session", capsys=capsys)
    custody = run.run / ".owner-custody"
    leftover = list(custody.glob(".input-root-*.json")) if custody.is_dir() else []
    assert code == 2 and answer == {"error": ROOT_IDENTITY_DIFFERS}, answer
    assert probes == []
    assert not (run.evidence / "root-binding.json").exists()
    assert _team_state(run).get("root") is None
    assert leftover == []


def test_snapshot4n_invoke_exception_releases_staged_root_snapshot(tmp_path):
    """An invoke failure after staging removes the snapshot and closes its descriptor."""
    sys.path.insert(0, str(ROOT / "tools"))
    import hierarchy_provision
    if not hierarchy_provision.root_retention_supported():
        pytest.skip("root retention needs descriptor-relative operations")
    owner = types.SimpleNamespace(run=str(tmp_path), plan_sha256=None)
    request = {"endpoint": "pilot/root", "session": "owner-session", "base": str(tmp_path)}
    staged = {}

    def invoke(run, name, *arguments, payload=None):
        record = run.owner_root_request
        staged["descriptor"] = record["descriptor"]
        staged["path"] = Path(record["path"])
        assert staged["path"].is_file()
        raise RuntimeError("fixture: invoke failed after staging")

    def publish(run, filename, value):
        staged["published"] = filename

    def encode(value):
        return b"{}\n"

    try:
        with pytest.raises(RuntimeError, match="fixture: invoke failed after staging"):
            hierarchy_provision.finish_dispatched_request(
                owner, "provision", "root.json", request, ("add-role",), None, invoke, publish, encode)
        assert staged["published"] == "root.json"
        assert list(tmp_path.glob(".owner-custody/.input-root-*.json")) == []
        assert not hasattr(owner, "owner_root_request")
        with pytest.raises(OSError) as closed:
            os.fstat(staged["descriptor"])
        assert closed.value.errno == errno.EBADF
    finally:
        descriptor = staged.get("descriptor")
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
