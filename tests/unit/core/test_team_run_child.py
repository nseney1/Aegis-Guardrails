# SPDX-License-Identifier: Apache-2.0
"""Public launch contract, exercised with local processes and disposable clones."""
import ast
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, fields, replace
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import gitsafe, hosts, storage, team_host_registry as registry, team_run_homes as homes
from aegis_core import team_run_child as child
from aegis_core.team_run_config import HOME_KEYS, RunTables, TeamRunRefusal

OVERRIDES = ("AEGIS_WORKSPACE", "AEGIS_MANAGER_CONFIG", "AEGIS_MANAGER_CONFIG_SHA256", "GITHUB_BASE_REF")
HOSTS = registry.TEAM_HOSTS


@pytest.fixture
def case(tmp_path, monkeypatch):
    if os.name != "posix" or not storage.confined_descriptor_supported():
        pytest.skip("checked runs require POSIX descriptor-relative reads")
    root = tmp_path.resolve()
    for name in ("home", "account", "project", "bin", "run", "real", "scratch"):
        (root / name).mkdir(mode=0o700)
    saved = os.environ.get("HOME")
    account = SimpleNamespace(pw_dir=str(root / "account"))
    monkeypatch.setattr(homes, "pwd", SimpleNamespace(getpwuid=lambda uid: account))
    doc = dict(schema="aegis.team-run/v1", run=str(root / "run"), project=str(root / "project"),
               source=str(root / "src"), base="a" * 40, branch="work", roles=[], min_free_gb=0.001,
               initiative=dict(id="alpha", project="app", repository="app", target_branch="dev", priority="later"),
               lanes=[dict(id="build", kind="implementer", paths=["src"])],
               recipes=dict(keep=["test"], commit_identity=dict(name="tester", email="t@localhost")),
               preflight=dict(recipes=[], expect={}), limits={}, team=dict(model="model", reasoning="high"))
    (root / "run/recipes.json").write_text('{"recipes":{}}')
    def opened(pair=None, **changes):
        value = dict(doc, **changes)
        if pair:
            value.update(schema="aegis.team-run/v2", hosts=dict(zip(("root", "team"), pair)))
        config = root / "run.json"
        config.write_text(json.dumps(value))
        return homes.open_run(config, RunTables(("high",), (), (1, 300)))
    os.environ["HOME"] = str(root / "home")
    try:
        yield SimpleNamespace(root=root, opened=opened, run=opened(), source={"PATH": str(root / "bin"), "EXTRA": ""})
    finally:
        if saved is None:
            os.environ.pop("HOME")
        else:
            os.environ["HOME"] = saved


@contextmanager
def refused(reason, place=""):
    with pytest.raises(TeamRunRefusal) as caught:
        yield caught
    error = caught.value
    assert error.as_dict() == dict(status="refused", reason=reason, place=place, code=1, next_action=error.next_action)
    actions = {"child_event": "Discard the turn and check the first event.",
               "plan_unknown": "Verify plan history before launch.", "invalid_start": "Check the launch request and its limits.",
               "unsupported_start": "Select an available start mode for this host.",
               "child_environment": "Check the run environment and program path.",
               "unsupported_platform": "Use a platform supporting the requested process controls.",
               "start_failed": "Check the selected executable and working folder.",
               "git_failed": "Check access to the clone and Git program."}
    if reason in ("reserved_path", "home_exists", "managed_exists"):
        action = "Choose fresh run and home folders."
    elif reason in ("live_checkout", "clone_root"):
        action = "Use the root of a fresh clone."
    elif reason in ("base_mismatch", "tree_mismatch"):
        action = "Restore the configured base."
    elif reason in ("dirty_clone", "branch_exists"):
        action = "Use a clean clone with unused lane branches."
    else:
        action = actions.get(reason, "Inspect the incomplete child result before retrying.")
    assert isinstance(error, child.TeamChildRefusal) and error.next_action == action
    assert error.record_command is (reason != "reserved_path")
    failed = reason in ("child_timeout", "child_limit", "child_io", "start_failed", "git_failed")
    assert error.legacy_disposition == ("failed" if failed else "refused")
    assert error.__suppress_context__ and "EXTRA" not in str(error)


def policy(route="tool", kind=None, **changes):
    limits = {} if route in ("interactive", "loop") else dict(timeout=5, max_bytes=1048576)
    p = child.ChildPolicy(route, "host-cli" if kind else "no-host", "governed", False, kind, **limits)
    return replace(p, **changes)


def launch(case, code, p=None, args=(), **options):
    p = p or policy()
    cwd = case.run.run if p.route == "loop" else case.run.project
    request = dict(route=p.route, policy=p, source=case.source, cwd=cwd,
                   argv=[sys.executable, "-I", "-B", "-c", code, *args])
    return child.start_child(case.run, **dict(request, **options))


def test_maps(case):
    symlink_or_skip(case.root / "real", case.root / "alias", True)
    custom = {key: str(case.root / "alias" / key) for key in HOME_KEYS.values()}
    rows = hosts.all_hosts()
    extras = {name: "" for h in rows for name in (*h.billing_variables, *h.session_markers)}
    source = dict(case.source, **extras, **dict.fromkeys(OVERRIDES, "x"), LANG="C", TERM="", PYTHONDONTWRITEBYTECODE="0")
    source.update({registry.entry(k)["home"]["variable"]: "wrong" for k in HOSTS})
    before = source.copy()
    for pair in product(HOSTS, repeat=2):
        run = case.opened(pair, **custom)
        expected = dict(PATH=source["PATH"], LANG="C", TERM="", PYTHONDONTWRITEBYTECODE="1")
        for kind in set(pair) | {registry.CODEX}:
            expected[registry.entry(kind)["home"]["variable"]] = str(case.root / "real" / HOME_KEYS[kind])
        for state in ("fresh", "governed"):
            p = policy("status", pair[0], plan_state=state)
            result, dropped = child.child_env(run, source, policy=p)
            assert result == expected and dropped == tuple(sorted(source.keys() - expected.keys()))
            result.clear()
            assert child.child_env(run, source, policy=p) == (expected, dropped)
        with refused("plan_unknown"):
            child.child_env(run, source, policy=replace(p, plan_state="historical"))
    assert before == source
    assert [f.name for f in fields(p)] == "route purpose plan_state write_locked kind git_program scratch timeout max_bytes chunk_bytes reap_timeout".split()
    assert (p.chunk_bytes, p.reap_timeout) == (65536, 5.0)
    with pytest.raises(FrozenInstanceError):
        p.kind = None
    with refused("unsupported_start"):
        child.child_env(run, source, policy=replace(p, kind=registry.NATIVE))


def test_catalog(case, monkeypatch):
    root, kind = case.root, registry.CODEX
    for name in ("git", "bwrap", hosts.get(kind).binaries[0]):
        (root / "bin" / name).touch(mode=0o755)
    names = {n for row in hosts.all_hosts() for n in row.billing_variables}
    billing = hosts.get(kind).billing_variables[0]
    source = dict(case.source, **dict.fromkeys(names, ""), TERM="", term="")
    with pytest.raises(homes.TeamHomeRefusal) as error:
        homes.guard(case.run, "turn", environ=source)
    assert (error.value.reason, error.value.place) == ("billing_set", ",".join(sorted(hosts.get(kind).billing_variables)))
    assert homes.guard(case.run, "turn", environ=case.source)
    assert billing in registry.child_environment(source, "host-cli")
    assert not names.intersection(registry.child_environment(source, "no-host"))
    assert {n for row in registry.HOST_ENVIRONMENT.values() for n in row["billing_variables"]} == names
    catalog = dict(registry.HOST_ENVIRONMENT)
    monkeypatch.setattr(registry, "HOST_ENVIRONMENT", catalog)
    catalog["future"] = dict(catalog[kind], billing_variables=("TERM",))
    assert registry.child_environment(source, "no-host").get("term") == ""
    case.source = source
    result = launch(case, "import os; print('TERM' in os.environ)", policy("status", kind))
    assert result.stdout == b"False\n"
    del catalog["future"]
    assert child.child_env(case.run, source, policy=policy())[0]["TERM"] == ""


def test_history(case, monkeypatch):
    source = dict(case.source, **dict.fromkeys(OVERRIDES, ""), **{hosts.get(registry.CODEX).billing_variables[0]: ""})
    p = policy(plan_state="historical")
    for path in (None, "", "/custom"):
        expected = dict(source)
        expected.update({key: str(value) for key, value in homes.home_variables(case.run).items()})
        expected["PYTHONDONTWRITEBYTECODE"] = "1"
        if path is not None:
            expected["PATH"] = path
        env, dropped = child.child_env(case.run, source, policy=p, path=path)
        assert list(env.items()) == list(expected.items()) and not dropped
    env, dropped = child.child_env(case.run, source, policy=replace(p, route="package"))
    assert dropped == tuple(sorted(OVERRIDES)) and "EXTRA" in env
    assert "EXTRA" not in child.child_env(case.run, source, policy=replace(p, write_locked=True))[0]
    for state in ("unknown", "other"):
        with refused("plan_unknown"):
            launch(case, "", replace(p, plan_state=state))
    for bad in ({"": ""}, {"=": ""}, {"K": 1}, {"K": "\0"}, {1: ""}, []):
        with refused("child_environment"):
            child.child_env(case.run, bad, policy=p)
    with refused("child_environment"):
        launch(case, "", replace(p, route="adapter"), input_bytes=b"", argv=["bare"], path="")
    monkeypatch.setattr(child, "os", SimpleNamespace(**{**vars(os), "name": "nt"}))
    with refused("child_environment"):
        child.child_env(case.run, dict(source, Path="x"), policy=p)
    assert child.child_env(case.run, {"Path": "x"}, policy=p, path="y")[0]["PATH"] == "y"
    env, dropped = child.child_env(case.run, {"Extra": "z", "Path": "x"}, policy=p)
    assert list(env.items())[:2] == [("Extra", "z"), ("Path", "x")] and not dropped


def test_loop(case, monkeypatch):
    run, directory = case.run, str(case.root / "bin")
    run.recipes.write_text(json.dumps(dict(path=[directory], recipes=dict(test=dict(steps=[["cargo"]])))))
    p = policy("loop")
    with pytest.raises(homes.TeamHomeRefusal, match="^recipe_program_missing at cargo$"):
        child.child_env(run, case.source, policy=p)
    (case.root / "bin/cargo").touch(mode=0o755)
    first = directory + "::/next"
    assert child.child_env(run, case.source, policy=p, path=first)[0]["PATH"] == first
    catalog = dict(registry.HOST_ENVIRONMENT, future=dict(registry.HOST_ENVIRONMENT[registry.CODEX], billing_variables=("TERM",)))
    monkeypatch.setattr(registry, "HOST_ENVIRONMENT", catalog)
    case.source["TERM"] = ""
    expected = dict(PATH=directory + ":/next:" + directory, EXTRA=None, TERM=None)
    expected.update({k: str(v) for k, v in homes.home_variables(run).items()})
    code = ("import os, sys, json; e=json.loads(sys.argv[1]); assert os.getcwd()==sys.argv[2]; "
            "assert not sys.stdin.buffer.read(); print([k for k in e if os.getenv(k)!=e[k]], flush=True); "
            "print(os.getsid(0)==os.getpid(), file=sys.stderr)")
    with run.log_path.open("wb") as log:
        proc = launch(case, code, p, (json.dumps(expected), str(run.run)), log=log, path=":/next::"+directory)
        try:
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    assert run.log_path.read_bytes() == b"[]\nTrue\n"
    link = case.root / "link"
    symlink_or_skip(case.root / "real", link, True)
    key = HOME_KEYS[registry.CODEX]
    case.run = case.opened(**{key: str(link / "mine")})
    assert str(case.root / "real/mine") in child.child_env(case.run, case.source, policy=policy(plan_state="historical"))[0].values()
    link.unlink()
    symlink_or_skip(case.root / "bin", link, True)
    with pytest.raises(homes.TeamHomeRefusal, match="^home_changed at " + key + "$"):
        launch(case, "", policy("refresh", registry.CODEX))


def test_streams(case, monkeypatch):
    def observe(*args, **options):
        if options["stdout"] is None:
            assert not options["start_new_session"] and options["stdin"] is options["stderr"] is None
        else:
            assert options["start_new_session"] and options["stdin"] is not None
        assert options["close_fds"] and not options["shell"]
        return subprocess.Popen(*args, **options)
    monkeypatch.setattr(child, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": observe}))
    code = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()); sys.stderr.buffer.write(b'err'); sys.exit(4)"
    for route in ("tool", "package", "status", "adapter", "approval", "turn", "refresh"):
        kind = None if route in ("tool", "package", "adapter") else registry.CODEX
        frame = b"\0\xff" if route in ("tool", "turn", "adapter") else None
        result = launch(case, code, policy(route, kind), ("",), input_bytes=frame)
        assert result == child.ChildResult(4, frame or b"", b"err") and "err'" not in repr(result)
        with pytest.raises(FrozenInstanceError):
            result.stdout = b""
    with case.run.config_path.open("rb") as held, case.run.config_path.open("rb") as other:
        os.set_inheritable(other.fileno(), True)
        fd = held.fileno()
        check = (f"import os; os.fstat({fd});\ntry: os.fstat({other.fileno()})\n"
                 "except OSError: pass\nelse: raise SystemExit(5)")
        assert launch(case, check, args=("--request-fd", str(fd)), pass_fds=(fd,)).returncode == 0
        p = policy("interactive", registry.CODEX)
        for fds in ((), (fd,)):
            result = launch(case, check if fds else "raise SystemExit(0)", p, pass_fds=fds)
            assert result == child.ChildResult(0, b"", b"")


def test_invalid(case):
    p = policy()
    for changes in (dict(timeout=True), dict(timeout=float("inf")), dict(max_bytes=0), dict(chunk_bytes=False),
                    dict(reap_timeout=-1), dict(write_locked=1), dict(kind=HOSTS[0]), dict(purpose="host-cli"),
                    dict(git_program="x"), dict(route="package", scratch=case.root)):
        with refused("invalid_start"):
            launch(case, "", replace(p, **changes))
    for options in (dict(route="status"), dict(argv=[]), dict(argv="x"), dict(argv=[""]), dict(argv=["x", 2]),
                    dict(argv=["x\0"]), dict(cwd=Path(".")), dict(input_bytes=""), dict(log=sys.stdout),
                    dict(pass_fds=(1,)), dict(pass_fds=(True,)), dict(pass_fds=(999999,)), dict(args=("--request-fd", "8")),
                    dict(p=policy("loop")), dict(p=policy("adapter")), dict(p=policy("package"), input_bytes=b"")):
        with refused("invalid_start"):
            launch(case, "", **options)
    with refused("unsupported_start"):
        launch(case, "", replace(p, route="unknown"))
    with refused("child_environment"):
        launch(case, "", path="")
    with refused("start_failed"):
        launch(case, "", argv=[str(case.root / "missing"), "-I", "-B"])


@pytest.mark.parametrize("exit_code", (3, 0))
def test_limits(case, exit_code):
    p = policy(max_bytes=6, chunk_bytes=2)
    for out, err in ((7, 0), (0, 7), (4, 3), (3, 3)):
        code = f"import os; os.write(1, b'a'*{out}); os.write(2, b'b'*{err})"
        if out + err > 6:
            with refused("child_limit"):
                launch(case, code, p)
        else:
            assert launch(case, code, p) == child.ChildResult(0, b"aaa", b"bbb")
    frame = b"x" * 400000
    code = f"import sys; sys.stderr.write('usage'); sys.exit({exit_code})"
    result = launch(case, code, policy("turn", registry.CODEX), input_bytes=frame)
    assert result == child.ChildResult(exit_code, b"", b"usage")
    code = "import sys; sys.stdout.buffer.write(b'y'*400000); sys.stdout.buffer.write(sys.stdin.buffer.read())"
    assert launch(case, code, input_bytes=frame).stdout == b"y"*400000 + frame
    assert launch(case, "import os; os.kill(os.getpid(), 15)").returncode == -15


def test_cleanup(case, monkeypatch):
    processes = []
    def observe(*args, **kw):
        proc = subprocess.Popen(*args, **kw)
        processes.append(proc)
        return proc
    monkeypatch.setattr(child, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": observe}))
    for data in (None, b"x"*400000):
        with refused("child_timeout"):
            launch(case, "import signal; signal.pause()", policy(timeout=0.3), input_bytes=data)
    def broken(fd, size):
        raise OSError("EXTRA")
    monkeypatch.setattr(child, "os", SimpleNamespace(**{**vars(os), "read": broken}))
    with refused("child_io"):
        launch(case, "print(1)")
    assert len(processes) == 3
    for proc in processes:
        assert proc.returncode is not None
        with pytest.raises(ChildProcessError):
            os.waitpid(proc.pid, os.WNOHANG)


def test_display():
    prefix = "/" + "r"*230 + "/"
    value = prefix + "ｇｈｐ＿\u200b" + "A"*30 + "/" + "c"*300
    assert child.interpreter_display(value) == (prefix + "[REDACTED]/" + "c"*300)[:256] + "..."
    assert child.interpreter_display("  Ａ   b\u200bc\t ") == "A bc"
    for length in (256, 257):
        assert child.interpreter_display("x"*length) == "x"*256 + ("..." if length > 256 else "")


def test_unsupported(monkeypatch, tmp_path):
    monkeypatch.setattr(child, "os", SimpleNamespace(**{**vars(os), "set_blocking": None}))
    with refused("unsupported_platform"):
        child.start_child(object(), route="tool", argv=["python", "-I", "-B"], cwd=tmp_path, source={}, policy=policy())


@pytest.fixture
def clone(case):
    project = case.run.project
    program = gitsafe.git_executable(cwd=project, missing_ok=True)
    if not program:
        pytest.skip("needs local Git")
    case.options = dict(program=program, scratch=case.root / "scratch")
    def setup(*args):
        with gitsafe.custody(**case.options, replace_env=True, env={"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}):
            proc = gitsafe.run(args, project)
        assert proc.returncode == 0
        return proc.stdout.decode().strip()
    setup("init", "-q")
    (project / "tracked").write_text("base")
    setup("add", "tracked")
    setup("-c", "user.name=test", "-c", "user.email=t@localhost", "commit", "-qm", "base")
    case.setup = setup
    case.tree = setup("rev-parse", "HEAD^{tree}")
    case.run = case.opened(base=setup("rev-parse", "HEAD"))
    case.run.recipes.unlink()
    return case


def test_clone(clone):
    run, project = clone.run, clone.run.project
    def check(candidate=run):
        try:
            return child.preconditions(candidate, **clone.options)
        finally:
            assert not list(run.run.iterdir())
    assert check() == clone.tree
    for key, value, reason, place in (("base_commit", "b"*40, "base_mismatch", "base"), ("base_tree", "c"*40, "tree_mismatch", "base_tree"),
                                      ("live",(project.parent,), "live_checkout", "project"), ("project", project/"nested", "clone_root", "project")):
        (project / "nested").mkdir(exist_ok=True)
        with refused(reason, place):
            check(replace(run, **{key:value}))
    for name in ("new", "tracked"):
        (project / name).write_text("dirty")
        with refused("dirty_clone", "project"):
            check()
        if name == "new":
            (project / name).unlink()
        else:
            (project / name).write_text("base")
    clone.setup("branch", run.implementers[0].branch)
    with refused("branch_exists", "lanes"):
        check()


def test_folders(clone):
    run = clone.run
    for name, reason in ((".owner-custody", "reserved_path"), ("store", "managed_exists")):
        symlink_or_skip(run.run / "absent", run.run / name, True)
        with refused(reason, "run"):
            child.preconditions(run, **clone.options)
        (run.run / name).unlink()
    key = HOME_KEYS[registry.CODEX]
    with refused("reserved_path", key):
        child.preconditions(clone.opened(**{key:str(run.run / ".owner-custody/nested")}), **clone.options)
    run.checked_homes[HOSTS[0]].mkdir()
    assert child.preconditions(run, **clone.options) == clone.tree
    run.checked_homes[registry.CODEX].mkdir()
    with refused("home_exists", key):
        child.preconditions(run, **clone.options)


def test_transport(clone, monkeypatch):
    tree = ast.parse(Path(child.__file__).read_bytes())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and isinstance(n.func.value, ast.Name) and n.func.value.id == "subprocess"]
    assert [n.func.attr for n in calls] == ["Popen"]
    def unexpected(*args, **kwargs):
        pytest.fail("raw launcher")
    monkeypatch.setattr(child, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": unexpected}))
    project, options = clone.run.project, clone.options
    status = ("status", "--porcelain", "--untracked-files=all")
    assert child.git(project, *status, **options) == ""
    p = policy("git", plan_state="fresh", git_program=options["program"], scratch=options["scratch"])
    assert child.child_env(None, {"EXTRA": "x"}, policy=p) == (
        dict(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0"), ("EXTRA",))
    for args in (("status",), ("rev-parse", "x^{tree}"), ("worktree", "list"), ("rev-parse", "--verify", "--quiet", "refs/heads/")):
        with refused("invalid_start"):
            child.git(project, *args, **options)
    symlink_or_skip(options["scratch"], clone.root / "link", True)
    local = project / "local"
    local.mkdir(mode=0o700)
    for changes in (dict(program="relative"), dict(program=str(project/"tracked")), dict(scratch=Path(".")),
                    dict(scratch=local), dict(scratch=clone.root/"link"), dict(timeout=301)):
        with refused("invalid_start"):
            child.git(project, *status, **dict(options, **changes))
    options["scratch"].chmod(0o750)
    with refused("invalid_start"):
        child.git(project, *status, **options)


def test_git_errors(clone, monkeypatch):
    run = clone.run
    def observe(args, cwd, timeout):
        assert cwd == run.project and timeout == 2
        if failure:
            raise gitsafe.GitError("EXTRA", code=failure)
        if args[-1] == "--show-toplevel":
            return child.ChildResult(top, str(cwd).encode(), b"")
        if args[-1] == "HEAD":
            return child.ChildResult(0, run.base_commit.encode(), b"")
        if args[0] == "status":
            return child.ChildResult(0, b"", b"")
        return child.ChildResult(branch if "--quiet" in args else 0, data, b"")
    monkeypatch.setattr(child, "gitsafe", SimpleNamespace(custody=gitsafe.custody, run=observe, GitError=gitsafe.GitError))
    for failure, top, branch, data, reason in (("invalid_custody", 0, 1, b"", "invalid_start"), ("git_timeout", 0, 1, b"", "git_failed"),
            ("", 2, 1, b"", "clone_root"), ("", 0, 2, clone.tree.encode(), "git_failed"), ("", 0, 1, b"x", "git_failed"), ("", 0, 1, b"\xff", "git_failed")):
        with refused(reason, "project" if top else ""):
            child.preconditions(run, timeout=2, **clone.options)


def test_first_line(case, monkeypatch):
    code = ("import sys; print('err', file=sys.stderr); sys.stdout.buffer.write("
            "b'\\xff\\r\\r\\nlater'+sys.stdin.buffer.read()); sys.exit(6)")
    seen = []
    for route, chunk, checking in product(("tool", "package", "adapter", "status", "approval", "turn", "refresh"),
                                          (1, 65536), (False, True)):
        data = b"x" if route in ("tool", "adapter", "turn") else None
        kind = None if route in ("tool", "package", "adapter") else registry.CODEX
        seen.clear()
        check = (lambda line: seen.append(line) is None) if checking else None
        result = launch(case, code, policy(route, kind, chunk_bytes=chunk), input_bytes=data, first_line=check)
        assert result == child.ChildResult(6, b"\xff\r\r\nlater" + (data or b""), b"err\n")
        assert seen == ([b"\xff\r"] if checking else [])
    with case.run.log_path.open("wb") as log:
        monkeypatch.setattr(child, "subprocess", SimpleNamespace(Popen=lambda *a, **k: pytest.fail("spawn")))
        for route in ("tool", "interactive", "loop", "git"):
            with refused("invalid_start"):
                launch(case, "", policy(route, registry.CODEX if route == "interactive" else None),
                       log=log if route == "loop" else None, first_line=1 if route == "tool" else bool)


def test_event_limits(case):
    cap = registry.MAX_EVENT_BYTES
    seen = []
    def check(line):
        seen.append(line)
        return True
    for size in (1, cap):
        code = f"import sys; sys.stdout.buffer.write(b'x'*{size-1}+b'\\n')"
        assert launch(case, code, policy(max_bytes=size), first_line=check).stdout == b"x"*(size-1)+b"\n"
        assert seen.pop() == b"x"*(size-1)
    for code, limit, reason in [
        ("", cap, "child_event"), ("os.write(2,b'x\\n')", cap, "child_event"),
        ("os.write(1,b'partial')", cap, "child_event"),
        ("os.close(1); time.sleep(6)", cap, "child_event"),
        (f"os.write(1,b'x'*{cap})", cap, "child_event"),
        (f"os.write(1,b'x'*{cap}+b'\\n')", cap+1, "child_event"),
        ("os.write(1,b'xx\\n')", 2, "child_limit"), ("time.sleep(6)", cap, "child_timeout"),
    ]:
        with refused(reason) as caught:
            launch(case, "import os,time; "+code,
                   policy(timeout=1 if reason == "child_timeout" else 30, max_bytes=limit), first_line=check)
        assert type(caught.value.returncode) is int and not seen


def test_event_duplex(case):
    marker = case.root / "accepted"
    code = ("import os,time,sys; assert os.read(0,1)==b'a'; print('go',flush=True); end=time.monotonic()+3\n"
            "while not os.path.exists(sys.argv[1]) and time.monotonic()<end: time.sleep(.01)\n"
            "assert os.path.exists(sys.argv[1]); sys.stdout.buffer.write(sys.stdin.buffer.read())")
    rest = b"z"*400000
    assert launch(case, code, args=(str(marker),), input_bytes=b"a"+rest,
                  first_line=lambda line: line == b"go" and marker.touch() is None) == child.ChildResult(0, b"go\n"+rest, b"")
    for accepted in (False, True):
        calls = []
        with refused("child_limit" if accepted else "child_event") as caught:
            launch(case, "import os; os.write(1,b'x\\ny')", policy(max_bytes=2),
                   first_line=lambda line: calls.append(line) or accepted)
        assert calls == [b"x"] and type(caught.value.returncode) is int


@pytest.mark.parametrize("answer", [False, 1, None, RuntimeError, BlockingIOError, BrokenPipeError])
def test_event_stop(case, answer):
    import select
    if not hasattr(os, "pidfd_open") or not hasattr(os, "fork"):
        pytest.skip("needs pidfd and fork")
    code = ("import os,time; leader=os.getpid()\nif not os.fork():\n"
            " print(leader,os.getpid(),'EXTRA',flush=True)\ntime.sleep(6)")
    held = []
    def reject(line):
        leader, peer, _ = line.split()
        held.extend([int(leader), os.pidfd_open(int(peer))])
        if isinstance(answer, type):
            raise answer("EXTRA")
        return answer
    try:
        with refused("child_event") as caught:
            launch(case, code, first_line=reject)
        error = caught.value
        assert type(error) is child.TeamChildRefusal and error.returncode == -9
        assert error.__context__ is error.__cause__ is None and "EXTRA" not in repr(error)
        with pytest.raises(ChildProcessError):
            os.waitpid(held[0], os.WNOHANG)
        assert select.select([held[1]], [], [], 2)[0]
    finally:
        if held:
            os.close(held[1])


def test_event_cleanup(case, monkeypatch):
    def failed(pid, sig):
        os.killpg(pid, sig)
        raise OSError("EXTRA")
    def broken(*args):
        raise RuntimeError("EXTRA")
    for boundary in (SimpleNamespace(**{**vars(os), "read": broken}),
                     SimpleNamespace(**{**vars(os), "killpg": failed})):
        monkeypatch.setattr(child, "os", boundary)
        with refused("child_io") as caught:
            launch(case, "import time; print('EXTRA',flush=True); time.sleep(6)", first_line=lambda line: False)
        assert caught.value.returncode == -9
    monkeypatch.setattr(child, "os", os)
    with refused("child_event") as caught:
        launch(case, "raise SystemExit(7)", first_line=bool)
    assert caught.value.returncode == 7
