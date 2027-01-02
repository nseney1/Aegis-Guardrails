# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One named, exact run. Exercise real exports even with a scripted launcher."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import select
import subprocess
import sys
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import patch
import venv

import pytest

from aegis_core import atomicio, storage, team_test_copy
from aegis_core import kernel_identity, team_git, team_jobs_recipes as recipes, team_test_run, team_write_lock as lock
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.errors import LockTimeoutError
from aegis_core.insights import redact_insight_text
from aegis_core.primitives import sanitize_display
from aegis_core.workspace.layout import UserLayout
from tests.conftest import symlink_or_skip
from tests.helpers_team_git import make_store
from tests.unit.core.test_team_jobs_source import build_job_source_repo, snapshot
from tests.unit.core.test_team_test_copy import private_root
from tests.unit.core.test_team_write_lock import bubblewrap, RUNTIME

GOOD = b'<testsuite tests="1"><testcase name="ok"/></testsuite>'
BAD = (b'<testsuite tests="1" failures="1"><testcase classname="mod" name="bad">'
       b'<failure/></testcase></testsuite>')
ERROR = b'<testsuite tests="1" errors="1"><testcase name="collect"><error/></testcase></testsuite>'
SKIP = b'<testsuite tests="1" skipped="1"><testcase name="skip"><skipped/></testcase></testsuite>'
# Totals that the cases do not show: none at all, one of three, an empty suite beside a good one, an uncounted skip.
UNPROVED = (b'<testsuite tests="1"/>', b'<testsuite tests="3"><testcase classname="mod" name="ok"/></testsuite>',
            b'<testsuites><testsuite tests="1"/><testsuite tests="1"><testcase name="ok"/></testsuite></testsuites>',
            b'<testsuite tests="1"><testcase name="skip"><skipped/></testcase></testsuite>')
# A failure that stands only in the totals, and one that stands only in the case.
BARE_FAILURE = b'<testsuite tests="2" failures="1"/>'
LOST_FAILURE = b'<testsuite tests="1"><testcase classname="mod" name="bad"><failure/></testcase></testsuite>'
# The totals deny the failure, call it a skip, or cannot be read.
DENIED = tuple(LOST_FAILURE.replace(b'"1"', totals, 1) for totals in
               (b'"1" failures="0"', b'"1" failures="0" skipped="1"', b'"x"'))


@pytest.fixture
def project(private_root, monkeypatch):
    if not lock.descriptor_supported():
        pytest.skip("requires Linux pidfd")
    home = Path(os.environ["HOME"])
    login = lock.login_places(homes=[home])
    monkeypatch.setattr(lock, "login_places", lambda: login)
    repo = build_job_source_repo(private_root / "project")
    repo.folder = private_root / "attempt"
    repo.places = private_root / "places"
    repo.settings = private_root / "settings.json"
    repo.plan = dict(kind="command", heavy=False, timeout_seconds=30, sandbox="bwrap",
                     steps=[["$python", "$scratch/junit.xml"]], keep=["run/junit.xml"], expects_tests=True)
    repo.cfg = dict(schema=recipes.RECIPES_SCHEMA, python=sys.executable, path=["/usr/bin", "/bin"],
                    recipes={"local": repo.plan})
    repo.login = login
    return repo


@pytest.fixture
def real(project, bubblewrap, monkeypatch):
    monkeypatch.setattr(lock, "SYSTEM_PLACES", RUNTIME)
    project.cfg["ro_binds"] = sorted({str(Path(p).resolve()) for p in (sys.prefix, sys.base_prefix)
                                     if not Path(p).resolve().is_relative_to("/usr")})
    project.plan.update(expects_tests=False, keep=[])
    return project


def invoke(repo, **options):
    from aegis_core.team_test_run import run_exact

    options.setdefault("places_folder", repo.places)
    return run_exact(repo.path, options.pop("folder", repo.folder), repo.settings, "local", **options)


def run(repo, **options):
    repo.settings.write_text(json.dumps(repo.cfg), encoding="utf-8")
    return invoke(repo, **options)


def passed(result):
    assert result["state"] == "passed" and result["reason"] is None
    assert result["stopped"] and result["cleanup"] == "done"
    assert all(step["exit"] == 0 and step["processes_gone"] and step["output_closed"]
               for step in result["steps"])


def test_dirty_pytest(real):
    repo = real
    source = repo.folder / "work/source"
    (repo.path / "dir/file").write_bytes(b"dirty")
    (repo.path / ".gitignore").write_bytes(b"ignored\n")
    (repo.path / "ignored").write_bytes(b"not selected")
    (repo.path / "new").write_bytes(b"new")
    (repo.path / "test_one.py").write_text(f"""
from pathlib import Path
def test_here():
    assert Path.cwd() == Path({str(source)!r})
    assert Path("dir/file").read_bytes() == b"dirty"
    assert Path("new").read_bytes() == b"new"
    assert not Path("ignored").exists()
    print("private-pass")
""", encoding="utf-8")
    with make_store(repo.path) as store:
        expected = team_git.snapshot_tree(store)
    before = snapshot(repo.path)
    repo.plan.update(expects_tests=True, keep=["run/junit.xml"], require_clean=True,
                     steps=[["$python", "-m", "pytest", "-s", "-p", "no:cacheprovider",
                             "--junitxml", "$scratch/junit.xml", "$paths"]])
    result = run(repo, tests=("test_one.py::test_here",), tree=expected)
    passed(result)
    assert result["source"]["tree"] == expected and result["source"]["kind"] == "worktree"
    assert result["counts"] == dict(total=1, passed=1, failed=0, skipped=0, errors=0)
    assert "private-pass" in result["tail"]
    assert snapshot(repo.path) == before and not source.exists()
    assert json.loads((repo.folder / "result.json").read_bytes()) == result


def test_commit_ignores_dirty(real):
    (real.path / "dir/file").write_bytes(b"changed")
    (real.path / "extra").touch()
    real.plan.update(require_clean=True, export_git=True, steps=[["$python", "-c", """
from pathlib import Path
assert Path('dir/file').read_bytes() == b'committed\\n'
assert not Path('extra').exists()
assert Path('.git').exists()
"""]])
    result = run(real, commit=real.commit, tree=real.tree)
    passed(result)
    assert result["source"] == dict(kind="commit", base=real.commit, tree=real.tree,
                                    entries=2, bytes=len(b"committed\nsecond blob\n"))


def test_links(real):
    from aegis_core.team_test_run import ExactRunRefusal

    link = real.path / "link"
    real.plan["steps"] = [["$python", "-c", "assert open('link').read() == 'second blob\\n'"]]
    symlink_or_skip("../outside", link)
    with pytest.raises(ExactRunRefusal) as caught:
        run(real)
    assert (caught.value.reason, caught.value.place) == ("unsafe_link", "link")
    assert not real.folder.exists()
    link.unlink()
    symlink_or_skip("other", link)
    passed(run(real))


@pytest.mark.parametrize("action", ["login", "write", "descendant"])
def test_isolation(real, action):
    login = Path(real.login[0])
    login.parent.mkdir(parents=True, exist_ok=True)
    login.write_bytes(b"private-sentinel")
    target = real.path / "dir/file"
    if action == "descendant":
        code = """
import os, time
r, w = os.pipe()
if not os.fork():
    os.setsid()
    os.write(w, b'x')
    time.sleep(60)
    os._exit(1)
assert os.read(r, 1) == b'x'
print('ready')
"""
    else:
        operation = (f"print(open({str(login)!r}).read())" if action == "login"
                     else f"open({str(target)!r}, 'w').write('changed')")
        code = f"try:\n    {operation}\nexcept OSError:\n    print('ready')\nelse:\n    raise AssertionError"
    real.plan["steps"] = [["$python", "-c", code]]
    result = run(real)
    passed(result)
    assert (real.folder / "output.log").read_bytes().strip() == b"ready"
    assert target.read_bytes() == b"committed\n"


def test_external_venv_and_prefix(real):
    from aegis_core.team_test_run import ExactRunRefusal

    env = real.parent / "venv"
    venv.EnvBuilder(symlinks=True).create(env)
    external = real.parent / "external"
    external.mkdir()
    (external / "marker").write_text("bound", encoding="ascii")
    symlink_or_skip(external / "marker", env / "marker")
    python = str(env / "bin/python")
    real.cfg.update(python=python, ro_binds=real.cfg["ro_binds"] + [str(env), str(external)])
    real.plan["steps"] = [["$python", "-c", """
from pathlib import Path
import sys
assert (Path(sys.prefix) / 'marker').read_text() == 'bound'
print('found')
"""]]
    result = run(real, folder=real.parent / "with-env")
    passed(result)
    assert result["tail"] == "found"
    real.cfg["ro_binds"].remove(str(env))
    with pytest.raises(ExactRunRefusal) as caught:
        run(real)
    assert caught.value.reason == "program_not_started"
    assert caught.value.place == receipt_value(python, limit=256)
    real.cfg["prefix"] = ["/usr/bin/nice", "-n", "10"]
    denied = run(real)
    assert denied["reason"] == "step_failed" and denied["steps"][0]["exit"] == 127
    assert "nice" in denied["tail"] and "python" in denied["tail"]


def write_report(rules, raw):
    path = Path(rules.temp).parent / "scratch/run/junit.xml"
    if raw == "link":
        (path.parent / "other").write_bytes(GOOD)
        symlink_or_skip("other", path)
    elif raw == "large":
        with path.open("wb") as stream:
            stream.truncate(recipes.MAX_JUNIT_BYTES + 1)
    elif raw is not None:
        path.write_bytes(raw)


def success(rules, argv, env, **kwargs):
    write_report(rules, GOOD)
    return lock.LockedRun(0, "exited", 1, 0, True, True)


def test_grades(project, monkeypatch):
    from aegis_core.team_test_run import OUTPUT_LIMIT, RESULT_LIMIT, START_SCHEMA, RESULT_SCHEMA

    assert (OUTPUT_LIMIT, RESULT_LIMIT) == (8388608, 262144)
    assert (START_SCHEMA, RESULT_SCHEMA) == ("aegis.team.test-run.start/v1", "aegis.team.test-run/v1")
    repo = project
    repo.plan["steps"] = [["first", "$paths"], ["second", "$scratch/junit.xml"], ["third"]]
    names = ["other", "dir/file::select"]
    rows = [
        (GOOD, True, "exited", 0, None), (None, False, "exited", 0, None),
        (BAD, False, "exited", 1, "tests_failed"), (ERROR, True, "exited", 0, "tests_failed"),
        (SKIP, True, "exited", 0, "no_tests"), (None, True, "exited", 1, "step_failed"),
        (None, True, "exited", 0, "report_unreadable"), (b"<bad", True, "exited", 0, "report_unreadable"),
        ("link", True, "exited", 0, "report_unreadable"), ("large", True, "exited", 0, "report_unreadable"),
        *((raw, True, "exited", 0, "report_unreadable") for raw in UNPROVED),
        (UNPROVED[0], False, "exited", 0, None), (BARE_FAILURE, True, "exited", 0, "tests_failed"),
        (LOST_FAILURE, True, "exited", 0, "tests_failed"), (LOST_FAILURE, False, "exited", 0, "tests_failed"),
        *((raw, required, "exited", 0, "tests_failed") for raw in DENIED for required in (True, False)),
        (BAD, True, "timed_out", None, "timed_out"), (BAD, True, "stop_asked", None, "stop_asked"),
        (BAD, True, "output_limit", None, "output_limit"), (BAD, True, "lock_killed", None, "lock_killed"),
        (BAD, True, "output_unwritable", None, "output_unwritable"),
        (BAD, True, "refusal", None, "place_invalid"),
    ]
    for index, (raw, required, ended, code, reason) in enumerate(rows):
        folder = repo.parent / str(index)
        repo.plan["expects_tests"] = required
        calls, steps = [], []

        def launch(rules, argv, env, *, timeout, output, output_limit, stop_asked):
            assert not stop_asked()
            calls.append((argv[0], timeout, output_limit))
            if len(calls) == 1:
                assert list(argv[1:]) == names
                write_report(rules, raw)
            elif ended == "refusal":
                raise lock.LockRefusal("place_invalid")
            assert output.write(b"ok\n") == 3
            step = lock.LockedRun(code if len(calls) == 2 else 0, ended if len(calls) == 2 else "exited",
                                  2.5, 3, True, True)
            steps.append(asdict(step))
            return step

        monkeypatch.setattr(lock, "run_locked", launch)
        result = run(repo, tests=tuple(names), folder=folder)
        expected = [("first", 30, OUTPUT_LIMIT), ("second", 27.5, OUTPUT_LIMIT - 3)]
        if code == 0:
            expected.append(("third", 25, OUTPUT_LIMIT - 6))
        assert calls == expected and result["steps"] == steps
        assert result["tail"] == "\n".join(["ok"] * len(steps))
        state = "passed" if not reason else "unproven" if reason in ("lock_killed", "output_unwritable") else "failed"
        assert (result["state"], result["reason"]) == (state, reason)
        assert result["cleanup"] == "done" and result["stopped"] and not (folder / "work").exists()
        start = json.loads((folder / "start.json").read_bytes())
        runner = {**kernel_identity.process_identity(os.getpid()), **kernel_identity.scope()}
        digest = hashlib.sha256(repo.settings.read_bytes()).hexdigest()
        assert start == dict(schema=START_SCHEMA, runner=runner, recipe="local", tests=names,
                             recipes_sha256=digest, started_at=result["started_at"])
        assert result["schema"] == RESULT_SCHEMA and result["finished_at"]
        assert all(result[key] == start[key] for key in ("recipe", "tests", "recipes_sha256"))
        assert result["expects_tests"] is required and not result["writable_checkout"]
        assert result["lock"] == dict(program="bwrap", network=False, opened=[], login_places=len(repo.login))
        assert json.loads((folder / "result.json").read_bytes()) == result
        assert "aggregate" not in result and "skip_details" not in result
        saved = folder / "junit.xml"
        if isinstance(raw, bytes):
            assert saved.read_bytes() == raw
        else:
            assert not saved.exists()
        names_bad = {**dict.fromkeys((BAD, LOST_FAILURE, *DENIED), ["mod::bad"]), ERROR: ["collect"]}
        assert result["failed_tests"] == names_bad.get(raw, [])
        if raw in (GOOD, LOST_FAILURE, DENIED[0]):
            assert result["counts"]["passed"] == 1
        elif raw == ERROR:
            assert result["counts"]["errors"] == 1
        elif raw in (SKIP, DENIED[1]):
            assert result["counts"]["skipped"] == 1
        elif raw in (BAD, BARE_FAILURE):
            assert result["counts"]["failed"] == 1
        else:
            assert result["counts"] is None


@pytest.mark.parametrize("cases, names", [
    (b'<testcase name="collect"><error/></testcase>', ["collect"]),
    (b'<testcase name=" collect "><error/></testcase>', ["collect"]),
    (b'<testcase classname=" mod " name=" bad "><failure/></testcase>', ["mod::bad"]),
    (b'<testcase classname="mod" name="bad"><error message="boom"/></testcase>', ["mod::bad"]),
    (b'<testcase classname="mod" name="file"><error message="collection failure"/></testcase>', ["file"]),
    (b'<testcase classname=" " name="bad"><failure/></testcase>', ["bad"]),
    (b'<testcase classname="mod"><failure/></testcase>', ["<report>"]),
    (b'<testcase classname="mod" name="bad"><failure/></testcase>' * 2, ["mod::bad"]),
    (b'<failure/><testcase name="ok"/>', ["<suite:all>"]),
    (b'<testcase name="collect"><error/></testcase><testcase classname="mod" name="b"><failure/></testcase>'
     b'<testcase classname="mod" name="a"><failure/></testcase>', ["mod::a", "mod::b", "collect"]),
])
def test_denied_failures_keep_their_names(project, monkeypatch, cases, names):
    """The same cases have the same names, whether the totals admit the failures or deny them."""
    figures = (cases.count(b"<testcase"), cases.count(b"<failure"), cases.count(b"<error"))
    for folder, totals in (("admitted", figures), ("denied", (figures[0], 0, 0))):
        raw = b'<testsuite name="all" tests="%d" failures="%d" errors="%d">' % totals + cases + b"</testsuite>"

        def launch(rules, argv, env, **kwargs):
            write_report(rules, raw)
            return lock.LockedRun(0, "exited", 1, 0, True, True)

        monkeypatch.setattr(lock, "run_locked", launch)
        result = run(project, folder=project.parent / folder)
        assert (result["state"], result["reason"]) == ("failed", "tests_failed")
        assert result["failed_tests"] == names, folder


@pytest.mark.parametrize("fault", [OSError, ValueError, RuntimeError, KeyboardInterrupt])
def test_callback_during_execution(project, monkeypatch, fault):
    def callback():
        if (project.folder / "polling").exists():
            raise fault("during step")
        return False

    def launch(*args, stop_asked, **kwargs):
        (project.folder / "polling").touch()
        stop_asked()
        pytest.fail("swallowed callback fault")

    monkeypatch.setattr(lock, "run_locked", launch)
    with pytest.raises(fault, match="during step"):
        run(project, stop_asked=callback)
    assert (project.folder / "start.json").exists() and not (project.folder / "result.json").exists()


def test_claim_once(project, monkeypatch):
    from aegis_core.team_test_run import ExactRunRefusal

    monkeypatch.setattr(lock, "run_locked", success)
    project.settings.write_text(json.dumps(project.cfg), encoding="utf-8")
    barrier = Barrier(2)

    def race():
        barrier.wait(timeout=10)
        try:
            return invoke(project, places=2)
        except ExactRunRefusal as error:
            return error.reason

    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(race) for _ in range(2)]
        results = [item.result(timeout=60) for item in futures]
    assert results.count("run_exists") == 1
    winner = next(value for value in results if isinstance(value, dict))
    passed(winner)
    before = snapshot(project.folder)
    assert json.loads(before["result.json"]) == winner
    with pytest.raises(ExactRunRefusal, match="^run_exists$"):
        invoke(project)
    assert snapshot(project.folder) == before and not list(project.parent.glob(".new-*"))


@pytest.mark.parametrize("places", [1, 2])
def test_place_held_through_publication(project, monkeypatch, places):
    from aegis_core.team_test_run import ExactRunRefusal

    monkeypatch.setattr(lock, "run_locked", success)
    project.settings.write_text(json.dumps(project.cfg), encoding="utf-8")
    options = {} if places == 1 else dict(places=places, places_folder=project.places)
    root = UserLayout.current().aegis_dir / "test-places" if places == 1 else project.places
    if places == 1:
        options["places_folder"] = None
    held, release = Barrier(places + 1), Event()

    def evidence(result, raw):
        held.wait(timeout=30)
        assert release.wait(timeout=30)
        return dict(aggregate={"ok": True}, skip_details={"skipped": 0})

    with ThreadPoolExecutor(places) as pool:
        futures = [pool.submit(invoke, project, folder=project.parent / str(i), evidence=evidence, **options)
                   for i in range(places)]
        try:
            held.wait(timeout=30)
            with pytest.raises(ExactRunRefusal) as caught:
                invoke(project, **options)
            assert caught.value.reason == "no_free_place" and not project.folder.exists()
            assert caught.value.place == receipt_value(str(root), limit=256)
            assert sorted(p.name for p in root.iterdir()) == [f"place-{i+1:02d}" for i in range(places)]
        finally:
            release.set()
        for future in futures:
            passed(future.result(timeout=30))
    passed(invoke(project, **options))


def test_default_place_released_on_holder_death(real):
    from aegis_core.team_test_run import ExactRunRefusal

    real.plan["steps"] = [["/usr/bin/true"]]
    real.settings.write_text(json.dumps(real.cfg), encoding="utf-8")
    held = real.parent / "holder"
    child = """
from functools import partial
from pathlib import Path
import json, sys
from aegis_core import team_test_run, team_write_lock as lock
lock.SYSTEM_PLACES = tuple(json.loads(sys.argv[4]))
lock.login_places = partial(lock.login_places, homes=[Path.home()])
def pause(result, raw):
    assert result["state"] == "passed"
    print("held", flush=True)
    sys.stdin.read(1)
    raise ValueError("holder released")
team_test_run.run_exact(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), "local", evidence=pause)
"""
    with subprocess.Popen([sys.executable, "-B", "-c", child, str(real.path), str(held),
                           str(real.settings), json.dumps(RUNTIME)], cwd=Path(__file__).resolve().parents[3],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            assert select.select([process.stdout], [], [], 60)[0]
            assert process.stdout.readline() == b"held\n"
            with pytest.raises(ExactRunRefusal, match="^no_free_place$"):
                invoke(real, places_folder=None)
            assert not real.folder.exists()
        finally:
            process.kill()
            process.wait(timeout=10)
    assert (held / "start.json").exists() and not (held / "result.json").exists()
    passed(invoke(real, places_folder=None))


@pytest.mark.parametrize("gone,closed", [(False, True), (True, False)])
def test_incomplete_proof(project, monkeypatch, gone, closed):
    project.plan["steps"].append(["never"])

    def launch(rules, *args, **kwargs):
        write_report(rules, GOOD)
        return lock.LockedRun(0, "exited", 1, 0, gone, closed)

    monkeypatch.setattr(lock, "run_locked", launch)
    result = run(project)
    assert (result["state"], result["reason"]) == ("unproven", "stop_unconfirmed")
    assert result["counts"] is None and result["failed_tests"] == [] and not result["stopped"]
    assert len(result["steps"]) == 1 and result["cleanup"] == "kept"
    assert (project.folder / "work").exists() and not (project.folder / "junit.xml").exists()


@pytest.mark.parametrize("raw,state,reason", [(GOOD, "passed", None), (BAD, "failed", "tests_failed")],
                         ids=["pass", "failure"])
def test_cleanup_error(project, monkeypatch, raw, state, reason):
    def launch(rules, *args, **kwargs):
        write_report(rules, raw)
        return lock.LockedRun(0, "exited", 1, 0, True, True)

    def refuse(*args, **kwargs):
        raise OSError("cleanup")

    monkeypatch.setattr(lock, "run_locked", launch)
    monkeypatch.setattr(team_test_run, "os", SimpleNamespace(**{**vars(os), "rmdir": refuse}))
    result = run(project)
    assert result["cleanup"] == "incomplete" and (result["state"], result["reason"]) == (state, reason)
    assert json.loads((project.folder / "result.json").read_bytes()) == result


def test_replaced_folder_is_kept(project, monkeypatch):
    place = project.folder / "work/write/tmp"

    def launch(rules, *args, **kwargs):
        (place / "old").write_bytes(b"old")
        write_report(rules, GOOD)
        return lock.LockedRun(0, "exited", 1, 0, True, True)

    def unlink(name, *, dir_fd):
        os.unlink(name, dir_fd=dir_fd)
        if name == "old":
            place.rename(project.folder / "moved")
            place.mkdir()

    monkeypatch.setattr(lock, "run_locked", launch)
    monkeypatch.setattr(team_test_run, "os", SimpleNamespace(**{**vars(os), "unlink": unlink}))
    result = run(project)
    assert (result["state"], result["cleanup"]) == ("passed", "incomplete")
    assert place.is_dir() and (project.folder / "moved").is_dir()


def test_empty_folder_that_appears_late(project, monkeypatch):
    create = atomicio.create_private_file

    def late(path, data):
        created = create(path, data)
        project.folder.mkdir()
        return created

    monkeypatch.setattr(team_test_run, "atomicio",
                        SimpleNamespace(**{**vars(atomicio), "create_private_file": late}))
    with pytest.raises(team_test_run.ExactRunRefusal) as caught:
        run(project)
    assert caught.value.reason == "run_exists"
    assert not list(project.folder.iterdir()) and not list(project.folder.parent.glob(".new-*"))


def test_writable_private_source(real):
    real.plan.update(writable_checkout=True, steps=[["$python", "-c", """
from pathlib import Path
p = Path('dir/file')
p.unlink()
p.write_bytes(b'replaced')
assert p.read_bytes() == b'replaced'
"""]])
    result = run(real)
    passed(result)
    assert result["writable_checkout"]
    assert (real.path / "dir/file").read_bytes() == b"committed\n"


def test_substitutions(real):
    os.environ["CALLER_MARKER"] = "private"
    real.cfg.update(env={"WHERE": "$checkout", "RUN": "$scratch", "LC_ALL": "POSIX"},
                    path=["/bin", "/usr/bin"], prefix=["/usr/bin/nice", "-n", "10"])
    real.plan["steps"] = [["$python", "-c", """
import os, sys
from pathlib import Path
env = os.environ
source = Path.cwd()
write = source.parent / 'write'
scratch = write / 'scratch/run'
assert sys.argv[1:] == [str(source), str(write/'cargo'), str(scratch), str(scratch/'out'), 'other', 'dir/file']
assert env['WHERE'] == str(source) and env['RUN'] == str(scratch)
assert env['HOME'] == str(write/'home') and Path(env['HOME']).is_dir()
assert env['TMP'] == env['TEMP'] == env['TMPDIR'] == '/tmp'
assert env['PATH'] == '/bin:/usr/bin' and 'CALLER_MARKER' not in env
assert env['PYTHONDONTWRITEBYTECODE'] == env['PYTHONNOUSERSITE'] == env['GIT_CONFIG_COUNT'] == '1'
assert env['GIT_CONFIG_KEY_0'] == 'safe.bareRepository' and env['GIT_CONFIG_VALUE_0'] == 'explicit'
assert env['GIT_CEILING_DIRECTORIES'] == str(source.parent)
assert env['CARGO_TARGET_DIR'] == str(write/'cargo') and (write/'cargo').is_dir()
assert env['LC_ALL'] == 'POSIX' and os.nice(0) >= 10
scratch.rmdir()
scratch.mkdir()
(scratch/'out').touch()
""", "$checkout", "$cargo_target", "$scratch", "$scratch/out", "$paths"],
                          ["$python", "-c", "import sys, os; assert os.path.isfile(sys.argv[1])", "$scratch/out"]]
    before = dict(os.environ)
    try:
        passed(run(real, tests=["other", "dir/file"]))
        assert dict(os.environ) == before
    finally:
        os.environ.pop("CALLER_MARKER", None)


def test_editor(project, monkeypatch):
    from aegis_core.team_test_run import ExactRunRefusal

    monkeypatch.setattr(lock, "run_locked", success)
    os.environ["EDITOR"] = "unprinted"
    try:
        with pytest.raises(ExactRunRefusal) as caught:
            run(project)
        assert caught.value.reason == "ambient_git_environment"
        assert caught.value.next_action == "Unset EDITOR in the environment, then retry."
        assert os.environ["EDITOR"] == "unprinted" and not project.folder.exists()
        passed(run(project, commit=project.commit))
    finally:
        os.environ.pop("EDITOR", None)


def test_evidence_pair(project, monkeypatch):
    calls = []

    def produce(result, raw):
        calls.append(raw)
        result["steps"][0]["exit"] = 41
        result["tests"].append("changed")
        return {"aggregate": {"total": 1}, "skip_details": {"items": []}}

    monkeypatch.setattr(lock, "run_locked", success)
    result = run(project, evidence=produce)
    assert calls == [GOOD] and result["tests"] == []
    passed(result)
    assert result["aggregate"] == {"total": 1} and result["skip_details"] == {"items": []}
    assert json.loads((project.folder / "result.json").read_bytes()) == result

    def fault(result, raw):
        raise ValueError("producer unavailable")

    for i, pair in enumerate(({"aggregate": {"total": 1}}, {"skip_details": {"items": []}},
                              {"aggregate": {}, "skip_details": {"items": []}}, None)):
        folder = project.parent / str(i)
        denied = invoke(project, folder=folder, evidence=fault if pair is None else lambda result, raw: pair)
        assert (denied["state"], denied["reason"]) == ("unproven", "output_unwritable")
        assert "aggregate" not in denied and "skip_details" not in denied
        assert (folder / "start.json").is_file() and not (folder / "result.json").exists()

    writes = []

    def change(path, data, **kwargs):
        writes.append(data)
        atomicio.atomic_write_bytes(path, data + b" ", **kwargs)

    monkeypatch.setattr(team_test_run, "atomicio", SimpleNamespace(create_private_file=atomicio.create_private_file,
                                                                  atomic_write_bytes=change))
    folder = project.parent / "changed"
    denied = invoke(project, folder=folder, evidence=produce)
    assert calls == [GOOD, GOOD] and len(writes) == 1
    assert (folder / "result.json").read_bytes() == writes[0] + b" "
    assert (denied["state"], denied["reason"]) == ("unproven", "output_unwritable")
    assert "aggregate" not in denied and "skip_details" not in denied


def reference_tail(data):
    lines = data.decode("utf-8", "replace").split("\n")
    shown = []
    for line in lines:
        clean = sanitize_display(line, max_len=None)
        indent = " " * min(40, len(clean) - len(clean.lstrip(" ")))
        shown.append(indent + redact_insight_text(clean, 400))
    # Round one counted a terminal empty field in its 4,001-field window.
    window = shown[-4001:]
    if not lines[-1]:
        window.pop()
    return "\n".join(window)[-4000:]


def test_tail_work(project, monkeypatch):
    cleaned = []

    def observe(line, *, max_len):
        cleaned.append(len(line))
        return sanitize_display(line, max_len=max_len)

    def launch(rules, argv, env, *, output, **kwargs):
        assert output.write(data) == len(data)
        write_report(rules, GOOD)
        return lock.LockedRun(0, "exited", 1, len(data), True, True)

    monkeypatch.setattr(team_test_run, "primitives", SimpleNamespace(
        sanitize_display=observe, utc_stamp=team_test_run.primitives.utc_stamp))
    monkeypatch.setattr(lock, "run_locked", launch)
    long_lines = b"".join((str(n).encode() + b" " + b"x" * 2040).ljust(2047) + b"\n" for n in range(4096))
    for i, data in enumerate((long_lines, b"", b"\n", b"\n" * 4100, b"   \n  a\n\n  end\xff", b"  " * 40 + b"a\n\n",
                              b"prefix\n" + b"\n" * 3999 + b"x", b"\n\nfirst\n\n", b"line\r\nlast",
                              b"first\n" + (b"x" * 399 + b"\n") * 10)):
        cleaned.clear()
        result = run(project, folder=project.parent / str(i))
        passed(result)
        assert result["tail"] == reference_tail(data)
        if data is long_lines:
            assert 0 < len(cleaned) <= 24


def test_flood(project, monkeypatch):
    names = ["other::case%03d" % n + "x" * 229 for n in range(256)]
    token = "gh" + "p_" + "Abc123" * 6
    text = " /home/fixtureowner/path " + token + " \x1b[33mshown\x1b[0m " + "word " * 90
    tail = ((" " * 60 + text + "\n") * 12).encode()
    xml = ('<testsuite tests="23" failures="23">' + "".join(
        f'<testcase name="{n:02d}{text.replace(chr(27), "&#9;")}"><failure/></testcase>'
        for n in range(23)) + "</testsuite>").encode()
    calls = []

    def flood(rules, argv, env, *, output, output_limit, **kwargs):
        calls.append(output_limit)
        assert list(argv[1:]) == names
        if len(calls) == 1:
            size = output.write(b"prefix\n")
            return lock.LockedRun(0, "exited", 1, size, True, True)
        write_report(rules, xml)
        chunk = (b"x" * (output_limit - len(tail) - 1) + b"\n" + tail + b"extra")
        size = output.write(chunk[:output_limit])
        return lock.LockedRun(None, "output_limit", 1, size, True, True)

    project.plan["steps"] = [["first", "$paths"], ["second", "$paths"], ["never", "$scratch/junit.xml"]]
    monkeypatch.setattr(lock, "run_locked", flood)
    result = run(project, tests=names)
    assert (result["state"], result["reason"]) == ("failed", "output_limit")
    assert calls == [8388608, 8388608 - len(b"prefix\n")]
    assert (project.folder / "output.log").stat().st_size == 8388608
    assert result["tests"] == names and result["counts"]["failed"] == 23
    assert result["tail"] == reference_tail(tail) and len(result["tail"]) == 4000
    assert result["tail"].splitlines()[-1].startswith(" " * 40)
    assert len(result["tail"].splitlines()[-1]) == 440
    assert len(result["failed_tests"]) == 20
    for n, name in enumerate(result["failed_tests"]):
        assert name.startswith(f"{n:02d}") and len(name) == 200
    for shown in [result["tail"], *result["failed_tests"]]:
        assert token not in shown and "fixtureowner" not in shown and "\x1b" not in shown
        assert "REDACTED" in shown and "~user" in shown
    for name in ("start.json", "result.json"):
        data = (project.folder / name).read_bytes()
        assert len(data) <= 262144 and data.endswith(b"\n")
    assert json.loads(data) == result


def test_opened_overflow(project, monkeypatch):
    directory = project.parent
    for _ in range(4):
        directory = directory / ("d" * 210)
        directory.mkdir()
    root = str(directory)
    opened = [root] * (220000 // (len(root) + 4))
    names = ["other::%03d" % n + "q" * 220 for n in range(256)]
    project.cfg["ro_binds"] = opened
    project.plan["steps"][0].append("$paths")
    monkeypatch.setattr(lock, "run_locked", success)
    result = run(project, tests=names)
    passed(result)
    assert result["tests"] == names and result["counts"]["passed"] == 1
    assert result["lock"] == dict(opened=None, program="bwrap", network=False, login_places=len(project.login))
    data = (project.folder / "result.json").read_bytes()
    assert len(data) <= 262144 and json.loads(data) == result
    assert len(data) + len(json.dumps(opened, separators=(",", ":"))) - len("null") > 262144


UNSUPPORTED = "Aegis runs tests only on Linux in this version. Run them on a Linux computer."
UNSAFE = "Choose a folder outside the worktree whose parent exists and has no link in its path."
UNUSABLE = "Give your account the right to write in this folder, then retry."
INVALID_TESTS = ("Name test files that exist in the project, for example tests/test_a.py::test_b; "
                 "name none when the recipe has no $paths.")
WITHDRAWN = "The run was withdrawn before it started; ask for a new one if it is still needed."


def refusal(call, reason, action, place=None, figures=None):
    with pytest.raises(team_test_run.ExactRunRefusal) as caught:
        call()
    error = caught.value
    safe = None if place is None else receipt_value(os.fsdecode(place), limit=256)
    assert type(error) is team_test_run.ExactRunRefusal and str(error) == reason
    assert (error.reason, error.next_action, error.place, error.figures) == (reason, action, safe, figures)
    assert error.as_dict() == dict(status="refused", reason=reason, next_action=action, place=safe, figures=figures)


def test_platform_first(tmp_path, monkeypatch):
    # No supported retry on the Windows matrix. The project tests run with the real probe.
    monkeypatch.setattr(lock, "descriptor_supported", lambda: False)
    refusal(lambda: team_test_run.run_exact(tmp_path, tmp_path / "nested", tmp_path / "missing", "bad",
                                            places=False), "unsupported_platform", UNSUPPORTED)
    assert not list(tmp_path.iterdir())


@pytest.fixture
def attempts(project, monkeypatch):
    calls = []

    def launch(*args, **kwargs):
        calls.append(True)
        return success(*args, **kwargs)

    def check(call, reason, action, place=None, figures=None):
        calls.clear()
        refusal(call, reason, action, place, figures)
        assert not calls and not os.path.lexists(project.folder)
        assert not list(project.parent.glob(".new-*"))

    monkeypatch.setattr(lock, "run_locked", launch)
    return check


def retry(project, number, **options):
    passed(run(project, **options))
    project.folder.rename(project.parent / f"completed-{number}")


def test_setup_refusals(project, attempts):
    repo = project
    alias = repo.parent / "alias"
    symlink_or_skip(repo.parent, alias, target_is_directory=True)
    number = iter(range(100))
    for places in (0, -1, True, 65, 1.0, "1"):
        attempts(lambda: run(repo, places=places), "places_invalid", "Set between 1 and 64 places.")
        retry(repo, next(number), places=64)
    for folder in (Path("relative"), repo.path / "child", repo.parent / "missing/run",
                   repo.parent / "../child", alias / "run"):
        attempts(lambda: run(repo, folder=folder), "folder_unsafe", UNSAFE, folder)
        if folder.is_absolute() and ".." not in folder.parts:
            assert not os.path.lexists(folder)
        retry(repo, next(number))
    linked = repo.parent / "linked-places"
    symlink_or_skip(repo.places, linked, target_is_directory=True)
    attempts(lambda: run(repo, places_folder=linked), "folder_unusable", UNUSABLE, linked)
    retry(repo, next(number))
    place = repo.places / "place-01"
    with patch.object(storage, "file_lock", side_effect=PermissionError()):
        attempts(lambda: run(repo), "folder_unusable", UNUSABLE, place)
    retry(repo, next(number))
    with patch.object(storage, "file_lock", side_effect=LockTimeoutError()):
        attempts(lambda: run(repo), "no_free_place", "Wait until another test run has ended, then retry.", repo.places)
    retry(repo, next(number))
    with patch.object(team_test_run, "UserLayout", SimpleNamespace(current=lambda: None)):
        attempts(lambda: run(repo, places_folder=None), "login_places_missing",
                 "Supply the list of login places; it must not be empty.")
    retry(repo, next(number), places_folder=None)
    with patch.object(kernel_identity, "process_identity", return_value=None):
        attempts(lambda: run(repo), "unsupported_platform", UNSUPPORTED)
    retry(repo, next(number))
    fault = kernel_identity.IdentityError("unavailable")
    with patch.object(kernel_identity, "process_identity", side_effect=fault):
        attempts(lambda: run(repo), "unsupported_platform", UNSUPPORTED)
    retry(repo, next(number))
    with patch.object(kernel_identity, "scope", side_effect=fault):
        attempts(lambda: run(repo), "unsupported_platform", UNSUPPORTED)
    retry(repo, next(number))


def test_occupied_names(project, attempts):
    for index, kind in enumerate(("empty", "file", "dangling")):
        folder = project.folder
        if kind == "empty":
            folder.mkdir()
        elif kind == "file":
            folder.write_bytes(b"winner")
        else:
            symlink_or_skip("absent", folder)
        before = folder.lstat()
        with patch.object(lock, "run_locked", side_effect=AssertionError("unexpected launch")):
            refusal(lambda: run(project), "run_exists",
                    "Use a new folder for each run; a run is never repeated under its name.", folder)
        assert os.path.samestat(before, folder.lstat()) and not list(project.parent.glob(".new-*"))
        if kind == "empty":
            folder.rmdir()
        else:
            folder.unlink()
        retry(project, index)


def test_recipe_refusals(project, attempts):
    repo = project
    number = iter(range(100))
    for data, code in ((None, "missing"), (b"{", "invalid_json"), (b" " * 262145, "too_large"),
                       (b"{}", "invalid_recipe"), (json.dumps(dict(repo.cfg, extra=True)).encode(), "unknown_key"),
                       (json.dumps(dict(repo.cfg, schema="other")).encode(), "unsupported_schema")):
        if data is not None:
            repo.settings.write_bytes(data)
        attempts(lambda: invoke(repo), code, recipes.JobRecipesRefusal(code).next_action, repo.settings)
        retry(repo, next(number))
    with patch.object(recipes, "confined_file", side_effect=PermissionError()):
        attempts(lambda: invoke(repo), "io", "Check input storage availability, then retry.", repo.settings)
    retry(repo, next(number))
    original = repo.settings
    repo.settings = repo.parent / "alias"
    symlink_or_skip(original, repo.settings)
    attempts(lambda: invoke(repo), "unsafe_path", "Use a plain path below the owner-selected no-follow root.",
             repo.settings)
    repo.settings = original
    retry(repo, next(number))
    attempts(lambda: team_test_run.run_exact(repo.path, repo.folder, repo.settings, "absent", places_folder=repo.places),
             "unknown_recipe", "Select a recipe present in the owner-selected recipe table.", "absent")
    retry(repo, next(number))
    repo.cfg["identity"] = dict(name="fixture", email="fixture@example.invalid")
    for plan in (dict(kind="commit", timeout_seconds=3, sandbox="bwrap"), dict(repo.plan, sandbox="none"),
                 dict(repo.plan, keep=["run/junit.xml", "extra"])):
        repo.cfg["recipes"]["local"] = plan
        attempts(lambda: run(repo), "recipe_unsupported",
                 "Use a recipe of kind command with sandbox bwrap that keeps nothing but run/junit.xml.", "local")
        repo.cfg["recipes"]["local"] = repo.plan
        retry(repo, next(number))
    repo.cfg["ro_binds"] = [str(repo.path)]
    for hidden in ("/usr/bin", "/etc", "/", str(repo.path / "dir"), str(repo.path)):
        repo.cfg["hide"] = [hidden]
        attempts(lambda: run(repo), "place_hidden",
                 "Take this folder out of hide, or open a smaller folder in ro_binds.", hidden)
        del repo.cfg["hide"]
        retry(repo, next(number))
    repo.cfg["hide"] = [str(repo.path.parent)]
    retry(repo, next(number))


def test_selection_refusals(project, attempts):
    repo = project
    attempts(lambda: run(repo, tests=["other"]), "tests_invalid", INVALID_TESTS)
    retry(repo, "unwanted")
    repo.plan["steps"][0].append("$paths")
    over_paths = ["other::" + "x" * 246] * 256
    assert 65536 < len(json.dumps(over_paths)) < 262144
    for i, names in enumerate((None, "other", {"other"}, [], [1], [b"other"], ["\ud800"], ["../other"],
                               ["missing"], ["a" * 256], ["other::\n"], ["other"] * 257, over_paths,
                               ["x" * 262144])):
        attempts(lambda: run(repo, tests=names), "tests_invalid", INVALID_TESTS)
        retry(repo, i, tests=["other"])


def test_withdrawal(project, attempts):
    copy = team_test_copy.copy_exact

    def marked(*args, **kwargs):
        result = copy(*args, **kwargs)
        (project.folder / "stop").touch()
        return result

    with patch.object(team_test_copy, "copy_exact", marked):
        attempts(lambda: run(project), "stop_asked", WITHDRAWN, project.folder)
    retry(project, "marker")
    for i, fault in enumerate((None, ValueError, OSError)):
        def poll():
            if fault:
                raise fault("private")
            return True

        attempts(lambda: run(project, stop_asked=poll), "stop_asked", WITHDRAWN, project.folder)
        retry(project, i, stop_asked=lambda: False)


def test_helper_refusals(project, attempts):
    lock_codes = ("unsupported_platform", "lock_program_missing", "lock_unavailable", "login_places_missing",
                  "place_invalid", "login_place_open", "login_in_system_folder", "place_reserved",
                  "place_too_large", "program_not_started")
    for code in lock_codes:
        error = lock.LockRefusal(code, "program\nname")
        with patch.object(lock, "run_locked", side_effect=error):
            attempts(lambda: run(project), code, error.next_action, "program\nname")
        retry(project, code)
    copy_codes = ("commit_missing", "unsafe_link", "tree_changed", "export_io", "size_limit", "unsafe_path",
                  "unsupported_file", "worktree_changed", "path_unreadable", "conversion_unavailable", "git_failed",
                  "git_protocol", "git_timeout", "git_output_limit", "missing_object", "invalid_object",
                  "partial_clone", "ambient_git_environment", "unsupported_platform", "submodule", "unsafe_tree",
                  "tree_mismatch", "export_limit", "export_blob_limit", "export_exists", "export_cleanup")
    for code in copy_codes:
        advice = "Unset EDITOR in the environment, then retry." if code == "ambient_git_environment" else None
        if code == "unsupported_platform":
            advice = "Use a host with descriptor-relative no-follow operations."
        error = team_test_copy.ExactCopyRefusal(code, action=advice, place=b"dir/file")
        with patch.object(team_test_copy, "copy_exact", side_effect=error):
            attempts(lambda: run(project), code, error.next_action, "dir/file")
        retry(project, "copy-" + code)


def test_disk_thresholds(project, attempts):
    project.cfg["min_free_gigabytes"] = 1
    second = 1024**3 + 8388608 + recipes.MAX_JUNIT_BYTES + 262144
    first = second + 2 * team_test_copy.MAX_WORKTREE_BYTES
    for i, sizes in enumerate(((first - 1,), (first, second - 1))):
        calls = []

        def usage(parent):
            calls.append(parent)
            return SimpleNamespace(f_bavail=sizes[len(calls) - 1], f_frsize=1)

        with patch.object(team_test_run, "os", SimpleNamespace(**{**vars(os), "statvfs": usage})):
            attempts(lambda: run(project), "disk_low", "Free disk space, or lower min_free_gigabytes, then retry.",
                     project.parent, dict(free_bytes=sizes[-1], needed_bytes=sizes[-1] + 1))
            assert calls == [project.parent] * len(sizes)
            calls.clear()
            sizes = (first, second)
            retry(project, i)
            assert calls == [project.parent, project.parent]


@pytest.mark.parametrize("target", ["log", "junit", "result"])
def test_disk_full(project, monkeypatch, target):
    faults = []

    def full(*args, **kwargs):
        faults.append(target)
        raise OSError(errno.ENOSPC, "no space")

    def create(path, data):
        if target == "junit" and path.name == "junit.xml":
            full()
        return atomicio.create_private_file(path, data)

    def launch(rules, argv, env, *, output, **kwargs):
        write_report(rules, BAD)
        assert isinstance(output, io.FileIO)
        assert output.write(b"kept\n") == 5
        if target == "log":
            output.write = full
            try:
                output.write(b"lost\n")
            except OSError as error:
                assert error.errno == errno.ENOSPC
                return lock.LockedRun(None, "output_unwritable", 1, 5, True, True)
        return lock.LockedRun(1, "exited", 1, 5, True, True)

    publish = full if target == "result" else atomicio.atomic_write_bytes
    monkeypatch.setattr(team_test_run, "atomicio",
                        SimpleNamespace(create_private_file=create, atomic_write_bytes=publish))
    monkeypatch.setattr(lock, "run_locked", launch)
    result = run(project)
    assert faults == [target]
    assert (result["state"], result["reason"]) == ("unproven", "output_unwritable")
    assert result["counts"]["failed"] == 1 and result["tail"] == "kept"
    assert result["stopped"] and result["cleanup"] == "done"
    assert (project.folder / "start.json").is_file()
    if target != "junit":
        assert (project.folder / "junit.xml").read_bytes() == BAD
        assert result["failed_tests"] == ["mod::bad"]
    else:
        assert not (project.folder / "junit.xml").exists()
    saved = project.folder / "result.json"
    if target == "result":
        assert not saved.exists()
    else:
        assert json.loads(saved.read_bytes()) == result


MISSING = "Name the folder of a run that exists."
DAMAGED = "Look at the files of this run; a record is damaged."
BUSY = "This run is being finished or removed; ask again in a moment."


def test_query_platform_first(monkeypatch):
    monkeypatch.setattr(lock, "descriptor_supported", lambda: False)
    for query in (team_test_run.status, team_test_run.ask_stop):
        refusal(lambda: query("relative"), "unsupported_platform", UNSUPPORTED)


@pytest.fixture
def records(project, monkeypatch):
    monkeypatch.setattr(lock, "run_locked", success)
    result = run(project, evidence=lambda *_: dict(aggregate={"total": 1}, skip_details={"items": []}))
    passed(result)
    folder = project.folder
    start = json.loads((folder / "start.json").read_bytes())
    (folder / "result.json").unlink()
    return folder, start, result


def publish(folder, result):
    atomicio.atomic_write_bytes(folder / "result.json", json.dumps(result).encode(), mode=0o600)


def contents(folder):
    return {p.name: (p.lstat().st_ino, p.read_bytes() if not p.is_symlink() else os.readlink(p))
            for p in folder.iterdir()}


def test_runner_proof(records):
    folder, start, result = records
    runner = start["runner"]
    identity = kernel_identity.process_identity
    for change, lookup, expected in (
        ({}, identity, "alive"),
        (dict(boot_id="other"), identity, "gone"),
        (dict(pid_namespace="other"), identity, "unknown"),
        (dict(start_ticks=runner["start_ticks"] + 1), identity, "gone"),
        ({}, kernel_identity.IdentityError("unavailable"), "unknown"),
    ):
        current = dict(start, runner=dict(runner, **change))
        (folder / "start.json").write_text(json.dumps(current), encoding="utf-8")
        with patch.object(kernel_identity, "process_identity", side_effect=lookup):
            state = "running" if expected == "alive" else "unproven"
            assert team_test_run.status(str(folder)) == dict(state=state, runner=expected, start=current, result=None)
            for outcome in ("passed", "failed", "unproven"):
                saved = dict(result, state=outcome)
                publish(folder, saved)
                state = "unproven" if outcome == "unproven" else "finished"
                assert team_test_run.status(folder) == dict(state=state, runner=expected, start=current, result=saved)
            (folder / "result.json").unlink()


def test_finish_during_lookup(records, monkeypatch):
    folder, start, result = records

    def ended(pid):
        publish(folder, result)
        return None

    monkeypatch.setattr(kernel_identity, "process_identity", ended)
    assert team_test_run.status(folder) == dict(state="finished", runner="gone", start=start, result=result)


def test_query_refusals(records):
    folder, start, result = records
    path = folder / "start.json"
    link = folder.parent / "alias"
    symlink_or_skip(folder.parent, link, target_is_directory=True)
    empty = folder.parent / "empty"
    empty.mkdir()

    def both(target, reason, action, place):
        before = contents(folder)
        for query in (team_test_run.status, team_test_run.ask_stop):
            refusal(lambda: query(target), reason, action, place)
            assert contents(folder) == before

    for target in (folder / "absent", empty):
        both(target, "run_missing", MISSING, target)
    assert not list(empty.iterdir())
    # Storage bounds the original spelling, before repeated separators can disappear.
    for target in (Path("relative"), folder / "../other", link / folder.name, "/" * 32768 + str(folder)):
        both(target, "folder_unsafe", UNSAFE, target)
    with patch.object(team_test_run.storage_confined, "open_directory", side_effect=PermissionError()):
        both(folder, "folder_unusable", UNUSABLE, folder)
    path.unlink()
    symlink_or_skip(folder / "output.log", path)
    both(folder, "record_invalid", DAMAGED, path)
    path.unlink()
    path.write_text(json.dumps(start), encoding="utf-8")
    path.chmod(0o644)
    both(folder, "record_invalid", DAMAGED, path)
    path.chmod(0o600)
    invalid = [b"{", b"[]", b'{"schema":1,"schema":2}', json.dumps(start).encode().ljust(262145)]
    for data in invalid:
        path.write_bytes(data)
        both(folder, "record_invalid", DAMAGED, path)
    for change in (dict(pid=True), dict(start_ticks=False), dict(boot_id=0), dict(pid_namespace=[]), dict(extra=1)):
        path.write_text(json.dumps(dict(start, runner=dict(start["runner"], **change))), encoding="utf-8")
        both(folder, "record_invalid", DAMAGED, path)
    for key in start:
        path.write_text(json.dumps({k: v for k, v in start.items() if k != key}), encoding="utf-8")
        both(folder, "record_invalid", DAMAGED, path)
    for change in (dict(schema="other"), dict(tests=None), dict(recipe=1), dict(started_at=[]), dict(recipes_sha256={})):
        path.write_text(json.dumps(dict(start, **change)), encoding="utf-8")
        both(folder, "record_invalid", DAMAGED, path)
    path.write_text(json.dumps(start), encoding="utf-8")
    assert team_test_run.status(folder)["state"] == "running"


def test_result_refusals(records):
    folder, start, result = records
    path = folder / "result.json"
    bad = [b"{", b"null", json.dumps(result).encode().ljust(262145)]
    for field in ("aggregate", "skip_details"):
        bad.append(json.dumps({k: v for k, v in result.items() if k != field}).encode())
        for value in ({}, [1], None):
            bad.append(json.dumps(dict(result, **{field: value})).encode())
    for key in ("schema", "state", "recipe", "recipes_sha256", "tests", "started_at"):
        bad.append(json.dumps(dict(result, **{key: ["other"] if key == "tests" else "other"})).encode())
    for data in bad:
        atomicio.atomic_write_bytes(path, data, mode=0o600)
        before = contents(folder)
        refusal(lambda: team_test_run.status(folder), "record_invalid", DAMAGED, path)
        assert team_test_run.ask_stop(folder) is None and contents(folder) == before
    path.chmod(0)
    team_test_run.ask_stop(folder)
    assert not (folder / "stop").exists()
    publish(folder, result)
    assert team_test_run.status(folder)["result"] == result


def test_stop_idempotent(records):
    folder, start, result = records
    before = contents(folder)
    publish(folder, result)
    finished = contents(folder)
    assert team_test_run.ask_stop(folder) is None and contents(folder) == finished
    (folder / "result.json").unlink()
    assert team_test_run.ask_stop(str(folder)) is None
    marked = contents(folder)
    stop = folder / "stop"
    assert marked == dict(before, stop=(stop.stat().st_ino, b""))
    assert stop.stat().st_mode & 0o777 == 0o600
    assert team_test_run.ask_stop(folder) is None and contents(folder) == marked


def test_stop_guard(records, monkeypatch):
    folder, start, result = records
    monkeypatch.setattr(lock, "STOP_SECONDS", 0.05)
    with team_test_run.storage_confined.open_directory(None, folder) as anchor:
        with kernel_identity.owner_directory_lock(anchor.fd):
            assert team_test_run.status(folder)["state"] == "running"
            refusal(lambda: team_test_run.ask_stop(folder), "run_busy", BUSY, folder)
    stop = folder / "stop"
    assert not stop.exists()
    symlink_or_skip(folder / "start.json", stop)
    refusal(lambda: team_test_run.ask_stop(folder), "folder_unsafe", UNSAFE, folder)
    stop.unlink()
    stop.mkdir()
    refusal(lambda: team_test_run.ask_stop(folder), "folder_unsafe", UNSAFE, folder)
    stop.rmdir()
    with patch.object(atomicio, "create_private_file", side_effect=OSError("private")):
        refusal(lambda: team_test_run.ask_stop(folder), "folder_unusable", UNUSABLE, folder)
    team_test_run.ask_stop(folder)
    assert stop.read_bytes() == b""


def test_stop_during_removal(project, monkeypatch):
    waiting = Event()
    owner_lock = kernel_identity.owner_directory_lock
    remove = os.unlink
    with ThreadPoolExecutor(1) as pool:
        requests = []

        def contend(fd):
            waiting.set()
            return owner_lock(fd)

        def unlink(name, *, dir_fd):
            if name == "start.json":
                monkeypatch.setattr(kernel_identity, "owner_directory_lock", contend)
                requests.append(pool.submit(team_test_run.ask_stop, project.folder))
                assert waiting.wait(2)
            remove(name, dir_fd=dir_fd)

        monkeypatch.setattr(team_test_run, "os", SimpleNamespace(**{**vars(os), "unlink": unlink}))
        refusal(lambda: run(project, stop_asked=lambda: True), "stop_asked", WITHDRAWN, project.folder)
        refusal(lambda: requests[0].result(timeout=2), "run_missing", MISSING, project.folder)
    assert not project.folder.exists()


def test_stop_rechecks_start(records, monkeypatch):
    folder, start, result = records
    owner_lock = kernel_identity.owner_directory_lock
    path = folder / "start.json"

    def changed(fd):
        path.write_bytes(b"{")
        return owner_lock(fd)

    monkeypatch.setattr(kernel_identity, "owner_directory_lock", changed)
    refusal(lambda: team_test_run.ask_stop(folder), "record_invalid", DAMAGED, path)
    assert not (folder / "stop").exists()

    def moved(fd):
        folder.rename(folder.with_name("old"))
        folder.mkdir()
        atomicio.create_private_file(path, json.dumps(start).encode())
        return owner_lock(fd)

    path.write_text(json.dumps(start), encoding="utf-8")
    monkeypatch.setattr(kernel_identity, "owner_directory_lock", moved)
    refusal(lambda: team_test_run.ask_stop(folder), "folder_unsafe", UNSAFE, folder)
    assert not (folder / "stop").exists()


def test_status_at_publication(project, monkeypatch):
    observed = []

    def replace(src, dst):
        if Path(dst).name == "result.json":
            observed.append(team_test_run.status(project.folder))
            os.replace(src, dst)
            observed.append(team_test_run.status(project.folder))
        else:
            os.replace(src, dst)

    monkeypatch.setattr(atomicio, "os", SimpleNamespace(**{**vars(os), "replace": replace}))
    monkeypatch.setattr(lock, "run_locked", success)
    result = run(project)
    passed(result)
    assert [(row["state"], row["result"]) for row in observed] == [("running", None), ("finished", result)]


def test_stop_before_step(project, attempts):
    copy = team_test_copy.copy_exact

    def withdraw(*args, **kwargs):
        team_test_run.ask_stop(project.folder)
        return copy(*args, **kwargs)

    with patch.object(team_test_copy, "copy_exact", withdraw):
        attempts(lambda: run(project), "stop_asked", WITHDRAWN, project.folder)
    retry(project, "withdrawn")


def observe_child(repo, mode):
    repo.settings.write_text(json.dumps(repo.cfg), encoding="utf-8")
    child = """
from functools import partial
from pathlib import Path
import errno, json, sys
from aegis_core import atomicio, team_test_run, team_write_lock as lock
checkout, folder, settings, places = map(Path, sys.argv[1:5])
mode = sys.argv[5]
lock.SYSTEM_PLACES = tuple(json.loads(sys.argv[6]))
lock.login_places = partial(lock.login_places, homes=[Path.home()])
def ready():
    print("ready", flush=True)
    assert sys.stdin.read(1) == "x"
def full(*args, **kwargs):
    raise OSError(errno.ENOSPC, "no space")
def step(*args, stop_asked, output, **kwargs):
    output.write(b"step")
    if mode != "full":
        stop_asked()
    return lock.LockedRun(0, "exited", 1, 4, True, True)
def poll():
    if (folder / "output.log").stat().st_size:
        if mode == "runtime":
            raise RuntimeError("during step")
        if mode == "interrupt":
            raise KeyboardInterrupt("during step")
        ready()
    return False
if mode != "real":
    lock.run_locked = step
if mode == "full":
    atomicio.atomic_write_bytes = full
try:
    result = team_test_run.run_exact(checkout, folder, settings, "local", places_folder=places, stop_asked=poll)
except (RuntimeError, KeyboardInterrupt) as fault:
    assert type(fault) is {"runtime": RuntimeError, "interrupt": KeyboardInterrupt}[mode]
    assert str(fault) == "during step"
    ready()
else:
    if mode == "full":
        assert (result["state"], result["reason"]) == ("unproven", "output_unwritable")
        ready()
    else:
        assert mode == "real" and result["reason"] == "stop_asked"
"""
    with subprocess.Popen([sys.executable, "-B", "-c", child, str(repo.path), str(repo.folder), str(repo.settings),
                           str(repo.places), mode, json.dumps(RUNTIME)], cwd=Path(__file__).resolve().parents[3],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            assert select.select([process.stdout], [], [], 10)[0]
            assert process.stdout.readline() == b"ready\n"
            info = team_test_run.status(repo.folder)
            assert (info["state"], info["runner"], info["result"]) == ("running", "alive", None)
            if mode == "kill":
                pidfd = os.pidfd_open(process.pid)
                try:
                    process.kill()
                    assert select.select([pidfd], [], [], 2)[0]
                finally:
                    os.close(pidfd)
                assert team_test_run.status(repo.folder) == dict(info, state="unproven", runner="gone")
            else:
                if mode == "real":
                    team_test_run.ask_stop(repo.folder)
                process.stdin.write(b"x")
                process.stdin.flush()
            assert process.wait(timeout=10 if mode == "real" else 2) == (-9 if mode == "kill" else 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)
    return team_test_run.status(repo.folder)


@pytest.mark.parametrize("mode", ["kill", "full", "runtime", "interrupt"])
def test_abandoned_run(project, mode):
    info = observe_child(project, mode)
    assert (info["state"], info["runner"], info["result"]) == ("unproven", "gone", None)
    team_test_run.ask_stop(project.folder)
    assert (project.folder / "stop").read_bytes() == b""
    assert team_test_run.status(project.folder) == info


def test_stop_from_another_process(real):
    real.plan["steps"] = [["$python", "-c", "import signal\nprint('step', flush=True)\nsignal.pause()"]]
    info = observe_child(real, "real")
    assert (info["state"], info["runner"]) == ("finished", "gone")
    result = info["result"]
    assert (result["state"], result["reason"], result["stopped"]) == ("failed", "stop_asked", True)
    assert result["steps"][-1]["processes_gone"] and result["steps"][-1]["output_closed"]
