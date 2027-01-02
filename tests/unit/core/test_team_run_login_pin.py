# SPDX-License-Identifier: Apache-2.0
"""Run admission, failed-attempt cleanup and inherited lock lifetime."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import team_run_login_pin as api
from aegis_core import storage_confined as storage, team_run_homes as homes
from aegis_core.team_host_registry import TEAM_HOSTS
from aegis_core.team_run_config import RunTables, TeamRunRefusal

ACTIONS = {
    "unsupported_platform": "Use a platform with the required descriptor operations.",
    "unsupported_host": "Select a configured team host with a checked home.",
    "invalid_pin_policy": "Check the host record settings and limits.",
    "login_busy": "Wait for the current login to finish.",
    "login_lock": "Check the run lock and repeat login.",
    "login_state": "Restore the trusted run state.",
    "login_missing": "Record the login again.",
    "home_changed": "Restore the checked home and repeat login.",
    "record_missing": "Repeat login and check the resulting record.",
    "record_unsafe": "Check file type, ownership, links and private permissions.",
    "record_limit": "Check the record size before repeating login.",
    "record_changed": "Repeat login before continuing.",
    "tree_link": "Inspect the run home before retrying.",
    "tree_limit": "Inspect the run home before retrying.",
    "tree_changed": "Inspect the run home before retrying.",
    "cleanup_failed": "Preserve the home and inspect the incomplete cleanup.",
    "child_timeout": "Inspect the incomplete refresh before retrying.",
    "child_limit": "Inspect the incomplete refresh before retrying.",
    "status_invalid": "Inspect the incomplete refresh before retrying.",
}


@contextmanager
def refused(reason, record=False, failed=False):
    with pytest.raises(api.TeamPinRefusal) as caught:
        yield
    error = caught.value
    assert isinstance(error, TeamRunRefusal)
    assert error.as_dict() == dict(reason=reason, code=1, status="refused", place="", next_action=ACTIONS[reason])
    assert error.record_command is record
    assert error.legacy_disposition == ("failed" if failed else "refused")


def denied(reason, context):
    with refused(reason), context:
        pytest.fail()


def write(path, data=b"one"):
    path.write_bytes(data)
    path.chmod(0o600)


@pytest.fixture(params=TEAM_HOSTS)
def case(request, tmp_path, monkeypatch):
    if os.name != "posix" or not storage.descriptor_supported() or not api.pin_descriptor_supported():
        pytest.skip("requires descriptor-relative run admission")
    kind, root = request.param, tmp_path.resolve()
    class LocalPath(type(root)):
        @classmethod
        def home(cls):
            return root / "user"
    monkeypatch.setattr(homes, "Path", LocalPath)
    monkeypatch.setattr(homes, "os", SimpleNamespace(**{**vars(os), "environ": {"HOME": str(root / "user")}}))
    monkeypatch.setattr(homes, "pwd", SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=str(root / "user"))))
    path = root / "plan"
    doc = dict(schema="aegis.team-run/v2", hosts=dict(root=kind, team=kind), run=str(root / "run"),
               project=str(root / "project"), source=str(root / "source"), base="a" * 40, branch="work", roles=[],
               initiative=dict(id="alpha", project="app", repository="app", target_branch="dev", priority="later"),
               lanes=[dict(id="build", kind="implementer", paths=["src"])], limits={}, preflight=dict(recipes=[], expect={}),
               recipes=dict(keep=["check"], commit_identity=dict(name="tester", email="t@localhost")),
               team=dict(model="model", reasoning="high"))
    path.write_text(json.dumps(doc))
    run = homes.open_run(path, RunTables(("high",), (), (1, 60)))
    home = run.checked_homes[kind]
    home.mkdir(parents=True)
    info = home.stat()
    entry = dict(home=[info.st_dev, info.st_ino], credentials_sha256=sha256(b"one").hexdigest())
    state = dict(init={}, logins={kind: entry})
    write(run.state_path, json.dumps(state).encode())
    write(home / "sample")
    pin = api.LoginPin(kind, "sample", display=str, max_file_bytes=3)
    seen = []

    def initialized(current, *, state, record_command):
        assert current is run and record_command is False
        if state.get("down"):
            raise TeamRunRefusal("invalid_value")
        seen.append(state)
        return state

    return SimpleNamespace(pin=pin, run=run, home=home, file=home / "sample", kind=kind, path=path, state=state,
                           lock=run.run / ".login.lock", seen=seen,
                           callbacks=dict(require_init=initialized, child_env=lambda current: {"A": "B"}))


def test_unsupported(monkeypatch):
    monkeypatch.setattr(api, "pin_descriptor_supported", lambda: False)
    with refused("unsupported_platform"):
        api.LoginPin(TEAM_HOSTS[0], "sample", display=str)


def test_support(case, monkeypatch):
    script = """
import os, pathlib, sys  # pathlib of 3.9 keeps os.stat as a class attribute
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
original = os.stat
os.stat = lambda *a, **kw: original(*a, **kw)
from aegis_core import team_run_login_pin as api, team_run_homes as homes
from aegis_core.team_run_config import RunTables
homes.pwd = SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=os.environ["HOME"]))
run = homes.open_run(sys.argv[2], RunTables(("high",), (), (1, 60)))
pin = api.LoginPin(sys.argv[3], "sample", display=str)
with pin.login_lock(run):
    pass
os.stat = original
with pin.login_lock(run, create=False):
    pass
"""
    subprocess.run([sys.executable, "-I", "-B", "-c", script, str(Path(__file__).resolve().parents[3]),
                    str(case.path), case.kind], check=True, timeout=20, capture_output=True,
                    env={"HOME": str(case.path.parent / "user")})
    pin, run = case.pin, case.run
    role = dict(**case.callbacks, accept_refresh=pytest.fail)
    with pin.role_invocation(run, **role) as admitted:
        reduced = {f for f in os.supports_dir_fd if f.__name__ != "unlink"}
        monkeypatch.setattr(api, "os", SimpleNamespace(**{**vars(os), "supports_dir_fd": reduced, "open": pytest.fail}))
        assert not api.pin_descriptor_supported()
        for context in (api.pin_directory(case.home), pin.login_lock(run, create=False),
                        pin.invocation(run, **case.callbacks), pin.role_invocation(run, **role)):
            denied("unsupported_platform", context)
        for call in (pin.credential_lock_fd, admitted.refresh, lambda: pin.entry_names(-1), lambda: pin.check_tree(-1),
                     lambda: pin.observe(None, cleanup=True, missing_ok=True), lambda: pin.remove(run, None, None, None),
                     lambda: pin.refresh_status(pytest.fail), lambda: api.LoginPin(case.kind, "sample", display=str)):
            with refused("unsupported_platform"):
                call()
        monkeypatch.setattr(api, "os", os)
    with pin.invocation(run, **case.callbacks):
        pass
    with api.pin_directory(case.home) as home, pin.login_lock(run):
        written = pin.observe(home)
        monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "supports_dir_fd": set()}))
        with refused("unsupported_platform"):
            pin.remove(run, home, None, written)
        with refused("unsupported_platform"):
            pin.observe(home)
        denied("unsupported_platform", api.pin_directory(case.home))


def closed(fd):
    with pytest.raises(OSError) as caught:
        os.fstat(fd)
    assert caught.value.errno == errno.EBADF


def test_inherited(case):
    pin, run = case.pin, case.run
    rival = api.LoginPin(case.kind, "sample", display=str)
    child = None
    try:
        with pin.login_lock(run) as directory:
            identity = case.lock.stat()
            fd, parent = pin.credential_lock_fd(), directory.fd
            assert fd >= 3
            denied("login_busy", rival.login_lock(run))
            with ThreadPoolExecutor(1) as pool, refused("login_lock"):
                pool.submit(pin.credential_lock_fd).result(timeout=5)
            script = "import sys; sys.stdin.buffer.read(1)"
            child = subprocess.Popen([sys.executable, "-IB", "-c", script], stdin=subprocess.PIPE, pass_fds=(fd,))
        closed(fd)
        closed(parent)
        denied("login_busy", rival.login_lock(run, create=False))
    finally:
        if child is not None:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
                raise
    assert child.returncode == 0
    with rival.login_lock(run):
        assert os.path.samestat(identity, os.fstat(rival.credential_lock_fd()))


def test_lock(case, monkeypatch):
    pin, run, lock = case.pin, case.run, case.lock
    denied("login_lock", pin.login_lock(run, create=False))
    assert not lock.exists()
    lock.mkdir()
    denied("login_lock", pin.login_lock(run))
    lock.rmdir()
    symlink_or_skip(case.file, lock)
    denied("login_lock", pin.login_lock(run))
    lock.unlink()
    os.link(case.file, lock)
    denied("login_lock", pin.login_lock(run))
    lock.unlink()
    write(lock)
    lock.chmod(0o640)
    denied("login_lock", pin.login_lock(run))
    lock.chmod(0o600)
    monkeypatch.setattr(api, "os", SimpleNamespace(**{**vars(os), "getuid": lambda: os.getuid() + 1}))
    denied("login_lock", pin.login_lock(run))
    opened = []

    def swap(name, *args, **kw):
        fd = os.open(name, *args, **kw)
        if name == lock.name:
            opened.append(fd)
            lock.rename(lock.with_suffix(".old"))
            write(lock)
        return fd

    monkeypatch.setattr(api, "os", SimpleNamespace(**{**vars(os), "open": swap}))
    denied("login_lock", pin.login_lock(run))
    closed(opened[0])
    with refused("login_lock"):
        pin.credential_lock_fd()


def test_observe(case, monkeypatch):
    pin, file = case.pin, case.file
    with api.pin_directory(case.home) as home:
        first, info = pin.observe(home), file.stat()
        assert first["identity"] == (info.st_dev, info.st_ino, sha256(b"one").hexdigest())
        assert first["version"] == (info.st_mode, 3, info.st_mtime_ns, info.st_ctime_ns)
        os.link(file, case.home / "extra")
        with refused("record_unsafe", True):
            pin.observe(home)
        assert pin.observe(home, cleanup=True) is None
        file.unlink()
        with refused("record_missing", True):
            pin.observe(home)
        assert pin.observe(home, missing_ok=True) is None
        write(file, b"four")
        with refused("record_limit", True):
            pin.observe(home, cleanup=True)
        write(file)
        file.chmod(0o644)
        with refused("record_unsafe", True):
            pin.observe(home)
        write(file)

        def change(*args, **kwargs):
            info = os.stat(*args, **kwargs)
            mutate()
            return info

        monkeypatch.setattr(api, "os", SimpleNamespace(**{**vars(os), "stat": change}))
        for mutate in (lambda: write(file, b"two"), lambda: (file.rename(case.home / "moved"), write(file)), file.unlink):
            with refused("record_changed", True):
                pin.observe(home, missing_ok=True)


def test_cleanup(case, monkeypatch):
    pin, file, run = case.pin, case.file, case.run
    with api.pin_directory(case.home) as home:
        before = pin.observe(home)
        with refused("login_lock"):
            pin.remove(run, home, None, before)
        with pin.login_lock(run):
            with refused("login_lock"):
                pin.remove(replace(run), home, None, before)
            assert not pin.remove(run, home, before, before)
            file.chmod(0o640)
            changed = pin.observe(home, cleanup=True)
            assert changed["identity"] == before["identity"]
            def fail(*args, **kwargs):
                raise OSError("hidden")
            monkeypatch.setattr(api, "os", SimpleNamespace(**{**vars(os), "unlink": fail}))
            with refused("cleanup_failed", True, True):
                pin.remove(run, home, before, changed)
            monkeypatch.setattr(api, "os", os)
            assert pin.remove(run, home, before, changed) and not file.exists()
            write(file)
            written = pin.observe(home)
            write(file, b"two")
            assert not pin.remove(run, home, None, written)
            file.rename(case.home / "old")
            write(file)
            assert not pin.remove(run, home, None, written)
            current = pin.observe(home)
            case.home.rename(run.run / "prior")
            case.home.mkdir()
            write(file)
            assert not pin.remove(run, home, None, current)
            assert file.exists() and (run.run / "prior" / file.name).exists()
            case.home.rename(run.run / "replacement")
            (run.run / "prior").rename(case.home)


def test_tree(case, monkeypatch):
    pin = api.LoginPin(case.kind, "sample", display=lambda name: name[::-1], max_entries=4, max_depth=2)
    a, b = case.home / "za", case.home / "ab"
    a.mkdir()
    b.mkdir()
    (a / "empty").mkdir()
    with api.pin_directory(case.home) as home:
        assert pin.entry_names(home.fd) == ["az", "ba", "elpmas"]
        assert pin.check_tree(home.fd) == 0
        with refused("tree_limit"):
            pin.check_tree(home.fd, remaining=3)
        for bad in (-1, True, 5, 1.5):
            with refused("invalid_pin_policy"):
                pin.check_tree(home.fd, remaining=bad)
            with refused("invalid_pin_policy"):
                pin.check_tree(home.fd, depth=bad)
        (b / "leaf").touch()
        with refused("tree_limit"):
            pin.check_tree(home.fd)
        (a / "empty" / "deep").touch()
        with refused("tree_limit"):
            case.pin.check_tree(home.fd, depth=30)
        symlink_or_skip(case.file, b / "link")
        children = []

        def track(*args, **kwargs):
            children.append(os.open(*args, **kwargs))
            return children[-1]

        monkeypatch.setattr(api, "os", SimpleNamespace(**{**vars(os), "open": track}))
        with refused("tree_link"):
            case.pin.check_tree(home.fd)
        assert children
        for fd in children:
            closed(fd)
        (b / "link").unlink()

        def scan(fd):
            os.utime(fd, ns=(1, os.fstat(fd).st_mtime_ns - 10**9))
            return os.scandir(fd)

        monkeypatch.setattr(api, "os", SimpleNamespace(**{**vars(os), "scandir": scan}))
        for check in (case.pin.entry_names, case.pin.check_tree):
            with refused("tree_changed"):
                check(home.fd)


def test_admission(case, monkeypatch):
    pin, run, path = case.pin, case.run, case.run.state_path

    def reject(reason):
        before = snapshot()
        for context in (pin.invocation(run, **case.callbacks),
                        pin.role_invocation(run, **case.callbacks, accept_refresh=pytest.fail)):
            denied(reason, context)
            assert snapshot() == before

    def snapshot():
        return {p: (p.lstat().st_ino, p.lstat().st_mtime_ns) for p in run.run.rglob("*")}

    with pin.login_lock(run):
        reject("login_busy")
    write(path, b"{")
    reject("login_state")
    for data in (dict(init={}), dict(init={}, logins={case.kind: dict(home=[True, 2], credentials_sha256="a" * 64)})):
        write(path, json.dumps(data).encode())
        reject("login_missing")
    write(path, json.dumps(dict(case.state, down={"done": {}})).encode())
    with pytest.raises(TeamRunRefusal, match="^invalid_value$"), pin.invocation(run, **case.callbacks):
        pytest.fail()
    write(path, json.dumps(case.state).encode())
    path.chmod(0o620)
    reject("login_state")
    path.chmod(0o644)
    def owner(info):
        if os.path.samestat(info, path.stat()):
            return os.stat_result((*info[:4], info.st_uid + 1, *info[5:]))
        return info
    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "fstat": lambda fd: owner(os.fstat(fd)),
                                                   "stat": lambda *a, **kw: owner(os.stat(*a, **kw))}))
    reject("login_state")
    monkeypatch.setattr(storage, "os", os)
    with pin.invocation(run, **case.callbacks) as env:
        assert env == {"A": "B"}
    case.file.chmod(0o644)
    reject("record_unsafe")
    write(case.file, b"four")
    reject("record_limit")
    write(case.file, b"two")
    reject("record_changed")
    case.file.unlink()
    symlink_or_skip(path, case.file)
    reject("tree_link")
    case.file.unlink()
    reject("record_missing")
    write(case.file)
    def after(name, **kwargs):
        if name == case.file.name:
            case.home.rename(run.run / "original")
            case.home.mkdir()
            write(case.file)
        return os.stat(name, **kwargs)
    monkeypatch.setattr(api, "os", SimpleNamespace(**{**vars(os), "stat": after}))
    denied("home_changed", pin.invocation(run, **case.callbacks))
    monkeypatch.setattr(api, "os", os)
    reject("home_changed")


def test_role(case):
    pin, run = case.pin, case.run
    calls = []
    def accept(current, directory, home, env, stored):
        assert current is run and stored is case.seen[-1]["logins"][case.kind] and env is admission.env
        denied("login_busy", pin.login_lock(run))
        calls.append((directory.fd, home.fd))
    with pin.login_lock(run):
        pass
    with pin.role_invocation(run, **case.callbacks, accept_refresh=accept) as admission:
        assert isinstance(admission, api.PinAdmission) and not calls
        write(case.file, b"two")
        admission.refresh()
        admission.refresh()
        assert calls[0] == calls[1]
    with refused("login_lock"):
        admission.refresh()
    write(case.file)
    with pin.role_invocation(run, **case.callbacks, accept_refresh=accept), refused("login_lock"):
        admission.refresh()


def test_status_and_policy(case):
    pin = api.LoginPin(case.kind, "sample", display=str, status_timeout=2, status_max_bytes=4)
    calls = []
    def start(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(returncode=code, stdout=out, stderr=err)
    for bad in (False, 0, -1, 3, "1", float("inf"), float("nan")):
        with refused("invalid_pin_policy"):
            pin.refresh_status(start, bad)
    assert not calls
    code, out, err = 3, b"{}", b"\xff!"
    assert pin.refresh_status(start, 1) == (3, {})
    assert calls == [dict(timeout=1, max_bytes=4)]
    for out, err in ((b"{} ", b"xx"), (b"{}", b"xxx")):
        with refused("child_limit", True, True):
            pin.refresh_status(start)
    for code, out, err in ((True, b"{}", b""), (0, b"{", b""), (0, b"\xff", b""), (0, "{}", b""), (0, b"{}", None)):
        with refused("status_invalid", True, True):
            pin.refresh_status(start)
    class Child(TeamRunRefusal):
        actions = ACTIONS
    for reason in ("child_timeout", "child_limit"):
        def timeout(**kwargs):
            raise Child(reason)
        with refused(reason, True, True):
            pin.refresh_status(timeout)
    for leaf in ("", ".", "..", "/", "a/b", "a\\b", "D:x", "\0", "\ud800", "é" * 128, None):
        with refused("invalid_pin_policy"):
            api.LoginPin(case.kind, leaf, display=str)
    with refused("invalid_pin_policy"):
        api.LoginPin(case.kind, "sample", display=None)
    for key in ("max_entries", "max_depth", "status_max_bytes", "max_file_bytes", "status_timeout"):
        for bad in (True, 0, -1, float("nan"), float("inf"), "1"):
            with refused("invalid_pin_policy"):
                api.LoginPin(case.kind, "sample", display=str, **{key: bad})
    with refused("unsupported_host"):
        api.LoginPin("unknown", "sample", display=str)
    denied("unsupported_host", pin.login_lock(replace(case.run, hosts={})))
    assert not case.lock.exists()
