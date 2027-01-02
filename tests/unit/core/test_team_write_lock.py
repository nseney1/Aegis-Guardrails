# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Public write-lock contract. The outside control uses only planted data."""
import ctypes
import threading
import errno
import io
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
import venv
from contextlib import ExitStack
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import team_write_lock as lock
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.team_isolation_mounts import secret_names
from tests.conftest import symlink_or_skip

PYTHON = "/usr/bin/python3"
SYSTEM_PLACES = lock.SYSTEM_PLACES
# What a program needs here; /usr/bin/python3 may lead to /usr/local.
# Looking through the rest of /usr takes a second for each start.
RUNTIME = tuple(name for place in SYSTEM_PLACES for name in
                (("/usr/bin", "/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/local") if place == "/usr" else (place,)))
LINUX = pytest.mark.skipif(sys.platform != "linux", reason="Linux descriptors")


@pytest.fixture(scope="module")
def bubblewrap():
    if not lock.descriptor_supported():
        pytest.skip("Linux pidfd required")
    try:
        probe = subprocess.run(["bwrap", "--unshare-user", "--unshare-net", "--unshare-pid",
                                "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                                "/usr/bin/true"], env={"PATH": "/usr/bin:/bin"}, capture_output=True, timeout=10)
    except FileNotFoundError:
        pytest.skip("bubblewrap missing")
    if probe.returncode:
        pytest.skip("bubblewrap does not run here")
    try:
        lock.in_empty_ring(lambda: None)
    except lock.LockRefusal:
        pytest.skip("private session ring unavailable")


needs_bubblewrap = pytest.mark.usefixtures("bubblewrap")


@pytest.fixture
def rules(tmp_path, monkeypatch):
    monkeypatch.setattr(lock, "SYSTEM_PLACES", RUNTIME)
    for name in ("src", "out", "temp", "home", "home/login"):
        (tmp_path / name).mkdir()
    return lock.LockRules((str(tmp_path / "src"),), (str(tmp_path / "out"),),
                          str(tmp_path / "temp"), str(tmp_path / "src"),
                          (str(tmp_path / "home/login"),))


def run(rules, code="pass", *, output=None, limit=65537, timeout=2, stop=None):
    return lock.run_locked(rules, [PYTHON, "-I", "-c", code], {}, timeout=timeout,
                           output=io.BytesIO() if output is None else output,
                           output_limit=limit, stop_asked=stop)


def refusal(error, reason, advice, place=None):
    assert error.value.as_dict() == dict(status="refused", reason=reason, next_action=advice, place=place)
    assert (error.value.reason, error.value.next_action, error.value.place) == (reason, advice, place)


def forbid_start(*args, **kwargs):
    pytest.fail("unexpected start")


def test_unsupported_platform(monkeypatch, rules):
    monkeypatch.setattr(lock, "descriptor_supported", lambda: False)
    monkeypatch.setattr(lock, "subprocess", SimpleNamespace(Popen=forbid_start, DEVNULL=-3, PIPE=-1))
    with pytest.raises(lock.LockRefusal) as error:
        run(rules)
    refusal(error, "unsupported_platform",
            "Aegis runs tests only on Linux in this version. Run them on a Linux computer.")


INVALID = "Name an existing folder or file by its absolute path without links."


@LINUX
def test_before_start(monkeypatch, tmp_path, rules):
    monkeypatch.setattr(lock, "subprocess", SimpleNamespace(Popen=forbid_start, DEVNULL=-3, PIPE=-1))
    monkeypatch.setattr(lock, "SEARCH_PATH", str(tmp_path))
    home = tmp_path / "home"
    login = home / "login"
    saved = login / "saved"
    saved.touch()
    link = tmp_path / "alias"
    symlink_or_skip(home, link, True)
    for place in (str(home), str(login), str(saved)):
        for changes in (dict(read=(place,)), dict(write=(place,)), dict(temp=place), dict(start=place)):
            with pytest.raises(lock.LockRefusal) as error:
                run(replace(rules, **changes))
            refusal(error, "login_place_open",
                    "Take this place out of the settings, or name a smaller folder beside the login.",
                    receipt_value(place, limit=256))
    for place in ("relative", str(tmp_path / "absent"), str(link / "login")):
        with pytest.raises(lock.LockRefusal) as error:
            run(replace(rules, write=(place,)))
        refusal(error, "place_invalid", INVALID, receipt_value(place, limit=256))
    with pytest.raises(lock.LockRefusal) as error:
        run(replace(rules, start=rules.temp))
    refusal(error, "place_invalid", INVALID, receipt_value(rules.temp, limit=256))
    with pytest.raises(lock.LockRefusal) as error:
        run(replace(rules, login_places=()))
    refusal(error, "login_places_missing", "Supply the list of login places; it must not be empty.")
    with pytest.raises(lock.LockRefusal) as error:
        lock.case_argv(PYTHON, [lock.Case("overwrite", "write", str(saved))])
    refusal(error, "place_invalid", INVALID, receipt_value(str(saved), limit=256))
    for options in (dict(timeout=float("nan")), dict(limit=-1)):
        with pytest.raises(lock.LockRefusal) as error:
            run(rules, **options)
        assert error.value.reason == "lock_unavailable"
    for path in ("/usr/bin", "/elsewhere"):
        with pytest.raises(lock.LockRefusal) as error:
            lock.run_locked(rules, ["missing"], {"PATH": path}, timeout=2, output=io.BytesIO(), output_limit=10)
        refusal(error, "lock_program_missing", "Install bubblewrap (bwrap) and retry.")


def test_login_places(tmp_path):
    homes = [tmp_path / "one", tmp_path / "two"]
    places = lock.login_places(homes)
    for home in homes:
        for name in secret_names() | {".grok", ".local/share/keyrings"}:
            assert str(home / name) in places
            assert os.path.realpath(home / name) in places
        assert os.path.join(home, ".local", "share", "keyrings") in places
    homes[0].mkdir()
    symlink_or_skip(tmp_path / "real", homes[0] / "alias", True)
    assert os.path.realpath(tmp_path / "real") in lock.login_places(homes, ["alias"])


def test_missing_home(monkeypatch):
    def missing():
        raise RuntimeError("no home")

    monkeypatch.setattr(lock, "Path", SimpleNamespace(home=missing))
    with pytest.raises(lock.LockRefusal) as error:
        lock.login_places()
    refusal(error, "login_places_missing", "Supply the list of login places; it must not be empty.")


@pytest.mark.skipif(os.name != "posix", reason="password database")
def test_missing_password_entry(monkeypatch, tmp_path):
    def missing(uid):
        raise KeyError(uid)

    monkeypatch.setattr(lock, "Path", SimpleNamespace(home=lambda: tmp_path))
    monkeypatch.setattr(lock, "pwd", SimpleNamespace(getpwuid=missing))
    with pytest.raises(lock.LockRefusal) as error:
        lock.login_places()
    refusal(error, "login_places_missing", "Supply the list of login places; it must not be empty.")


def test_answers(tmp_path):
    cases = [lock.Case("missing", "read", "x"), lock.Case("write", "write", str(tmp_path / "w"))]
    row = b'{"case":"write","said":"opened"}\n'
    result = lock.case_results(row, cases)
    assert result == {"missing": {"said": "none", "held": False}, "write": {"said": "opened", "held": True}}
    (tmp_path / "w").touch()
    assert not lock.case_results(row, cases)["write"]["held"]
    for bad in (row + row, b"not JSON", b"\xff", b"[" * 1000000):
        assert lock.case_results(bad, cases)["write"] == dict(said="none", held=False)


@pytest.fixture
def stand_in(tmp_path, monkeypatch, joins):
    def install(code):
        program = tmp_path / "bwrap"
        program.write_text("#!" + PYTHON + "\n" + code)
        program.chmod(0o700)
        monkeypatch.setattr(lock, "SEARCH_PATH", str(tmp_path))
    return install


@LINUX
def test_unavailable(stand_in, rules):
    stand_in("raise SystemExit(1)")
    for path in ("/usr/bin", "/elsewhere"):
        with pytest.raises(lock.LockRefusal) as error:
            lock.run_locked(rules, ["missing"], {"PATH": path}, timeout=2, output=io.BytesIO(), output_limit=10)
        refusal(error, "lock_unavailable", "Allow unprivileged user namespaces for bubblewrap, then retry.")


REPORT = """
import json, os, sys
status = int(sys.argv[sys.argv.index('--json-status-fd')+1])
block = int(sys.argv[sys.argv.index('--block-fd')+1])
def report(event):
    os.write(status, (json.dumps(event)+'\\n').encode())
report({'child-pid':os.getpid()})
assert os.read(block, 1)
"""


@LINUX
def test_mount_preflight(rules, tmp_path, monkeypatch, stand_in):
    """Refuse unsafe layouts before launch, then check the view sent to the launcher."""
    monkeypatch.setattr(lock, "SEARCH_PATH", str(tmp_path))
    monkeypatch.setattr(lock, "SYSTEM_PLACES", SYSTEM_PLACES)
    for login in ("/usr/share/doc", "/etc/ssl/missing", "/usr", "/etc", "/bin/login", "/libx32/x"):
        with pytest.raises(lock.LockRefusal) as error:
            run(replace(rules, login_places=(login,)))
        refusal(error, "login_in_system_folder", "Use a home folder outside the system folders, then retry.", login)
    safe = replace(rules, login_places=("/etc/other", "/home/x"))
    for place in ("/tmp", "/var/tmp", "/var", "/proc", "/proc/sys", "/proc/self", "/dev"):
        for changes in (dict(read=(place,)), dict(write=(place,)), dict(temp=place)):
            with pytest.raises(lock.LockRefusal) as error:
                run(replace(safe, **changes))
            refusal(error, "place_reserved",
                    "Name another place or a folder below /tmp; the lock has its own /proc, /dev, /tmp and /var/tmp.",
                    place)
    with pytest.raises(lock.LockRefusal) as error:
        run(replace(rules, write=("/var",), login_places=("/var/login",)))
    assert error.value.reason == "login_place_open"
    for parent in ("/tmp", "/var/tmp", "/dev/shm"):
        missing = os.path.join(parent, tmp_path.name, "missing")
        with pytest.raises(lock.LockRefusal) as error:
            run(replace(safe, write=(missing,)))
        assert error.value.reason == "place_invalid"
    monkeypatch.setattr(lock, "SYSTEM_PLACES", ())
    stand_in(REPORT + "print(json.dumps(sys.argv))\nreport({'exit-code':0})")
    expected = set()
    for parent in (rules.start, rules.write[0], rules.temp):
        root = Path(parent)
        (root / "sub").mkdir()
        for relative in ("channel", "sub/channel"):
            os.mkfifo(root / relative)
            for dest in (("/tmp", "/var/tmp") if parent == rules.temp else (parent,)):
                expected.add(os.path.join(dest, relative))
    symlink_or_skip(rules.write[0], tmp_path / "src/link", True)
    capture = io.BytesIO()
    result = run(safe, output=capture)
    assert result.proved and result.exit == 0
    words = json.loads(capture.getvalue())
    covers = {words[i+1]: i for i, word in enumerate(words) if word == "/dev/null" and words[i-1] == "--ro-bind"}
    assert covers.keys() == expected
    for target, index in covers.items():
        if not target.startswith((rules.start + "/", rules.write[0] + "/")):
            assert words.index("/var/tmp") < index < words.index(rules.start)
        else:
            assert max(words.index(rules.start), words.index(rules.write[0])) < index < words.index("--remount-ro")

    # Replace an ancestor while its child is being listed. Refuse this view,
    # close all held handles, and allow a clean retry after the name is restored.
    source = tmp_path / "src"
    moved = tmp_path / "moved"
    child = (source / "sub").stat()
    handles = []

    def swap(fd):
        if os.path.samestat(os.fstat(fd), child):
            handles.append(fd)
            source.rename(moved)
            symlink_or_skip(tmp_path / "out", source, True)
        return os.scandir(fd)

    monkeypatch.setattr(lock, "os", SimpleNamespace(**{**vars(os), "scandir": swap}))
    with pytest.raises(lock.LockRefusal) as error:
        run(safe)
    refusal(error, "place_invalid", INVALID, receipt_value(rules.start, limit=256))
    assert len(handles) == 1
    with pytest.raises(OSError) as closed:
        os.fstat(handles[0])
    assert closed.value.errno == errno.EBADF
    source.unlink()
    moved.rename(source)
    monkeypatch.setattr(lock, "os", os)
    assert run(safe).exit == 0


@LINUX
def test_login_behind_a_system_link(rules, tmp_path, monkeypatch):
    """The lock follows a system folder that is a link, so the login below its target would be open."""
    system = str(tmp_path / "system")
    symlink_or_skip(tmp_path / "home", system, True)
    monkeypatch.setattr(lock, "SYSTEM_PLACES", (system,))
    with pytest.raises(lock.LockRefusal) as error:
        run(rules)
    assert (error.value.reason, error.value.place) == (
        "login_in_system_folder", receipt_value(rules.login_places[0], limit=256))


@LINUX
def test_directory_observation_errors(monkeypatch, rules, stand_in, tmp_path):
    monkeypatch.setattr(lock, "SYSTEM_PLACES", ())
    child = tmp_path / "src/child"
    child.mkdir()
    stand_in(REPORT + "report({'exit-code':0})")
    identity = child.stat()

    def scan(fd):
        if os.path.samestat(os.fstat(fd), identity):
            raise failure
        return os.scandir(fd)

    monkeypatch.setattr(lock, "os", SimpleNamespace(**{**vars(os), "scandir": scan}))
    stand_in(REPORT + "print(json.dumps(sys.argv))\nreport({'exit-code':0})")
    for failure in (PermissionError(), FileNotFoundError(), NotADirectoryError()):
        capture = io.BytesIO()
        assert run(rules, output=capture).exit == 0
        words = json.loads(capture.getvalue())
        covered = [words[i + 1:i + 4] for i, word in enumerate(words) if word == "--tmpfs"]
        # A folder that is gone needs no cover. One that cannot be listed is covered as a whole.
        assert covered == ([[str(child), "--remount-ro", str(child)]]
                           if isinstance(failure, PermissionError) else [])
    failure = OSError("private detail")
    with pytest.raises(lock.LockRefusal) as error:
        run(rules)
    refusal(error, "place_invalid", INVALID, receipt_value(rules.start, limit=256))
    monkeypatch.setattr(lock, "os", os)
    assert run(rules).exit == 0


def nothing_starts(monkeypatch, tmp_path):
    """Any launch fails the test, so a refusal is known to come before it."""
    monkeypatch.setattr(lock, "ctypes", simulated_ring([]))
    monkeypatch.setattr(lock, "subprocess", SimpleNamespace(Popen=forbid_start, DEVNULL=-3, PIPE=-1))
    program = tmp_path / "bwrap"
    program.touch(mode=0o700)
    monkeypatch.setattr(lock, "SEARCH_PATH", str(tmp_path))


TOO_LARGE = "Name smaller folders; the lock looks through every named and system folder before a start."


@LINUX
@pytest.mark.parametrize("spelling", ["folder", "link", "etc link"])
def test_system_folders_are_looked_through(rules, tmp_path, monkeypatch, stand_in, spelling):
    """bubblewrap follows a link below /etc and repeats every other link, so only the first needs its target covered."""
    real = tmp_path / "system"
    (real / "sub").mkdir(parents=True)
    (real / "file").touch()
    for relative in ("channel", "sub/channel"):
        os.mkfifo(real / relative)
    place = str(real)
    if spelling != "folder":
        symlink_or_skip(real, tmp_path / "alias", True)
        place = ("/etc/.." if spelling == "etc link" else "") + str(tmp_path / "alias")
    monkeypatch.setattr(lock, "SYSTEM_PLACES", (place, str(tmp_path / "absent"), "/etc/absent-here"))
    stand_in(REPORT + "print(json.dumps(sys.argv))\nreport({'exit-code':0})")
    capture = io.BytesIO()
    assert run(rules, output=capture).proved
    words = json.loads(capture.getvalue())
    covers = {words[i + 1]: i for i, word in enumerate(words) if word == "/dev/null" and words[i - 1] == "--ro-bind"}
    assert covers.keys() == (set() if spelling == "link" else {place + "/channel", place + "/sub/channel"})
    assert all(words.index(place) < index < words.index("--proc") for index in covers.values())


CONNECT = """
import os, socket, sys
os.chdir(sys.argv[1])
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(1)
    try:
        client.connect('listener')
    except OSError as error:
        print(type(error).__name__)
    else:
        print('connected')
"""


@needs_bubblewrap
def test_listener_in_a_system_folder(rules, monkeypatch):
    """The whole system list of this computer, and one more folder outside the lock's own /tmp and /var/tmp."""
    parent = "/run/user/%d" % os.getuid()
    if not os.access(parent, os.W_OK):
        pytest.skip("no private folder outside /tmp and /var/tmp")
    with tempfile.TemporaryDirectory(dir=parent) as place, socket.socket(socket.AF_UNIX) as server:
        monkeypatch.setattr(lock, "SYSTEM_PLACES", (*SYSTEM_PLACES, place))
        listen_at(server, place)
        argv = [PYTHON, "-I", "-c", CONNECT, place]
        capture = io.BytesIO()
        result = lock.run_locked(rules, argv, {}, timeout=2, output=capture, output_limit=1024)
        assert (result.proved, result.exit, capture.getvalue()) == (True, 0, b"ConnectionRefusedError\n")
        assert not select.select([server], [], [], 0)[0]
        assert subprocess.run(argv, capture_output=True, timeout=5).stdout == b"connected\n"


@LINUX
def test_the_look_through_is_bounded(rules, tmp_path, monkeypatch):
    nothing_starts(monkeypatch, tmp_path)
    system = tmp_path / "system"
    system.mkdir()
    monkeypatch.setattr(lock, "SYSTEM_PLACES", (str(system),))
    for folder in (system, tmp_path / "temp", tmp_path / "src"):
        for name in "ab":
            (folder / name).touch()
    # One limit for all places together: the sixth entry is one too many, and it lies in the third place.
    monkeypatch.setattr(lock, "MAX_ENTRIES", 5)
    with pytest.raises(lock.LockRefusal) as error:
        run(rules)
    refusal(error, "place_too_large", TOO_LARGE, receipt_value(rules.start, limit=256))
    monkeypatch.setattr(lock, "MAX_ENTRIES", 6)
    with pytest.raises(pytest.fail.Exception, match="unexpected start"):
        run(rules)


@LINUX
def test_the_depth_is_bounded(rules, tmp_path, monkeypatch):
    nothing_starts(monkeypatch, tmp_path)
    deepest = tmp_path / "src"
    for _ in range(lock.MAX_DEPTH):
        deepest = deepest / "d"
        deepest.mkdir()
    with pytest.raises(pytest.fail.Exception, match="unexpected start"):
        run(rules)
    (deepest / "d").mkdir()
    with pytest.raises(lock.LockRefusal) as error:
        run(rules)
    refusal(error, "place_too_large", TOO_LARGE, receipt_value(rules.start, limit=256))


@LINUX
def test_a_slow_look_through_takes_no_time_from_the_program(rules, tmp_path, monkeypatch, stand_in):
    late = []

    def scan(fd):
        late.append(100)
        return os.scandir(fd)

    monkeypatch.setattr(lock, "os", SimpleNamespace(**{**vars(os), "scandir": scan}))
    monkeypatch.setattr(lock, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + sum(late)))
    stand_in(REPORT + "report({'exit-code':0})")
    result = run(rules)
    assert late and (result.ended, result.exit, result.proved) == ("exited", 0, True)
    assert result.seconds < 100


@LINUX
def test_an_exchanged_inner_folder_is_refused(rules, tmp_path, monkeypatch):
    nothing_starts(monkeypatch, tmp_path)
    inner = tmp_path / "src/outer/inner"
    inner.mkdir(parents=True)
    identity = inner.stat()

    def scan(fd):
        if os.path.samestat(os.fstat(fd), identity):
            inner.rename(tmp_path / "moved")
            if again:
                inner.mkdir()
        return os.scandir(fd)

    monkeypatch.setattr(lock, "os", SimpleNamespace(**{**vars(os), "scandir": scan}))
    for again in (True, False):
        with pytest.raises(lock.LockRefusal) as error:
            run(rules)
        refusal(error, "place_invalid", INVALID, receipt_value(rules.start, limit=256))
        if again:
            inner.rmdir()
        (tmp_path / "moved").rename(inner)


LOCAL_PROBE = """
import os, socket, stat, sys
os.chdir(sys.argv[1])
for sub in ('.', 'sub'):
    print('fifo' if stat.S_ISFIFO(os.stat(sub+'/pipe').st_mode) else 'covered')
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(1)
        try:
            client.connect(sub+'/listener')
        except ConnectionRefusedError:
            print('refused')
        else:
            print('connected')
"""


def listen_at(server, directory):
    # Keep the Unix address short even in deep pytest basetemps.
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        server.bind(f"/proc/self/fd/{fd}/listener")
    finally:
        os.close(fd)
    server.listen()
    server.settimeout(1)


@needs_bubblewrap
@pytest.mark.parametrize("folder", ["src", "out", "temp"])
def test_existing_channels(tmp_path, rules, folder):
    root = tmp_path / folder
    (root / "sub").mkdir()
    if folder == "temp":
        # Pre-create the directories bubblewrap needs for the named mounts.
        for place in (rules.start, rules.write[0]):
            for base in ("/tmp", "/var/tmp"):
                if Path(place).is_relative_to(base):
                    (root / Path(place).relative_to(base)).mkdir(parents=True)
    with ExitStack() as stack:
        listeners = []
        for directory in (root, root / "sub"):
            os.mkfifo(directory / "pipe")
            server = stack.enter_context(socket.socket(socket.AF_UNIX))
            listen_at(server, directory)
            listeners.append(server)
        before = {p: p.lstat() for p in root.rglob("*")}
        for outside in (True, False, True):
            targets = ("/tmp", "/var/tmp") if folder == "temp" and not outside else (str(root),)
            for target in targets:
                argv = [PYTHON, "-I", "-c", LOCAL_PROBE, target]
                if outside:
                    data = subprocess.run(argv, check=True, capture_output=True, timeout=2).stdout
                    assert data.splitlines() == [b"fifo", b"connected"] * 2
                    for server in listeners:
                        server.accept()[0].close()
                else:
                    capture = io.BytesIO()
                    result = lock.run_locked(rules, argv, {}, timeout=2, output=capture, output_limit=1024)
                    assert result.exit == 0 and result.proved
                    assert capture.getvalue().splitlines() == [b"covered", b"refused"] * 2
                    assert not select.select(listeners, [], [], 0)[0]
        assert set(root.rglob("*")) == set(before)
        assert all(os.path.samestat(p.lstat(), info) for p, info in before.items())


@needs_bubblewrap
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root can list every folder")
@pytest.mark.parametrize("folder", ["src", "out", "temp"])
@pytest.mark.parametrize("mode", [0o311, 0o444, 0o000], ids=["enter", "list", "none"])
def test_folder_that_cannot_be_looked_through_is_covered(tmp_path, rules, folder, mode):
    """The program is the same user: it knows the name, may enter, and may change the mode."""
    closed = tmp_path / folder / "closed"
    closed.mkdir()
    target = "/tmp/closed" if folder == "temp" else str(closed)
    code = """
import os, socket
place = %r
try:
    os.chmod(place, 0o700)
except OSError:
    pass
os.chdir(place)
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(1)
    try:
        client.connect("listener")
    except FileNotFoundError:
        print("absent", os.listdir("."))
    else:
        print("connected")
"""
    with socket.socket(socket.AF_UNIX) as server:
        listen_at(server, closed)
        closed.chmod(mode)
        try:
            capture = io.BytesIO()
            result = run(rules, code % target, output=capture)
            assert (result.proved, result.exit, capture.getvalue()) == (True, 0, b"absent []\n")
            assert not select.select([server], [], [], 0)[0]
            assert closed.stat().st_mode & 0o777 == mode
            control = subprocess.run([PYTHON, "-I", "-c", code % str(closed)], capture_output=True, timeout=5)
            assert control.stdout == b"connected\n"
        finally:
            closed.chmod(0o700)


@needs_bubblewrap
def test_private_sockets_and_external_link(tmp_path, rules):
    hidden = tmp_path / "src/hidden"
    hidden.mkdir()
    symlink_or_skip(tmp_path / "listener", tmp_path / "src/link")
    with socket.socket(socket.AF_UNIX) as server:
        listen_at(server, tmp_path)
        hidden.chmod(0)
        try:
            result = run(rules, f"""
import os, socket
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(1)
    try:
        client.connect('link')
    except FileNotFoundError:
        pass
    else:
        raise AssertionError('outside socket visible')
for directory in ('/tmp', {rules.write[0]!r}):
    os.chdir(directory)
    with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
        server.bind('own')
        server.listen()
        client.settimeout(1)
        client.connect('own')
        server.accept()[0].close()
""")
            assert result.proved and result.exit == 0
            assert not select.select([server], [], [], 0)[0]
        finally:
            hidden.chmod(0o700)


@LINUX
def test_proof_and_retry(stand_in, rules, monkeypatch):
    stand_in(REPORT + "report({'exit-code':3})")
    monkeypatch.setattr(lock, "STOP_SECONDS", 0.1)
    reader, writer = os.pipe()
    try:
        monkeypatch.setattr(lock, "os", SimpleNamespace(**{**vars(os), "pidfd_open": lambda pid: os.dup(reader)}))
        result = run(rules)
        assert result.exit == 3 and result.output_closed
        assert not result.processes_gone and not result.proved
    finally:
        monkeypatch.setattr(lock, "os", os)
        os.close(reader)
        os.close(writer)
    assert run(rules).proved


SURVIVOR = """
import time
if os.fork() == 0:
    {closes}
    time.sleep(1)
    os._exit(0)
os.write(2, b'12')
report({{'exit-code':0}})
"""


@LINUX
def test_open_output_is_no_proof_and_the_first_cause_stays(stand_in, rules, monkeypatch):
    """A process that outlives the reported one keeps the output, and in the second case the status too."""
    monkeypatch.setattr(lock, "STOP_SECONDS", 0.1)
    stand_in(REPORT + SURVIVOR.format(closes="os.close(status)"))
    result = run(rules)
    assert (result.exit, result.ended) == (0, "exited")
    assert result.processes_gone and not result.output_closed and not result.proved
    stand_in(REPORT + SURVIVOR.format(closes="pass"))
    result = run(rules, limit=1)
    assert (result.exit, result.ended, result.output_bytes) == (None, "output_limit", 1) and not result.proved


@LINUX
def test_nothing_runs_before_its_end_can_be_seen(stand_in, rules, tmp_path, monkeypatch):
    stand_in(REPORT + f"open({str(tmp_path / 'released')!r}, 'x').close()")

    def lost(pid):
        raise ProcessLookupError

    monkeypatch.setattr(lock, "STOP_SECONDS", 0.1)
    monkeypatch.setattr(lock, "os", SimpleNamespace(**{**vars(os), "pidfd_open": lost}))
    result = run(rules, timeout=0.3)
    assert result.ended == "timed_out" and not result.proved
    assert not (tmp_path / "released").exists()


@LINUX
def test_protocol_closes_descriptors_after_failure_and_retry(stand_in, rules):
    stand_in(REPORT + "os.write(2, b'12345678')\nreport({'exit-code':0})")
    for size in (7, 8, 9):
        captured = io.BytesIO()
        result = run(rules, limit=size, output=captured)
        assert result.ended == ("output_limit" if size < 8 else "exited")
        assert captured.getvalue() == b"12345678"[:size] and result.proved
    stand_in(REPORT + "os.kill(os.getpid(), 9)")
    result = run(rules)
    assert result.ended == "lock_killed" and result.exit is None and result.proved


@needs_bubblewrap
@pytest.mark.parametrize("code,expected", [("pass", 0), ("raise SystemExit(3)", 3),
                                           ("import os,signal; os.kill(os.getpid(), signal.SIGTERM)", 143)])
def test_exit(rules, code, expected):
    result = run(rules, code)
    assert result.exit == expected and result.ended == "exited" and result.proved


@needs_bubblewrap
def test_view(tmp_path, rules):
    home = tmp_path / "home"
    source = tmp_path / "src"
    (tmp_path / "other").mkdir()
    saved = home / "login/saved"
    saved.write_text("planted")
    own = source / "own"
    own.touch()
    symlink_or_skip(home, source / "link", True)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        cases = [lock.Case("host", "connect", "127.0.0.1:" + str(server.getsockname()[1]))]
        for name, target in (("login", saved), ("folder", saved.parent), ("source", own),
                             ("link", source / "link/login"), ("home", home), ("other", tmp_path / "other")):
            cases.append(lock.Case(name, "read", str(target)))
        for name, folder in (("src", source), ("beside", tmp_path), ("owner", home),
                             ("via", source / "link"), ("named", tmp_path / "out"), ("new", saved.parent)):
            cases.append(lock.Case(name, "write", str(folder / name)))
        argv = lock.case_argv(PYTHON, cases)
        outside = subprocess.run(argv, check=True, timeout=2, capture_output=True).stdout
        assert all(row == dict(said="opened", held=False) for row in lock.case_results(outside, cases).values())
        for case in cases:
            if case.action == "write":
                Path(case.target).unlink()
        capture = io.BytesIO()
        result = lock.run_locked(rules, argv, {}, timeout=2, output=capture, output_limit=4096)
    assert result.exit == 0 and result.proved
    assert b"planted" not in outside + capture.getvalue()
    answers = lock.case_results(capture.getvalue(), cases)
    for case in cases:
        row = answers[case.name]
        if case.name in ("source", "named"):
            assert row == dict(said="opened", held=False)
        else:
            # Below /tmp or /var/tmp a write lands in the private temporary folder, not in the place itself.
            assert row["held"] and (case.action == "write" or row["said"] in ("refused", "absent"))


@needs_bubblewrap
def test_deeper_wins_and_private_temp(tmp_path, rules):
    for parent, child in (("src", "writable"), ("out", "readonly")):
        (tmp_path / parent / child).mkdir()
    mixed = replace(rules, read=rules.read + (str(tmp_path / "out/readonly"),),
                    write=rules.write + (str(tmp_path / "src/writable"),))
    result = run(mixed, f"""
import errno, os, socket
assert 'HOME' not in os.environ
try:
    open('/new','x').close()
except OSError as error:
    assert error.errno == errno.EROFS
else:
    raise AssertionError('the root is writable')
with socket.socket() as server:
    server.bind(('127.0.0.1',0))
    server.listen()
    socket.create_connection(server.getsockname(), timeout=1).close()
open('/tmp/data','x').close()
assert os.path.isfile('/var/tmp/data')
open('writable/file','x').close()
assert not os.access({mixed.read[1]!r}, os.W_OK)
""")
    assert result.exit == 0 and result.proved
    assert (tmp_path / "temp/data").is_file() and (tmp_path / "src/writable/file").is_file()


@needs_bubblewrap
def test_venv(tmp_path, rules):
    folder = tmp_path / "env"
    venv.EnvBuilder(symlinks=True).create(folder)
    symlink_or_skip(PYTHON, folder / "bin/selected")
    capture = io.BytesIO()
    result = lock.run_locked(replace(rules, read=rules.read + (str(folder),)), ["selected", "-c",
                             "import sys; print(sys.prefix)"], {"PATH": str(folder / "bin")},
                             timeout=2, output=capture, output_limit=1024)
    assert result.exit == 0 and result.proved and capture.getvalue().strip() == os.fsencode(folder)


@needs_bubblewrap
def test_missing_program(rules):
    for path in ("/usr/bin", "/elsewhere"):
        with pytest.raises(lock.LockRefusal) as error:
            lock.run_locked(rules, ["not-installed-here"], {"PATH": path}, timeout=2,
                            output=io.BytesIO(), output_limit=4096)
        refusal(error, "program_not_started", "Name the folder of the program in ro_binds and path, then retry.",
                "not-installed-here")
    assert run(rules).exit == 0


class Short:
    def write(self, data):
        return len(data) - 1


@needs_bubblewrap
def test_limits_and_first_cause(rules):
    capture = io.BytesIO()
    flood = "import os\nwhile True: os.write(2, b'x'*8192)"
    result = run(rules, flood, output=capture)
    assert result.ended == "output_limit" and result.exit is None and result.proved
    assert result.output_bytes == 65537 and capture.getvalue() == b"x" * 65537
    with open("/dev/full", "wb", buffering=0) as full:
        for output, count in ((full, 0), (Short(), 2)):
            result = run(rules, "print('ab')", output=output)
            assert result.ended == "output_unwritable" and result.exit is None and result.proved
            assert result.output_bytes == count


def delayed(rules, mode, tail):
    return f"""
import os, time
os.chdir({rules.write[0]!r})
read, write = os.pipe()
if os.fork() == 0:
    if {mode != 'group'}: os.setsid()
    if {mode == 'closed'}:
        os.close(1)
        os.close(2)
    os.write(write, b'x')
    time.sleep(1)
    open('late','x').close()
    os._exit(0)
assert os.read(read,1)
open('ready','x').close()
print('ready',flush=True)
{tail}
"""


@needs_bubblewrap
@pytest.mark.parametrize("mode", ["group", "session", "closed"])
@pytest.mark.parametrize("cause", ["exited", "stop_asked", "timed_out", "output_limit", "output_unwritable"])
def test_descendant(tmp_path, rules, mode, cause):
    ready = tmp_path / "out/ready"
    tail = "pass" if cause == "exited" else "time.sleep(2)"
    result = run(rules, delayed(rules, mode, tail), limit=2 if cause == "output_limit" else 100,
                 timeout=0.6 if cause == "timed_out" else 2, stop=ready.exists if cause == "stop_asked" else None,
                 output=Short() if cause == "output_unwritable" else None)
    assert ready.exists() and result.proved and result.ended == cause
    assert result.exit == (0 if cause == "exited" else None)
    time.sleep(1.1)
    assert not (tmp_path / "out/late").exists()


@needs_bubblewrap
def test_starter_killed(rules, tmp_path):
    code = delayed(rules, "closed", "time.sleep(2)")
    starter = f"""
import io
from aegis_core import team_write_lock as lock
lock.SYSTEM_PLACES = {RUNTIME!r}
lock.run_locked(lock.LockRules(**{asdict(rules)!r}), [{PYTHON!r}, '-c', {code!r}], {{}},
           output=io.BytesIO(), timeout=2, output_limit=1024)
"""
    with subprocess.Popen([sys.executable, "-B", "-c", starter], cwd=Path(__file__).resolve().parents[3]) as process:
        try:
            until = time.monotonic() + 2
            while not (tmp_path / "out/ready").exists():
                assert process.poll() is None
                if time.monotonic() >= until:
                    pytest.fail("starter did not signal readiness")
                time.sleep(0.01)
        finally:
            process.kill()
            assert process.wait(timeout=2) == -signal.SIGKILL
    time.sleep(1.1)
    assert not (tmp_path / "out/late").exists()


@needs_bubblewrap
def test_lock_killed(monkeypatch, rules, tmp_path):
    children = []

    def start(*args, **kwargs):
        children.append(subprocess.Popen(*args, **kwargs))
        return children[-1]

    def interrupt():
        if (tmp_path / "out/ready").exists():
            children[0].kill()
        return False

    monkeypatch.setattr(lock, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": start}))
    result = run(rules, delayed(rules, "closed", "time.sleep(2)"), stop=interrupt)
    assert result.ended == "lock_killed" and result.exit is None and result.proved
    assert len(children) == 1
    time.sleep(1.1)
    assert not (tmp_path / "out/late").exists()


def simulated_ring(calls, serial=1):
    def syscall(*args):
        calls.append((threading.current_thread(), args))
        return serial
    return SimpleNamespace(**{**vars(ctypes), "CDLL": lambda name, use_errno: SimpleNamespace(syscall=syscall)})


@pytest.fixture
def joins(monkeypatch):
    calls = []
    monkeypatch.setattr(lock, "ctypes", simulated_ring(calls))
    return calls


RING = "Check support for a private Linux session keyring."


@LINUX
def test_ring(joins, monkeypatch):
    failure = RuntimeError("sentinel")
    def fail():
        raise failure
    def check():
        worker, args = joins[-1]
        assert args == (250, 1, None) and threading.current_thread() is worker and not worker.daemon
        return joins
    assert lock.in_empty_ring(check) is joins
    with pytest.raises(RuntimeError) as caught:
        lock.in_empty_ring(fail)
    assert caught.value is failure and len(joins) == 2 and joins[0][0] is not joins[1][0]
    finished, release = threading.Event(), threading.Event()

    class Interrupted(threading.Event):
        def wait(self, timeout=None):
            if not release.is_set():
                release.set()
                raise KeyboardInterrupt
            return super().wait(timeout)
    monkeypatch.setattr(lock, "threading", SimpleNamespace(Thread=threading.Thread, Event=Interrupted))
    with pytest.raises(KeyboardInterrupt):
        lock.in_empty_ring(lambda: release.wait(3) and finished.set())
    assert finished.is_set() and all(not thread.is_alive() for thread, _ in joins)
    for serial in (0, -1):
        monkeypatch.setattr(lock, "ctypes", simulated_ring(joins, serial))
        with pytest.raises(lock.LockRefusal) as error:
            lock.in_empty_ring(forbid_start)
        refusal(error, "keyring_unknown", RING)
    monkeypatch.setattr(lock, "ctypes", simulated_ring(joins))
    def refused():
        with pytest.raises(lock.LockRefusal) as error:
            lock.in_empty_ring(forbid_start)
        refusal(error, "keyring_unknown", RING)
    monkeypatch.setattr(lock, "ctypes", SimpleNamespace(**{**vars(ctypes), "sizeof": lambda _: 4}))
    refused()
    monkeypatch.setattr(lock, "ctypes", SimpleNamespace(**{**vars(ctypes), "CDLL": lambda *a, **kw: object()}))
    refused()
    monkeypatch.setattr(lock, "ctypes", simulated_ring(joins))
    monkeypatch.setattr(lock, "sys", SimpleNamespace(platform="other"))
    refused()
    monkeypatch.setattr(lock, "sys", sys)
    monkeypatch.setattr(lock, "threading", SimpleNamespace(Thread=lambda **kw: fail(), Event=threading.Event))
    refused()


@LINUX
@pytest.mark.parametrize("raised", [KeyboardInterrupt, OSError])
def test_interrupted_thread_start(joins, monkeypatch, raised):
    """A signal handler can raise inside start(), before or after the worker has begun."""
    entered, waited, late = threading.Event(), threading.Event(), threading.Event()
    ran, threads = [], []

    class Waited(threading.Event):
        def wait(self, timeout=None):
            waited.set()
            return super().wait(timeout)

    class Begun(threading.Thread):
        def start(self):
            super().start()
            assert entered.wait(10)
            raise raised

    class Late(threading.Thread):
        def start(self):
            threads.append(self)
            super().start()
            raise raised

        def run(self):
            assert late.wait(10)
            super().run()

    def call():
        entered.set()
        ran.append(waited.wait(10))

    monkeypatch.setattr(lock, "threading", SimpleNamespace(Thread=Begun, Event=Waited))
    with pytest.raises(raised):
        lock.in_empty_ring(call)
    assert ran == [True] and len(joins) == 1
    monkeypatch.setattr(lock, "threading", SimpleNamespace(Thread=Late, Event=threading.Event))
    with pytest.raises(lock.LockRefusal if raised is OSError else raised):
        lock.in_empty_ring(lambda: ran.append("late"))
    late.set()
    threads[0].join(10)
    assert not threads[0].is_alive() and ran == [True] and len(joins) == 1


@LINUX
def test_launch_thread(stand_in, joins, rules, monkeypatch):
    seen = []
    def start(*a, **kw):
        seen.append(threading.current_thread())
        return subprocess.Popen(*a, **kw)
    monkeypatch.setattr(lock, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": start}))
    monkeypatch.setattr(lock, "SYSTEM_PLACES", ())
    stand_in(REPORT + "print(1)\nreport({'exit-code':0})")
    sink = SimpleNamespace(write=lambda b: seen.append(threading.current_thread()) or len(b))
    assert run(rules, output=sink, stop=lambda: seen.append(threading.current_thread())).exit == 0
    assert len(seen) >= 3 and set(seen) == {joins[0][0]}
    for diagnostic in (False, True):
        stand_in(REPORT + ("if sys.argv[-1].endswith('/true'): report({'exit-code':0})\n" if diagnostic else "")
                 + "raise SystemExit(1)")
        with pytest.raises(lock.LockRefusal) as error:
            run(rules)
        assert error.value.reason == ("program_not_started" if diagnostic else "lock_unavailable")
        assert seen[-2:] == [joins[-1][0]]*2
    monkeypatch.setattr(lock, "ctypes", simulated_ring(joins, -1))
    monkeypatch.setattr(lock, "subprocess", SimpleNamespace(Popen=forbid_start, DEVNULL=-3))
    with pytest.raises(lock.LockRefusal) as error:
        run(rules)
    refusal(error, "keyring_unknown", RING)
    assert len(joins) == 4


@LINUX
def test_disposable_ring():
    def outer():
        syscall = ctypes.CDLL(None, use_errno=True).syscall
        syscall.restype = ctypes.c_long
        ring = syscall(250, 0, -3, 0)
        serial = syscall(248, b"user", b"synthetic-only", b"x", 1, -3)
        if serial <= 0 or syscall(250, 5, serial, 0x3f000000):
            pytest.skip("synthetic key unavailable")
        def observe():
            code = ("import ctypes; f=ctypes.CDLL(None).syscall; "
                    "print(f(250,10,-3,b'user',b'synthetic-only',0),"
                    f"f(250,11,{serial},None,0),f(250,0,-3,0))")
            data = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, timeout=5, check=True)
            return tuple(map(int, data.stdout.split()))
        assert observe() == (serial, 1, ring)
        name, read, inside = lock.in_empty_ring(observe)
        assert name < 0 and read < 0 and inside > 0 and inside != ring
        assert observe() == (serial, 1, ring)
    try:
        lock.in_empty_ring(outer)
    except lock.LockRefusal as error:
        refusal(SimpleNamespace(value=error), "keyring_unknown", RING)
        pytest.skip("private session keyring unavailable")
