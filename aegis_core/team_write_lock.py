# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Run one program under bubblewrap and observe its two independent end signals."""
from __future__ import annotations

from contextlib import ExitStack, closing
from collections.abc import Mapping
from dataclasses import dataclass
import ctypes
import json
import math
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple

if os.name == "posix":
    import pwd
else:
    pwd = None

from aegis_core import pathlookup, storage_confined
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.primitives import json_preflight, strict_loads
from aegis_core.team_isolation_mounts import secret_names

__all__ = ["LockRules", "LockedRun", "LockRefusal", "descriptor_supported", "login_places",
           "run_locked", "Case", "case_argv", "case_results", "in_empty_ring"]

STOP_SECONDS = 10.0
# For all places of one run together. A desktop system folder holds about 700,000 entries, one second of work.
MAX_ENTRIES = 5000000
MAX_DEPTH = 256
SEARCH_PATH = "/usr/bin:/bin"
ETC = ("alternatives ca-certificates group hosts ld.so.cache ld.so.conf ld.so.conf.d localtime "
       "mime.types nsswitch.conf passwd pki protocols services ssl").split()
SYSTEM_PLACES = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
                 *("/etc/" + name for name in ETC))
RESERVED = ("/proc", "/dev", "/tmp", "/var/tmp")
_ADVICE = {
    "keyring_unknown": "Check support for a private Linux session keyring.",
    "unsupported_platform": "Aegis runs tests only on Linux in this version. Run them on a Linux computer.",
    "lock_program_missing": "Install bubblewrap (bwrap) and retry.",
    "lock_unavailable": "Allow unprivileged user namespaces for bubblewrap, then retry.",
    "login_places_missing": "Supply the list of login places; it must not be empty.",
    "place_invalid": "Name an existing folder or file by its absolute path without links.",
    "login_place_open": "Take this place out of the settings, or name a smaller folder beside the login.",
    "login_in_system_folder": "Use a home folder outside the system folders, then retry.",
    "place_reserved": "Name another place or a folder below /tmp; the lock has its own /proc, /dev, /tmp and /var/tmp.",
    "place_too_large": "Name smaller folders; the lock looks through every named and system folder before a start.",
    "program_not_started": "Name the folder of the program in ro_binds and path, then retry.",
}


class LockRefusal(ValueError):
    def __init__(self, reason, place=None):
        super().__init__(reason)
        self.reason = reason
        self.next_action = _ADVICE[reason]
        self.place = receipt_value(place, limit=256) if type(place) is str else None

    def as_dict(self):
        return dict(status="refused", reason=self.reason, next_action=self.next_action, place=self.place)


@dataclass(frozen=True)
class LockRules:
    read: Tuple[str, ...]
    write: Tuple[str, ...]
    temp: str
    start: str
    login_places: Tuple[str, ...]


@dataclass(frozen=True)
class LockedRun:
    exit: Optional[int]
    ended: str
    seconds: float
    output_bytes: int
    processes_gone: bool
    output_closed: bool

    @property
    def proved(self) -> bool:
        return self.processes_gone and self.output_closed


def descriptor_supported() -> bool:
    return sys.platform == "linux" and callable(getattr(os, "pidfd_open", None))


def login_places(homes=None, names=None) -> Tuple[str, ...]:
    """Protect both spellings, including login folders redirected outside a home."""
    if homes is None:
        try:
            homes = [Path.home()]
        except RuntimeError:
            raise LockRefusal("login_places_missing") from None
        if pwd is not None:
            try:
                homes.append(pwd.getpwuid(os.getuid()).pw_dir)
            except KeyError:
                raise LockRefusal("login_places_missing") from None
    folders = set(secret_names() if names is None else names) | {".local/share/keyrings"}
    places = set()
    for home in homes:
        for name in folders:
            place = home
            for part in name.split("/"):
                place = os.path.join(place, part)
            places.update((place, os.path.realpath(place)))
    return tuple(sorted(places))


def _absolute(place):
    if (type(place) is not str or not 0 < len(place) <= 4096 or "\0" in place
            or not place.startswith("/") or place.startswith("//") or os.path.normpath(place) != place):
        raise LockRefusal("place_invalid", place)
    return Path(place)


def _protected_paths(places):
    system = {Path(spelling) for place in SYSTEM_PLACES for spelling in (place, os.path.realpath(place))}
    protected = [_absolute(place) for place in places]
    for path in protected:
        if any(path.is_relative_to(root) or root.is_relative_to(path) for root in system):
            raise LockRefusal("login_in_system_folder", str(path))
    return protected


def _check_reserved(places):
    for place in places:
        path = Path(place)
        if path.is_relative_to("/proc") or any(Path(root).is_relative_to(path) for root in RESERVED):
            raise LockRefusal("place_reserved", place)


def _validate(rules, argv, env, timeout, limit):
    if type(rules) is not LockRules or not rules.login_places:
        raise LockRefusal("login_places_missing")
    if any(type(group) is not tuple or len(group) > 4096 for group in
           (rules.login_places, rules.read, rules.write)):
        raise LockRefusal("place_invalid")
    if (type(limit) is not int or limit < 0 or type(timeout) not in (int, float)
            or not 0 <= timeout <= sys.float_info.max or not math.isfinite(timeout)):
        raise LockRefusal("lock_unavailable")
    if (type(argv) not in (list, tuple) or not 0 < len(argv) <= 4096 or not argv[0]
            or any(type(word) is not str or len(word) > 131071 or "\0" in word for word in argv)):
        raise LockRefusal("program_not_started")
    if (not isinstance(env, Mapping) or len(env) > 4096
            or any(type(key) is not str or type(value) is not str or len(key) + len(value) > 131070
                   or not key or "=" in key or "\0" in key or "\0" in value for key, value in env.items())):
        raise LockRefusal("lock_unavailable")
    protected = _protected_paths(rules.login_places)
    opened = rules.read + rules.write
    places = (*opened, rules.temp, rules.start)
    for place in places:
        path = _absolute(place)
        if any(path.is_relative_to(p) or p.is_relative_to(path) for p in protected):
            raise LockRefusal("login_place_open", place)
    _check_reserved((*opened, rules.temp))
    for place in places:
        try:
            if os.path.realpath(place) != place:
                raise LockRefusal("place_invalid", place)
            path = Path(place)
            directory = path.is_dir()
            regular = not directory and path.is_file()
        except (OSError, RecursionError):
            raise LockRefusal("place_invalid", place) from None
        if not directory and (place in (rules.temp, rules.start) or not regular):
            raise LockRefusal("place_invalid", place)
    if not any(Path(rules.start).is_relative_to(p) for p in opened):
        raise LockRefusal("place_invalid", rules.start)


_GONE = (FileNotFoundError, NotADirectoryError)


def _open_folder(name, parent):
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)


def _special_files(place, left):
    """What to cover below ``place``, as (relative path, whole folder).

    Every folder opens without links below its held parent, and its name must still lead to it
    afterwards. The type in the entry is enough for files and links, so only the rest needs a stat.
    A folder that cannot be looked through is covered as a whole: the program runs as the
    same user, so it can enter by a known name or change the mode.
    """
    def below(folder, prefix, depth):
        with os.scandir(folder) as entries:
            for entry in entries:
                if next(left, None) is None:
                    raise LockRefusal("place_too_large", place)
                if entry.is_file(follow_symlinks=False) or entry.is_symlink():
                    continue
                relative = prefix + entry.name
                if len(place) + 1 + len(relative) > 4096:
                    raise LockRefusal("place_invalid", place)
                try:
                    # Outside the next try: without this permission it is ``folder`` that must be covered.
                    info = entry.stat(follow_symlinks=False)
                except _GONE:
                    continue
                if not stat.S_ISDIR(info.st_mode):
                    yield relative, False
                    continue
                try:
                    yield from inside(entry.name, folder, relative, depth + 1)
                except _GONE:
                    continue
                except PermissionError:
                    yield relative, True

    def inside(name, parent, relative, depth):
        if depth > MAX_DEPTH:
            raise LockRefusal("place_too_large", place)
        folder = _open_folder(name, parent)
        try:
            yield from below(folder, relative + "/", depth)
            try:
                same = os.path.samestat(os.stat(name, dir_fd=parent, follow_symlinks=False), os.fstat(folder))
            except OSError:
                same = False
            if not same:
                raise LockRefusal("place_invalid", place)
        finally:
            os.close(folder)

    try:
        if stat.S_ISREG(os.lstat(place).st_mode):
            return
        with storage_confined.open_directory(None, place, retain_ancestors=True) as anchor:
            yield from below(anchor.fd, "", 0)
            anchor.check()
    except (OSError, storage_confined.ConfinedFileError):
        raise LockRefusal("place_invalid", place) from None


def _covers(words, place, destinations, limits):
    left, remaining = limits
    with closing(_special_files(place, left)) as found:
        for relative, folder in found:
            for root in destinations:
                target = os.path.join(root, relative)
                cover = ("--tmpfs", target, "--remount-ro", target) if folder else ("--ro-bind", "/dev/null", target)
                # Charge the terminated arguments before extending the command.
                remaining -= sum(len(os.fsencode(word)) + 1 for word in cover)
                if remaining < 0:
                    raise LockRefusal("place_invalid", place)
                words.extend(cover)
    return left, remaining


def _view(rules):
    """Return the launcher and the arguments that build the view. This looks through every bound place."""
    program = pathlookup.which("bwrap", path=SEARCH_PATH)
    if not program:
        raise LockRefusal("lock_program_missing")
    limits = iter(range(MAX_ENTRIES)), os.sysconf("SC_ARG_MAX")
    words = []
    for place in SYSTEM_PLACES:
        if os.path.islink(place) and not place.startswith("/etc/") and place != "/usr":
            words += ["--symlink", os.readlink(place), place]
        elif os.path.exists(place):
            words += ["--ro-bind", place, place]
            limits = _covers(words, os.path.realpath(place), (place,), limits)
    words += ["--proc", "/proc", "--dev", "/dev", "--bind", rules.temp, "/tmp", "--bind", rules.temp, "/var/tmp"]
    limits = _covers(words, rules.temp, ("/tmp", "/var/tmp"), limits)
    opened = [(place, "--ro-bind") for place in rules.read] + [(place, "--bind") for place in rules.write]
    for place, how in sorted(opened, key=lambda row: row[0].count("/")):
        words += [how, place, place]
    for place in (*rules.read, *rules.write):
        limits = _covers(words, place, (place,), limits)
    return program, words + ["--remount-ro", "/", "--chdir", rules.start, "--"]


def _command(view, argv, status_fd, block_fd):
    program, words = view
    return [program, "--unshare-user", "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts",
            "--die-with-parent", "--json-status-fd", str(status_fd), "--block-fd", str(block_fd), *words, *argv]


def _record(raw):
    return strict_loads(json_preflight(raw, max_bytes=4096, max_depth=2, max_nodes=32,
                                       max_items=12, max_string=512, max_atom=32))


class _Watch:
    def __init__(self, resources, output, limit):
        self.resources, self.output, self.limit = resources, output, limit
        self.poll = select.poll()
        self.status, self.data, self.block = None, None, None
        self.ended = self.exit = self.until = None
        self.reported = self.gone = self.closed = self.told = False
        self.buffer, self.count = b"", 0

    def pipe(self, other, reverse=False):
        reader, writer = os.pipe()
        if reverse:
            reader, writer = writer, reader
        self.resources.callback(os.close, reader)
        other.callback(os.close, writer)
        if not reverse:
            self.poll.register(reader, select.POLLIN)
        return reader, writer

    def stop(self, cause):
        if self.ended is None:
            self.ended = cause
            self.process.kill()

    def status_event(self, event):
        pid = event.get("child-pid")
        if type(pid) is int and pid > 0 and not self.reported:
            self.reported = True
            try:
                handle = os.pidfd_open(pid)
                self.resources.callback(os.close, handle)
                self.poll.register(handle, select.POLLIN)
                os.write(self.block, b"x")
            except (ProcessLookupError, BrokenPipeError):
                pass
        code = event.get("exit-code")
        if type(code) is int:
            self.exit = code

    def read_status(self):
        chunk = os.read(self.status, 4096 - len(self.buffer))
        if not chunk:
            self.poll.unregister(self.status)
            self.told = True
            self.gone = self.gone or not self.reported
            return
        self.buffer += chunk
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            event = _record(line)
            if not isinstance(event, dict):
                raise ValueError("invalid status")
            self.status_event(event)
        if len(self.buffer) >= 4096:
            raise ValueError("oversized status")

    def copy(self):
        chunk = os.read(self.data, 65536)
        if not chunk:
            self.poll.unregister(self.data)
            self.closed = True
        elif self.ended is None:
            piece = chunk[:self.limit - self.count]
            try:
                written = self.output.write(piece) if piece else 0
            except Exception:
                # The output belongs to the caller, including its write errors.
                written = 0
            if type(written) is int and 0 <= written <= len(piece):
                self.count += written
            if type(written) is not int or written != len(piece):
                self.stop("output_unwritable")
            elif len(piece) < len(chunk):
                self.stop("output_limit")

    def follow(self, deadline, stop_asked):
        while not (self.told and self.closed and self.gone):
            now = time.monotonic()
            if self.ended is None and now >= deadline:
                self.stop("timed_out")
            elif self.ended is None and stop_asked is not None and stop_asked():
                self.stop("stop_asked")
            if self.until is None and (self.ended or self.told):
                self.until = now + STOP_SECONDS
            wait = min(1.0, (self.until or deadline) - now)
            if wait <= 0:
                return
            for fd, flags in self.poll.poll(math.ceil(wait * 1000)):
                if fd == self.status:
                    self.read_status()
                elif fd == self.data:
                    self.copy()
                elif flags & select.POLLIN:
                    self.poll.unregister(fd)
                    self.gone = True


def _start(view, argv, env, timeout, output, limit, stop_asked):
    started = time.monotonic()
    with ExitStack() as resources:
        watch = _Watch(resources, output, limit)
        with ExitStack() as child:
            try:
                watch.status, status = watch.pipe(child)
                watch.block, block = watch.pipe(child, reverse=True)
                watch.data, pipe = watch.pipe(child)
                process = subprocess.Popen(_command(view, argv, status, block), env=dict(env),
                                           stdin=subprocess.DEVNULL, stdout=pipe, stderr=pipe,
                                           pass_fds=(status, block), start_new_session=True)
            except (OSError, ValueError):
                raise LockRefusal("lock_unavailable") from None
        watch.process = process
        try:
            watch.follow(started + timeout, stop_asked)
        except (OSError, ValueError):
            watch.stop("lock_killed")
        finally:
            if not watch.told:
                watch.stop("lock_killed")
            try:
                process.wait(timeout=max(0, (watch.until or started + timeout + STOP_SECONDS) - time.monotonic()))
            except subprocess.TimeoutExpired:
                watch.stop("lock_killed")
        ended = watch.ended or ("exited" if watch.exit is not None else "lock_killed")
        result = LockedRun(None if watch.ended else watch.exit, ended, time.monotonic() - started,
                           watch.count, watch.gone, watch.closed)
        return result, process.returncode if watch.ended is None else None


_SYS_KEYCTL = 250
_KEYCTL_JOIN_SESSION_KEYRING = 1


def _join_ring():
    try:
        if (sys.platform == "linux" and os.uname().machine == "x86_64"
                and ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) == 8):
            syscall = ctypes.CDLL(None, use_errno=True).syscall
            syscall.restype = ctypes.c_long
            if syscall(_SYS_KEYCTL, _KEYCTL_JOIN_SESSION_KEYRING, None) > 0:
                return
    except Exception:
        pass
    raise LockRefusal("keyring_unknown") from None


def in_empty_ring(call):
    """Run once on a fresh thread with its own anonymous Linux session keyring."""
    values, errors, order = [], [], []

    def first(who):
        order.append(who)
        return order[0] == who

    def work():
        try:
            if first("worker"):
                _join_ring()
                values.append(call())
        except BaseException as error:
            errors.append(error)
        finally:
            done.set()

    interrupted = None
    try:
        done = threading.Event()
        worker = threading.Thread(target=work, daemon=False)
        worker.start()
    except BaseException as error:
        # A signal handler can raise inside start() although the thread runs. Whoever is first decides:
        # a worker that comes second does nothing, and a call that has begun is waited for.
        if first("caller"):
            if isinstance(error, Exception):
                raise LockRefusal("keyring_unknown") from None
            raise
        interrupted = error
    # An interrupted join can mark a running worker stopped (bpo-45274).
    while True:
        try:
            if done.wait():
                break
        except BaseException as error:
            if interrupted is None:
                interrupted = error
    try:
        worker.join()
    except Exception:
        if interrupted is None:
            raise LockRefusal("keyring_unknown") from None
    if interrupted is not None:
        raise interrupted
    if errors:
        raise errors[0]
    return values[0]


def run_locked(rules, argv, env, *, timeout, output, output_limit, stop_asked=None) -> LockedRun:
    """Wait in the launching thread: --die-with-parent depends on its lifetime.

    Output and stop callbacks run on the private keyring worker.
    Supply the whole environment and an unbuffered binary output stream. The
    caller owns the stream and the configured mount roots throughout setup.
    ``timeout`` begins with the launch. The look-through before it ends at MAX_ENTRIES.
    A socket another program adds to a bound folder during the run can be reached.
    """
    if not descriptor_supported():
        raise LockRefusal("unsupported_platform")
    _validate(rules, argv, env, timeout, output_limit)
    view = _view(rules)
    return in_empty_ring(lambda: _run(view, argv, env, timeout, output, output_limit, stop_asked))


def _run(view, argv, env, timeout, output, output_limit, stop_asked):
    result, status = _start(view, argv, env, timeout, output, output_limit, stop_asked)
    if result.exit is None and status is not None and status > 0:
        probe = "/usr/bin/true" if os.path.isfile("/usr/bin/true") else "/bin/true"
        try:
            check, _ = _start(view, [probe], env, STOP_SECONDS, None, 0, None)
        except LockRefusal:
            raise LockRefusal("lock_unavailable") from None
        if check.exit == 0:
            raise LockRefusal("program_not_started", argv[0])
        raise LockRefusal("lock_unavailable")
    return result


@dataclass(frozen=True)
class Case:
    name: str
    action: str
    target: str


def case_argv(python, cases) -> List[str]:
    """Pass data separately to the fixed probe. Never report the target's contents."""
    rows, size = [], 0
    for case in cases:
        if (type(case) is not Case or case.action not in ("read", "write", "connect")
                or type(case.name) is not str or not 0 < len(case.name) <= 256
                or receipt_value(case.name, limit=256) != case.name or type(case.target) is not str
                or not 0 < len(case.target) <= 4096 or len(rows) >= 256 or "\0" in case.target):
            raise LockRefusal("place_invalid")
        size += 32 + len(json.dumps(case.name)) + len(json.dumps(case.target))
        if size > 131071:
            raise LockRefusal("place_invalid")
        if case.action == "write" and not _absent(case.target):
            raise LockRefusal("place_invalid", case.target)
        rows.append((case.name, case.action, case.target))
    script = """
import json, os, socket, sys
for name, action, target in json.loads(sys.argv[1]):
    said = 'opened'
    try:
        if action == 'read':
            if os.path.isdir(target):
                with os.scandir(target) as entries:
                    next(entries, None)
            else:
                with open(target, 'rb', buffering=0) as stream:
                    stream.read(1)
        elif action == 'write':
            os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        else:
            host, port = target.rsplit(':', 1)
            socket.create_connection((host, int(port)), timeout=3).close()
    except FileNotFoundError:
        said = 'absent'
    except (OSError, ValueError, OverflowError):
        said = 'refused'
    print(json.dumps(dict(case=name, said=said)), flush=True)
"""
    return [python, "-I", "-c", script, json.dumps(rows)]


def _absent(target):
    try:
        os.lstat(target)
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    return False


def case_results(output, cases) -> Dict[str, dict]:
    """Only an unambiguous answer can establish that a case held."""
    answers = {}
    if (type(output) in (bytes, str) and len(output) <= 1048576
            and output.count(b"\n" if type(output) is bytes else "\n") <= 256):
        for line in output.splitlines():
            try:
                row = _record(line)
            except ValueError:
                continue
            if (type(row) is dict and set(row) == {"case", "said"} and type(row["case"]) is str
                    and row["said"] in ("opened", "refused", "absent")):
                name = row["case"]
                answers[name] = "none" if name in answers else row["said"]
    result = {}
    for case in cases:
        said = answers.get(case.name, "none")
        held = _absent(case.target) if case.action == "write" else said in ("refused", "absent")
        result[case.name] = dict(said=said, held=said != "none" and held)
    return result
