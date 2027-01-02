# SPDX-License-Identifier: Apache-2.0
"""Bind login admission to a held run, a home identity and a bounded record."""
import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import math
import os
from pathlib import Path
import re
import stat
from threading import local

from aegis_core.storage_confined import ConfinedFile, ConfinedFileError, open_directory
from aegis_core.team_host_registry import TEAM_HOSTS
from aegis_core.team_mailbox_primitives import MAX_BYTES, strict_json
from aegis_core.team_run_config import TeamRunRefusal
from aegis_core.team_run_homes import revalidate_homes, revalidate_run

__all__ = ["TeamPinRefusal", "pin_descriptor_supported", "pin_directory", "LoginPin", "PinAdmission"]


class TeamPinRefusal(TeamRunRefusal):
    actions = {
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

    def __init__(self, reason, place="", *, record_command=True, legacy_disposition="refused"):
        super().__init__(reason, place)
        self.record_command = record_command
        self.legacy_disposition = legacy_disposition


def _refuse(reason, record=False):
    failed = reason in ("cleanup_failed", "child_limit", "child_timeout", "status_invalid")
    raise TeamPinRefusal(reason, record_command=record or failed,
                         legacy_disposition="failed" if failed else "refused") from None


def pin_descriptor_supported():
    """A forwarding wrapper must not hide the underlying platform capabilities."""
    return (os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NONBLOCK")
            and {"open", "stat", "unlink"} <= {fn.__name__ for fn in os.supports_dir_fd}
            and "stat" in {fn.__name__ for fn in os.supports_follow_symlinks}
            and "scandir" in {fn.__name__ for fn in os.supports_fd})


def _supported():
    if not pin_descriptor_supported():
        _refuse("unsupported_platform")


@contextmanager
def _boundary(reason, record=False):
    """Limit translation to the operation, never the caller's context body."""
    try:
        yield
    except ConfinedFileError as error:
        if error.reason == "unsupported":
            _refuse("unsupported_platform")
        if reason == "record_changed" and error.reason == "too_large":
            _refuse("record_limit", record)
        _refuse(reason, record)
    except TeamPinRefusal:
        raise
    except (OSError, ValueError, RecursionError, OverflowError):
        _refuse(reason, record)


@contextmanager
def pin_directory(path):
    _supported()
    with _boundary("home_changed"):
        directory = open_directory(os.open, path, retain_ancestors=True)
    try:
        with _boundary("home_changed"):
            directory.check()
        yield directory
        with _boundary("home_changed"):
            directory.check()
    finally:
        with _boundary("home_changed"):
            directory.close()


def _seconds(value):
    if type(value) not in (int, float) or not 0 < value < math.inf:
        _refuse("invalid_pin_policy")
    return value


def _private(info, cleanup=False):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and (cleanup or stat.S_IMODE(info.st_mode) == 0o600))


def _caller():
    try:
        task = asyncio.current_task()
    except RuntimeError:
        task = None
    return os.getpid(), task


@dataclass(frozen=True)
class PinAdmission:
    env: dict
    refresh: object


@dataclass
class _Lock:
    run: object
    directory: object
    fd: int
    caller: tuple
    admission: tuple = ()

    def check(self):
        with _boundary("login_lock"):
            self.directory.check()
            named = os.stat(".login.lock", dir_fd=self.directory.fd, follow_symlinks=False)
            if not _private(named) or not os.path.samestat(named, os.fstat(self.fd)):
                _refuse("login_lock")


@contextmanager
def _scan(fd):
    with _boundary("tree_changed"):
        before = os.fstat(fd)
        with os.scandir(fd) as entries:
            yield entries
        after = os.fstat(fd)
        if (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns):
            _refuse("tree_changed")


def _read_pin(run, directory, kind, require_init):
    def owned(info):
        if info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o022:
            _refuse("login_state")

    with _boundary("login_state"):
        raw, _ = ConfinedFile(directory.fd, run.state_path.name).read_checked(MAX_BYTES, policy=owned)
        state = strict_json(raw.decode("utf-8"))
        if (not isinstance(state, dict) or not isinstance(state.get("init"), dict)
                or not isinstance(state.get("down", {}), dict)):
            _refuse("login_state")
    with _boundary("login_lock"):
        directory.check()
    require_init(run, state=state, record_command=False)
    logins = state.get("logins")
    pin = logins.get(kind) if isinstance(logins, dict) else None
    if not isinstance(pin, dict):
        _refuse("login_missing")
    home, digest = pin.get("home"), pin.get("credentials_sha256")
    if (not isinstance(home, list) or len(home) != 2 or any(type(n) is not int for n in home)
            or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)):
        _refuse("login_missing")
    return pin


class LoginPin:
    """One operation. The caller owns initialization, environment and refresh policy."""

    def __init__(self, kind, record_leaf, *, display, max_file_bytes=MAX_BYTES, max_entries=65536,
                 max_depth=32, status_timeout=60.0, status_max_bytes=MAX_BYTES):
        _supported()
        if type(kind) is not str or kind not in TEAM_HOSTS:
            _refuse("unsupported_host")
        limits = max_file_bytes, max_entries, max_depth, status_max_bytes
        with _boundary("invalid_pin_policy"):
            if (not callable(display) or any(type(n) is not int or n <= 0 for n in limits)
                    or type(record_leaf) is not str or not 1 <= len(record_leaf) <= 255
                    or record_leaf in (".", "..") or re.search(r"^[A-Za-z]:|[/\\\x00]", record_leaf)
                    or len(os.fsencode(record_leaf)) > 255):
                _refuse("invalid_pin_policy")
        self.kind, self.record_leaf, self.display = kind, record_leaf, display
        self.max_file_bytes, self.max_entries, self.max_depth, self.status_max_bytes = limits
        self.status_timeout = _seconds(status_timeout)
        self._local = local()

    def _active(self):
        lock = getattr(self._local, "lock", None)
        if lock is None or lock.caller != _caller():
            _refuse("login_lock")
        return lock

    @contextmanager
    def login_lock(self, run, *, create=True):
        """Close without unlocking so an inherited copy keeps excluding other callers."""
        _supported()
        if not run.uses(self.kind) or not isinstance(run.checked_homes.get(self.kind), Path):
            _refuse("unsupported_host")
        try:
            from fcntl import flock, LOCK_EX, LOCK_NB
        except ImportError:
            _refuse("unsupported_platform")
        revalidate_run(run)
        body = False
        try:
            with pin_directory(run.run) as directory:
                with _boundary("login_lock"):
                    if create:
                        fd = os.open(".login.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CREAT,
                                     0o600, dir_fd=directory.fd)
                    else:
                        fd = os.open(".login.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory.fd)
                try:
                    with _boundary("login_lock"):
                        if fd < 3 or not _private(os.fstat(fd)):
                            _refuse("login_lock")
                        try:
                            flock(fd, LOCK_EX | LOCK_NB)
                        except BlockingIOError:
                            _refuse("login_busy")
                        lock = _Lock(run, directory, fd, _caller())
                        lock.check()
                    previous = getattr(self._local, "lock", None)
                    self._local.lock = lock
                    try:
                        body = True
                        yield directory
                        body = False
                        lock.check()
                    finally:
                        self._local.lock = previous
                finally:
                    with _boundary("login_lock"):
                        os.close(fd)
        except TeamPinRefusal as error:
            if not body and error.reason == "home_changed":
                _refuse("login_lock")
            raise

    def credential_lock_fd(self):
        _supported()
        lock = self._active()
        lock.check()
        return lock.fd

    def observe(self, home, *, cleanup=False, missing_ok=False, admission=False):
        _supported()
        result = None
        with _boundary("home_changed", not admission):
            home.check()
        with _boundary("record_unsafe", not admission):
            try:
                info = os.stat(self.record_leaf, dir_fd=home.fd, follow_symlinks=False)
            except FileNotFoundError:
                if not missing_ok:
                    _refuse("record_missing", not admission)
            else:
                if not _private(info, cleanup):
                    if not cleanup:
                        _refuse("record_unsafe", not admission)
                else:
                    with _boundary("record_changed", not admission):
                        record = ConfinedFile(home.fd, self.record_leaf)
                        raw, info = record.read_checked(self.max_file_bytes, expected=info)
                        result = {"identity": (info.st_dev, info.st_ino, hashlib.sha256(raw).hexdigest()),
                                  "version": (info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)}
        with _boundary("home_changed", not admission):
            home.check()
        return result

    def remove(self, run, home, before, written):
        """Cooperative callers hold the lock across comparison and unlink."""
        _supported()
        lock = self._active()
        if lock.run is not run:
            _refuse("login_lock")
        if written is None or written == before:
            return False
        try:
            lock.check()
            with _boundary("home_changed"):
                revalidate_run(run)
                revalidate_homes(run)
                home.check()
                named = os.stat(run.checked_homes[self.kind], follow_symlinks=False)
                for info in (named, os.fstat(home.fd)):
                    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                            or (info.st_dev, info.st_ino) != home.identity):
                        return False
            current = self.observe(home, cleanup=True, missing_ok=True)
        except TeamPinRefusal as error:
            if error.reason == "unsupported_platform":
                raise
            return False
        if current is None or current["identity"] != written["identity"]:
            return False
        with _boundary("cleanup_failed"):
            os.unlink(self.record_leaf, dir_fd=home.fd)
        return True

    def entry_names(self, directory):
        _supported()
        names = []
        with _scan(directory) as entries:
            for entry in entries:
                if len(names) >= self.max_entries:
                    _refuse("tree_limit")
                names.append(self.display(entry.name))
        return sorted(names)

    def check_tree(self, directory, remaining=None, depth=0):
        _supported()
        if remaining is None:
            remaining = self.max_entries
        if (type(remaining) is not int or not 0 <= remaining <= self.max_entries
                or type(depth) is not int or not 0 <= depth <= self.max_depth):
            _refuse("invalid_pin_policy")
        with _scan(directory) as entries:
            for entry in entries:
                if remaining == 0 or depth == self.max_depth:
                    _refuse("tree_limit")
                remaining -= 1
                if entry.is_symlink():
                    _refuse("tree_link")
                if entry.is_dir(follow_symlinks=False):
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        remaining = self.check_tree(child, remaining, depth + 1)
                    finally:
                        os.close(child)
        return remaining

    @staticmethod
    def _check_home(home, pin):
        with _boundary("home_changed"):
            home.check()
            if pin["home"] != list(home.identity) or os.fstat(home.fd).st_uid != os.getuid():
                _refuse("home_changed")

    @contextmanager
    def invocation(self, run, *, require_init, child_env):
        _supported()
        with self.login_lock(run, create=False) as directory:
            lock = self._active()
            pin = _read_pin(run, directory, self.kind, require_init)
            with _boundary("home_changed"):
                revalidate_homes(run)
            with pin_directory(run.checked_homes[self.kind]) as home:
                try:
                    env = child_env(run)
                except OSError:
                    _refuse("home_changed")
                if not isinstance(env, dict):
                    _refuse("home_changed")
                self._check_home(home, pin)
                self.check_tree(home.fd)
                if self.observe(home, admission=True)["identity"][2] != pin["credentials_sha256"]:
                    _refuse("record_changed")
                lock.check()
                self._check_home(home, pin)
                lock.admission = home, pin
                try:
                    yield env
                finally:
                    lock.admission = ()

    @contextmanager
    def role_invocation(self, run, *, require_init, child_env, accept_refresh):
        _supported()
        with self.invocation(run, require_init=require_init, child_env=child_env) as env:
            lock = self._active()

            def refresh():
                _supported()
                if self._active() is not lock or not lock.admission:
                    _refuse("login_lock")
                home, pin = lock.admission
                with _boundary("login_lock"):
                    revalidate_run(run)
                lock.check()
                with _boundary("home_changed"):
                    revalidate_homes(run)
                self._check_home(home, pin)
                accept_refresh(run, lock.directory, home, env, pin)

            yield PinAdmission(env, refresh)

    def refresh_status(self, start_status, timeout=None):
        _supported()
        seconds = self.status_timeout if timeout is None else _seconds(timeout)
        if seconds > self.status_timeout:
            _refuse("invalid_pin_policy")
        try:
            result = start_status(timeout=seconds, max_bytes=self.status_max_bytes)
        except TeamRunRefusal as error:
            if error.reason in ("child_timeout", "child_limit"):
                _refuse(error.reason)
            raise
        code = getattr(result, "returncode", None)
        out, err = getattr(result, "stdout", None), getattr(result, "stderr", None)
        if type(code) is not int or type(out) is not bytes or type(err) is not bytes:
            _refuse("status_invalid")
        if len(out) + len(err) > self.status_max_bytes:
            _refuse("child_limit")
        with _boundary("status_invalid"):
            return code, strict_json(out.decode("utf-8"), limit=self.status_max_bytes)
