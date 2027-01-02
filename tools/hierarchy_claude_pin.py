"""Descriptor-confined Claude login records and invocation admission."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import time

from hierarchy_hosts import CLAUDE
from hierarchy_mailbox import MAX_BYTES, require, strict_json

__all__ = ("ClaudeLoginPin",)


REPO = Path(__file__).resolve().parents[1]
CLAUDE_CREDENTIALS = ".credentials.json"
CLAUDE_CREDENTIAL_BYTES = 262144
CLAUDE_HOME_ENTRIES = 65536


def claude_descriptor_supported():
    """A pass-through wrapper of os.stat must not hide platform support."""
    return (os.name == "posix" and all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_NONBLOCK", "O_DIRECTORY"))
            and {"open", "stat", "unlink"} <= {fn.__name__ for fn in os.supports_dir_fd}
            and "stat" in {fn.__name__ for fn in os.supports_follow_symlinks}
            and "scandir" in {fn.__name__ for fn in os.supports_fd})


def _storage():
    # The isolated CLI imports core storage only on a Claude operation.
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    from aegis_core import storage_confined
    return storage_confined


class ClaudeLoginPin:
    """Apply the pin with the team CLI's refusal handling and display rules."""

    def __init__(self, refuse, stop, display):
        self._refuse = refuse
        self._stop = stop
        self._display = display
        self._login_descriptor = None

    @contextmanager
    def login_lock(self, run, revalidate_run, busy_message="another login is running for this run", *, create=True):
        """Keep one lock inode for this run, without unlinking it.

        The caller's descriptor is closed on every path. credential_lock_fd() is that descriptor while the
        lock is held, so the credential child can inherit the same open file description and keep the lock
        after the caller exits, until the child closes its copy.
        """
        if not claude_descriptor_supported():
            self._refuse("secure Claude login checks are unavailable on this platform", record_command=False)
        import fcntl  # POSIX operations only; the module itself is imported during Windows test collection.
        revalidate_run(run)
        with self.claude_directory(run.run) as directory:
            flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_CREAT if create else 0)
            descriptor = None
            previous = self._login_descriptor
            try:
                try:
                    descriptor = os.open(".login.lock", flags, 0o600, dir_fd=directory.fd)
                    info = os.fstat(descriptor)
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or
                            stat.S_IMODE(info.st_mode) != 0o600):
                        self._refuse("login lock must be this user's regular file with one link and mode 0600", record_command=False)
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    directory.check()
                    named = os.stat(".login.lock", dir_fd=directory.fd, follow_symlinks=False)
                    if not os.path.samestat(named, info):
                        self._refuse("Claude login lock changed", record_command=False)
                except BlockingIOError:
                    self._refuse(busy_message, record_command=False)
                except OSError:
                    self._refuse("Claude login lock is unavailable; run login again", record_command=False)
                self._login_descriptor = descriptor
                try:
                    yield directory
                finally:
                    self._login_descriptor = previous
            finally:
                if descriptor is not None:
                    os.close(descriptor)

    def credential_lock_fd(self):
        """The login lock descriptor held for this call, so the credential child can inherit it."""
        descriptor = self._login_descriptor
        if type(descriptor) is not int or descriptor < 3:
            self._refuse("Claude login lock is unavailable; run login again", record_command=False)
        return descriptor

    @contextmanager
    def claude_directory(self, path):
        storage = _storage()
        try:
            with storage.open_directory(os.open, Path(path), retain_ancestors=True) as directory:
                yield directory
        except storage.ConfinedFileError:
            self._refuse("Claude login directory changed or is unavailable", record_command=False)

    def credential_observation(self, run, home, *, cleanup=False, missing_ok=False, admission=False):
        """Hash a bounded, name-verified record. Keep its generation for login cleanup."""
        path = Path(run.validated_homes[CLAUDE]) / CLAUDE_CREDENTIALS
        storage = _storage()
        options = {"record_command": not admission}
        try:
            info = (os.stat(CLAUDE_CREDENTIALS, dir_fd=home.fd, follow_symlinks=False)
                    if admission else os.lstat(path))
        except FileNotFoundError:
            if missing_ok:
                return None
            self._refuse("claude_home has no .credentials.json after claude auth login", **options)
        except OSError:
            self._refuse("Claude credentials could not be inspected", **options)
        problem = None
        if stat.S_ISLNK(info.st_mode):
            problem = "is a symlink"
        elif not stat.S_ISREG(info.st_mode):
            problem = "is not a regular file"
        elif info.st_nlink != 1:
            problem = "has %d hard links" % info.st_nlink
        elif info.st_uid != os.getuid():
            problem = "is not owned by this user"
        elif not cleanup and stat.S_IMODE(info.st_mode) != 0o600:
            problem = "has mode %04o, not 0600" % stat.S_IMODE(info.st_mode)
        if problem:
            if cleanup:
                return None
            suffix = "" if admission else ": " + self._display(str(path))
            self._refuse(".credentials.json in claude_home " + problem + suffix, **options)
        try:
            with storage.confined_file(path.parent, (path.name,)) as record:
                parent = record.parent_stat()
                if (parent.st_dev, parent.st_ino) != home.identity:
                    self._refuse("the run's Claude home changed since `login`", **options)
                raw, info = record.read_checked(CLAUDE_CREDENTIAL_BYTES, expected=info)
        except storage.ConfinedFileError as exc:
            if exc.reason == "too_large":
                self._refuse("Claude credentials exceed their byte budget", custody_problem={"reason": "byte budget"}, **options)
            self._refuse("Claude credentials changed or are unavailable", **options)
        return {"identity": (info.st_dev, info.st_ino, hashlib.sha256(raw).hexdigest()),
                "version": (info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)}

    def remove_login_credentials(self, run, home, before, written, check_home):
        """Within the login lock, remove only the regular file whose device, inode and bytes this login changed."""
        if written is None or written == before:
            return False
        path = Path(run.validated_homes[CLAUDE])
        try:
            real = check_home(path)
            home.check()
            if real != str(path):
                return False
            current = self.credential_observation(run, home, cleanup=True, missing_ok=True)
        except (self._stop, _storage().ConfinedFileError):
            return False
        if current is None or current["identity"] != written["identity"]:
            return False
        os.unlink(CLAUDE_CREDENTIALS, dir_fd=home.fd)
        return True

    def claude_entry_names(self, directory):
        names = []
        with os.scandir(directory) as entries:
            for entry in entries:
                if len(names) >= CLAUDE_HOME_ENTRIES:
                    self._refuse("Claude home exceeds its traversal budget", record_command=False)
                names.append(self._display(entry.name))
        return sorted(names)

    def check_claude_tree(self, directory, remaining, depth=0):
        """Check link-free history with bounded traversal from an opened Claude home."""
        before = os.fstat(directory)
        with os.scandir(directory) as entries:
            for entry in entries:
                remaining -= 1
                if remaining < 0 or depth >= 32:
                    self._refuse("Claude home exceeds its traversal budget", record_command=False)
                if entry.is_symlink():
                    self._refuse("claude_home contains a symlink", record_command=False)
                if entry.is_dir(follow_symlinks=False):
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        remaining = self.check_claude_tree(child, remaining, depth + 1)
                    finally:
                        os.close(child)
        after = os.fstat(directory)
        if (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns):
            self._refuse("Claude home changed during validation", record_command=False)
        return remaining

    @contextmanager
    def claude_invocation(self, run, revalidate_run, require_init, child_env):
        def owned_state(info):
            require(info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o022,
                    "Claude login state is invalid or unavailable")

        with self.login_lock(run, revalidate_run, busy_message="a login is in progress", create=False) as directory:
            storage = _storage()
            try:
                with storage.confined_file(run.run, (run.state_path.name,)) as record:
                    info = record.parent_stat()
                    if (info.st_dev, info.st_ino) != directory.identity:
                        self._refuse("Claude login directory changed or is unavailable", record_command=False)
                    raw, _ = record.read_checked(MAX_BYTES, policy=owned_state)
                directory.check()
                state = strict_json(raw.decode("utf-8"))
            except (ValueError, RecursionError, OSError):
                self._refuse("Claude login state is invalid or unavailable", record_command=False)
            if (not isinstance(state, dict) or not isinstance(state.get("init"), dict)
                    or not isinstance(state.get("down", {}), dict)):
                self._refuse("Claude login state is invalid or unavailable", record_command=False)
            require_init(run, record_command=False, state=state)
            logins = state.get("logins")
            pin = logins.get(CLAUDE) if isinstance(logins, dict) else None
            if not isinstance(pin, dict) or "home" not in pin:
                self._refuse("Claude login must be recorded again with login", record_command=False)
            with self.claude_directory(run.validated_homes[CLAUDE]) as home:
                try:
                    env = child_env(run)
                except (self._stop, OSError):
                    self._refuse("Claude home changed or is unavailable", record_command=False)
                try:
                    if pin["home"] != list(home.identity) or home.observations[-1][2] != os.getuid():
                        self._refuse("the run's Claude home changed since `login`", record_command=False)
                    self.check_claude_tree(home.fd, CLAUDE_HOME_ENTRIES)
                    digest = self.credential_observation(run, home, admission=True)["identity"][2]
                    if digest != pin.get("credentials_sha256"):
                        self._refuse("the run's Claude login changed since `login`", record_command=False)
                    home.check()
                except OSError:
                    self._refuse("Claude home changed or is unavailable", record_command=False)
                yield env

    @contextmanager
    def claude_role_invocation(self, run, revalidate_run, require_init, child_env, accept_refresh):
        previous = None

        def remember(*args, **kwargs):
            nonlocal previous
            current = require_init(*args, **kwargs)
            previous = current.get("logins")
            return current

        with self.claude_invocation(run, revalidate_run, remember, child_env) as env, \
                self.claude_directory(run.run) as directory, \
                self.claude_directory(run.validated_homes[CLAUDE]) as home:
            pin = previous[CLAUDE]
            if list(home.identity) != pin["home"]:
                self._refuse("the run's Claude home changed since `login`", record_command=False)
            yield env, lambda: accept_refresh(run, directory, home, env, pin)

    @staticmethod
    def refresh_auth_status(env, fail, timeout_variable):
        """Bound both pipes and the exit wait before decoding any status bytes."""
        timeout = float(env.get(timeout_variable, "60"))
        require(0 < timeout <= 60, "invalid Claude refresh auth status timeout")
        deadline = time.monotonic() + timeout
        proc = subprocess.Popen(["claude", "auth", "status", "--json"], env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        output, remaining, observed = bytearray(), MAX_BYTES, False
        with proc.stdin, proc.stdout, proc.stderr:
            try:
                proc.stdin.close()
                with selectors.DefaultSelector() as selector:
                    for stream in (proc.stdout, proc.stderr):
                        selector.register(stream, selectors.EVENT_READ)
                    while selector.get_map():
                        left = deadline - time.monotonic()
                        if left <= 0:
                            fail("Claude refresh auth status timed out")
                        for key, _ in selector.select(left):
                            chunk = os.read(key.fd, min(65536, remaining + 1))
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            if len(chunk) > remaining:
                                fail("Claude refresh auth status exceeds its byte budget")
                            remaining -= len(chunk)
                            if key.fileobj is proc.stdout:
                                output.extend(chunk)
                code = proc.wait(timeout=max(0, deadline - time.monotonic()))
                observed = True
                if time.monotonic() >= deadline:
                    fail("Claude refresh auth status timed out")
                return code, strict_json(output.decode("utf-8"))
            except subprocess.TimeoutExpired:
                fail("Claude refresh auth status timed out")
            finally:
                if not observed:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)  # The unreaped child owns this group ID.
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=5)
