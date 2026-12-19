"""Keep subprocess handles and host-stub requests within their fixture owner."""
from contextlib import ExitStack, contextmanager
import json
import os
import select
import signal
import stat
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import uuid


class ProcessCustody:
    """The only owner of child handles, pidfds, group signals and reaping."""

    def __init__(self, signal_group=None, *, use_pidfd=None, open_pidfd=None, signal_pidfd=None):
        self.lock = threading.RLock()
        self._entries = {}
        self._closed = False
        self._signal_group = os.killpg if signal_group is None else signal_group
        self._use_pidfd = pidfd_supported() if use_pidfd is None else use_pidfd
        self._open_pidfd = open_pidfd
        self._signal_pidfd = signal_pidfd

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def start(self, identifier, argv, **kwargs):
        return self._spawn(identifier, argv, **kwargs) is not None

    def _spawn(self, identifier, argv, **kwargs):
        with self.lock:
            if self._closed:
                raise RuntimeError("background custody is closed")
            previous = self._entries.get(identifier)
            if previous is not None:
                if previous["process"].returncode is None:
                    return None
                self.stop(identifier)
            if previous is None and len(self._entries) >= 32:
                raise ValueError("background custody child limit")
            child = subprocess.Popen(argv, start_new_session=True, **kwargs)
            entry = {"process": child, "pidfd": None}
            self._entries[identifier] = entry
            try:
                if self._use_pidfd:
                    opener = os.pidfd_open if self._open_pidfd is None else self._open_pidfd
                    entry["pidfd"] = opener(child.pid)
            except BaseException:
                self.stop(identifier)
                raise
            return child

    def release_turn(self, identifier):
        """Release a child waiting for its fixture row to be published."""
        with self.lock:
            with self._entries[identifier]["process"].stdin as gate:
                gate.write(b"1")

    def exited(self, identifier):
        """Observe EOF on a silent child's stdout while the group leader is still held."""
        with self.lock:
            entry = self._entries.get(identifier)
            if entry is None:
                return True
            child = entry["process"]
            if child.returncode is not None:
                return True
            if child.stdout is None or not select.select([child.stdout], [], [], 0)[0]:
                return False
            if os.read(child.stdout.fileno(), 1):
                raise RuntimeError("background turn wrote to its exit pipe")
            self.stop(identifier)
            return True

    def status(self, identifier):
        with self.lock:
            entry = self._entries.get(identifier)
            if entry is None:
                return None
            child = entry["process"]
            return SimpleNamespace(pid=child.pid, returncode=child.returncode, has_pidfd=entry["pidfd"] is not None)

    def identifiers(self):
        with self.lock:
            return tuple(sorted(self._entries))

    def signal_leader(self, identifier, sig):
        with self.lock:
            entry = self._entries.get(identifier)
            if entry is None:
                return False
            child = entry["process"]
            if child.returncode is not None:
                return False
            try:
                if entry["pidfd"] is not None:
                    sender = signal.pidfd_send_signal if self._signal_pidfd is None else self._signal_pidfd
                    sender(entry["pidfd"], sig)
                else:
                    # The portable path still owns an unreaped Popen under this lock.
                    self._signal_group(child.pid, sig)
            except ProcessLookupError:
                return False
            return True

    def stop(self, identifier, sig=9):
        with self.lock:
            entry = self._entries.get(identifier)
            if entry is None:
                return
            child = entry["process"]
            if child.returncode is None:
                # Neither poll nor wait can release the leader between TERM and KILL.
                signals = (signal.SIGTERM, signal.SIGKILL) if sig == signal.SIGTERM else (signal.SIGKILL,)
                for requested in signals:
                    if child.returncode is not None:
                        break
                    try:
                        self._signal_group(child.pid, requested)
                    except ProcessLookupError:
                        pass
                child.wait(timeout=5)
            descriptor = entry["pidfd"]
            entry["pidfd"] = None
            with ExitStack() as cleanup:
                if descriptor is not None:
                    cleanup.callback(os.close, descriptor)
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        cleanup.callback(stream.close)

    def close(self):
        with self.lock:
            self._closed = True
            with ExitStack() as cleanup:
                for identifier in self._entries:
                    cleanup.callback(self.stop, identifier)


def pidfd_supported():
    return sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")


@contextmanager
def capture_team_loop(team, custody):
    """Let Team's real loop launch borrow its child under the fixture's custody lock."""
    previous = team.subprocess

    def launch(argv, **kwargs):
        if str(team.HERE / "hierarchy_loop.py") not in argv or not kwargs.pop("start_new_session", False):
            raise RuntimeError("unexpected detached process at the Team loop boundary")
        child = custody._spawn("loop", argv, **kwargs)
        if child is None:
            raise RuntimeError("Team loop is already in fixture custody")
        return child

    with custody.lock:
        team.subprocess = SimpleNamespace(Popen=launch, run=previous.run, DEVNULL=previous.DEVNULL,
                                          STDOUT=previous.STDOUT, SubprocessError=previous.SubprocessError)
        try:
            yield
        finally:
            team.subprocess = previous


class BackgroundRequestWorker:
    """Serve fixture host requests on the thread that holds their custody."""

    def __init__(self, state):
        self.state = state
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.serve)
        self.errors = []

    def stop_worker(self):
        self.stopping.set()
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            # The owner still holds custody while a request is in flight.
            raise TimeoutError("background supervisor did not stop")

    def read_json(self, path):
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
                raise ValueError("background frame must be a bounded regular file")
            parts, length = [], 0
            deadline = time.monotonic() + 1
            while not self.stopping.is_set():
                if time.monotonic() >= deadline:
                    raise TimeoutError("background frame read timed out")
                try:
                    chunk = os.read(descriptor, min(8192, 65537 - length))
                except BlockingIOError:
                    self.stopping.wait(0.01)
                    continue
                length += len(chunk)
                if length > 65536:
                    raise ValueError("background frame exceeds limit")
                if not chunk:
                    return json.loads(b"".join(parts))
                parts.append(chunk)
            return None
        finally:
            os.close(descriptor)

    def write_json(self, path, document, fail_at=None):
        def step(name):
            if fail_at == name:
                raise OSError("reader publication " + name + " failed")

        payload = json.dumps(document).encode("utf-8")
        if len(payload) > 65536:
            raise ValueError("background frame exceeds limit")
        temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
        step("open")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
        try:
            try:
                step("write")
                remaining = memoryview(payload)
                while remaining:
                    written = os.write(descriptor, remaining)
                    if written <= 0:
                        raise OSError("background frame write made no progress")
                    remaining = remaining[written:]
            finally:
                os.close(descriptor)
            step("close")
            step("rename")
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)

    def serve(self):
        while not self.stopping.wait(0.01):
            for request in sorted((self.state / "requests").glob("*.request")):
                if self.stopping.is_set():
                    return
                try:
                    try:
                        words = self.read_json(request)
                        if words is None and self.stopping.is_set():
                            return
                        if (not isinstance(words, list) or not 1 <= len(words) <= 64
                                or not all(isinstance(word, str) for word in words)):
                            raise ValueError("background request must be a string list")
                        response = self.dispatch(words)
                    except (ValueError, OSError, RecursionError):
                        response = {"code": 7, "stdout": ""}
                    self.write_json(request.with_suffix(".reply"), response)
                    request.unlink()
                except BaseException as error:
                    self.errors.append(error)
                    self.stopping.set()
                    return


def background_request_client():
    return r"""
request = state / "requests" / uuid.uuid4().hex
temporary = request.with_suffix(".tmp")
try:
    if len(words) > 64 or sum(map(len, words)) > 65536:
        sys.exit(7)
    payload = json.dumps(words).encode("utf-8")
    if len(payload) > 65536:
        sys.exit(7)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
    try:
        remaining = memoryview(payload)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                sys.exit(7)
            remaining = remaining[written:]
    finally:
        os.close(descriptor)
    temporary.replace(request.with_suffix(".request"))
except OSError:
    sys.exit(7)
reply = request.with_suffix(".reply")
deadline = time.monotonic() + 10
while not reply.exists():
    if time.monotonic() >= deadline:
        sys.exit(7)
    time.sleep(0.01)
try:
    descriptor = os.open(reply, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            sys.exit(7)
        payload = os.read(descriptor, 65537)
        if len(payload) > 65536:
            sys.exit(7)
    finally:
        os.close(descriptor)
    response = json.loads(payload)
    if (not isinstance(response, dict) or type(response.get("code")) is not int
            or response["code"] not in (0, 7) or not isinstance(response.get("stdout"), str)):
        sys.exit(7)
    reply.unlink()
except (OSError, ValueError, RecursionError):
    sys.exit(7)
print(response["stdout"], end="")
sys.exit(response["code"])
"""
