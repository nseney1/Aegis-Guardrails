# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Exercise channel ownership through real pipes and the protected protocol."""
import hashlib
import inspect
import json
import os
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import team_install_files, team_native_authority as authority
from aegis_core import team_lifecycle as domain, team_lifecycle_writers as writers
from aegis_core import team_native_session as session, team_mailbox_store as store_module
from aegis_core import team_native_binding as binding
from aegis_core.team_native_keys import NATIVE_IDENTITIES, RESERVATION_KEY
from aegis_core.team_native_wire import MAX_CALLS
from tests.integration.test_hierarchy_host_authority import api, initial_control_runtime, owned_runtime_boundary
from tests.unit.core.test_team_lifecycle import policy
from tests.unit.core.test_team_mailbox import make_store, mailbox, owner_plane
from tests.unit.core.test_team_install_files import write_install
from tests.unit.core.test_team_native_authority import refusal
from tests.unit.core.test_team_native_wire import check_gate_free, control, control_pair
from tools import hierarchy_host_authority as legacy


def test_constructor(monkeypatch):
    factory = binding.OwnedHostBinding
    with pytest.raises(TypeError, match="^use OwnedHostBinding.from_owned_channels$"):
        factory()

    class Other(factory):
        pass

    closed = []
    streams = [SimpleNamespace(close=lambda i=i: closed.append(i)) for i in range(3)]
    with refusal("ROLE_OPERATION_FORBIDDEN", "invalid binding factory"):
        Other.from_owned_channels(*streams, None)
    assert closed == []
    monkeypatch.setattr(binding, "descriptor_supported", lambda: False)
    with refusal("UNSUPPORTED_HOST", "protected control requires Linux"):
        factory.from_owned_channels(*streams, None)
    assert sorted(closed) == [0, 1, 2]


def test_cleanup_during_transfer(monkeypatch):
    closed = []

    def broken_close():
        closed.append("reader")
        raise OSError("secondary")

    def interrupt():
        raise KeyboardInterrupt

    monkeypatch.setattr(binding, "descriptor_supported", interrupt)
    with pytest.raises(KeyboardInterrupt):
        binding.OwnedHostBinding.from_owned_channels(
            object(), SimpleNamespace(close=broken_close),
            SimpleNamespace(close=lambda: closed.append("writer")), None)
    assert sorted(closed) == ["reader", "writer"]


UNPROTECTED = ("UNPROTECTED_DEPLOYMENT", "unprotected host deployment")
MALFORMED = ("HOST_PROTOCOL_ERROR", "invalid protected control frame")
CLOSED = ("STALE_INVOCATION", "runtime binding is closed")
TIMEOUT = ("HOST_PROTOCOL_TIMEOUT", "protected control deadline expired")
FORBIDDEN = "ROLE_OPERATION_FORBIDDEN"
UNKNOWN = "PROVIDER_OUTCOME_UNKNOWN"
MARKER = "untrusted-message"
MODULES = ("authority", "binding", "keys", "wire")


def reference(path):
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def pipes(stack):
    read, write = os.pipe()
    pending = [read, write]
    try:
        for fd, mode in ((read, "rb"), (write, "wb")):
            stream = os.fdopen(fd, mode, buffering=0)
            pending.remove(fd)
            stack.enter_context(stream)
            yield stream
    finally:
        for fd in pending:
            os.close(fd)


class Control(socket.socket):
    def getpeername(self):
        return self.endpoint

    def getsockopt(self, level, option, *args):
        if option == socket.SO_PEERCRED:
            return struct.pack("3i", self.pid, self.uid, 0)
        return super().getsockopt(level, option, *args)


def connection(stack, endpoint, pid, uid):
    local, remote = socket.socketpair()
    stack.enter_context(remote)
    with local:
        control = stack.enter_context(Control(fileno=local.fileno()))
        local.detach()
    control.endpoint, control.pid, control.uid = endpoint, pid, uid
    remote.settimeout(8)
    return control, stack.enter_context(remote.makefile("rwb", buffering=0))


class Peer:
    def __init__(self, root, stack, connect=connection):
        self.root, self.stack, self.uid = root, stack, os.geteuid()
        self.pid = os.getpid() + 1
        self.process = {"pid": self.pid, "start_ticks": 1, "pid_namespace": 3, "boot_id": "fixture"}
        self.path, self.endpoint = root / "deployment", str(root / "endpoint")
        self.control, self.wire = connect(stack, self.endpoint, self.pid, self.uid)
        self.reader, self.stdout = pipes(stack)
        self.stdin, self.writer = pipes(stack)
        self.files = {f"aegis_core/team_native_{name}.py": name.encode() for name in MODULES}
        write_install(root, files=self.files)
        self.origins = {name: (str(root / name), str(root / name)) for name in self.files}
        self.exe, self.ceiling = root / "program", root / "ceiling"
        self.exe.write_bytes(b"image")
        self.ceiling.write_bytes(b"roles")
        self.sources = [reference(root / name) for name in sorted(self.files)]
        self.data = dict(schema="aegis.protected-host-deployment/v1", runtime_uid=self.uid,
                         host_uid=self.uid, model_uid=self.uid + 1, runtime_executable=reference(self.exe),
                         host_source_closure=self.sources, canonical_root=str(root),
                         runtime_control_endpoint=self.endpoint, role_ceiling_ref=reference(self.ceiling))
        self.save()
        self.requests, self.observed, self.owners, self.reads = [], [], [], []
        self.reply = lambda request, reply: reply
        self.host_ticks, self.local_pid = 1, os.getpid()
        self.mailbox = object()

    def save(self):
        self.path.write_text(json.dumps(self.data))

    def identity(self, pid):
        return self.process if pid == self.pid else {"pid": pid, "start_ticks": self.host_ticks}

    def facts(self, pid):
        assert pid == self.pid
        return ([str(self.uid)] * 4, 1, 1, str(self.exe),
                *(f"pipe:[{os.fstat(s.fileno()).st_ino}]" for s in (self.stdin, self.stdout)))

    def protection(self, path, owners, model_uid, **options):
        assert str(path) in (str(self.root), self.endpoint)
        return self.root.stat()

    def read(self, path, owners, model_uid, maximum=1024 * 1024):
        assert Path(path).is_relative_to(self.root) and Path(path).stat().st_size <= maximum
        self.reads.append((str(path), model_uid, maximum))
        return Path(path).read_bytes()

    def borrow(self, owner):
        with refusal(FORBIDDEN, "authority requires owned runtime"):
            authority.HostAuthority(owner)
        self.owners.append(owner)
        return authority.ControlIO(owner)

    def serve(self):
        for line in self.wire:
            request = json.loads(line)
            self.requests.append(request)
            self.observed.append(NATIVE_IDENTITIES.owns_binding(self.owners[0]))
            reply = {k: request[k] for k in ("schema", "nonce", "id")}
            reply.update(epoch=17, result={})
            if request["method"] == "describe":
                reply["result"]["channel_witness"] = dict(
                    schema="aegis.host-channel-witness/v1", epoch=17,
                    runtime_instance=self.process, appserver_instance=self.process,
                    control_peer_instance=self.process, deployment_sha256=reference(self.path)["sha256"],
                    runtime_executable_sha256=reference(self.exe)["sha256"],
                    host_source_closure_sha256=authority.digest(self.sources),
                    role_ceiling_sha256=reference(self.ceiling)["sha256"],
                    read_pipe_inode=os.fstat(self.stdout.fileno()).st_ino,
                    write_pipe_inode=os.fstat(self.stdin.fileno()).st_ino)
            result = self.reply(request, reply)
            if result is None:
                return
            self.wire.write(result if isinstance(result, bytes) else encode(result))

    def open(self):
        pool = self.stack.enter_context(ThreadPoolExecutor(max_workers=1))
        self.stack.callback(pool.submit(self.serve).result, 9)
        self.stack.callback(self.control.close)
        owner = binding.OwnedHostBinding.from_owned_channels(
            self.control, self.reader, self.writer, self.path, mailbox=self.mailbox)
        self.stack.callback(owner.close)
        return owner

    def released(self):
        assert self.control.fileno() == -1 and self.reader.closed and self.writer.closed
        assert all(owner.closed and not NATIVE_IDENTITIES.owns_binding(owner) for owner in self.owners)


def encode(value):
    return (json.dumps(value) + "\n").encode()


@pytest.fixture
def boundary(tmp_path, monkeypatch):
    if not authority.descriptor_supported():
        pytest.skip("Linux descriptor support required")
    with ExitStack() as stack:
        runtime = Peer(tmp_path, stack)
        monkeypatch.setattr(binding, "getpid", lambda: runtime.local_pid)
        monkeypatch.setattr(binding, "process_identity", runtime.identity)
        monkeypatch.setattr(binding, "_peer_facts", runtime.facts)
        monkeypatch.setattr(binding, "protected_path", runtime.protection)
        monkeypatch.setattr(binding, "protected_bytes", runtime.read)
        monkeypatch.setattr(binding, "ControlIO", runtime.borrow)
        yield runtime


@pytest.fixture
def peer(boundary, monkeypatch):
    def measure():
        return team_install_files.measure(boundary.root), boundary.origins
    monkeypatch.setattr(binding, "_installation", measure)
    return boundary


def check_describe(owner, requests):
    assert owner.owned_runtime is owner.authority.owned_runtime is owner
    witness = owner.channel_witness
    witness["runtime_instance"].clear()
    assert owner.channel_witness["runtime_instance"]["pid"] > 0
    assert len(requests) == 1 and len(requests[0]["nonce"]) == 64
    assert requests == [dict(schema=authority.CONTROL_SCHEMA, nonce=requests[0]["nonce"],
                             epoch=0, id=1, method="describe", params={})]


def test_describe(peer):
    owner = peer.open()
    check_describe(owner, peer.requests)
    assert peer.observed == [False] and peer.owners == [owner]
    # The deployment names the model's user, so only its own first read excludes nobody; the limit always holds.
    assert peer.reads[0] == (str(peer.path), -1, authority.MAX_FRAME_BYTES)
    assert {(user, size > 0) for _, user, size in peer.reads[1:]} == {(peer.uid + 1, True)}
    assert owner.mailbox is peer.mailbox and owner.canonical_root == peer.root
    assert owner.epoch == 17 and owner.nonce == peer.requests[0]["nonce"]
    assert (owner.control_socket, owner.reader, owner.writer) == (peer.control, peer.reader, peer.writer)
    owner.prove_current()
    with refusal("HOST_CALL_CONFLICT", "control socket is already borrowed"):
        authority.ControlIO(owner)
    with refusal(FORBIDDEN, "guard requires owned runtime"):
        owner.authority.bootstrap_fence(owner, {}, ())
    owner.close()
    peer.released()


# Register the context manager's generator as a yield fixture. Pytest owns
# injection and teardown of the legacy boundary, including its patch scope.
legacy_channels = pytest.fixture(inspect.unwrap(owned_runtime_boundary))


def test_legacy_describe(legacy_channels):
    with closing(legacy.OwnedHostBinding.from_owned_channels(*legacy_channels[:4])) as owner:
        check_describe(owner, legacy_channels[-1])


@pytest.mark.parametrize("fault", ["missing", "type", "uid", "model", "swap", "duplicate",
                                   "peer", "endpoint", "exe", "witness", "bool"])
def test_transfer(peer, fault):
    expected, sent = UNPROTECTED, 0
    if fault == "missing":
        peer.path = peer.root / "absent"
    elif fault == "type":
        peer.path = object()
        expected = ("UNPROTECTED_DEPLOYMENT", "deployment path must be text or Path")
    elif fault in ("uid", "model"):
        peer.data["runtime_uid" if fault == "uid" else "model_uid"] = (
            float(peer.uid) if fault == "uid" else peer.uid)
        peer.save()
    elif fault == "swap":
        peer.reader, peer.writer = peer.writer, peer.reader
    elif fault == "duplicate":
        peer.writer = peer.reader
    elif fault == "peer":
        peer.control.uid += 1
    elif fault == "endpoint":
        peer.control.endpoint += "x"
    elif fault == "exe":
        peer.exe.write_bytes(b"changed")
    else:
        def corrupt(request, reply):
            witness = reply["result"]["channel_witness"]
            if fault == "bool":
                witness["epoch"] = True
                reply["epoch"] = 1
            else:
                witness["read_pipe_inode"] += 1
            return reply
        peer.reply, sent = corrupt, 1
        expected = ("CANONICAL_CORRELATION_MISMATCH", "host witness conflicts with readback")
    with refusal(*expected):
        peer.open()
    peer.released()
    assert len(peer.requests) == sent and not any(peer.observed)


@pytest.mark.parametrize("fault", ["reversed", "duplicate", "missing", "changed", "outside",
                                   "zip", "editable", "other-role", "rehash"])
def test_installation(peer, fault):
    name = next(iter(peer.files))
    if fault == "reversed":
        peer.sources.reverse()
    elif fault == "duplicate":
        peer.sources.append(peer.sources[-1])
    elif fault in ("missing", "other-role"):
        removed = peer.sources.pop(0)
        if fault == "other-role":
            peer.data["role_ceiling_ref"] = removed
    elif fault == "changed":
        (peer.root / name).write_bytes(b"other")
        peer.sources[0] = reference(peer.root / name)
    elif fault in ("outside", "zip"):
        peer.origins[name] = (str(peer.root / "outside" / name), str(peer.root / name)) if (
            fault == "outside") else (str(peer.root / name), str(peer.root / "a.zip" / name))
    elif fault == "editable":
        (peer.root / "ne-1.0.dist-info" / "RECORD").rename(peer.root / "ignored")
    else:
        extra = peer.root / "extra"
        extra.write_bytes(b"x")
        peer.sources.append(reference(extra))
        peer.save()
        owner = peer.open()
        extra.write_bytes(b"y")
        with refusal(*UNPROTECTED):
            owner.prove_current()
        return
    peer.save()
    with refusal(*UNPROTECTED):
        peer.open()
    peer.released()
    assert not peer.requests


@pytest.mark.parametrize("fault", ["peer-uid", "direction"])
def test_descriptor_facts(peer, monkeypatch, fault):
    # The readback of the peer agrees with each fault, so only the descriptor check can refuse.
    if fault == "peer-uid":
        peer.control.uid += 1
        uids, *rest = peer.facts(peer.pid)
        monkeypatch.setattr(binding, "_peer_facts", lambda pid: ([str(peer.uid + 1)] * 4, *rest))
    else:
        both = os.fdopen(os.open(f"/proc/self/fd/{peer.reader.fileno()}", os.O_RDWR), "r+b", buffering=0)
        peer.stack.enter_context(both)
        peer.reader.close()
        peer.reader = both
    with refusal(*UNPROTECTED):
        peer.open()
    peer.released()
    assert not peer.requests


@pytest.mark.parametrize("fault", ["uid", "namespace", "program", "stdin", "stdout", "inheritable"])
def test_readback(peer, monkeypatch, fault):
    owner = peer.open()
    facts = list(peer.facts(peer.pid))
    if fault == "inheritable":
        os.set_inheritable(peer.reader.fileno(), True)
    else:
        index = ("uid", "namespace", "host", "program", "stdin", "stdout").index(fault)
        facts[index] = facts[0][:3] + ["0"] if fault == "uid" else "other"
    monkeypatch.setattr(binding, "_peer_facts", lambda pid: facts)
    with refusal(*UNPROTECTED):
        owner.prove_current()
    assert not owner.closed and len(peer.requests) == 1


def test_peer_facts():
    if not authority.descriptor_supported():
        pytest.skip("Linux descriptor support required")
    namespace = os.stat("/proc/self/ns/time").st_ino
    uids, *facts = binding._peer_facts(os.getpid())
    assert uids[:3] == [str(value) for value in os.getresuid()] and len(uids) == 4
    assert facts == [namespace, namespace, *(os.readlink(f"/proc/self/{name}") for name in ("exe", "fd/0", "fd/1"))]
    with pytest.raises(ValueError):
        binding._peer_facts(2 ** 31 - 1)


def test_checkout(boundary):
    with refusal(*UNPROTECTED):
        boundary.open()
    boundary.released()
    assert not boundary.requests


def test_local_failure(peer, monkeypatch):
    owner = peer.open()

    def unavailable(pid):
        raise OSError(MARKER)

    monkeypatch.setattr(binding, "_peer_facts", unavailable)
    with refusal("HOST_PROFILE_UNQUALIFIED", "host preflight is unavailable"):
        owner.exchange("pending_call", {})
    assert not owner.closed and len(peer.requests) == 1


def test_malformed_wire(peer):
    peer.reply = lambda request, reply: b"{!\n"
    with refusal("HOST_PROTOCOL_ERROR", "invalid host protocol frame"):
        peer.open()
    peer.released()


def test_preflight(peer, locks):
    owner = peer.open()
    for guard in locks:
        guard.requested.clear()
    peer.local_pid += 1
    try:
        for operation in (owner.close, owner.prove_current, lambda: owner.exchange("pending_call", {})):
            with refusal("STALE_INVOCATION", "runtime binding belongs to another host process"):
                operation()
    finally:
        peer.local_pid -= 1
    assert not any(guard.requested.is_set() for guard in locks)
    owner.active_guard = object()
    with refusal(FORBIDDEN, "control IPC is forbidden inside a host fence"):
        owner.exchange("pending_call", {})
    owner.active_guard = None
    peer.host_ticks += 1
    with refusal("STALE_INVOCATION", "host process incarnation changed"):
        owner.exchange("start_initial", {})
    peer.host_ticks -= 1
    for method in ("start_initial", "bind_initial", "enroll_live", "describe", [], "pending_call"):
        with refusal(FORBIDDEN, "control method requires its owning operation"):
            owner.exchange(method, {}, schema=authority.CONTROL_SCHEMA if method == "pending_call"
                           else authority.LIVE_SCHEMA)
    assert not owner.closed and len(peer.requests) == 1


def scripts(live):
    for change in ({"id": True}, {"epoch": 18 if live else False}, {"nonce": MARKER},
                   {"schema": MARKER}, {"error": {}}, {"extra": MARKER}):
        yield change, MALFORMED
    roster = authority.LIVE_ERRORS if live else authority.CONTROL_ERRORS
    for code in [*sorted(roster), MARKER, []]:
        for effect in ("none", "possible", [MARKER]):
            expected = MALFORMED
            possible_only = live and code in ("START_UNKNOWN", "PUBLICATION_PENDING")
            if type(code) is str and code in roster and effect in ("none", "possible"):
                if effect == "possible" or not possible_only:
                    mapped = authority.LIVE_ERRORS[code] if live else "HOST_PROFILE_UNQUALIFIED"
                    expected = (UNKNOWN if effect == "possible" else mapped,
                                "protected runtime refused operation")
            yield {"error": {"code": code, "effect": effect}}, expected


def modified(reply, change):
    if change.get("error"):
        del reply["result"]
    return {**reply, **change}


@pytest.mark.parametrize("live, change, expected", [
    (live, change, expected) for live in (False, True) for change, expected in scripts(live)])
def test_replies(peer, live, change, expected):
    if live:
        owner = peer.open()
    peer.reply = lambda request, reply: modified(reply, change)
    with refusal(*expected) as caught:
        owner.exchange("pending_call", {}) if live else peer.open()
    assert MARKER not in str(caught.value)
    peer.released()


@pytest.mark.parametrize("change, expected", list(scripts(False)))
def test_legacy_replies(legacy_channels, change, expected):
    sock, reader, writer, path = legacy_channels[:4]
    with ExitStack() as stack:
        # Relay the real fixture reply through a second stream, changing only peer bytes.
        local, remote = socket.socketpair()
        stack.enter_context(remote)
        stack.enter_context(local)
        source = stack.enter_context(sock.makefile("rwb", buffering=0))
        relay = stack.enter_context(remote.makefile("rwb", buffering=0))

        class Proxy(socket.socket):
            def getpeername(self):
                return sock.getpeername()

        control = stack.enter_context(Proxy(fileno=local.fileno()))
        local.detach()

        def forward():
            source.write(relay.readline())
            relay.write(encode(modified(json.loads(source.readline()), change)))

        remote.settimeout(6)
        sock.settimeout(6)
        work = stack.enter_context(ThreadPoolExecutor(max_workers=1)).submit(forward)
        with pytest.raises(legacy.HostAuthorityError) as caught:
            legacy.OwnedHostBinding.from_owned_channels(control, reader, writer, path)
        work.result(7)
        assert (caught.value.code, caught.value.reason) == expected


def test_capacity(peer):
    owner = peer.open()
    for _ in range(MAX_CALLS - 1):
        owner.exchange("retire_call", {})
    with refusal("STALE_INVOCATION", "protected control is unavailable"):
        owner.exchange("pending_call", {})
    assert len(peer.requests) == MAX_CALLS
    peer.released()


class Lock:
    def __init__(self):
        self.lock = threading.RLock()
        self.requested = threading.Event()
        self.retiring = threading.Event()
        self.grant = lambda: None
        self.before = lambda: None

    def __enter__(self):
        self.retiring.set()
        self.requested.set()
        return self.lock.__enter__()

    def __exit__(self, *args):
        return self.lock.__exit__(*args)

    def acquire(self, **options):
        self.requested.set()
        self.before()
        if self.lock.acquire(**options):
            self.grant()
            return True
        return False

    def release(self):
        self.lock.release()


@pytest.fixture
def locks(monkeypatch):
    gate, lock = Lock(), Lock()
    available = iter((gate, lock))
    monkeypatch.setattr(binding, "RLock", lambda: next(available))
    return gate, lock


def test_fence_at_gate(peer, locks):
    owner = peer.open()
    gate, lock = locks
    with ThreadPoolExecutor(1) as pool:
        with gate.lock:
            gate.requested.clear()
            closing_owner = pool.submit(owner.close)
            assert gate.requested.wait(2) and not owner.closed
        closing_owner.result(3)
    peer.released()


def test_complete_reply_late(peer, locks, control, monkeypatch):
    clock = control[-1]
    monkeypatch.setattr(binding, "monotonic", clock.monotonic)
    grants = []

    def advance():
        grants.append(True)
        if len(grants) == 4:  # connect, send, receive, deliver
            clock.now += 10

    locks[0].grant = advance
    with refusal("HOST_PROTOCOL_TIMEOUT", "host protocol deadline expired"):
        peer.open()
    assert len(peer.requests) == 1
    peer.released()


@pytest.mark.parametrize("point", ["handle", "post-proof", "expired"])
def test_deadline(peer, monkeypatch, locks, point):
    now = time.monotonic()
    if point == "post-proof":
        monkeypatch.setattr(binding, "monotonic", lambda: now + (10 if peer.requests else 0))
    if point == "handle":
        def revoke():
            peer.owners[0].fenced = True
            return os.getpid()
        locks[1].grant = lambda: monkeypatch.setattr(binding, "getpid", revoke)
    expected = CLOSED if point == "handle" else TIMEOUT
    if point == "expired":
        owner = peer.open()
        expected = ("HOST_PROTOCOL_TIMEOUT", "host protocol deadline expired")
    with refusal(*expected):
        owner.exchange("pending_call", {}, 1) if point == "expired" else peer.open()
    peer.released()


@pytest.mark.parametrize("revoke", [False, True])
def test_serial(peer, locks, revoke):
    gate, lock = locks
    entered, resume = threading.Event(), threading.Event()

    def hold(request, reply):
        if request["id"] == 2:
            entered.set()
            assert resume.wait(5)
            if revoke:
                return None
        return reply

    owner = peer.open()
    peer.reply = hold
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(owner.exchange, "pending_call", {})
        try:
            assert entered.wait(3)
            lock.requested.clear()
            if revoke:
                owner.close()
                with refusal("HOST_PROTOCOL_ERROR", "invalid host protocol frame"):
                    first.result(3)
                with refusal(*CLOSED):
                    owner.exchange("retire_call", {})
                peer.released()
                return
            second = pool.submit(owner.exchange, "retire_call", {})
            assert lock.requested.wait(2) and len(peer.requests) == 2
        finally:
            resume.set()
        assert first.result(2) == second.result(2) == {}
        assert [request["id"] for request in peer.requests] == [1, 2, 3]


def test_queued_timeout(peer, locks):
    gate, lock = locks
    writer = peer.writer

    def fail_once():
        if not writer.closed:
            writer.close()
            raise OSError(MARKER)

    peer.writer = SimpleNamespace(fileno=writer.fileno, close=fail_once)
    owner = peer.open()
    lock.requested.clear()
    with ThreadPoolExecutor(1) as pool:
        with lock.lock:
            job = pool.submit(owner.exchange, "pending_call", {}, 1)
            assert lock.retiring.wait(2)
            assert owner.closed and not job.done() and peer.reader.closed and writer.closed
            assert peer.control.fileno() == -1 and NATIVE_IDENTITIES.owns_binding(owner)
        with refusal(*TIMEOUT):
            job.result(3)
    assert not NATIVE_IDENTITIES.owns_binding(owner)


@pytest.mark.parametrize("point", ["gate", "turn", "owner"])
def test_interrupt(peer, locks, monkeypatch, point):
    gate, lock = locks
    signal = KeyboardInterrupt()

    def interrupt():
        raise signal

    if point == "gate":
        gate.grant = interrupt
    if point == "owner":
        checks = [True]

        def check():
            if checks:
                checks.pop()
                interrupt()
            return os.getpid()

        lock.grant = lambda: monkeypatch.setattr(binding, "getpid", check)
    if point == "turn":
        owner = peer.open()
        gate.before = interrupt
    with pytest.raises(KeyboardInterrupt) as caught:
        owner.exchange("pending_call", {}) if point == "turn" else peer.open()
    assert caught.value is signal
    peer.released()
    check_gate_free(gate)
    check_gate_free(lock)


@pytest.mark.parametrize("fenced", [True, False])
def test_retirement(peer, fenced):
    calls, stream = [], peer.writer

    def fail():
        stream.close()
        if not calls:
            raise OSError(MARKER)

    peer.writer = SimpleNamespace(fileno=stream.fileno, close=fail)
    owner = peer.open()
    if fenced:
        owner.fenced = True

    def first():
        calls.append("first")
        owner.live_sessions.pop(1)
        raise KeyboardInterrupt

    def second():
        owner.live_sessions.pop(2)
        calls.append("second")

    owner.live_sessions.update({1: SimpleNamespace(invalidate=first),
                                2: SimpleNamespace(invalidate=second),
                                3: SimpleNamespace(invalidate=lambda: calls.append("third"))})
    with pytest.raises(KeyboardInterrupt):
        owner.close()
    assert stream.closed and peer.reader.closed and peer.control.fileno() == -1
    assert not NATIVE_IDENTITIES.owns_binding(owner)
    owner.close()
    owner.close()
    assert calls == ["first", "second", "third"]


def test_history(peer):
    owner = peer.open()
    for _ in range(2):
        with refusal(UNKNOWN, "canonical decision outcome is unresolved"):
            owner.decision_history_unknown()
        peer.released()
    assert len(peer.requests) == 1


def test_installed_authority():
    port = binding.HOST_AUTHORITY
    assert port.HostAuthority is authority.HostAuthority
    assert port.HostAuthorityError is authority.HostAuthorityError
    assert port.InitialReservationStale is authority.InitialReservationStale
    assert port.ReservedEnrollment is authority.ReservedEnrollment
    assert port.InitialCreationGuard is authority.InitialCreationGuard
    assert port.HostInvocation is session.HostInvocation
    with pytest.raises(AttributeError):
        port.HostAuthority = object


NS = 10**9
FILES = ("aegis_core/team_lifecycle.py", "aegis_core/team_lifecycle_writers.py")
MISMATCH = "CANONICAL_CORRELATION_MISMATCH"
ONLY_NEW = (FORBIDDEN, "only a newly recorded INITIAL may bind")
UNCERTAIN = (UNKNOWN, "initial control outcome is unknown")
DUPLICATE = ("HOST_CALL_CONFLICT", "initial reservation was already attempted")
SPENT = ("HOST_CALL_CONFLICT", "initial binding was already attempted")


class Script:
    """Exercise the owner and real writers independently of socket scheduling."""

    def connect(self, stack, endpoint, pid, uid):
        stream, _ = pipes(stack)
        return SimpleNamespace(close=stream.close, fileno=lambda: -1 if stream.closed else stream.fileno()), self

    def __iter__(self):
        yield self.frame

    def write(self, raw):
        self.answer = json.loads(raw)

    def borrow(self, owner):
        self.peer.owners.append(owner)
        owner.control_io = self

    def exchange(self, request, deadline):
        self.frame, self.answer = encode(request), None
        self.peer.serve()
        if self.answer is None:
            raise authority.HostAuthorityError("HOST_PROTOCOL_ERROR", "invalid host protocol frame")
        return self.answer


def prepare(peer, monkeypatch):
    peer.process["boot_id"] = "00000000-0000-0000-0000-000000000001"
    peer.files.update({name: name.encode() for name in FILES})
    write_install(peer.root, files=peer.files)
    peer.origins.update({name: (str(peer.root / name),) * 2 for name in FILES})
    peer.data["canonical_root"] = str(peer.root / "canonical")
    peer.save()
    peer.plan = policy()
    del peer.plan["schema"], peer.plan["authority"]
    peer.plan["actors"]["operator-2"] = dict(peer.plan["actors"]["operator-1"], generation=2)
    peer.plan["successors"]["operator-1"] = "operator-2"
    peer.path_plan = peer.root / "plan"
    peer.path_plan.write_bytes(encode(peer.plan))
    peer.ref = reference(peer.path_plan)
    peer.expiry = time.monotonic_ns() + 60 * NS
    peer.change = lambda request, reply: reply

    def respond(request, reply):
        result = reply["result"]
        if request["method"] == "reserve_initial":
            peer.rows = [dict(schema="aegis.host-reservation-witness/v1",
                              channel_instance_sha256=authority.digest(peer.owner.channel_data),
                              approved_plan_sha256=peer.ref["sha256"], actor_cid=cid,
                              role=actor["role"], generation=actor["generation"],
                              profile_sha256=authority.digest(actor["profile"]), cap_seconds=actor["cap_seconds"],
                              reservation_sequence=i, expires_monotonic_ns=peer.expiry)
                         for i, (cid, actor) in enumerate(sorted(peer.plan["actors"].items()), 1)]
            result["reservations"] = peer.rows
        elif request["method"] == "bind_initial":
            assert peer.owner.active_guard is None
            assert not (peer.owner.canonical_root / ".write.lock").exists()
            result.update(actor_cid=request["params"]["initial"]["actor_cid"], state="bound")
        return peer.change(request, reply)

    peer.reply = respond
    monkeypatch.setattr(binding, "_lifecycle_origins", lambda: peer.origins)
    peer.owner = peer.open()
    return peer


class JournalPeer(Peer):
    def open(self):
        owner = binding.OwnedHostBinding.from_owned_channels(
            self.control, self.reader, self.writer, self.path, mailbox=self.mailbox)
        self.stack.callback(owner.close)
        return owner

    def methods(self):
        return [item["method"] for item in self.requests]

    def reserve(self):
        self.members = self.owner.reserve_initial(self.ref)
        return next(row for row in self.members if row.actor_cid == "root-1")

    def genesis(self, members):
        owner = self.owner
        return writers.ProtectedCanonicalEnrollmentWriter(
            owner.canonical_root, owner.authority, mailbox=self.mailbox, host_authority=binding.HOST_AUTHORITY
        ).initialize_reserved_genesis(owner, members, owner.approved_plan_ref)

    def snapshot(self):
        return writers.Lifecycle(self.owner.canonical_root, mailbox=self.mailbox).initial_bootstrap()

    def guard(self, member):
        return self.owner.authority.initial_creation_fence(self.owner, self.ref, member)

    def commit(self, guard, member):
        return writers.ProtectedCanonicalBootstrapWriter(
            self.owner.canonical_root, mailbox=self.mailbox, host_authority=binding.HOST_AUTHORITY
        ).commit_initial_creation(guard, member)


@contextmanager
def journal_boundary(tmp_path, monkeypatch, custody=True):
    if not authority.descriptor_supported():
        pytest.skip("Linux descriptor support required")
    with ExitStack() as stack:
        script = Script()
        host = script.peer = JournalPeer(tmp_path, stack, script.connect)
        if custody:
            host.mailbox = stack.enter_context(mailbox(make_store(tmp_path)))

        def stream_facts(owner, *, initialize=False):
            return ((host.control.fileno(), host.reader.fileno(), host.writer.fileno()), host.pid,
                    host.uid, 1, os.fstat(host.reader.fileno()).st_ino, os.fstat(host.writer.fileno()).st_ino)

        monkeypatch.setattr(binding.OwnedHostBinding, "_stream_facts", stream_facts)
        monkeypatch.setattr(binding, "process_identity", host.identity)
        monkeypatch.setattr(binding, "_peer_facts", host.facts)
        monkeypatch.setattr(binding, "protected_path", host.protection)
        monkeypatch.setattr(binding, "protected_bytes", host.read)
        monkeypatch.setattr(binding, "ControlIO", script.borrow)
        monkeypatch.setattr(binding, "_installation", lambda: (team_install_files.measure(tmp_path), host.origins))
        yield prepare(host, monkeypatch)


@pytest.fixture
def journal_peer(tmp_path, monkeypatch, owner_plane, request):
    with journal_boundary(tmp_path, monkeypatch, getattr(request, "param", True)) as host:
        yield host


@pytest.fixture
def enrolled(journal_peer):
    peer = journal_peer
    peer.target = peer.reserve()
    peer.genesis(peer.members)
    return peer


def test_reserve_plan(journal_peer, monkeypatch):
    peer, owner = journal_peer, journal_peer.owner
    assert owner.policy is owner.approved_plan_ref is owner.accepted_plan is owner.canonical_api is None
    assert owner.reservations == ()
    original = peer.ref.copy()
    member = peer.reserve()
    assert peer.methods() == ["describe", "reserve_initial"]
    assert peer.requests[-1] == dict(schema=authority.CONTROL_SCHEMA, epoch=17, nonce=peer.requests[0]["nonce"],
                                     id=2, method="reserve_initial", params={"approved_plan": original})
    assert owner.reservations is peer.members
    assert [r.actor_cid for r in peer.members] == sorted(peer.plan["actors"])
    assert all(type(r) is authority.ReservedEnrollment and r.belongs_to(owner) for r in peer.members)
    assert owner.canonical_api.validate_request is domain.validate_request
    assert owner.canonical_api.ProtectedCanonicalDecisionWriter is writers.ProtectedCanonicalDecisionWriter
    assert not owner.canonical_root.exists()
    channel = owner.channel_data
    peer.ref.clear()
    for item in (owner.plan_data, owner.approved_plan, owner.approved_plan_ref, member.witness):
        item.clear()
    for item in (owner.policy, owner.policy_data, owner.accepted_plan):
        item["actors"].clear()
    owner.channel_data["runtime_instance"].clear()
    assert owner.channel_witness == channel and owner.accepted_plan == peer.plan
    assert owner.plan_data == original and owner.policy == dict(peer.plan, schema=domain.POLICY, authority=[original])
    assert [r.witness for r in peer.members] == peer.rows
    monkeypatch.setattr(binding, "getpid", lambda: peer.pid)
    try:
        for read in (lambda: owner.policy, lambda: owner.approved_plan, lambda: owner.approved_plan_ref,
                     lambda: owner.accepted_plan, lambda: owner.policy_data, lambda: owner.plan_data,
                     lambda: owner.channel_data, lambda: owner.reservations, lambda: owner.canonical_api):
            with refusal("STALE_INVOCATION", "runtime binding belongs to another host process"):
                read()
    finally:
        monkeypatch.setattr(binding, "getpid", os.getpid)


def test_real_wire_bind(peer, monkeypatch, owner_plane):
    peer.mailbox = peer.stack.enter_context(mailbox(make_store(peer.root)))
    owner = prepare(peer, monkeypatch).owner
    members = owner.reserve_initial(peer.ref)
    writers.ProtectedCanonicalEnrollmentWriter(
        owner.canonical_root, owner.authority, mailbox=peer.mailbox, host_authority=binding.HOST_AUTHORITY
    ).initialize_reserved_genesis(owner, members, owner.approved_plan_ref)
    target = next(row for row in members if row.actor_cid == "root-1")
    assert owner.bind_initial(target).actor_cid == target.actor_cid
    assert [req["id"] for req in peer.requests] == [1, 2, 3]


@pytest.mark.parametrize("fault", ["missing", "swapped", "hash", "policy", "origin", "writer", "manifest",
                                   "rehash", "producer", "oversize", "fields"])
def test_protected_plan(journal_peer, fault):
    peer, owner = journal_peer, journal_peer.owner
    expected = UNPROTECTED
    if fault in ("rehash", "producer"):
        member = peer.reserve()
        path = peer.path_plan if fault == "rehash" else peer.root / FILES[1]
        path.write_bytes(path.read_bytes() + b" ")
        with refusal(*UNPROTECTED):
            with peer.guard(member):
                pytest.fail("guard accepted changed bytes")
        return
    if fault in ("missing", "policy"):
        expected = ("UNPROTECTED_DEPLOYMENT", "invalid protected plan")
        if fault == "missing":
            peer.ref["path"] += ".missing"
        else:
            peer.plan["actors"].clear()
            peer.path_plan.write_bytes(encode(peer.plan))
            peer.ref = reference(peer.path_plan)
    elif fault == "swapped":
        peer.path_plan.write_bytes(b"{}")
    elif fault == "hash":
        peer.ref["sha256"] = peer.sources[0]["sha256"]
    elif fault == "oversize":
        peer.ref["path"] = "a" * 4097
    elif fault == "fields":
        peer.ref["extra"] = MARKER
    else:
        expected = ("CANONICAL_API_UNAVAILABLE", UNPROTECTED[1])
        if fault == "manifest":
            (peer.root / FILES[1]).write_bytes(b"changed")
        else:
            name = FILES[int(fault == "writer")]
            peer.origins[name] = (str(peer.root / name), str(peer.root / "outside" / name))
    with refusal(*expected):
        peer.reserve()
    assert peer.methods() == ["describe"] and not owner.reservations
    peer.released()


@pytest.mark.parametrize("fault", ["count", "extra", "duplicate", "order", "missing-field", "cid",
                                   "schema", "role", "generation", "profile_sha256", "cap_seconds",
                                   "approved_plan_sha256", "channel_instance_sha256", "reservation_sequence",
                                   "expires_monotonic_ns", "reuse", "now"])
def test_reservation_rows(journal_peer, fault, monkeypatch):
    peer = journal_peer
    now = time.monotonic_ns()
    monkeypatch.setattr(binding, "monotonic_ns", lambda: now)

    def change(request, reply):
        rows = reply["result"]["reservations"]
        if fault == "count":
            rows.pop()
        elif fault == "extra":
            rows.append(rows[0])
        elif fault == "duplicate":
            rows[1] = dict(rows[0], reservation_sequence=2)
        elif fault == "order":
            rows.reverse()
        elif fault == "missing-field":
            del rows[-1]["actor_cid"]
        elif fault == "cid":
            rows[-1]["actor_cid"] = MARKER
        elif fault == "reuse":
            rows[-1]["reservation_sequence"] = rows[0]["reservation_sequence"]
        elif fault == "now":
            rows[-1]["expires_monotonic_ns"] = now
        else:
            rows[-1][fault] = True
        return reply

    peer.change = change
    expected = (MISMATCH, "reservation conflicts with protected plan")
    if fault in ("count", "extra", "duplicate", "order", "cid"):
        expected = (MISMATCH, UNPROTECTED[1])
    if fault == "missing-field":
        expected = ("HOST_PROTOCOL_ERROR", UNPROTECTED[1])
    with refusal(*expected):
        peer.reserve()
    assert peer.owner.reservations == () and peer.owner.policy is peer.owner.canonical_api is None
    peer.released()


@pytest.mark.parametrize("fault", ["completed", "lost", "overlap", "interrupt"])
def test_reserve_once(journal_peer, monkeypatch, fault):
    peer = journal_peer
    if fault == "overlap":
        entered, resume = threading.Event(), threading.Event()

        def pause(path, *args, **options):
            if str(path) == str(peer.path_plan):
                entered.set()
                assert resume.wait(5)
            return peer.read(path, *args, **options)

        monkeypatch.setattr(binding, "protected_bytes", pause)
        with ThreadPoolExecutor(1) as pool:
            first = pool.submit(peer.reserve)
            try:
                assert entered.wait(3)
                with refusal(*DUPLICATE):
                    peer.reserve()
                peer.released()
            finally:
                resume.set()
            with refusal(*CLOSED):
                first.result(3)
        assert peer.methods() == ["describe"]
        return
    if fault == "completed":
        peer.reserve()
    else:
        def lose(request, reply):
            if fault == "interrupt":
                raise KeyboardInterrupt
        peer.change = lose
        with pytest.raises(KeyboardInterrupt) if fault == "interrupt" else refusal(
                "HOST_PROTOCOL_ERROR", "invalid host protocol frame"):
            peer.reserve()
        assert not peer.owner.reservations
        peer.released()
    with refusal(*DUPLICATE):
        peer.reserve()
    assert peer.methods() == ["describe", "reserve_initial"]
    peer.released()


def test_genesis(journal_peer):
    peer = journal_peer
    peer.reserve()
    with pytest.raises(writers.CanonicalGenesisError) as caught:
        peer.genesis(peer.members[:-1])
    assert caught.value.code == "HOST_AUTHORITY_REFUSED" and not peer.owner.canonical_root.exists()
    receipt = peer.genesis(peer.members)
    assert receipt["policy_sha256"] == domain.digest(peer.owner.policy)
    before = peer.snapshot()
    assert before["genesis_receipt"]["sequence"] == 1 and before["creations"] == []
    with pytest.raises(writers.CanonicalGenesisError) as caught:
        peer.genesis(peer.members)
    assert caught.value.code == "ROOT_ALREADY_EXISTS" and peer.snapshot() == before


def check_initial(owner, member, requests, snapshot):
    creation, = snapshot["creations"]
    receipt = creation["receipt"]
    assert receipt["sequence"] == 2 and receipt["execution_enabled"] is False
    witness = member.witness
    expected = {k: v for k, v in witness.items() if k not in (
        "schema", "reservation_sequence", "expires_monotonic_ns")}
    expected.update(policy_sha256=authority.digest(owner.policy), reservation_witness_sha256=authority.digest(witness),
                    genesis_event_sha256=snapshot["genesis_receipt"]["event_sha256"],
                    initial_event_id=receipt["event_id"], initial_sequence=2,
                    initial_event_sha256=authority.digest(creation["envelope"]))
    assert [req["method"] for req in requests] == ["describe", "reserve_initial", "bind_initial"]
    assert [req["id"] for req in requests] == [1, 2, 3]
    assert all(req["nonce"] == requests[0]["nonce"] for req in requests)
    assert requests[-1]["params"]["initial"] == expected
    return expected


def test_bind(enrolled, monkeypatch):
    peer, member = enrolled, enrolled.target
    deadline = member.witness["expires_monotonic_ns"]
    monkeypatch.setattr(binding, "monotonic_ns", lambda: deadline - NS)
    context = peer.owner.bind_initial(member)
    expected = check_initial(peer.owner, member, peer.requests, peer.snapshot())
    assert type(context) is authority.BoundInitialEnrollment and context.reservation is member
    assert context.belongs_to(peer.owner) and context.epoch == peer.owner.epoch and context.nonce == peer.owner.nonce
    assert context.stage == member.stage == "bound" and member.bind_attempted
    context.initial.clear()
    assert context.initial == expected and context.deadline_ns == deadline
    assert peer.requests[-1]["params"]["deadline_monotonic_ns"] == deadline
    with refusal(*SPENT):
        peer.owner.bind_initial(member)
    assert len(peer.requests) == 3


legacy_journal = pytest.fixture(inspect.unwrap(initial_control_runtime))


@pytest.mark.parametrize("case", ["fresh", "successor", "recovered"])
def test_legacy_initial(legacy_journal, case):
    lifecycle, owner, members, ref, requests = legacy_journal
    cid = "fixture-operator-next" if case == "successor" else "fixture-root"
    member = next(row for row in members if row.actor_cid == cid)
    reader = lifecycle.Lifecycle(owner.canonical_root)
    if case == "fresh":
        assert owner.bind_initial(member).actor_cid == cid
        check_initial(owner, member, requests, reader.initial_bootstrap())
        return
    if case == "recovered":
        with owner.authority.initial_creation_fence(owner, ref, member) as guard:
            first = lifecycle.ProtectedCanonicalBootstrapWriter(owner.canonical_root).commit_initial_creation(
                guard, member)
        assert first["state"] == "recorded"
    with pytest.raises(legacy.HostAuthorityError) as caught:
        owner.bind_initial(member)
    assert (caught.value.code, caught.value.reason) == ONLY_NEW
    assert len(requests) == 2
    assert len(reader.initial_bootstrap()["creations"]) == int(case != "successor")


def test_member_and_recovery(enrolled):
    peer, owner, member = enrolled, enrolled.owner, enrolled.target
    for other in (member.witness, authority.ReservedEnrollment(RESERVATION_KEY, owner, member.witness)):
        with refusal(FORBIDDEN, "foreign owned reservation"):
            owner.bind_initial(other)
    successor = next(row for row in peer.members if row.actor_cid == "operator-2")
    with refusal(*ONLY_NEW):
        owner.bind_initial(successor)
    assert successor.stage == "refused" and not peer.snapshot()["creations"]
    with peer.guard(member) as guard:
        first = peer.commit(guard, member)
    assert first["state"] == "recorded"
    with refusal(*ONLY_NEW):
        owner.bind_initial(member)
    with peer.guard(member) as guard:
        second = peer.commit(guard, member)
    assert second["state"] == "recovered" and second["receipt"] == first["receipt"]
    creation, = peer.snapshot()["creations"]
    assert creation["receipt"] == first["receipt"] and len(peer.requests) == 2


@pytest.mark.parametrize("journal_peer", [False], indirect=True)
def test_no_custody(journal_peer):
    peer = journal_peer
    member = peer.reserve()
    with refusal("CANONICAL_API_UNAVAILABLE", "canonical producer is unavailable"):
        peer.owner.bind_initial(member)
    assert not member.bind_attempted and member.stage == "reserved"


def test_foreign_member(journal_peer, tmp_path_factory, monkeypatch):
    member = journal_peer.reserve()
    with journal_boundary(tmp_path_factory.mktemp("other-owner"), monkeypatch) as other:
        current = other.reserve()
        assert member.actor_cid == current.actor_cid
        with refusal(FORBIDDEN, "foreign owned reservation"):
            other.owner.bind_initial(member)
        assert not member.bind_attempted and not current.bind_attempted
        assert not other.owner.canonical_root.exists() and len(other.requests) == 2


def test_competing_binds(enrolled, monkeypatch):
    peer, member = enrolled, enrolled.target
    entered, resume = threading.Event(), threading.Event()

    def pause(path, *args, **options):
        if member.bind_attempted and not entered.is_set():
            entered.set()
            assert resume.wait(5)
        return peer.read(path, *args, **options)

    monkeypatch.setattr(binding, "protected_bytes", pause)
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(peer.owner.bind_initial, member)
        try:
            assert entered.wait(3)
            with refusal(*SPENT):
                peer.owner.bind_initial(member)
            assert member.stage == "reserved"
        finally:
            resume.set()
        assert first.result(3).stage == member.stage == "bound"
    check_initial(peer.owner, member, peer.requests, peer.snapshot())


@pytest.mark.parametrize("fault", ["unlock", "receipt", "interrupt", "late", "absent", "event",
                                   "possible", "unknown", "raised", "advice", "qualified", "effect"])
def test_publication(journal_peer, fault, monkeypatch):
    peer, owner = journal_peer, journal_peer.owner
    original, depth, releases = store_module.Store.lock, [], []

    @contextmanager
    def observe(*args, **kwargs):
        depth.append(True)
        try:
            with original(*args, **kwargs):
                yield
        finally:
            depth.pop()
        if not depth:
            releases.append(True)
            if fault == "unlock":
                raise OSError(MARKER)
            if fault == "interrupt":
                raise KeyboardInterrupt
            if fault == "late":
                monkeypatch.setattr(binding, "monotonic_ns", lambda: peer.expiry)

    expected = (MISMATCH, UNPROTECTED[1])
    if fault in ("unlock", "possible", "unknown", "raised"):
        expected = UNCERTAIN
    elif fault == "late":
        expected = ("HOST_PROTOCOL_TIMEOUT", "original initial deadline expired")
    elif fault in ("absent", "receipt", "event"):
        expected = (MISMATCH, {"absent": "original INITIAL row is unavailable", "receipt": "INITIAL receipt changed",
                               "event": "INITIAL result correlation changed"}[fault])

    class Bootstrap(writers.ProtectedCanonicalBootstrapWriter):
        def commit_initial_creation(self, guard, reservation):
            answer = super().commit_initial_creation(guard, reservation)
            if fault == "receipt":
                answer["receipt"]["sequence"] += 1
            elif fault == "event":
                answer["event_id"] = MARKER
            elif fault == "possible":
                return {"effect": "possible"}
            elif fault == "unknown":
                return {"state": "unknown"}
            elif fault == "raised":
                raise RuntimeError(MARKER)
            elif fault == "advice":
                answer["next_action"] = MARKER
            elif fault == "qualified":
                answer["native_qualified"] = 0
            elif fault == "effect":
                answer["effect"] = "none"
            return answer

    class Reader(writers.Lifecycle):
        def initial_bootstrap(self):
            snapshot = super().initial_bootstrap()
            if fault == "absent":
                snapshot["creations"].clear()
            return snapshot

    if fault not in ("unlock", "interrupt", "late"):
        monkeypatch.setattr(binding, "_CANONICAL", binding._CANONICAL._replace(
            ProtectedCanonicalBootstrapWriter=Bootstrap, Lifecycle=Reader))
    member = peer.reserve()
    peer.genesis(peer.members)
    monkeypatch.setattr(store_module.Store, "lock", observe)
    with pytest.raises(KeyboardInterrupt) if fault == "interrupt" else refusal(*expected):
        owner.bind_initial(member)
    assert releases and member.bind_attempted and len(peer.requests) == 2
    before = peer.snapshot()
    row, = before["creations"]
    assert row["receipt"]["sequence"] == 2
    if expected == UNCERTAIN or fault == "interrupt":
        peer.released()
        assert member.stage == "unknown"
    else:
        assert member.stage == "refused"
    with refusal(*(CLOSED if owner.closed else SPENT)):
        owner.bind_initial(member)
    assert peer.snapshot() == before


@pytest.mark.parametrize("fault", ["lost", "corrupt", "late", "interrupt", "deadline"])
def test_sent(enrolled, monkeypatch, fault):
    peer, member = enrolled, enrolled.target

    def respond(request, reply):
        if fault == "interrupt":
            raise KeyboardInterrupt
        if fault == "lost":
            return None
        if fault == "corrupt":
            reply["result"]["actor_cid"] = MARKER
        if fault == "late":
            monkeypatch.setattr(binding, "monotonic_ns", lambda: peer.expiry)
        if fault == "deadline":
            monkeypatch.setattr(binding, "monotonic", lambda: peer.expiry / NS)
        return reply

    peer.change = respond
    with pytest.raises(KeyboardInterrupt) if fault == "interrupt" else refusal(*UNCERTAIN):
        peer.owner.bind_initial(member)
    peer.released()
    assert member.stage == "unknown"
    before = peer.snapshot()
    check_initial(peer.owner, member, peer.requests, before)
    with refusal(*CLOSED):
        peer.owner.bind_initial(member)
    assert before == peer.snapshot() and len(peer.requests) == 3


@pytest.mark.parametrize("publishing", [False, True])
def test_guard_timeout(locks, enrolled, publishing, monkeypatch):
    peer, owner, member = enrolled, enrolled.owner, enrolled.target
    other = next(row for row in peer.members if row.actor_cid == "router-1")
    gate, lock = locks
    ready, proceed = threading.Event(), threading.Event()
    errors, guards = [], []
    exchange = binding.OwnedHostBinding._exchange

    def observe(self, method, params, deadline):
        assert self.active_guard is None
        guards.append(peer.guard(other))
        if publishing:
            def before():
                lock.before = lambda: None
                ready.set()
                assert proceed.wait(5)
            lock.before = before
            monkeypatch.setattr(binding, "monotonic", lambda: deadline)
        try:
            return exchange(self, method, params, deadline)
        except authority.HostAuthorityError as error:
            errors.append((error.code, error.reason))
            raise

    def respond(request, reply):
        lock.requested.clear()
        ready.set()
        assert lock.requested.wait(3)
        monkeypatch.setattr(binding, "monotonic", lambda: peer.expiry / NS)
        return reply

    def enter():
        with guards[0] as guard:
            return peer.commit(guard, other)

    monkeypatch.setattr(binding.OwnedHostBinding, "_exchange", observe)
    peer.change = respond
    with ThreadPoolExecutor(2) as pool:
        attempt = pool.submit(owner.bind_initial, member)
        assert ready.wait(3)
        if publishing:
            publish = store_module.Store.publish

            def after_append(store, *args, **options):
                publish(store, *args, **options)
                if not proceed.is_set():
                    lock.retiring.clear()
                    proceed.set()
                    assert lock.retiring.wait(3) and owner.closed and not attempt.done()
                    check_gate_free(gate)

            monkeypatch.setattr(store_module.Store, "publish", after_append)
            result = enter()
            assert (result["state"], result["effect"]) == ("unknown", "possible")
        else:
            queued = pool.submit(enter)
            with refusal("STALE_INVOCATION", "host guard is no longer current"):
                queued.result(4)
        with refusal(*UNCERTAIN):
            attempt.result(4)
    assert errors == [TIMEOUT] and member.stage == "unknown"
    assert len(peer.snapshot()["creations"]) == (2 if publishing else 1)
    assert len(peer.requests) == (2 if publishing else 3)
    peer.released()


def test_expired_new(enrolled, monkeypatch):
    peer, member = enrolled, enrolled.target
    now = member.witness["expires_monotonic_ns"]
    monkeypatch.setattr(binding, "monotonic_ns", lambda: now)
    monkeypatch.setattr(authority, "time", SimpleNamespace(monotonic_ns=lambda: now))
    with refusal(*ONLY_NEW):
        peer.owner.bind_initial(member)
    assert member.stage == "refused" and member.bind_attempted
    assert not peer.snapshot()["creations"] and len(peer.requests) == 2


@pytest.mark.parametrize("operation", ["reserve", "bind"])
def test_publication_revoked(locks, journal_peer, operation):
    peer, gate = journal_peer, locks[0]
    if operation == "bind":
        target = peer.reserve()
        peer.genesis(peer.members)

    def fence():
        gate.grant = lambda: None
        peer.owner.close()

    gate.grant = fence
    with refusal(*(CLOSED if operation == "reserve" else UNCERTAIN)):
        if operation == "reserve":
            peer.reserve()
        else:
            peer.owner.bind_initial(target)
    peer.released()
    if operation == "reserve":
        assert not peer.owner.reservations
    else:
        assert target.stage == "unknown" and len(peer.snapshot()["creations"]) == 1


def test_admission_timeout(enrolled, monkeypatch):
    peer, member = enrolled, enrolled.target
    now = time.monotonic_ns()
    ticks = iter((now, now + 6 * NS))
    monkeypatch.setattr(binding, "monotonic_ns", lambda: next(ticks, now))
    with refusal("HOST_PROTOCOL_TIMEOUT", "original initial deadline expired"):
        peer.owner.bind_initial(member)
    assert not member.bind_attempted and not peer.snapshot()["creations"]
    assert peer.owner.bind_initial(member).stage == "bound"


def test_plan_read_once(journal_peer, monkeypatch):
    peer = journal_peer
    supplied = peer.ref.copy()
    reads = []

    def read(path, *args, **kwargs):
        data = peer.read(path, *args, **kwargs)
        if str(path) == str(peer.path_plan):
            reads.append(data)
            if len(reads) == 1:
                supplied.clear()
        return data

    monkeypatch.setattr(binding, "protected_bytes", read)
    peer.owner.reserve_initial(supplied)
    assert len(reads) == 3  # Checked input and the two exchange proofs.
    assert peer.owner.approved_plan == reference(peer.path_plan)
    assert peer.owner.accepted_plan == peer.plan


def test_fixed_custody(enrolled):
    with pytest.raises(AttributeError):
        enrolled.owner.mailbox = object()
    assert enrolled.owner.mailbox is enrolled.mailbox
    enrolled.owner.close()
    assert enrolled.snapshot()["creations"] == []


def test_reserve_expired_at_gate(locks, journal_peer, monkeypatch):
    peer = journal_peer
    locks[0].grant = lambda: monkeypatch.setattr(binding, "monotonic_ns", lambda: peer.expiry)
    with refusal(MISMATCH, "reservation conflicts with protected plan"):
        peer.reserve()
    assert peer.owner.reservations == ()
    peer.released()
