# SPDX-License-Identifier: Apache-2.0
"""Verify and own a protected host channel. A witness alone grants no authority."""
from __future__ import annotations

import copy
import hashlib
import math
import os
import socket
import stat
import struct
from contextlib import ExitStack, suppress
from os import getpid
from pathlib import Path
from threading import RLock
from time import monotonic

from aegis_core import storage_confined, team_install_files
from aegis_core import team_native_authority, team_native_keys, team_native_wire
from aegis_core.team_native_authority import (
    CONTROL_ERRORS, CONTROL_SCHEMA, LIVE_ERRORS, LIVE_SCHEMA, ControlIO, HostAuthority,
    descriptor_supported, digest, fields, json_bytes, process_identity, protected_bytes,
    protected_path, require, same_data, sha, uint,
)
from aegis_core.team_native_keys import LIVE_KEY, NATIVE_IDENTITIES
from aegis_core.team_native_wire import HostAuthorityError, MAX_CALLS, MAX_FRAME_BYTES, MAX_WAIT_SECONDS

__all__ = ["OwnedHostBinding"]

_MAX_CLOSURE = 128
_MAX_IMAGE = 64 * MAX_FRAME_BYTES
_MAX_PATH = 4096
_MAX_STATUS = 65536
_UID_LIMIT = 1 << 32
_NONCE_BYTES = 32
_SOURCES = ("aegis_core/team_native_binding.py", "aegis_core/team_native_authority.py",
            "aegis_core/team_native_keys.py", "aegis_core/team_native_wire.py")
_TIMEOUT = ("HOST_PROTOCOL_TIMEOUT", "protected control deadline expired")
_INVALID = ("HOST_PROTOCOL_ERROR", "invalid protected control frame")
_UNPROTECTED = ("UNPROTECTED_DEPLOYMENT", "unprotected host deployment")


def _installation():
    return team_install_files.measure(), {
        _SOURCES[0]: (__file__, __spec__.origin),
        _SOURCES[1]: (team_native_authority.__file__, team_native_authority.__spec__.origin),
        _SOURCES[2]: (team_native_keys.__file__, team_native_keys.__spec__.origin),
        _SOURCES[3]: (team_native_wire.__file__, team_native_wire.__spec__.origin),
    }


def _peer_facts(pid):
    root = Path("/proc") / str(pid)
    with storage_confined.confined_file(Path("/proc"), (str(pid), "status")) as status:
        lines = status.read_bytes(_MAX_STATUS).splitlines()
    uids = [line.split()[1:] for line in lines if line.startswith(b"Uid:")]
    require(len(uids) == 1)
    return ([item.decode("ascii") for item in uids[0]], os.stat(root / "ns/time").st_ino,
            os.stat("/proc/self/ns/time").st_ino, os.readlink(root / "exe"),
            os.readlink(root / "fd/0"), os.readlink(root / "fd/1"))


def _check_path(value):
    require(type(value) is str and 0 < len(value) <= _MAX_PATH and "\x00" not in value)


def _protect_root(root, owners, model):
    require(root.is_absolute() and ".." not in root.parts)
    try:
        with storage_confined.open_directory(None, root, retain_ancestors=True) as held:
            info = protected_path(root, owners, model, directory=True)
            require(held.identity == (info.st_dev, info.st_ino))
            held.check()
    except storage_confined.ConfinedFileError as error:
        require(error.reason == "missing" and error.directory_stage == "open")
        protected_path(root.parent, owners, model, directory=True)


def _close_stream(stream):
    close = getattr(stream, "close", None)
    if callable(close):
        close()


def _close_all(streams):
    with ExitStack() as stack:
        for stream in reversed(streams):
            stack.callback(_close_stream, stream)


def _refuse_peer(error, schema):
    fields(error, {"code", "effect"}, "HOST_PROTOCOL_ERROR")
    code, effect = error["code"], error["effect"]
    live = schema == LIVE_SCHEMA
    require(type(code) is str and code in (LIVE_ERRORS if live else CONTROL_ERRORS)
            and type(effect) is str and effect in ("none", "possible"), *_INVALID)
    require(not live or code not in ("START_UNKNOWN", "PUBLICATION_PENDING")
            or effect == "possible", *_INVALID)
    refusal = LIVE_ERRORS[code] if live else "HOST_PROFILE_UNQUALIFIED"
    if effect == "possible":
        refusal = "PROVIDER_OUTCOME_UNKNOWN"
    raise HostAuthorityError(refusal, "protected runtime refused operation")


class OwnedHostBinding:
    """Own one revocable control socket and two private, unbuffered pipe streams."""

    def __init__(self):
        raise TypeError("use OwnedHostBinding.from_owned_channels")

    @classmethod
    def from_owned_channels(cls, runtime_control_socket, appserver_reader,
                            appserver_writer, protected_deployment_path, *, mailbox=None):
        require(cls is OwnedHostBinding, "ROLE_OPERATION_FORBIDDEN", "invalid binding factory")
        streams = runtime_control_socket, appserver_reader, appserver_writer
        try:
            self = object.__new__(cls)
            self._setup(streams, mailbox)
        except BaseException:
            with suppress(BaseException):
                _close_all(streams)
            raise
        try:
            require(descriptor_supported(), "UNSUPPORTED_HOST", "protected control requires Linux")
            self._nonce = os.urandom(_NONCE_BYTES).hex()
            self._load_deployment(protected_deployment_path)
            self._snapshot = self._descriptors(initialize=True)
            self._host_process = process_identity(self._host_pid)
            self._process = process_identity(self._snapshot[1])
            self.prove_current()
            ControlIO(self)
            self._describe()
            with self.io_gate:
                self._check_open()
                NATIVE_IDENTITIES.register_binding(LIVE_KEY, self)
                self._authority = HostAuthority(self)
            return self
        except BaseException as error:
            self._cleanup_failure()
            if isinstance(error, HostAuthorityError):
                raise error from None
            if isinstance(error, (OSError, ValueError, OverflowError, struct.error)):
                raise HostAuthorityError(*_UNPROTECTED) from None
            raise

    def _setup(self, streams, mailbox):
        self.io_gate = RLock()
        self.control_socket, self.reader, self.writer = streams
        self.control_io = None
        self.lock = RLock()
        self._host_pid = getpid()
        self.mailbox = mailbox
        self.fenced = self._retired = False
        self.active_guard = self.appserver = None
        self.live_sessions = {}
        self.policy_data = self.plan_data = self.canonical_api = None
        self.reservations = ()
        self._id = self._epoch = 0
        self._files = {}

    def _load_deployment(self, path):
        require(isinstance(path, (str, Path)), "UNPROTECTED_DEPLOYMENT",
                "deployment path must be text or Path")
        _check_path(str(path))
        self._deployment_path = Path(path)
        host = os.geteuid()
        # The file itself names the model's user, so no user is excluded yet: -1 is nobody's number.
        raw = protected_bytes(self._deployment_path, {0, host}, model_uid=-1, maximum=MAX_FRAME_BYTES)
        data = json_bytes(raw)
        fields(data, {"schema", "runtime_uid", "host_uid", "model_uid", "runtime_executable",
                      "host_source_closure", "canonical_root", "runtime_control_endpoint",
                      "role_ceiling_ref"})
        require(data["schema"] == "aegis.protected-host-deployment/v1" and data["host_uid"] == host)
        require(all(type(data[k]) is int and 0 <= data[k] < _UID_LIMIT
                    for k in ("host_uid", "runtime_uid", "model_uid")))
        require(data["model_uid"] not in (host, data["runtime_uid"]))
        self._deployment = data
        self._owners, self._model_uid = {0, host, data["runtime_uid"]}, data["model_uid"]
        self._files[str(self._deployment_path)] = hashlib.sha256(raw).hexdigest()
        self._reference(data["runtime_executable"], _MAX_IMAGE)
        self._reference(data["role_ceiling_ref"])
        self._verify_sources(data["host_source_closure"])
        _check_path(data["canonical_root"])
        _check_path(data["runtime_control_endpoint"])
        _protect_root(self.canonical_root, self._owners, self._model_uid)
        protected_path(data["runtime_control_endpoint"], self._owners, self._model_uid, socket_path=True)

    def _reference(self, value, maximum=MAX_FRAME_BYTES):
        fields(value, {"path", "sha256"})
        path, expected = value["path"], value["sha256"]
        _check_path(path)
        require(sha(expected) and self._files.get(path, expected) == expected)
        raw = protected_bytes(path, self._owners, self._model_uid, maximum)
        require(hashlib.sha256(raw).hexdigest() == expected)
        self._files[path] = expected
        return dict(value)

    def _verify_sources(self, closure):
        require(type(closure) is list and 0 < len(closure) <= _MAX_CLOSURE)
        paths = [self._reference(ref, _MAX_IMAGE)["path"] for ref in closure]
        require(paths == sorted(set(paths)))
        self._sources = frozenset(paths)
        try:
            self._package, origins = _installation()
        except (team_install_files.InstallRefusal, AttributeError, NameError):
            raise HostAuthorityError(*_UNPROTECTED) from None
        require(self._package.manifest)
        self._installed = {row.name: row.sha256 for row in self._package.files}
        for name in _SOURCES:
            path = str(self._package.root / name)
            require(origins.get(name) == (path, path) and path in self._sources
                    and self._installed.get(name) == self._files[path])

    def _descriptors(self, *, initialize=False):
        import fcntl

        with self.io_gate:
            self._check_open()
            control = self.control_socket
            require(isinstance(control, socket.socket) and control.family == socket.AF_UNIX
                    and control.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
                    and control.getpeername() == self._deployment["runtime_control_endpoint"])
            streams = control, self.reader, self.writer
            require(all(callable(getattr(s, "fileno", None)) and callable(getattr(s, "close", None))
                        for s in streams))
            fds = tuple(s.fileno() for s in streams)
            require(all(type(fd) is int and fd >= 0 for fd in fds) and len(set(fds)) == 3)
            for fd in fds:
                if initialize:
                    os.set_inheritable(fd, False)
                require(not os.get_inheritable(fd))
            sock, read, write = map(os.fstat, fds)
            require(stat.S_ISSOCK(sock.st_mode) and stat.S_ISFIFO(read.st_mode)
                    and stat.S_ISFIFO(write.st_mode) and read.st_ino != write.st_ino
                    and fcntl.fcntl(fds[1], fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
                    and fcntl.fcntl(fds[2], fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY)
            pid, uid, _ = struct.unpack("3i", control.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            require(uid == self._deployment["runtime_uid"] and pid != self._host_pid)
            self._check_open()
            return fds, pid, uid, sock.st_ino, read.st_ino, write.st_ino

    def require_owner_process(self):
        require(getpid() == self._host_pid, "STALE_INVOCATION",
                "runtime binding belongs to another host process")

    def _check_open(self):
        require(not self.fenced, "STALE_INVOCATION", "runtime binding is closed")

    def prove_current(self):
        self.require_owner_process()
        self._check_open()
        try:
            self._readback()
        except HostAuthorityError:
            raise
        except (OSError, ValueError, OverflowError, struct.error):
            if not hasattr(self, "_authority"):
                raise HostAuthorityError(*_UNPROTECTED) from None
            raise HostAuthorityError("HOST_PROFILE_UNQUALIFIED", "host preflight is unavailable") from None

    def _readback(self):
        require(process_identity(self._host_pid) == self._host_process,
                "STALE_INVOCATION", "host process incarnation changed")
        _, pid, uid, _, read, write = self._snapshot
        require(process_identity(pid) == self._process)
        require(self._descriptors() == self._snapshot)
        uids, peer_ns, host_ns, exe, stdin, stdout = _peer_facts(pid)
        require(uids == [str(uid)] * 4 and peer_ns == host_ns
                and exe == self._deployment["runtime_executable"]["path"]
                and stdin == f"pipe:[{write}]" and stdout == f"pipe:[{read}]")
        for path, expected in self._files.items():
            raw = protected_bytes(path, self._owners, self._model_uid, _MAX_IMAGE)
            require(hashlib.sha256(raw).hexdigest() == expected)
        require(self._descriptors() == self._snapshot)

    def _describe(self):
        data = self._deployment
        expected = {
            "schema": "aegis.host-channel-witness/v1",
            "runtime_instance": self._process, "appserver_instance": self._process,
            "control_peer_instance": self._process,
            "read_pipe_inode": self._snapshot[4], "write_pipe_inode": self._snapshot[5],
            "deployment_sha256": self._files[str(self._deployment_path)],
            "runtime_executable_sha256": data["runtime_executable"]["sha256"],
            "host_source_closure_sha256": digest(data["host_source_closure"]),
            "role_ceiling_sha256": data["role_ceiling_ref"]["sha256"]}
        result = self._exchange("describe", {})
        fields(result, {"channel_witness"}, "HOST_PROTOCOL_ERROR")
        channel = result["channel_witness"]
        fields(channel, set(expected) | {"epoch"}, "HOST_PROTOCOL_ERROR")
        require(same_data(channel, dict(expected, epoch=self._epoch)),
                "CANONICAL_CORRELATION_MISMATCH", "host witness conflicts with readback")
        self.channel_data = copy.deepcopy(channel)

    def exchange(self, method, params, deadline=None, *, schema=LIVE_SCHEMA):
        """Only the two session operations share this entry."""
        return self._exchange(method, params, deadline, schema=schema, session=True)

    def _exchange(self, method, params, deadline=None, *, schema=CONTROL_SCHEMA, session=False):
        self.require_owner_process()
        require(self.active_guard is None, "ROLE_OPERATION_FORBIDDEN",
                "control IPC is forbidden inside a host fence")
        if deadline is None:
            deadline = monotonic() + MAX_WAIT_SECONDS
        self.prove_current()
        if session:
            require(type(method) is str and method in ("pending_call", "retire_call")
                    and type(schema) is str and schema == LIVE_SCHEMA,
                    "ROLE_OPERATION_FORBIDDEN", "control method requires its owning operation")
        require(type(deadline) in (int, float) and 0 < deadline < math.inf,
                "ROLE_OPERATION_FORBIDDEN", "invalid original operation deadline")
        acquired = False
        try:
            now = monotonic()
            acquired = self.lock.acquire(timeout=max(0, min(deadline, now + MAX_WAIT_SECONDS) - now))
            require(acquired, *_TIMEOUT)
            require(not self.closed and self._id < MAX_CALLS,
                    "STALE_INVOCATION", "protected control is unavailable")
            self._id += 1
            reply = self.control_io.exchange({
                "schema": schema, "id": self._id, "epoch": self._epoch, "nonce": self._nonce,
                "method": method, "params": params}, deadline)
            self._correlate(reply, schema)
            self.prove_current()
            require(monotonic() < deadline, *_TIMEOUT)
            return reply["result"]
        except BaseException as error:
            self._cleanup_failure()
            if isinstance(error, HostAuthorityError):
                raise error from None
            raise
        finally:
            if acquired:
                self.lock.release()

    def _correlate(self, reply, schema):
        common = {"schema", "id", "epoch", "nonce"}
        require(reply.keys() in (common | {"result"}, common | {"error"})
                and reply["schema"] == schema and type(reply["id"]) is int
                and reply["id"] == self._id and reply["nonce"] == self._nonce
                and uint(reply["epoch"]) and (not self._epoch or self._epoch == reply["epoch"]),
                *_INVALID)
        self._epoch = reply["epoch"]
        if "error" in reply:
            _refuse_peer(reply["error"], schema)

    @property
    def epoch(self):
        return self._epoch

    @property
    def nonce(self):
        return self._nonce

    @property
    def closed(self):
        return self.fenced

    @property
    def owned_runtime(self):
        self.require_owner_process()
        return self

    @property
    def authority(self):
        self.require_owner_process()
        return self._authority

    @property
    def canonical_root(self):
        self.require_owner_process()
        return Path(self._deployment["canonical_root"])

    @property
    def channel_witness(self):
        self.require_owner_process()
        return copy.deepcopy(self.channel_data)

    def _cleanup_failure(self):
        # Cleanup is secondary to an operation already refusing or interrupted.
        with suppress(BaseException):
            self.close()

    def close(self):
        self.require_owner_process()
        try:
            with self.io_gate:
                self.fenced = True
                _close_all((self.control_socket, self.reader, self.writer))
        finally:
            with self.lock:
                if not self._retired:
                    try:
                        for session in tuple(self.live_sessions.values()):
                            session.invalidate()
                        self._retired = True
                    finally:
                        NATIVE_IDENTITIES.discard_binding(LIVE_KEY, self)

    def decision_history_unknown(self):
        if getpid() == self._host_pid:
            self._cleanup_failure()
        raise HostAuthorityError("PROVIDER_OUTCOME_UNKNOWN",
                                 "canonical decision outcome is unresolved") from None


NATIVE_IDENTITIES.bind_type("binding", OwnedHostBinding)
