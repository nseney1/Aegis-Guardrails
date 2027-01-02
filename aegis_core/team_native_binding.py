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
from contextlib import ExitStack, contextmanager, suppress
from os import getpid
from pathlib import Path
from threading import RLock
from time import monotonic, monotonic_ns
from typing import Callable, NamedTuple

from aegis_core import storage_confined, team_install_files
from aegis_core import team_lifecycle, team_lifecycle_writers as writers
from aegis_core import team_native_authority, team_native_keys, team_native_wire
from aegis_core.team_mailbox import Mailbox
from aegis_core.team_mailbox_index import Index
from aegis_core.team_native_authority import (
    CONTROL_ERRORS, CONTROL_SCHEMA, LIVE_ERRORS, LIVE_SCHEMA, ControlIO, HostAuthority,
    BoundInitialEnrollment, InitialCreationGuard, InitialReservationStale, ReservedEnrollment,
    descriptor_supported, digest, fields, json_bytes, process_identity, protected_bytes,
    protected_path, require, same_data, sha, uint,
)
from aegis_core.team_native_keys import BOUND_INITIAL_KEY, GUARD_KEY, LIVE_KEY, NATIVE_IDENTITIES, RESERVATION_KEY
from aegis_core.team_native_session import HostInvocation
from aegis_core.team_native_wire import HostAuthorityError, MAX_CALLS, MAX_FRAME_BYTES, MAX_WAIT_SECONDS

__all__ = ["HOST_AUTHORITY", "OwnedHostBinding"]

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
_NS = 10**9
_INITIAL_TIMEOUT = ("HOST_PROTOCOL_TIMEOUT", "original initial deadline expired")
_UNAVAILABLE = ("CANONICAL_API_UNAVAILABLE", "canonical producer is unavailable")
_MISMATCH = "CANONICAL_CORRELATION_MISMATCH"
_UNKNOWN = "PROVIDER_OUTCOME_UNKNOWN"
_PLAN_KEYS = ("source", "actors", "current", "successors")
_FACTS = ("actor_cid", "role", "generation", "profile_sha256", "cap_seconds",
          "approved_plan_sha256", "channel_instance_sha256")
_LIFECYCLE_FILES = ("aegis_core/team_lifecycle.py", "aegis_core/team_lifecycle_writers.py")


class _HostPort(NamedTuple):
    HostAuthority: type
    ReservedEnrollment: type
    InitialCreationGuard: type
    HostAuthorityError: type
    InitialReservationStale: type
    HostInvocation: type


class _CanonicalPort(NamedTuple):
    ProtectedCanonicalEnrollmentWriter: type
    ProtectedCanonicalBootstrapWriter: type
    ProtectedCanonicalDecisionWriter: type
    Lifecycle: type
    validate_request: Callable


HOST_AUTHORITY = _HostPort(HostAuthority, ReservedEnrollment, InitialCreationGuard,
                           HostAuthorityError, InitialReservationStale, HostInvocation)
_CANONICAL = _CanonicalPort(writers.ProtectedCanonicalEnrollmentWriter,
                            writers.ProtectedCanonicalBootstrapWriter,
                            writers.ProtectedCanonicalDecisionWriter,
                            writers.Lifecycle, team_lifecycle.validate_request)


class _Enrollment(NamedTuple):
    members: tuple = ()
    policy: dict | None = None
    reference: dict | None = None
    api: _CanonicalPort | None = None


def _lifecycle_origins():
    return {_LIFECYCLE_FILES[0]: (team_lifecycle.__file__, team_lifecycle.__spec__.origin),
            _LIFECYCLE_FILES[1]: (writers.__file__, writers.__spec__.origin)}


@contextmanager
def _deadline_lock(lock, deadline, *, initial=False):
    timeout = _INITIAL_TIMEOUT if initial else _TIMEOUT
    left = (deadline - monotonic_ns()) / _NS if initial else deadline - monotonic()
    require(left > 0, *timeout)
    try:
        require(lock.acquire(timeout=left), *timeout)
        require((monotonic_ns() if initial else monotonic()) < deadline, *timeout)
        yield
    finally:
        # As in the transport, an interrupt may follow the grant immediately.
        with suppress(RuntimeError):
            lock.release()


def _check_rows(result, actors, channel_hash, plan_hash):
    fields(result, {"reservations"}, "HOST_PROTOCOL_ERROR")
    rows = result["reservations"]
    require(type(rows) is list and len(rows) == len(actors), _MISMATCH)
    sequences = set()
    names = set(_FACTS) | {"schema", "reservation_sequence", "expires_monotonic_ns"}
    for cid, row in zip(sorted(actors), rows):
        fields(row, names, "HOST_PROTOCOL_ERROR")
        require(same_data(row["actor_cid"], cid), _MISMATCH)
        actor = actors[cid]
        sequence, expiry = row["reservation_sequence"], row["expires_monotonic_ns"]
        expected = dict(schema="aegis.host-reservation-witness/v1", actor_cid=cid,
                        channel_instance_sha256=channel_hash, approved_plan_sha256=plan_hash,
                        role=actor["role"], generation=actor["generation"],
                        profile_sha256=digest(actor["profile"]), cap_seconds=actor["cap_seconds"])
        require(all(same_data(row[k], v) for k, v in expected.items())
                and uint(sequence) and sequence not in sequences
                and uint(expiry) and expiry > monotonic_ns(),
                _MISMATCH, "reservation conflicts with protected plan")
        sequences.add(sequence)
    return rows


def _require_recorded(answer):
    # A damaged response cannot downgrade evidence of a possible publication.
    if isinstance(answer, dict) and (answer.get("state") == "unknown" or answer.get("effect") == "possible"):
        raise HostAuthorityError(_UNKNOWN, "INITIAL publication outcome is unknown")
    require(type(answer) is dict, _MISMATCH)
    names = {"schema", "state", "effect", "code", "reason", "actor_cid",
             "event_id", "receipt", "native_qualified"}
    if answer.get("code") is not None:
        names.add("next_action")
    fields(answer, names, _MISMATCH)
    state, code = answer["state"], answer["code"]
    require(answer["schema"] == "aegis.initial-creation-result/v1"
            and answer["native_qualified"] is False, _MISMATCH)
    if state == "refused":
        require(type(code) is str and code and type(answer["next_action"]) is str
                and answer["next_action"] and type(answer["reason"]) is str, _MISMATCH)
    else:
        require(code is None and answer["reason"] is None, _MISMATCH)
    require((state, answer["effect"]) in (("recorded", "canonical_initial_creation"),
                                          ("recovered", "none"), ("refused", "none")), _MISMATCH)
    require(state == "recorded", "ROLE_OPERATION_FORBIDDEN", "only a newly recorded INITIAL may bind")
    require(type(answer["receipt"]) is dict, _MISMATCH, "INITIAL receipt changed")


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
            self._snapshot = self._stream_facts(initialize=True)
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
        self._mailbox = mailbox
        self.fenced = self._retired = False
        self.active_guard = self.appserver = None
        self.live_sessions = {}
        self._reserved = False
        self._enrollment = _Enrollment()
        self._bound_initials = set()
        self._id = self._epoch = 0
        self._files = {}
        self._plan_path = None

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
        self._reference_bytes(value, maximum)
        return dict(value)

    def _reference_bytes(self, value, maximum):
        fields(value, {"path", "sha256"})
        path, expected = value["path"], value["sha256"]
        _check_path(path)
        require(sha(expected) and self._files.get(path, expected) == expected)
        raw = protected_bytes(path, self._owners, self._model_uid, maximum)
        require(hashlib.sha256(raw).hexdigest() == expected)
        # Concurrent proofs iterate a stable map, never one being extended.
        self._files = {**self._files, path: expected}
        return raw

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

    def _stream_facts(self, *, initialize=False):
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
        require(self._stream_facts() == self._snapshot)
        uids, peer_ns, host_ns, exe, stdin, stdout = _peer_facts(pid)
        require(uids == [str(uid)] * 4 and peer_ns == host_ns
                and exe == self._deployment["runtime_executable"]["path"]
                and stdin == f"pipe:[{write}]" and stdout == f"pipe:[{read}]")
        for path, expected in self._files.items():
            maximum = MAX_FRAME_BYTES if path == self._plan_path else _MAX_IMAGE
            raw = protected_bytes(path, self._owners, self._model_uid, maximum)
            require(hashlib.sha256(raw).hexdigest() == expected)
        require(self._stream_facts() == self._snapshot)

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
        self._channel = copy.deepcopy(channel)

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

    def _verify_lifecycle(self):
        try:
            origins = _lifecycle_origins()
            for name in _LIFECYCLE_FILES:
                path = str(self._package.root / name)
                require(origins.get(name) == (path, path))
                self._reference({"path": path, "sha256": self._installed.get(name)}, _MAX_IMAGE)
        except (OSError, ValueError, AttributeError, NameError):
            raise HostAuthorityError("CANONICAL_API_UNAVAILABLE", _UNPROTECTED[1]) from None

    def _initial_owner_current(self):
        self.require_owner_process()
        require(NATIVE_IDENTITIES.owns_binding(self) and not self.closed,
                "STALE_INVOCATION", "runtime binding is closed")

    def reserve_initial(self, approved_plan_ref):
        """Spend one attempt before reading the plan. Publish only a complete set."""
        self.require_owner_process()
        try:
            deadline = monotonic() + MAX_WAIT_SECONDS
            with _deadline_lock(self.lock, deadline):
                require(NATIVE_IDENTITIES.owns_binding(self) and not self.closed and not self._reserved,
                        "HOST_CALL_CONFLICT", "initial reservation was already attempted")
                self._reserved = True
            fields(approved_plan_ref, {"path", "sha256"})
            ref = dict(approved_plan_ref)
            plan = json_bytes(self._reference_bytes(ref, MAX_FRAME_BYTES))
            self._plan_path = ref["path"]
            fields(plan, set(_PLAN_KEYS))
            self._verify_lifecycle()
            policy = team_lifecycle.validate_policy({
                "schema": team_lifecycle.POLICY, "authority": [dict(ref)], **plan})
            result = self._exchange("reserve_initial", {"approved_plan": dict(ref)}, deadline)
            rows = _check_rows(result, policy["actors"], digest(self._channel), ref["sha256"])
            members = tuple(ReservedEnrollment(RESERVATION_KEY, self, row) for row in rows)
            expiry = min(row["expires_monotonic_ns"] for row in rows)
            snapshot = _Enrollment(members, copy.deepcopy(policy), ref, _CANONICAL)
            with _deadline_lock(self.lock, deadline), _deadline_lock(self.io_gate, deadline):
                self._initial_owner_current()
                require(monotonic() < deadline, *_TIMEOUT)
                require(monotonic_ns() < expiry, _MISMATCH, "reservation conflicts with protected plan")
                self._enrollment = snapshot
                return members
        except BaseException as error:
            self._cleanup_failure()
            if isinstance(error, HostAuthorityError):
                raise error from None
            if isinstance(error, (OSError, ValueError, OverflowError, KeyError)):
                raise HostAuthorityError("UNPROTECTED_DEPLOYMENT", "invalid protected plan") from None
            raise

    def _initial_projection(self, guard, reservation, expected_receipt=None):
        """Replay the original facts under a fresh canonical writer exclusion."""
        api = self.canonical_api
        require(api is not None, *_UNAVAILABLE)
        reader = api.Lifecycle(self.canonical_root, mailbox=self.mailbox)
        with reader.view(write=True) as fds:
            guard.require_initial_identity_current(reservation)
            policy, state, _ = reader.replay(*fds)
            guard.require_initial_creation_current(reservation, policy, state, None)
            snapshot = reader.initial_bootstrap()
            original = next((row for row in snapshot["creations"]
                             if row["actor_cid"] == reservation.actor_cid), None)
            require(original is not None, _MISMATCH, "original INITIAL row is unavailable")
            guard.require_initial_creation_current(reservation, policy, state, original)
            receipt, witness = original["receipt"], reservation.witness
            if expected_receipt is not None:
                require(same_data(receipt, expected_receipt), _MISMATCH, "INITIAL receipt changed")
            role = witness["role"]
            require(state["current"].get(role) == policy["current"].get(role) == reservation.actor_cid,
                    "ROLE_OPERATION_FORBIDDEN", "INITIAL actor is no longer current")
            require(same_data(snapshot["genesis_receipt"], state["initial_bootstrap"]["genesis"]["receipt"]),
                    _MISMATCH, "original genesis correlation changed")
            initial = {key: witness[key] for key in _FACTS}
            initial.update(policy_sha256=digest(policy), reservation_witness_sha256=digest(witness),
                           genesis_event_sha256=snapshot["genesis_receipt"]["event_sha256"],
                           initial_event_id=receipt["event_id"], initial_sequence=receipt["sequence"],
                           initial_event_sha256=receipt["event_sha256"])
            guard.require_initial_identity_current(reservation)
            return initial

    def _admit_initial(self, reservation, deadline):
        require(type(reservation) is ReservedEnrollment and reservation.belongs_to(self)
                and any(reservation is member for member in self.reservations),
                "ROLE_OPERATION_FORBIDDEN", "foreign owned reservation")
        with _deadline_lock(self.lock, deadline, initial=True):
            self._initial_owner_current()
            require(not reservation.bind_attempted, "HOST_CALL_CONFLICT",
                    "initial binding was already attempted")
            require(self.canonical_api is not None and isinstance(self.mailbox, (Mailbox, Index)),
                    *_UNAVAILABLE)
            reservation.bind_attempted = True

    def bind_initial(self, reservation):
        """Bind exactly one newly recorded intent. A receipt cannot authorize retry."""
        self._initial_owner_current()
        deadline = monotonic_ns() + MAX_WAIT_SECONDS * _NS
        self._admit_initial(reservation, deadline)
        sent = writing = False
        try:
            with InitialCreationGuard(GUARD_KEY, self, self.plan_data, reservation,
                                      deadline_ns=deadline) as guard:
                writer = self.canonical_api.ProtectedCanonicalBootstrapWriter(
                    self.canonical_root, mailbox=self.mailbox, host_authority=HOST_AUTHORITY)
                writing = True
                answer = writer.commit_initial_creation(guard, reservation)
                writing = False
                _require_recorded(answer)
                initial = self._initial_projection(guard, reservation, answer["receipt"])
                require(answer["actor_cid"] == initial["actor_cid"]
                        and answer["event_id"] == initial["initial_event_id"],
                        _MISMATCH, "INITIAL result correlation changed")
                deadline = min(deadline, reservation.witness["expires_monotonic_ns"])
                reservation.stage = "binding"
            require(monotonic_ns() < deadline, *_INITIAL_TIMEOUT)
            sent = True
            result = self._exchange("bind_initial", {"deadline_monotonic_ns": deadline,
                                                     "initial": initial}, deadline / _NS)
            fields(result, {"actor_cid", "state"}, "HOST_PROTOCOL_ERROR")
            require(result["actor_cid"] == reservation.actor_cid and result["state"] == "bound",
                    "HOST_PROTOCOL_ERROR", "invalid initial binding reply")
            with _deadline_lock(self.lock, deadline, initial=True), \
                    _deadline_lock(self.io_gate, deadline, initial=True):
                self._initial_owner_current()
                context = BoundInitialEnrollment(BOUND_INITIAL_KEY, self, reservation, initial, deadline)
                require(monotonic_ns() < deadline, *_INITIAL_TIMEOUT)
                self._bound_initials.add(context)
                reservation.stage = "bound"
                return context
        except BaseException as error:
            # The writer reports every failure that it knows. Anything it raises may follow the append.
            unknown = (sent or writing
                       or (isinstance(error, HostAuthorityError) and error.code == _UNKNOWN))
            reservation.stage = "unknown" if unknown else "refused"
            if unknown or not isinstance(error, Exception):
                self._cleanup_failure()
            if unknown and isinstance(error, Exception):
                raise HostAuthorityError(_UNKNOWN, "initial control outcome is unknown") from None
            if isinstance(error, HostAuthorityError):
                raise error from None
            if isinstance(error, (OSError, ValueError, KeyError, OverflowError)):
                raise HostAuthorityError(*_UNAVAILABLE) from None
            raise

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
    def mailbox(self):
        self.require_owner_process()
        return self._mailbox

    @property
    def channel_data(self):
        self.require_owner_process()
        return copy.deepcopy(self._channel)

    channel_witness = channel_data

    @property
    def policy_data(self):
        self.require_owner_process()
        return copy.deepcopy(self._enrollment.policy)

    policy = policy_data

    @property
    def plan_data(self):
        self.require_owner_process()
        return copy.deepcopy(self._enrollment.reference)

    approved_plan = approved_plan_ref = plan_data

    @property
    def accepted_plan(self):
        policy = self.policy_data
        return None if policy is None else {key: policy[key] for key in _PLAN_KEYS}

    @property
    def reservations(self):
        self.require_owner_process()
        return self._enrollment.members

    @property
    def canonical_api(self):
        self.require_owner_process()
        return self._enrollment.api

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
