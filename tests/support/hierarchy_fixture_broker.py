#!/usr/bin/env python3
"""Persistent, unauthenticated disposable fixture work; never a native service.

The canonical Operator owns admission/intent/association. This broker owns only
its fixed test processes. N2's caller deadline is not present on the wire:
timeout or disconnect can leave a possible late fixture start, never a retry.
"""
from __future__ import annotations

import argparse
import hashlib
import math
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time
import uuid

if __name__ == "__main__":
    # The provider and its fixed workers start with Python's isolated mode.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from aegis_core.storage_confined import ConfinedFileError, confined_file, descriptor_supported, read_checked_file  # noqa: E402
from aegis_core.team_mailbox_primitives import MailboxRefusal, bounded_tree, strict_json  # noqa: E402
from aegis_core.team_native_bridge import BridgeRefusal, process_supported, validate_process_provider  # noqa: E402
from tools.hierarchy_lifecycle import Lifecycle, active_seconds, provider_handle  # noqa: E402
from tools.hierarchy_mailbox import digest, encoded, parse_time, timestamp  # noqa: E402

__all__ = ["BrokerError", "call", "descriptor", "main", "serve", "supported"]

MAX_REQUEST = 768 * 1024
MAX_RESPONSE = 1024 * 1024
MAX_RECORD = 65536
FRAME_FIELDS = {"schema", "call_id", "method", "request", "request_sha256", "actor", "generation",
                "association", "association_sha256", "provider_handle", "reason"}
READY_FIELDS = {"schema", "provider", "endpoint_id", "socket", "lifecycle_root", "pid", "native_qualified"}
HOST_ERROR = "fixture broker requires POSIX waitid WNOWAIT"
ERROR_CODES = {"FIXTURE_UNSUPPORTED_HOST", "FIXTURE_INVALID_CONFIG", "FIXTURE_ENDPOINT_REUSED",
               "FIXTURE_ENDPOINT_UNAVAILABLE", "FIXTURE_FRAME_INVALID", "FIXTURE_FRAME_TOO_LARGE",
               "FIXTURE_CORRELATION_MISMATCH", "FIXTURE_STALE_ACTOR", "FIXTURE_HANDLE_MISMATCH",
               "FIXTURE_DEADLINE_EXPIRED", "FIXTURE_CAPACITY_REACHED", "FIXTURE_OUTCOME_UNKNOWN",
               "FIXTURE_SOCKET_TIMEOUT"}


class BrokerError(ValueError):
    """Closed public fixture diagnostic; never an authenticated refusal receipt."""

    def __init__(self, code):
        self.code = code
        super().__init__(HOST_ERROR if code == "FIXTURE_UNSUPPORTED_HOST" else code)


def check(condition, code="FIXTURE_FRAME_INVALID"):
    if not condition:
        raise BrokerError(code)


def supported():
    check(os.name == "posix" and hasattr(socket, "AF_UNIX") and all(hasattr(os, name) for name in
          ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT"))
          and hasattr(os, "stat") and hasattr(os, "supports_follow_symlinks")
          and os.stat in os.supports_follow_symlinks and descriptor_supported() and process_supported(),
          "FIXTURE_UNSUPPORTED_HOST")


def string(value, limit=256):
    return type(value) is str and 0 < len(value) <= limit and "\0" not in value


def single_line(value, limit=256):
    return string(value, limit) and value.splitlines() == [value]


def path_value(value):
    if isinstance(value, Path):
        value = str(value)
    check(single_line(value, 1024), "FIXTURE_INVALID_CONFIG")
    path = Path(value)
    check(path.is_absolute() and ".." not in path.parts and len(path.parts) <= 128,
          "FIXTURE_INVALID_CONFIG")
    try:
        check(len(value.encode("utf-8")) <= 1024, "FIXTURE_INVALID_CONFIG")
    except UnicodeError:
        raise BrokerError("FIXTURE_INVALID_CONFIG") from None
    return path


def parse(raw, limit):
    check(type(raw) is bytes)
    check(len(raw) <= limit, "FIXTURE_FRAME_TOO_LARGE")
    check(raw.endswith(b"\n") and raw.find(b"\n") == len(raw) - 1)
    try:
        return strict_json(raw, limit=limit)
    except MailboxRefusal:
        raise BrokerError("FIXTURE_FRAME_INVALID") from None


def wire(value, limit):
    try:
        bounded_tree(value, limit=limit - 1, ascii_strings=True)
    except MailboxRefusal as exc:
        code = "FIXTURE_FRAME_TOO_LARGE" if exc.reason == "too_large" else "FIXTURE_FRAME_INVALID"
        raise BrokerError(code) from None
    return encoded(value) + b"\n"


def frame(raw):
    value = parse(raw, MAX_REQUEST)
    check(type(value) is dict and set(value) == FRAME_FIELDS)
    check(value["schema"] == "aegis.fixture-process-call/v1")
    check(value["method"] in ("inspect", "submit", "observe", "cancel"))
    check(single_line(value["call_id"], 128) and single_line(value["actor"], 128))
    check(type(value["generation"]) is int and value["generation"] >= 1)
    check(type(value["request"]) is dict and type(value["request"].get("source")) is dict)
    check(single_line(value["request"].get("id"), 80) and single_line(value["request_sha256"], 64))
    handle = value["provider_handle"]
    check(handle is None or (type(handle) is dict and set(handle) == {"thread_id", "turn_id"}
                            and all(single_line(item) for item in handle.values())))
    if value["method"] == "inspect":
        check(value["association"] is None and value["association_sha256"] is None
              and handle is None and value["reason"] is None)
    else:
        association = value["association"]
        check(type(association) is dict and single_line(association.get("thread_id"))
              and single_line(value["association_sha256"], 64))
        if value["method"] == "cancel":
            check(handle is not None and string(value["reason"], 1024))
        else:
            check(value["reason"] is None)
    return value, wire(value, MAX_REQUEST)


def read_stream(stream, limit, deadline):
    chunks, total = [], 0
    while True:
        remaining = deadline - time.monotonic()
        check(remaining > 0, "FIXTURE_SOCKET_TIMEOUT")
        stream.settimeout(remaining)
        try:
            part = stream.recv(min(65536, limit + 1 - total))
        except socket.timeout as exc:
            raise BrokerError("FIXTURE_SOCKET_TIMEOUT") from exc
        if not part:
            break
        check(len(part) <= limit - total, "FIXTURE_FRAME_TOO_LARGE")
        chunks.append(part)
        total += len(part)
    return b"".join(chunks)


def _storage_refusal(error, fallback):
    if isinstance(error, ConfinedFileError) and error.reason == "unsupported":
        return BrokerError("FIXTURE_UNSUPPORTED_HOST")
    return BrokerError(fallback)


def ready(directory):
    try:
        value = parse(read_file(directory / "ready.json"), MAX_RECORD)
    except ConfinedFileError as exc:
        if exc.reason == "too_large":
            raise BrokerError("FIXTURE_FRAME_TOO_LARGE") from None
        code = "FIXTURE_INVALID_CONFIG" if exc.reason in {"unsafe", "invalid_path"} else "FIXTURE_ENDPOINT_UNAVAILABLE"
        raise _storage_refusal(exc, code) from None
    check(type(value) is dict and set(value) == READY_FIELDS, "FIXTURE_INVALID_CONFIG")
    check(value["schema"] == "aegis.fixture-broker-ready/v1" and value["provider"] == "fixture-broker"
          and single_line(value["endpoint_id"], 128) and value["socket"] == "broker.sock"
          and type(value["pid"]) is int and value["pid"] > 0
          and value["native_qualified"] is False, "FIXTURE_INVALID_CONFIG")
    path_value(value["lifecycle_root"])
    return value


def read_file(path):
    raw, _ = read_checked_file(path.parent, (path.name,), MAX_RECORD)
    return raw


def descriptor(directory, *, cwd, evidence_dir):
    """Return N2's existing closed fixture descriptor, never a trust grant."""
    directory = path_value(directory)
    supported()
    info = ready(directory)
    try:
        return validate_process_provider({
            "schema": "aegis.fixture-process-provider/v1", "mode": "fixture", "provider": info["provider"],
            "endpoint_id": info["endpoint_id"], "argv": [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                                                            "call", "--directory", str(directory)],
            "cwd": str(path_value(cwd)), "evidence_dir": str(path_value(evidence_dir)), "stop_grace": 0.02,
        })
    except BridgeRefusal:
        raise BrokerError("FIXTURE_INVALID_CONFIG") from None


def call(directory, raw_frame):
    """One short-lived bounded relay; no reconnect, resend or process ownership."""
    _, request_wire = frame(raw_frame)  # Reject malformed input before endpoint access.
    supported()
    directory = path_value(directory)
    endpoint = socket_path(directory)
    ready(directory)
    # Longer than the longest answer: a cancel waits for the worker and then reaps it.
    deadline = time.monotonic() + 2
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(max(0.001, deadline - time.monotonic()))
            stream.connect(endpoint)
            stream.sendall(request_wire)
            stream.shutdown(socket.SHUT_WR)
            response = parse(read_stream(stream, MAX_RESPONSE, deadline), MAX_RESPONSE)
    except (socket.timeout, TimeoutError):
        raise BrokerError("FIXTURE_SOCKET_TIMEOUT") from None
    except OSError:
        raise BrokerError("FIXTURE_ENDPOINT_UNAVAILABLE") from None
    if type(response) is dict and set(response) == {"error"}:
        check(type(response["error"]) is str and response["error"] in ERROR_CODES)
        raise BrokerError(response["error"])
    check(type(response) is dict and set(response) == FRAME_FIELDS | {"result"})
    check(wire({key: response[key] for key in FRAME_FIELDS}, MAX_REQUEST) == request_wire,
          "FIXTURE_CORRELATION_MISMATCH")
    return response


def write_json(path, value):
    raw = wire(value, MAX_RECORD)
    with confined_file(path.parent, (path.name,)) as output:
        output.publish_bytes(raw)


def reference(path, raw):
    return {"path": str(path), "sha256": hashlib.sha256(raw).hexdigest()}


def make_directory(path):
    with confined_file(path.parent, (path.name,)) as directory:
        os.mkdir(path.name, 0o700, dir_fd=directory.parent_fd)


def socket_path(directory):
    # AF_UNIX uses a pathname in the owner-selected endpoint directory. Record
    # content cannot supply a socket path or a lifecycle root to the client.
    endpoint = str(directory / "broker.sock")
    check(len(os.fsencode(endpoint)) <= 100, "FIXTURE_INVALID_CONFIG")
    return endpoint


class Work:
    """Transient OS ownership only; no authority/intent/resource replay store."""

    def __init__(self, directory, request):
        self.directory = directory
        self.handle = {"thread_id": request["association"]["thread_id"], "turn_id": uuid.uuid4().hex}
        self.process, self.terminal = None, None
        self.cancelled, self.uncertain = False, False
        self.proof = None

    def start(self, association_sha256, end, descendant):
        argv = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "worker",
                "--directory", str(self.directory), "--end", str(end)]
        if descendant:
            argv.append("--with-descendant")
        try:
            make_directory(self.directory)
            attempt = self.directory / "attempt.json"
            write_json(attempt, {"association_sha256": association_sha256,
                                 "provider_handle": self.handle, "fixture_only": True})
            self.proof = reference(attempt, read_file(attempt))
            with confined_file(self.directory, ("output",)) as output:
                fd = os.open("output", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=output.parent_fd)
                try:
                    self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=fd, stderr=fd,
                                                    close_fds=True, start_new_session=True)
                finally:
                    os.close(fd)
            spawned = self.directory / "spawned.json"
            write_json(spawned, {"pid": self.process.pid, "fixture_only": True})
            self.proof = reference(spawned, read_file(spawned))
        except (OSError, BrokerError, ConfinedFileError):
            # The reservation and any acquired process ownership survive partial setup.
            self.uncertain = True

    def ownership(self):
        # Popen is retained and never poll()/wait()ed before group cleanup.
        return os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def refresh(self):
        if self.process is None or self.process.returncode is not None:
            return
        try:
            exited = self.ownership()
        except OSError:
            self.uncertain = True
            self.process.stdin.close()
            return
        if exited is None:
            return
        receipt = self.directory / "finished.json"
        try:
            raw = read_file(receipt)
            value = parse(raw, MAX_RECORD)
            started = parse(read_file(self.directory / "started.json"), MAX_RECORD)
            valid = (type(value) is dict and set(value) == {"pid", "descendant_pid", "descendant_reaped",
                                                          "cancelled", "exit_code"}
                     and type(started) is dict and set(started) == {"pid", "descendant_pid"}
                     and type(value["pid"]) is int and value["pid"] == self.process.pid
                     and type(started["pid"]) is int and started["pid"] == self.process.pid
                     and (value["descendant_pid"] is None or type(value["descendant_pid"]) is int
                          and value["descendant_pid"] > 0 and value["descendant_pid"] != self.process.pid)
                     and value["descendant_pid"] == started["descendant_pid"]
                     and value["descendant_reaped"] is True and type(value["cancelled"]) is bool
                     and type(value["exit_code"]) is int and value["exit_code"] == exited.si_status)
        except (BrokerError, ConfinedFileError):
            valid = False
        if not valid:
            # A leader can exit with live descendants. Reserve its PID until
            # the group cleanup attempt, and retain UNKNOWN regardless of reap.
            self.uncertain = True
            self.stop()
            return
        try:
            code = self.reap()
        except (OSError, subprocess.TimeoutExpired):
            self.uncertain = True
            return
        phase = "cancelled" if value["cancelled"] else "passed" if code == 0 else "failed"
        self.terminal = (phase, code, reference(receipt, raw))

    def reap(self):
        try:
            return self.process.wait(timeout=0.2)
        finally:
            self.process.stdin.close()

    def stop(self):
        if self.process is None or self.terminal is not None or self.process.returncode is not None:
            return
        self.cancelled = True
        try:
            if self.ownership() is None:  # Signal only our unreaped direct child.
                try:
                    os.kill(self.process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass  # The leader can exit between waitid and delivery.
                # A loaded computer needs more than 0.2 seconds to end the worker and its child.
                end = time.monotonic() + 0.6
                while time.monotonic() < end and self.ownership() is None:
                    time.sleep(0.01)
            if self.ownership() is None or self.uncertain:
                self.uncertain = True
                # Keep the group leader unreaped until all signals are issued.
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.reap()
        except (OSError, subprocess.TimeoutExpired):
            self.uncertain = True
            self.process.stdin.close()

    def observation(self, association_sha256, fallback):
        self.refresh()
        phase, code, quiescent = "unknown" if self.uncertain else "cancel_requested" if self.cancelled else "running", None, False
        proof = self.proof or fallback
        if self.terminal is not None and not self.uncertain:
            phase, code, proof = self.terminal
            quiescent = True
        return {"association_sha256": association_sha256, "provider_state": phase, "provider_handle": self.handle,
                "exit_code": code, "evidence": [proof], "quiescent": quiescent}


class Broker:
    def __init__(self, directory, lifecycle_root, work_seconds, end, descendant, info, gates):
        self.directory, self.lifecycle_root = directory, lifecycle_root
        self.work_seconds, self.end, self.descendant, self.info = work_seconds, end, descendant, info
        self.gates = gates
        self.work = {}

    def context(self, request):
        try:
            policy, state = Lifecycle(self.lifecycle_root).load()
            row = state["requests"][request["request"]["id"]]
        except (OSError, ValueError, KeyError, RecursionError):
            raise BrokerError("FIXTURE_CORRELATION_MISMATCH") from None
        actor = policy["actors"].get(request["actor"])
        check(actor is not None and actor["role"] == "operator"
              and state["current"]["operator"] == request["actor"]
              and actor["generation"] == request["generation"], "FIXTURE_STALE_ACTOR")
        check(row["raw"]["sha256"] == request["request_sha256"]
              and encoded(row["request"]) == encoded(request["request"]), "FIXTURE_CORRELATION_MISMATCH")
        if request["method"] != "inspect":
            association = row.get("association")
            check(association is not None and encoded(association["value"]) == encoded(request["association"])
                  and association["sha256"] == request["association_sha256"] == digest(request["association"])
                  and association["value"]["provider"] == self.info["provider"]
                  and association["value"]["endpoint_id"] == self.info["endpoint_id"], "FIXTURE_CORRELATION_MISMATCH")
            known = provider_handle(row)
            if request["provider_handle"] is not None:
                check(known == request["provider_handle"], "FIXTURE_HANDLE_MISMATCH")
        return policy, state, row

    def handle(self, request):
        policy, state, row = self.context(request)
        method = request["method"]
        if method == "inspect":
            return {"qualified": True, "mode": "fixture", "source": request["request"]["source"],
                    "gates": {key: [self.gates] for key in ("source", "capability", "lease", "capacity", "observer", "job")},
                    "reason": "synthetic disposable fixture gates; no original job or native authority"}
        key = request["association_sha256"]
        work = self.work.get(key)
        if method == "submit" and work is None:
            association = request["association"]
            monotonic_now = time.monotonic()
            now = parse_time(timestamp())
            seconds = min(self.work_seconds, self.end - monotonic_now,
                          (parse_time(association["deadline"]) - now).total_seconds(),
                          (parse_time(association["authority_expires_at"]) - now).total_seconds())
            decisions = [d for d in state["decisions"] if d["request_id"] == association["authority"]]
            check(seconds > 0 and active_seconds(state, request["actor"], timestamp())
                  < policy["actors"][request["actor"]]["cap_seconds"], "FIXTURE_DEADLINE_EXPIRED")
            check(decisions and decisions[-1]["decision"] == "approve"
                  and digest(decisions[-1]) == association["decision_sha256"]
                  and row["terminal"] is None, "FIXTURE_CORRELATION_MISMATCH")
            check(len(self.work) < 32, "FIXTURE_CAPACITY_REACHED")
            # Memory reservation precedes launch. Failed/ambiguous launch remains
            # consumed here; no new submit queue or canonical record is created.
            work = Work(self.directory / ("work-" + key), request)
            self.work[key] = work
            work.start(key, monotonic_now + seconds, self.descendant)
        if work is None:
            return {"association_sha256": key, "provider_state": "unknown", "provider_handle": None,
                    "exit_code": None, "evidence": [self.gates], "quiescent": False}
        if request["provider_handle"] is not None:
            check(request["provider_handle"] == work.handle, "FIXTURE_HANDLE_MISMATCH")
        if method == "cancel":
            check(request["provider_handle"] == work.handle, "FIXTURE_HANDLE_MISMATCH")
            if not work.cancelled:
                work.stop()
        return work.observation(key, self.gates)


def serve(directory, lifecycle_root, *, work_seconds, lifetime_seconds, with_descendant=False):
    """Run only an explicitly test-owned, finite fixture instance."""
    for value, low, high in ((work_seconds, 0.05, 30), (lifetime_seconds, 1, 120)):
        check(type(value) in (int, float) and low <= value <= high, "FIXTURE_INVALID_CONFIG")
    check(type(with_descendant) is bool, "FIXTURE_INVALID_CONFIG")
    directory, lifecycle_root = path_value(directory), path_value(lifecycle_root)
    supported()
    endpoint = socket_path(directory)
    try:
        with confined_file(lifecycle_root, ("policy.json",)):
            pass  # Check the test-owned ledger root without creating it.
        make_directory(directory)
    except FileExistsError:
        raise BrokerError("FIXTURE_ENDPOINT_REUSED") from None
    except (OSError, ConfinedFileError) as exc:
        raise _storage_refusal(exc, "FIXTURE_INVALID_CONFIG") from None
    info = {"schema": "aegis.fixture-broker-ready/v1", "provider": "fixture-broker",
            "endpoint_id": "fixture-" + uuid.uuid4().hex, "socket": "broker.sock",
            "lifecycle_root": str(lifecycle_root), "pid": os.getpid(), "native_qualified": False}
    gates = directory / "fixture-gates.json"
    try:
        write_json(gates, {"schema": "aegis.synthetic-fixture-gates/v1", "native_qualified": False,
                           "original_job_binding": "unavailable"})
        proof = reference(gates, read_file(gates))
    except ConfinedFileError as exc:
        raise _storage_refusal(exc, "FIXTURE_ENDPOINT_UNAVAILABLE") from None
    end = time.monotonic() + lifetime_seconds
    broker = Broker(directory, lifecycle_root, work_seconds, end, with_descendant, info, proof)
    stopping = [False]

    def stop(_number, _frame):
        stopping[0] = True

    previous = {}
    try:
        for number in (signal.SIGTERM, signal.SIGINT):
            try:
                previous[number] = signal.signal(number, stop)
            except ValueError:
                raise BrokerError("FIXTURE_INVALID_CONFIG") from None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(endpoint)
            listener.listen(8)
            listener.settimeout(0.05)
            write_json(directory / "ready.json", info)
            while not stopping[0] and time.monotonic() < end:
                for work in broker.work.values():
                    work.refresh()
                try:
                    stream, _ = listener.accept()
                except socket.timeout:
                    continue
                with stream:
                    deadline = min(end, time.monotonic() + 0.5)
                    try:
                        request, _ = frame(read_stream(stream, MAX_REQUEST, deadline))
                        result = broker.handle(request)
                        output = wire({**request, "result": result}, MAX_RESPONSE)
                    except BrokerError as exc:
                        output = encoded({"error": exc.code}) + b"\n"
                    except OSError:
                        # Client read loss is confined to this connection.
                        continue
                    try:
                        # A cancel can use up the time for reading. The reply keeps a share of its own.
                        stream.settimeout(max(0.1, deadline - time.monotonic()))
                        stream.sendall(output)
                    except OSError:
                        # Reply loss never discards the actual owned workload.
                        pass
    except (OSError, ConfinedFileError) as exc:
        raise _storage_refusal(exc, "FIXTURE_ENDPOINT_UNAVAILABLE") from None
    finally:
        for work in broker.work.values():
            work.stop()
            work.refresh()
        for number, handler in previous.items():
            signal.signal(number, handler)
        # Keep the incarnation directory/socket as retired evidence. No rebind.


def worker(directory, end, with_descendant):
    """The only workload: bounded waiting and one fixed, nonescaping child."""
    cancelled, child = [False], None

    def stop(_number, _frame):
        cancelled[0] = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    cancelled[0] = time.monotonic() >= end
    if with_descendant and not cancelled[0]:
        child = subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                                  "descendant", "--end", str(end)],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 close_fds=True)
    try:
        write_json(directory / "started.json", {"pid": os.getpid(), "descendant_pid": child.pid if child else None})
        while not cancelled[0] and time.monotonic() < end:
            readable, _, _ = select.select([sys.stdin.buffer], [], [], min(0.02, max(0, end - time.monotonic())))
            if readable and sys.stdin.buffer.read(1) == b"":
                cancelled[0] = True
    finally:
        reaped = child is None
        if child is not None:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=0.2)
                reaped = True
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=0.2)
                reaped = True
        code = 130 if cancelled[0] else 0
        write_json(directory / "finished.json", {"pid": os.getpid(), "descendant_pid": child.pid if child else None,
                                               "descendant_reaped": reaped, "cancelled": cancelled[0], "exit_code": code})
    return code


class FixtureParser(argparse.ArgumentParser):
    def error(self, _message):
        raise BrokerError("FIXTURE_INVALID_CONFIG")


def main(argv=None):
    parser = FixtureParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    serve_parser = sub.add_parser("serve")
    serve_parser.add_argument("--directory", required=True)
    serve_parser.add_argument("--lifecycle-root", required=True)
    serve_parser.add_argument("--work-seconds", type=float, required=True)
    serve_parser.add_argument("--lifetime-seconds", type=float, required=True)
    serve_parser.add_argument("--with-descendant", action="store_true")
    relay = sub.add_parser("call")
    relay.add_argument("--directory", required=True)
    work_parser = sub.add_parser("worker")
    work_parser.add_argument("--directory", required=True)
    work_parser.add_argument("--end", type=float, required=True)
    work_parser.add_argument("--with-descendant", action="store_true")
    descendant = sub.add_parser("descendant")
    descendant.add_argument("--end", type=float, required=True)
    try:
        args = parser.parse_args(argv)
        if args.command == "serve":
            serve(args.directory, args.lifecycle_root, work_seconds=args.work_seconds,
                  lifetime_seconds=args.lifetime_seconds, with_descendant=args.with_descendant)
        elif args.command == "call":
            response = call(args.directory, sys.stdin.buffer.read(MAX_REQUEST + 1))
            # This is the exact correlated wire response, separate from diagnostics.
            sys.stdout.buffer.write(wire(response, MAX_RESPONSE))
        elif args.command == "worker":
            supported()
            check(math.isfinite(args.end) and 0 < args.end and args.end - time.monotonic() <= 30,
                  "FIXTURE_INVALID_CONFIG")
            return worker(path_value(args.directory), args.end, args.with_descendant)
        else:
            check(math.isfinite(args.end) and 0 < args.end and args.end - time.monotonic() <= 30,
                  "FIXTURE_INVALID_CONFIG")
            time.sleep(max(0, args.end - time.monotonic()))
        return 0
    except BrokerError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (OSError, ConfinedFileError, subprocess.TimeoutExpired):
        print("FIXTURE_OUTCOME_UNKNOWN", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
