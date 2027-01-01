# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Start one reserved review and record the end this starter observed.

The command and the reader both come from the reserved host. No second parser
and no second way to stop a process group live here.
"""
from __future__ import annotations

from contextlib import contextmanager
import errno
import hashlib
import os
import re
import signal
import time
import uuid
from pathlib import Path
from subprocess import TimeoutExpired

from aegis_core import kernel_identity
from aegis_core.storage_confined import ConfinedFileError, read_checked_file
from aegis_core.team_profile import plan
from aegis_core.team_review import DEFAULT_POLICY, ReviewLedger, bind_report
from aegis_core.team_review_control import identifier
from aegis_core.team_review_runs import RunRefusal, profile_digest
from aegis_core.team_session_wake import start_turn, stop_group

process_identity = kernel_identity.process_identity
scope = kernel_identity.scope

__all__ = ["Result", "plain_result", "recover_review", "run_review"]

STORE_TRIES = 8
STORE_PAUSE_S = 1
STARTER_GRACE_S = 120
WINDOW_LINES = 1000
_LIMIT = 262144
_GROUP = 4  # PIDFD_SIGNAL_PROCESS_GROUP, since Linux 6.9
# No such call or flag; when opening also a number that no process of its own has any more (a thread has it).
_NO_HANDLE = (errno.ENOSYS, errno.EINVAL, errno.ENOENT)
_MODEL = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_TREE = "0" * 40
_ROUND = {"review_object": "1", "round_id": "1", "owner": "1", "number": 1, "expected_generation": 0}


class Result:
    """Bytes a reader accepted, the company it named, and an optional cause."""

    def __init__(self, report, served=None, cause=None):
        self.report = report
        self.served = served
        self.cause = cause


def plain_result(output, returncode):
    """Use the whole output as the report and name no company."""
    del returncode
    return Result(output)


def _again(call):
    for left in range(STORE_TRIES - 1, -1, -1):
        try:
            return call()
        except RunRefusal as refused:
            if refused.reason not in ("busy", "journal_unavailable") or not left:
                raise
        time.sleep(STORE_PAUSE_S)


def _stop(process):
    try:
        stop_group(process)
    except Exception:
        raise RunRefusal("stop_unconfirmed") from None


def _close(process):
    stream = getattr(process, "stdin", None)
    if stream is None:
        return
    try:
        stream.close()
    except OSError:
        return


def _limit(value):
    if type(value) is not int or not 1 <= value <= _LIMIT:
        raise RunRefusal("invalid_limit")
    return value


def _command(commands, host):
    command = commands.get(host) if type(commands) is dict else None
    if type(command) is not list or not command:
        raise RunRefusal("command_missing")
    if any(type(word) is not str or word == "" for word in command):
        raise RunRefusal("command_missing")
    return command


def _reader(readers, host):
    reader = readers.get(host) if type(readers) is dict else None
    if not callable(reader):
        raise RunRefusal("reader_missing")
    return reader


def _prompt_text(prompt):
    if type(prompt) is not str or prompt == "" or "\x00" in prompt:
        raise RunRefusal("invalid_prompt")
    for char in prompt:
        if 0xD800 <= ord(char) <= 0xDFFF:
            raise RunRefusal("invalid_prompt")
    return prompt


def _self():
    try:
        own = process_identity(os.getpid())
        seen = scope()
    except kernel_identity.IdentityError:
        raise RunRefusal("unsupported_platform") from None
    if type(own) is not dict or type(seen) is not dict or "boot_id" not in seen:
        raise RunRefusal("unsupported_platform")
    return own, seen


def _open(journal, attempt):
    runs = journal.read()
    row = runs.attempt(attempt)
    if row is None or not row.reservation:
        raise RunRefusal("reservation_mismatch")
    if not runs.current:
        raise RunRefusal("journal_outdated")
    if row.end is not None:
        return runs, row, row.effect
    if row.start is not None:
        raise RunRefusal("already_started")
    return runs, row, None


def _wake(attempt):
    return hashlib.sha256(attempt.encode("utf-8")).hexdigest()[:32]


def _whole_time(clock, issued_at):
    return max(int(clock()), issued_at)


def _body(attempt, reservation, state, verdict, cause, proof, process, boot_id, finished_at, report, code, served):
    digest, size = (None, None) if report is None else (hashlib.sha256(report).hexdigest(), len(report))
    return {
        "attempt": attempt, "reservation": reservation, "state": state, "verdict": verdict, "cause": cause,
        "proof": proof, "process": process, "boot_id": boot_id, "finished_at": finished_at,
        "report_sha256": digest, "report_bytes": size, "returncode": code, "served": served, "checkpoint": None,
    }


def _stored_effect(journal, attempt, started, refused):
    try:
        row = _again(journal.read).attempt(attempt)
    except RunRefusal as again:
        if started:
            raise RunRefusal("end_not_stored") from None
        raise again from None
    effect = None if row is None else row.effect
    if effect is None:
        if started:
            raise RunRefusal("end_not_stored")
        raise refused from None
    return effect


def _end(journal, attempt, body, clock, deadline, started):
    finished = body["finished_at"]
    if body["state"] == "stopped":
        finished = max(finished, deadline)
        body = {**body, "finished_at": finished}
    now = max(int(clock()), finished)
    try:
        return _again(lambda: journal.record("end", body, now=now))
    except RunRefusal as refused:
        if refused.reason == "terminal_conflict":
            return _stored_effect(journal, attempt, started, refused)
        if refused.reason == "end_unproven" and body["proof"] == "never_started" and not started:
            raise RunRefusal("already_started") from None
        if started:
            raise RunRefusal("end_not_stored") from None
        raise refused from None


def _served(value):
    if value is None:
        return None
    if type(value) is not dict or set(value) != {"family", "model"}:
        return False
    model = value["model"]
    if type(model) is not str or _MODEL.fullmatch(model) is None:
        return False
    try:
        identifier(value["family"])
    except Exception:
        return False
    return {"family": value["family"], "model": model}


def _usable(result, limit):
    if type(result) is not Result or type(result.report) is not bytes or len(result.report) > limit:
        return None
    if result.cause not in (None, "content_filter", "unavailable"):
        return None
    served = _served(result.served)
    if served is False:
        return None
    return result.report, result.cause, served


def _family(profile, role, family, served):
    if served is not None and served["family"] != family:
        return "family_mismatch", served
    if served is not None:
        return None, served
    try:
        if profile["policy"]["review"]["require_cross_family"]:
            return "family_unproven", None
    except Exception:
        return "result_unreadable", None
    try:
        pinned = plan(profile, role)["pinned"]
    except Exception:
        return "result_unreadable", None
    if pinned:
        return "family_unproven", None
    return None, None


def _policy(limit):
    policy = dict(DEFAULT_POLICY)
    policy["max_report_bytes"] = limit
    policy["window_lines"] = WINDOW_LINES
    return policy


def _parse(report, served, issued, profile, limit):
    launch = {
        "family": issued["family"], "model": "unreported" if served is None else served["model"],
        "host": issued["host"], "fallback": None, "lens": "gating", "state": "completed", "brief_seen": True,
    }
    try:
        payload = bind_report(ReviewLedger(), launch, _TREE, report, dict(_ROUND), _policy(limit))
    except Exception:
        return "completed", "incomplete", "result_unreadable", report, None
    if payload.get("refused") and payload.get("reason") != "malformed_report":
        return "completed", "incomplete", "result_unreadable", report, None
    change, served = _family(profile, issued["role"], issued["family"], served)
    if change == "result_unreadable":
        return "completed", "incomplete", "result_unreadable", report, None
    if change is not None:
        return "completed", "incomplete", change, report, served
    if payload.get("refused"):
        return "completed", "incomplete", "no_verdict", report, served
    note = payload["round"]["parse_note"]
    parsed = payload["round"]["parsed_verdict"]
    if note == "window_exceeded":
        verdict, cause = "incomplete", "window_exceeded"
    elif note == "unanimous" and parsed in ("accept", "request_changes", "incomplete"):
        verdict, cause = parsed, "verdict"
    else:
        verdict, cause = "incomplete", "no_verdict"
    return "completed", verdict, cause, report, served


def _read_out(journal, attempt, limit):
    parts = ("." + journal.name + "-output", _wake(attempt) + ".stdout")
    try:
        data, _facts = read_checked_file(journal.directory, parts, limit, owner_uid=os.getuid())
    except ConfinedFileError as error:
        return "report_too_large" if error.reason == "too_large" else "unreadable"
    except Exception:
        return "unreadable"
    if type(data) is not bytes or len(data) > limit:
        return "report_too_large"
    return data


def _early(expired, failure, proof, code):
    if expired:
        return "stopped", None, "deadline", proof
    if type(failure) is KeyboardInterrupt:
        return "superseded", None, "owner_stop", proof
    if failure is not None or proof != "group_gone":
        return "superseded", None, "start_failed", proof
    if type(code) is int and code < 0:
        return "superseded", None, "killed", proof
    return None


def _file_cause(found, early, proof):
    if type(found) is bytes:
        return found, early
    if early is not None:
        return None, early
    cause = "report_too_large" if found == "report_too_large" else "result_unreadable"
    return None, ("superseded", None, cause, proof)


def _judge(reader, raw, code, limit, issued, profile):
    try:
        result = reader(raw, code)
    except KeyboardInterrupt:
        raise
    except Exception:
        return "completed", "incomplete", "result_unreadable", raw, None
    picked = _usable(result, limit)
    if picked is None:
        return "completed", "incomplete", "result_unreadable", raw, None
    report, cause, served = picked
    if cause is not None:
        return "completed", "incomplete", cause, report, served
    if type(code) is int and code > 0:
        return "completed", "incomplete", "program_failed", report, served
    return _parse(report, served, issued, profile, limit)


def _child(journal, attempt, process, raw, clock, issued_at, deadline, reservation, seen):
    expired, failure = False, None
    try:
        identity = process_identity(process.pid)
        if identity is not None:
            running = {"attempt": attempt, "reservation": reservation, "process": {**identity, **seen}}
            _again(lambda: journal.record("running", running, now=int(clock())))
            # One send. A later call after a timeout does not deliver the rest.
            left = max(0, min(deadline - clock(), deadline - issued_at))
            process.communicate(raw, timeout=left)
    except TimeoutExpired:
        expired = True
    except (KeyboardInterrupt, Exception) as error:
        failure = error
    finally:
        finished_at = _whole_time(clock, issued_at)
        _close(process)
        _stop(process)
    return expired, failure, finished_at


def _finish(journal, attempt, body, clock, deadline, started, failure):
    effect = _end(journal, attempt, body, clock, deadline, started)
    if type(failure) is KeyboardInterrupt:
        raise failure
    return effect


def _absent(journal, attempt, reservation, boot_id, clock, issued_at, deadline, state, cause, proof, started):
    body = _body(attempt, reservation, state, None, cause, proof, None, boot_id, _whole_time(clock, issued_at), None, None, None)
    return _end(journal, attempt, body, clock, deadline, started)


def run_review(journal, attempt, commands, readers, prompt, cwd, *, clock=time.time,
               max_prompt_bytes=_LIMIT, max_report_bytes=_LIMIT):
    """Run the reserved host's command and record the one end this starter saw.

    ``cwd`` is a string or path of the top folder of the review copy. It is not
    that copy's ``base`` or ``candidate``, and it is not a checkout of the
    reviewed project. Agent programs load settings, instructions and servers
    from their working folder, so the reviewed code must not steer its reviewer.
    This function cannot check the folder. The caller checks it before reserving
    a place. A missing, relative or unsafe folder is found only after the start
    is stored and ends the vote as ``start_failed``, which allows no replacement.
    A start that fails after the program may have begun writes no end and
    raises ``stop_unconfirmed``.

    The command is the reserved host's list of words, with no shell. The program
    inherits the caller's environment. Its prompt is sent once, on stdin, only
    after ``running`` is stored. Its process group is stopped at the vote's deadline.
    """
    runs, row, done = _open(journal, attempt)
    if done is not None:
        return done
    issued = row.issued
    command = _command(commands, issued["host"])
    reader = _reader(readers, issued["host"])
    _limit(max_prompt_bytes)
    _limit(max_report_bytes)
    _prompt_text(prompt)
    own, seen = _self()
    if len(prompt) > max_prompt_bytes:
        raw, oversized = b"", True
    else:
        raw, oversized = prompt.encode("utf-8"), False
        oversized = len(raw) > max_prompt_bytes
    reservation = row.reservation
    if oversized:
        return _absent(journal, attempt, reservation, seen["boot_id"], clock, issued["issued_at"], issued["deadline"],
                       "superseded", "input_too_large", "never_started", False)
    start = {
        "attempt": attempt, "reservation": reservation, "start_id": uuid.uuid4().hex,
        "launcher": {**own, **seen}, "command_sha256": profile_digest(command),
        "prompt_sha256": hashlib.sha256(raw).hexdigest(),
    }
    try:
        _again(lambda: journal.record("start", start, now=int(clock())))
    except RunRefusal as refused:
        if refused.reason == "already_ended":
            return _again(journal.read).attempt(attempt).effect
        if refused.reason != "deadline_reached":
            raise
        return _absent(journal, attempt, reservation, seen["boot_id"], clock, issued["issued_at"], issued["deadline"],
                       "stopped", "deadline", "never_started", False)
    return _complete(journal, attempt, command, reader, prompt, raw, cwd, clock, issued, reservation, seen,
                     runs.resolved["profile"], max_report_bytes)


def _may_run(journal, attempt, limit):
    # A missing output file is the proof that start removed it and nothing runs.
    parts = ("." + journal.name + "-output", _wake(attempt) + ".stdout")
    try:
        read_checked_file(journal.directory, parts, limit, owner_uid=os.getuid())
    except ConfinedFileError as error:
        return error.reason != "missing"
    except Exception:
        return True
    return True


def _complete(journal, attempt, command, reader, prompt, raw, cwd, clock, issued, reservation, seen, profile, limit):
    folder = str(Path(journal.directory) / ("." + journal.name + "-output"))
    spec = {"argv": command, "cwd": str(cwd), "prompt_via": "stdin"}
    try:
        process, _paths = start_turn(spec, folder, _wake(attempt), prompt)
    except KeyboardInterrupt:
        raise
    except Exception:
        if _may_run(journal, attempt, limit):
            raise RunRefusal("stop_unconfirmed") from None
        return _absent(journal, attempt, reservation, seen["boot_id"], clock, issued["issued_at"], issued["deadline"],
                       "superseded", "start_failed", "launch_failed", False)
    expired, failure, finished = _child(
        journal, attempt, process, raw, clock, issued["issued_at"], issued["deadline"], reservation, seen)
    try:
        row = _again(journal.read).attempt(attempt)
    except RunRefusal:
        raise RunRefusal("end_not_stored") from None
    recorded = None if row is None else row.process
    proof = "group_gone" if recorded is not None else "launch_failed"
    code = process.returncode if proof == "group_gone" and type(process.returncode) is int else None
    early = _early(expired, failure, proof, code)
    if proof == "group_gone":
        report, early = _file_cause(_read_out(journal, attempt, limit), early, proof)
    else:
        report = None
    if early is None:
        state, verdict, cause, report, served = _judge(reader, report, code, limit, issued, profile)
    else:
        state, verdict, cause, proof = early
        served = None
    body = _body(attempt, reservation, state, verdict, cause, proof, recorded, seen["boot_id"], finished, report, code, served)
    return _finish(journal, attempt, body, clock, issued["deadline"], True, failure)


@contextmanager
def _group_of(pid):
    """Yield a sender for the group that this process leads now, also after its end.

    None where the system has no handle for a group, or where the leader is already gone. Any other fault refuses:
    a passing fault, such as a full table of open files, must not lead to a signal by number."""
    handle = None
    try:
        handle = os.pidfd_open(pid)
        signal.pidfd_send_signal(handle, 0, None, _GROUP)
    except ProcessLookupError:
        pass
    except (AttributeError, OSError) as error:
        if handle is not None:
            os.close(handle)
            handle = None
        if isinstance(error, OSError) and error.errno not in _NO_HANDLE:
            raise RunRefusal("stop_unconfirmed") from None
    try:
        yield None if handle is None else lambda number: signal.pidfd_send_signal(handle, number, None, _GROUP)
    finally:
        if handle is not None:
            os.close(handle)


class _Leader:
    """The recorded leader, stopped through the one group stop."""

    def __init__(self, process, send):
        self.pid = process["pid"]
        self.start_ticks = process["start_ticks"]
        self.send = send

    def signal_group(self, number):
        """Signal by the handle; without one, by the number after a fresh look at whose number it is."""
        if self.send is not None:
            return self.send(number)
        found = process_identity(self.pid)
        if found is not None and found["start_ticks"] != self.start_ticks:
            raise ProcessLookupError  # a number is given out again only when its old group has ended
        return os.killpg(self.pid, number)

    def poll(self):
        return None

    def wait(self, timeout=None):
        return None


def recover_review(journal, attempt, *, supersede=False, owner_confirms=False, clock=time.time):
    """End one reserved review after its program is gone, or when the owner stops it.

    The end has no verdict. The 120 seconds after the deadline cover a living starter
    that may still store its own end. A clock set back keeps the time before the
    deadline after the program was stopped, so the place stays taken and each call
    answers deadline_not_reached; supersede frees it at once and allows no replacement.
    A missing leader is treated as this review's own group. On a system without a
    handle for a group (before Linux 6.9), and for a leader that has ended before
    the call, the group is signalled by its number after a fresh look, and a change
    of hands between that look and the signal is not seen. Any other fault while the
    handle is opened keeps the stop unconfirmed. A starter that lives after
    an interruption counts as living, and an unreaped child keeps the stop unconfirmed
    until that process ends. An outdated journal cannot store this end; finish reviews
    before the program is updated, because a running starter loaded the old code.
    """
    if type(supersede) is not bool or type(owner_confirms) is not bool:
        raise RunRefusal("invalid_input")
    runs = _again(journal.read)
    now = max(int(clock()), runs.clock)
    row = runs.attempt(attempt)
    if row is None or not row.reservation:
        raise RunRefusal("reservation_mismatch")
    if row.end is not None:
        if row.effect is None or not runs.current:
            raise RunRefusal("journal_outdated")
        return row.effect
    _own, seen = _self()
    proof = "never_started"
    deadline = row.issued["deadline"]
    start = row.start
    if start is not None:
        launcher = start["launcher"]
        if launcher["boot_id"] != seen["boot_id"]:
            proof = "other_boot"
        elif launcher["pid_namespace"] != seen["pid_namespace"]:
            if not owner_confirms:
                raise RunRefusal("start_unknown")
            proof = "owner_statement"
        else:
            if not supersede and now < deadline + STARTER_GRACE_S:
                try:
                    live = process_identity(launcher["pid"])
                except kernel_identity.IdentityError:
                    raise RunRefusal("stop_unconfirmed") from None
                if type(live) is dict and live["start_ticks"] == launcher["start_ticks"]:
                    raise RunRefusal("still_running")
            if row.process is None:
                if not owner_confirms:
                    raise RunRefusal("start_unknown")
                proof = "owner_statement"
            else:
                with _group_of(row.process["pid"]) as send:
                    try:
                        found = process_identity(row.process["pid"])
                    except kernel_identity.IdentityError:
                        raise RunRefusal("stop_unconfirmed") from None
                    if found is None or found["start_ticks"] == row.process["start_ticks"]:
                        _stop(_Leader(row.process, send))
                proof = "group_gone"
    if not runs.current:
        raise RunRefusal("journal_outdated")
    if not supersede and now < deadline:
        raise RunRefusal("deadline_not_reached")
    state, cause = ("superseded", "owner_stop") if supersede else ("stopped", "launcher_lost")
    body = _body(
        attempt, row.reservation, state, None, cause, proof, row.process, seen["boot_id"], now, None, None, None)
    try:
        return _end(journal, attempt, body, clock, deadline, False)
    except RunRefusal as refused:
        if refused.reason in ("end_unproven", "already_started", "process_mismatch"):
            raise RunRefusal("still_running") from None
        if refused.reason == "terminal_conflict":
            raise
        raise RunRefusal("end_not_stored") from None
