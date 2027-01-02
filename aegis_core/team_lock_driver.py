# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One checked writer start for the escape test and the team."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import stat
import sys
from typing import Tuple

from aegis_core import gitsafe, primitives, storage_confined, team_write_lock as lock
from aegis_core.team_escape_proof import Binding
from aegis_core.team_host_registry import MAX_EVENT_BYTES, SESSION
from aegis_core.team_run_child import ChildPolicy, ChildResult, TeamChildRefusal
from aegis_core.team_run_homes import TeamHomeRefusal
from aegis_core.team_writer_rules import AEGIS, proof_facts, writer_rules

__all__ = ["checked_start", "StartAnswer", "StartRefusal"]

_ADVICE = {
    "keyring_unknown": "Check support for a private Linux session keyring.",
    "unsupported_platform": "Use a Linux computer with pidfd support.",
    "request_invalid": "Check the task, options and launch policy.",
    "rules_invalid": "Check writer rules and proof inputs.",
    "wrapped_pending": "Wait for wrapped login support.",
    "lock_program_missing": "Install the required lock programs.",
    "session_unknown": "Check the session binding.",
    "arguments_invalid": "Supply one consistent settings object and remove old switches.",
    "git_unknown": "Check the main Git folder.",
    "probe_failed": "Check the sandbox address controls.",
    "event_invalid": "Discard the turn and check the first event.",
    "start_failed": "Check the selected program and launch inputs.",
    "turn_failed": "Discard the turn and check child completion."
}


@dataclass(frozen=True)
class StartAnswer:
    binding: Binding = field(repr=False)
    session: str = field(repr=False)
    result: ChildResult = field(repr=False)
    added: Tuple[str, ...] = field(repr=False)


class StartRefusal(lock.LockRefusal):
    """Only the caller sees the new names and the direct writer status."""

    def __init__(self, reason, *, started=False, added=None, returncode=None):
        ValueError.__init__(self, reason)
        self.reason, self.next_action = reason, _ADVICE[reason]
        self.place, self.code = None, 1
        self.started, self.added, self.returncode = started, added, returncode

    def as_dict(self):
        return dict(super().as_dict(), code=self.code, started=self.started)


def _words(words):
    return type(words) is tuple and all(type(w) is str and w and "\0" not in w for w in words)


def _request(p, start, task, base):
    if (type(p) is not ChildPolicy or type(p.route) is not str or p.route != "turn"
            or type(p.purpose) is not str or p.purpose != "host-cli" or p.write_locked is not True
            or type(p.plan_state) is not str or p.plan_state not in ("fresh", "governed", "historical")
            or p.git_program is not None or p.scratch is not None
            or any(type(n) is not int or n <= 0 for n in (p.max_bytes, p.chunk_bytes))
            or any(type(t) not in (int, float) or not 0 < t <= sys.float_info.max for t in (p.timeout, p.reap_timeout))
            or not callable(start) or not _words(base) or type(task) not in (bytes, str) or not task):
        raise StartRefusal("request_invalid") from None
    if type(task) is str and (task.startswith("-") or "\0" in task or re.search(r"[\ud800-\udfff]", task)):
        raise StartRefusal("request_invalid") from None


def _object(raw):
    try:
        text = primitives.json_preflight(raw, max_bytes=MAX_EVENT_BYTES, max_depth=16, max_nodes=4096,
                                         max_items=1024, max_string=MAX_EVENT_BYTES, max_atom=64)
        value = primitives.strict_loads(text)
        if type(value) is dict:
            return value
    except (ValueError, RecursionError):
        pass
    return None


def _same(a, b):
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(_same(v, b[k]) for k, v in a.items())
    if type(a) is list:
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


def _name(value):
    return type(value) is str and SESSION.fullmatch(value) is not None


class _Event:
    """A duplicate or rejected check permanently invalidates this turn."""

    def __init__(self, promised, key, session):
        self.promised, self.key, self.session = promised, key, session
        self.called, self.accepted = False, None

    def __call__(self, line):
        if self.called:
            self.accepted = None
            return False
        self.called = True
        if type(line) is not bytes or len(line) >= MAX_EVENT_BYTES or b"\n" in line:
            return False
        record = _object(line)
        if record is None or any(k not in record or not _same(v, record[k]) for k, v in self.promised.items()):
            return False
        name = record.get(self.key)
        if not _name(name) or (self.session is not None and name != self.session):
            return False
        self.session, self.accepted = name, line
        return True

    def matches(self, stdout):
        end = stdout.find(b"\n", 0, MAX_EVENT_BYTES)
        return end >= 0 and self.accepted == stdout[:end].removesuffix(b"\r")


def _event(row, mode, session, key):
    promised = _object(row.first_event) if row.first_event else {}
    if (row.first_event and not promised) or (not row.first_event and not row.probe):
        raise StartRefusal("rules_invalid") from None
    if session is not None and not _name(session) or mode == "resume" and session is None:
        raise StartRefusal("session_unknown") from None
    if not promised and key is None and session is not None:
        return None
    if type(key) is not str or not key or key in promised:
        raise StartRefusal("session_unknown") from None
    return _Event(promised, key, session)


def _options(words, old, *, probe=False, suffix=False):
    clean, settings = [], None
    iterator = enumerate(words)
    for index, word in iterator:
        flag, equals, value = word.partition("=")
        if word in old or any(word.startswith(s + "=") for s in old):
            raise StartRefusal("arguments_invalid") from None
        if word == "--" and not (probe and index == len(words) - 1):
            raise StartRefusal("arguments_invalid") from None
        if flag != "--settings":
            clean.append(word)
            continue
        if settings is not None or suffix:
            raise StartRefusal("arguments_invalid") from None
        settings = _object(value if equals else next(iterator, (None, ""))[1])
        if settings is None:
            raise StartRefusal("arguments_invalid") from None
    return tuple(clean), settings


def _arguments(row, rules, base, session):
    clean, copy = _options(base, row.old_switches)
    _, settings = _options(rules.arguments, row.old_switches)
    if copy is not None and not _same(copy, settings):
        raise StartRefusal("arguments_invalid") from None
    _options(rules.probe, row.old_switches, probe=True)
    if session is not None and sum(w == session or w.partition("=")[2] == session for w in clean) != 1:
        raise StartRefusal("session_unknown") from None
    return clean + rules.arguments


def _foreign(name):
    if type(name) is not str or not 1 <= len(name) <= 253:
        return False
    labels = name.split(".")
    return (len(labels) > 1 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                    for s in labels) and labels[-1][0].isalpha())


def _controls(row, prefix, probe):
    if not prefix:
        return ()
    if (type(probe) is not tuple or len(probe) != 2 or not _foreign(probe[0])
            or probe[0] in row.addresses or not callable(probe[1])):
        raise StartRefusal("probe_failed") from None
    foreign, command = probe
    controls = []
    for target in (foreign, *row.addresses[:1]):
        try:
            suffix = command(target)
        except Exception:
            suffix = None
        if not _words(suffix) or not suffix:
            raise StartRefusal("probe_failed") from None
        _options(suffix, row.old_switches, suffix=True)
        expected = dict(target=target, result="denied" if target == foreign else "reached")
        controls.append((prefix + suffix, expected))
    return controls


def _listing(worktree, root, budget, identity=None):
    """Check every ancestor on reopen, including the original common directory."""
    common = gitsafe.common_dir(worktree)
    if common != Path(root):
        raise ValueError
    names = set()
    pending = [((), identity)]
    while pending:
        parts, expected = pending.pop()
        with storage_confined.open_directory(None, root, retain_ancestors=True, components=parts) as folder:
            chain = tuple(item[:2] for item in folder.observations)
            if expected is not None and chain != expected:
                raise ValueError
            if not parts:
                identity = chain
            prefix = "/".join(parts) + "/" if parts else ""
            with os.scandir(folder.fd) as entries:
                for entry in entries:
                    if len(names) >= lock.MAX_ENTRIES or len(parts) >= 128:
                        raise ValueError
                    name = entry.name
                    if "\\" in name or len(name.encode("utf-8")) > 255:
                        raise ValueError
                    relative = prefix + name
                    budget -= len(os.fsencode(relative))
                    if budget < 0 or relative in names:
                        raise ValueError
                    info = entry.stat(follow_symlinks=False)
                    names.add(relative)
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(((*parts, name), (*chain, (info.st_dev, info.st_ino))))
            folder.check()
    return names, identity


def _status(result):
    return result.returncode if type(result) is ChildResult and type(result.returncode) is int else None


def _valid(result, limit):
    return (_status(result) is not None and type(result.stdout) is type(result.stderr) is bytes
            and len(result.stdout) + len(result.stderr) <= limit)


class _Turn:
    def __init__(self, start, policy, program, worktree):
        self.start, self.policy, self.program, self.worktree = start, policy, program, worktree
        self.started, self.returncode = False, None

    def launch(self, words, data, check, *, writer):
        def call():
            if writer:
                self.started = True
            return self.start(route="turn", argv=(self.program, *words), cwd=Path(self.worktree),
                              policy=self.policy, input_bytes=data, first_line=check)

        reason = "turn_failed" if writer else "probe_failed"
        try:
            result = lock.in_empty_ring(call)
        except (TeamChildRefusal, TeamHomeRefusal) as error:
            if writer:
                code = getattr(error, "returncode", None)
                self.returncode = code if type(code) is int else None
                if error.reason == "child_event":
                    reason = "event_invalid"
                elif isinstance(error, TeamHomeRefusal) or error.reason in (
                        "invalid_start", "plan_unknown", "unsupported_start", "child_environment",
                        "unsupported_platform", "start_failed"):
                    # A callback or direct exit contradicts a claim of pre-spawn failure.
                    if check is not None and check.called:
                        if check.accepted is None:
                            reason = "event_invalid"
                    elif self.returncode is None:
                        self.started, reason = False, "start_failed"
        except lock.LockRefusal as error:
            if error.reason == "keyring_unknown":
                reason = "keyring_unknown"
        except Exception:
            pass
        else:
            if writer:
                self.returncode = _status(result)
            if _valid(result, self.policy.max_bytes):
                return result
        raise StartRefusal(reason) from None

    def run(self, controls, words, task, check):
        for suffix, expected in controls:
            probe = self.launch(suffix, None, None, writer=False)
            if probe.returncode or not _same(_object(probe.stdout), expected):
                raise StartRefusal("probe_failed") from None
        data = task if type(task) is bytes else None
        result = self.launch(words if data else (*words, task), data, check, writer=True)
        if check is not None and not check.matches(result.stdout):
            raise StartRefusal("event_invalid") from None
        return result

    def observe(self, root, controls, words, task, check):
        try:
            before, identity = _listing(self.worktree, root, self.policy.max_bytes)
        except Exception:
            before = None
        if before is None:
            raise StartRefusal("git_unknown") from None
        reason = added = None
        try:
            result = self.run(controls, words, task, check)
        except StartRefusal as error:
            reason = error.reason
        finally:
            try:
                after, _ = _listing(self.worktree, root, self.policy.max_bytes, identity)
                added = tuple(sorted(after - before))
            except Exception:
                reason = reason or "git_unknown"
        if reason:
            raise StartRefusal(reason, started=self.started, added=added, returncode=self.returncode) from None
        return result, added


def checked_start(row, *, program, worktree, temp, own_home, login, mode, base, task, start, policy,
                  reads=(), session=None, session_field=None, probe=None) -> StartAnswer:
    """Run one OWN turn. Even a turn stopped at the first event may have done work.

    The caller owns stable roots, executable, matching PATH and authorized session
    options. Bind start_child to the checked run and sanitized source. Supply a
    trusted control command and an independently reachable foreign name.
    Only a zero direct exit can support success. Added names say nothing about
    attribution, transient writes or surviving descendants.
    """
    if not lock.descriptor_supported():
        raise StartRefusal("unsupported_platform") from None
    _request(policy, start, task, base)
    try:
        rules = writer_rules(row, worktree=worktree, temp=temp, own_home=own_home, reads=reads)
        facts = proof_facts(row, program=program, login=login, mode=mode, reads=reads)
    except Exception:
        facts = None
    if facts is None:
        raise StartRefusal("rules_invalid") from None
    if type(policy.kind) is not str or policy.kind != row.kind:
        raise StartRefusal("request_invalid") from None
    if row.way == AEGIS:
        raise StartRefusal("wrapped_pending") from None
    if facts.available is not True:
        raise StartRefusal("lock_program_missing") from None
    check = _event(row, mode, session, session_field)
    words = _arguments(row, rules, base, session)
    controls = _controls(row, rules.probe, probe)
    turn = _Turn(start, policy, program, worktree)
    result, added = turn.observe(rules.lock.read[0], controls, words, task, check)
    return StartAnswer(facts.binding, check.session if check else session, result, added)
