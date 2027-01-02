# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Exclusive wake inspection and owner recovery under a prequalified private root.

The owner supplies stable lock provisioning, exclusive directory custody and a
root outside the reach of worktrees, login folders and launched children.
Snapshots are diagnostic only. Keep the guard through launch and settlement.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import asdict, dataclass, fields
import hashlib
import os
from pathlib import Path
import re
import stat
import threading
from typing import Protocol

from aegis_core import storage
from aegis_core.errors import LockTimeoutError, PathTraversalError
from aegis_core.storage_confined import (
    ConfinedFile, ConfinedFileError, ConfinedParent, descriptor_supported, open_directory,
)
from aegis_core.team_mailbox_primitives import MAX_BYTES, SHA256, digest, encoded, matching, strict_json, text
from aegis_core.team_wake_proof import Facts, MAX_AGE, Verdict, assess, read_supported

__all__ = ["guard", "inspect_current", "Attempt", "Sample", "RecoveryReader", "Finding", "WakeStoreRefusal"]

_ACTIONS = {
    "unsupported_platform": "Use owner-checked descriptor storage.",
    "busy": "Wait for the active operation.",
    "pending": "Ask the owner to settle the recorded test.",
    "unsafe": "Check private storage and attempt identity.",
    "io": "Check space and reconcile visible files.",
    "unproven": "Check observations and repeat the inspection.",
}
_NAMES = tuple(field.name for field in fields(Facts))
_TOKEN = re.compile(r"[0-9a-f]{32}")
_ID = re.compile(r"wake-[0-9a-f]{32}")
_LOCAL = threading.local()


class WakeStoreRefusal(ValueError):
    """Only fixed diagnostics may cross the store boundary."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason
        self.next_action = _ACTIONS[reason]


@dataclass(frozen=True)
class Attempt:
    run: str
    target: str
    locator: str
    ids: tuple
    facts: Facts


@dataclass(frozen=True)
class Sample:
    """One trusted measurement, with sorted witnessed successes only."""
    run: str
    ordinal: int
    wake_id: str
    target: str
    challenge: str
    prompt_hash: str
    route: str
    events: tuple


@dataclass(frozen=True)
class Finding:
    attempt: Attempt
    state: str


class RecoveryReader(Protocol):
    """Look up a durable reservation, retaining its original identity.

    Report absent only after independently confirming cessation of the entire
    reserved target. A missing PID, elapsed time or missing row cannot do so.
    """

    def lookup(self, run: str) -> Finding:
        ...


def _require(condition, reason="unsafe"):
    if not condition:
        raise WakeStoreRefusal(reason)


@contextmanager
def _errors():
    try:
        yield
    except WakeStoreRefusal:
        raise
    except LockTimeoutError:
        raise WakeStoreRefusal("busy") from None
    except ConfinedFileError as error:
        reason = {"unsupported": "unsupported_platform", "io": "io", "durability": "io"}
        raise WakeStoreRefusal(reason.get(error.reason, "unsafe")) from None
    except (ValueError, PathTraversalError, FileNotFoundError, NotADirectoryError):
        raise WakeStoreRefusal("unsafe") from None
    except OSError:
        raise WakeStoreRefusal("io") from None


def _facts(value):
    _require(type(value) is Facts)
    _require(all(type(getattr(value, name, None)) is str for name in _NAMES))
    text(value.alias, "alias", 128)
    text(value.kind, "kind", 128)
    _require(value.mode in ("print", "background"))
    _require(value.ack == "none" or (value.mode == "background" and value.ack == "aegis.detached-launch/v1"))
    for name in _NAMES[4:]:
        matching(getattr(value, name), SHA256, name)


def _group_key(facts):
    return digest([facts.workspace, facts.alias])


def _slot_key(facts):
    return digest([facts.kind, facts.mode])


def _attempt(value):
    _require(type(value) is Attempt)
    for token in (value.run, value.target, value.locator):
        matching(token, _TOKEN, "identity")
    _require(type(value.ids) is tuple and len(value.ids) == 2)
    for wake_id in value.ids:
        matching(wake_id, _ID, "wake_id")
    _require(value.ids[0] != value.ids[1])
    _facts(value.facts)


def _record(raw, schema, keys):
    obj = strict_json(raw)
    _require(type(obj) is dict and obj.keys() == keys | {"schema", "digest"})
    checksum = obj.pop("digest")
    _require(obj["schema"] == schema and checksum == digest(obj))
    return obj


def _pending(raw, group):
    obj = _record(raw, "wake-pending/1", {"run", "target", "locator", "ids", "facts", "slot", "old"})
    stored = obj["facts"]
    _require(type(stored) is dict and stored.keys() == set(_NAMES))
    _require(type(obj["ids"]) is list and len(obj["ids"]) == 2)
    attempt = Attempt(obj["run"], obj["target"], obj["locator"], tuple(obj["ids"]), Facts(**stored))
    _attempt(attempt)
    _require(_group_key(attempt.facts) == group and obj["slot"] == _slot_key(attempt.facts))
    if obj["old"] is not None:
        matching(obj["old"], SHA256, "old")
    return attempt, obj["old"]


def _check_wake(raw, attempt, old):
    """Check deletion identity only. Proof qualification belongs to assess."""
    if hashlib.sha256(raw).hexdigest() == old:
        return
    obj = _record(raw, "wake-test/1", {"test", "run", "facts", "at", "samples"})
    _require(obj["test"] == "wake/1" and obj["run"] == attempt.run)
    _require(obj["facts"] == {name: getattr(attempt.facts, name) for name in _NAMES})
    _require(type(obj["at"]) is int and 0 <= obj["at"] < 2**63)
    samples = obj["samples"]
    _require(type(samples) is list and len(samples) == 2)
    for sample, wake_id in zip(samples, attempt.ids):
        _require(type(sample) is dict and sample.keys() == {"wake_id", "cases", "evidence"})
        _require(sample["wake_id"] == wake_id)
        matching(sample["evidence"], SHA256, "evidence")
        cases = sample["cases"]
        _require(type(cases) is dict and all(v in ("pass", "fail", "unknown") for v in cases.values()))


def _observation(attempt, sample, ordinal):
    _require(type(sample) is Sample)
    _require(type(sample.ordinal) is int and sample.ordinal == ordinal)
    _require(type(sample.run) is str and sample.run == attempt.run)
    _require(type(sample.target) is str and sample.target == attempt.target)
    _require(type(sample.wake_id) is str and sample.wake_id == attempt.ids[ordinal - 1])
    matching(sample.challenge, _TOKEN, "challenge")
    matching(sample.prompt_hash, SHA256, "prompt")
    _require(type(sample.route) is str and sample.route in ("argv", "stdin"))
    _require(sample.route == "argv" or attempt.facts.mode == "print")
    # Even the largest recipe has only seven events. assess judges membership.
    _require(type(sample.events) is tuple and len(sample.events) <= 7)
    cases = {}
    previous = ""
    for event in sample.events:
        _require(type(event) is tuple and len(event) == 2)
        name = text(event[0], "case", 128)
        _require(name > previous)
        matching(event[1], SHA256, "observation")
        cases[name] = "pass"
        previous = name
    evidence = digest([sample.run, sample.ordinal, sample.wake_id, sample.target, sample.challenge,
                       sample.prompt_hash, sample.route, sample.events])
    return dict(wake_id=sample.wake_id, cases=cases, evidence=evidence)


def _proof(attempt, samples, fresh, at):
    try:
        _facts(fresh)
        _require(fresh == attempt.facts and type(at) is int and 0 <= at < 2**63)
        _require(type(samples) is tuple and len(samples) == 2)
        rows = [_observation(attempt, s, n) for n, s in enumerate(samples, 1)]
        first, second = samples
        _require(first.challenge != second.challenge and first.route == second.route)
        body = dict(schema="wake-test/1", test="wake/1", facts=asdict(fresh), run=attempt.run, at=at, samples=rows)
        checksum = digest(body)
        return encoded(dict(body, digest=checksum)), checksum
    except ValueError:
        raise WakeStoreRefusal("unproven") from None


def _old_digest(prior, run):
    if prior is None:
        return None
    try:
        obj = strict_json(prior[0])
    except ValueError:
        obj = None  # A damaged record can be renewed.
    _require(type(obj) is not dict or obj.get("run") != run)
    return hashlib.sha256(prior[0]).hexdigest()


def _ceased(reader, attempt):
    try:
        finding = reader.lookup(attempt.run)
        if type(finding) is not Finding or type(finding.state) is not str or finding.state != "absent":
            return False
        _attempt(finding.attempt)
        return finding.attempt == attempt
    except Exception:
        # The independent observer may be unavailable or return a malformed row.
        return False


def _platform(exclusive):
    _require(read_supported(), "unsupported_platform")
    if exclusive:
        _require(descriptor_supported()
                 and "link" in {fn.__name__ for fn in os.supports_follow_symlinks}
                 and callable(getattr(os, "fchmod", None)) and callable(getattr(os, "fsync", None))
                 and callable(getattr(storage.fcntl, "flock", None)), "unsupported_platform")


def _directory(anchor):
    anchor.check()
    info = os.fstat(anchor.fd)
    _require(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == anchor.identity
             and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)


def _private(info):
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def _lock_identity(group):
    info = os.stat("admit.lock", dir_fd=group.fd, follow_symlinks=False)
    _private(info)
    _require(info.st_size == 0)
    return info.st_dev, info.st_ino


@contextmanager
def _exclusive(group):
    # storage.file_lock deliberately reenters. An owner action must not.
    if not hasattr(_LOCAL, "held"):
        _LOCAL.held = set()
    held = _LOCAL.held
    _require(group.identity not in held, "busy")
    held.add(group.identity)
    try:
        with storage.file_lock("admit.lock", timeout=0, dir_fd=group.fd):
            yield
    finally:
        held.remove(group.identity)


def _stat(anchor, name):
    try:
        return os.stat(name, dir_fd=anchor.fd, follow_symlinks=False)
    except FileNotFoundError:
        _directory(anchor)
        return None


def _open_slot(stack, group, path):
    initial = _stat(group, path.name)
    if initial is None:
        return None
    anchor = stack.enter_context(open_directory(None, path, retain_ancestors=True))
    _require(anchor.identity == (initial.st_dev, initial.st_ino))
    _directory(anchor)
    return anchor


class _Leaf:
    """Borrow an anchored directory for bounded reads and durable removal."""

    def __init__(self, path, anchor, name):
        self.anchor = anchor
        self.name = name
        self.file = ConfinedFile(ConfinedParent(path, (), lambda: anchor.fd), name)

    def read(self, previous=None):
        _directory(self.anchor)
        info = _stat(self.anchor, self.name)
        if info is None:
            _require(previous is None)
            return None
        _private(info)
        expected = info if previous is None else previous[1]
        result = self.file.read_checked(MAX_BYTES, owner_uid=os.getuid(), expected=expected, policy=_private)
        _directory(self.anchor)
        if previous is not None:
            _require(result[0] == previous[0], "unproven")
        return result

    def publish(self, raw):
        _directory(self.anchor)
        self.file.publish_bytes(raw, replace=False, mode=0o600)
        record = self.read()
        _require(record is not None and record[0] == raw, "unproven")
        return record

    def remove(self, previous):
        current = self.read(previous)
        _require((current is None) == (previous is None))
        outcome = self.file.remove()
        _require(outcome == ("missing" if previous is None else "removed"))
        _directory(self.anchor)
        _require(_stat(self.anchor, self.name) is None, "unproven")


class _Guard:
    def __init__(self, root, facts, stack, exclusive):
        _platform(exclusive)
        _facts(facts)
        _require(isinstance(root, Path) and root.is_absolute() and ".." not in root.parts)
        text(str(root), "root", 32768)
        self.facts = facts
        self.path = root / _group_key(facts)
        self.root = stack.enter_context(open_directory(None, root, retain_ancestors=True))
        _directory(self.root)
        self.group = stack.enter_context(open_directory(None, self.path, retain_ancestors=True))
        _directory(self.group)
        self.identity = _lock_identity(self.group)
        self.owner = threading.current_thread()
        self.active = False
        self._live = None
        self._ended = False
        self._staged = ""
        self.result = ""
        self.selected = self.path / _slot_key(facts)
        _directory(self.root)
        _directory(self.group)
        if exclusive:
            stack.enter_context(_exclusive(self.group))
            _require(_lock_identity(self.group) == self.identity)
        self.anchor = _open_slot(stack, self.group, self.selected)
        self.check()

    def check(self, slot=None):
        _require(self.owner is threading.current_thread())
        _directory(self.root)
        _directory(self.group)
        _require(_lock_identity(self.group) == self.identity)
        if self.anchor is None:
            _require(_stat(self.group, self.selected.name) is None, "unproven")
        else:
            _directory(self.anchor)
        if slot is not None and slot is not self.anchor:
            _directory(slot)

    @contextmanager
    def operation(self):
        try:
            with _errors():
                self.check()
                _require(not self.active, "busy")
                self.active = True
                try:
                    yield
                finally:
                    self.active = False
                    self.check()
        except WakeStoreRefusal as error:
            if self._live is not None and error.reason in ("unsafe", "io"):
                self._ended = True
            raise

    @contextmanager
    def recorded_slot(self, facts):
        self.check()
        path = self.path / _slot_key(facts)
        with ExitStack() as stack:
            anchor = self.anchor if path == self.selected else _open_slot(stack, self.group, path)
            _require(anchor is not None)
            self.check(anchor)
            try:
                yield path, anchor
            finally:
                self.check(anchor)

    def inspect(self, facts: Facts, *, now: int, max_age: int = MAX_AGE) -> Verdict:
        return self.sample(facts, now, max_age, twice=False)

    def sample(self, facts, now, max_age, *, twice):
        with self.operation():
            try:
                _facts(facts)
            except ValueError:
                raise WakeStoreRefusal("unproven") from None
            _require(facts == self.facts, "unproven")
            pending = _Leaf(self.path, self.group, "pending.json")
            _require(pending.read() is None, "pending")
            self.check()
            result = assess(self.selected, facts, now=now, max_age=max_age)
            self.check()
            _require(pending.read() is None, "pending")
            if twice:
                self.check()
                second = assess(self.selected, facts, now=now, max_age=max_age)
                self.check()
                _require(pending.read() is None, "pending")
                _require(result == second, "unproven")
            return result

    def begin(self, attempt: Attempt) -> str:
        """Record an approved, privately reserved attempt before either start."""
        with self.operation():
            _require(not self._ended and self.anchor is not None)
            pending = _Leaf(self.path, self.group, "pending.json")
            _require(pending.read() is None, "pending")
            _require(self._live is None)
            _attempt(attempt)
            _require(attempt.facts == self.facts)
            wake = _Leaf(self.selected, self.anchor, "wake.json")
            prior = wake.read()
            body = dict(asdict(attempt), schema="wake-pending/1", slot=self.selected.name,
                        old=_old_digest(prior, attempt.run))
            raw = encoded(dict(body, digest=digest(body)))
            self.check()
            self._ended = True  # Any interruption from first write requires fresh recovery.
            record = pending.publish(raw)
            self.check()
            wake.remove(prior)
            self.check()
            pending.read(record)
            self._recorded = record
            self._live = attempt
            self._ended = False
        return "ok"

    def _leaves(self, attempt):
        _require(not self._ended and self._live is not None and attempt is self._live)
        pending = _Leaf(self.path, self.group, "pending.json")
        pending.read(self._recorded)
        wake = _Leaf(self.selected, self.anchor, "wake.json")
        _require(wake.read() is None)
        return pending, wake

    def _confirm(self, reader, attempt, pending, record, anchor):
        self.check(anchor)
        gone = _ceased(reader, attempt)
        self.check(anchor)
        pending.read(record)
        _require(gone, "pending")

    def complete(self, attempt: Attempt, samples: tuple, fresh: Facts, reader: RecoveryReader, *, at: int) -> None:
        """Settle two measurements. Only a clean guard exit exposes the digest."""
        with self.operation():
            pending, wake = self._leaves(attempt)
            raw, checksum = _proof(attempt, samples, fresh, at)
            self._confirm(reader, attempt, pending, self._recorded, self.anchor)
            _require(not self._ended and wake.read() is None)
            self._ended = True
            published = wake.publish(raw)
            self.check()
            verdict = assess(self.selected, fresh, now=at)
            _require(verdict and verdict.digest == checksum, "unproven")
            self.check()
            wake.read(published)
            pending.remove(self._recorded)
        self._staged = checksum

    def abort(self, attempt: Attempt, reader: RecoveryReader) -> str:
        """Abandon this live test only after independent proof of cessation."""
        with self.operation():
            pending, wake = self._leaves(attempt)
            self._confirm(reader, attempt, pending, self._recorded, self.anchor)
            _require(not self._ended)
            self._ended = True
            return self._clear(wake, None, pending, self._recorded)

    def _clear(self, wake, prior, pending, record):
        # Flush even a missing wake before deleting the only durable intent.
        self.check(wake.anchor)
        wake.remove(prior)
        self.check(wake.anchor)
        pending.remove(record)
        self.check(wake.anchor)
        return "cleared"

    def recover(self, reader: RecoveryReader) -> str:
        """Discard interrupted evidence only on independent proof of cessation."""
        with self.operation():
            _require(not self._ended and self._live is None)
            pending = _Leaf(self.path, self.group, "pending.json")
            record = pending.read()
            if record is None:
                if self.anchor is not None:
                    _Leaf(self.selected, self.anchor, "wake.json").read()
                return "idle"

            attempt, old = _pending(record[0], self.path.name)
            with self.recorded_slot(attempt.facts) as (path, anchor):
                wake = _Leaf(path, anchor, "wake.json")
                prior = wake.read()
                if prior is not None:
                    _check_wake(prior[0], attempt, old)
                self._confirm(reader, attempt, pending, record, anchor)
                return self._clear(wake, prior, pending, record)


@contextmanager
def guard(root: Path, facts: Facts):
    """Hold exclusive workspace/alias admission until the caller settles."""
    stack = ExitStack()
    try:
        with _errors():
            held = _Guard(root, facts, stack, True)
        try:
            yield held
        finally:
            with _errors():
                try:
                    held.check()
                finally:
                    held.owner = None
    finally:
        with _errors():
            stack.close()
    held.result = held._staged


def inspect_current(root: Path, facts: Facts, *, now: int, max_age: int = MAX_AGE) -> Verdict:
    """Observe twice without acquiring or modifying the admission lock."""
    with _errors(), ExitStack() as stack:
        current = _Guard(root, facts, stack, False)
        return current.sample(facts, now, max_age, twice=True)
