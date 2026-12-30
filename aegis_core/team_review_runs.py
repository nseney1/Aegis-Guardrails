# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Append trusted review inputs and expose only replayable scheduling effects."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re

from aegis_core import storage, storage_confined, team_profile, team_review_schedule as schedule
from aegis_core.errors import PathTraversalError
from aegis_core.primitives import json_preflight, strict_loads
from aegis_core.team_review_control import ReviewRefusal, closed, flag, identifier, label, require, sha, whole

__all__ = ["ReviewRuns", "Runs", "RunRefusal", "profile_digest"]

MAX_EVENTS = 4096
MAX_EVENT_BYTES = 1048576
MAX_TIME = (1 << 63) - 1
_SCHEMA = "aegis.team.review-runs/v1"
_KEYS = {
    "open": "resolved",
    "queue": "target attempt role retry_of",
    "reserve": "event capacity tier_capacity profile_sha256",
    "start": "attempt reservation start_id launcher command_sha256 prompt_sha256",
    "running": "attempt reservation process",
    "end": ("attempt reservation state verdict cause proof process boot_id finished_at report_sha256 report_bytes "
            "returncode served checkpoint"),
    "finding": "finding expected_consumers comparison",
}
_CAUSES = ("verdict", "no_verdict", "window_exceeded", "program_failed", "report_too_large", "result_unreadable",
           "content_filter", "unavailable", "killed", "family_mismatch", "family_unproven", "input_too_large",
           "start_failed", "deadline", "launcher_lost", "owner_stop")


class RunRefusal(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class _Attempt:
    issued: dict
    reservation: str
    start: dict | None = None
    process: dict | None = None
    end: dict | None = None
    effect: schedule.Effect | None = None


@dataclass(frozen=True)
class Runs:
    resolved: dict | None
    state: object
    current: bool
    events: tuple
    clock: int
    count: int
    last: str | None
    attempts: dict

    def attempt(self, name):
        return self.attempts.get(name) if type(name) is str else None


@contextmanager
def _refusals():
    try:
        yield
    except RunRefusal:
        raise
    except ReviewRefusal as error:
        raise RunRefusal(error.code) from None
    except storage.LockTimeoutError:
        raise RunRefusal("busy") from None
    except storage_confined.ConfinedFileError as error:
        raise RunRefusal("unsupported_platform" if error.reason == "unsupported" else "journal_unavailable") from None
    except (OSError, PathTraversalError):
        raise RunRefusal("journal_unavailable") from None
    except (ValueError, RecursionError):
        raise RunRefusal("invalid_input") from None


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _budget(value, left=MAX_EVENT_BYTES, depth=0):
    """Bound caller-owned trees before sorting, encoding or copying."""
    require(depth <= 64)
    kind = type(value)
    if kind in (list, tuple, dict):
        left -= 2 + max(len(value) - 1, 0)
        require(left >= 0, "journal_full")
        if kind is dict:
            for key, child in value.items():
                require(type(key) is str)
                left = _budget(child, _budget(key, left, depth + 1) - 1, depth + 1)
        else:
            for child in value:
                left = _budget(child, left, depth + 1)
    elif kind is str:
        require(len(value) + 2 <= left, "journal_full")
        left -= 2
        for i in range(0, len(value), 1024):
            left -= len(_encode(value[i:i + 1024])) - 2
            require(left >= 0, "journal_full")
    else:
        require(value is None or kind in (bool, int, float))
        require(kind is not int or value.bit_length() <= 128)
        left -= len(_encode(value))
    require(left >= 0, "journal_full")
    return left


def profile_digest(resolved):
    with _refusals():
        _budget(resolved)
        return hashlib.sha256(_encode(resolved)).hexdigest()


def _digest(effect):
    return hashlib.sha256(_encode(asdict(effect))).hexdigest() if effect is not None else None


def _boot(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value))


def _identity(value):
    closed(value, ("pid", "start_ticks", "boot_id", "pid_namespace"))
    whole(value["pid"], 1, 2147483647)
    whole(value["start_ticks"], 0, 10**20 - 1)
    _boot(value["boot_id"])
    ns = value["pid_namespace"]
    require(type(ns) is str and re.fullmatch(r"pid:\[[0-9]{1,20}\]", ns))


def _launch(row, kind, data, at):
    starting = kind == "start"
    previous = row.start if starting else row.process
    if previous is not None and _encode(previous) == _encode(data if starting else data["process"]):
        return False
    require(row.end is None, "already_ended")
    if starting:
        require(previous is None, "already_started")
        require(at < row.issued["deadline"], "deadline_reached")
        require(type(data["start_id"]) is str and re.fullmatch("[0-9a-fA-F]{32}", data["start_id"]))
        _identity(data["launcher"])
        sha(data["command_sha256"])
        sha(data["prompt_sha256"])
    else:
        require(row.start is not None, "not_started")
        require(previous is None, "already_running")
        process = data["process"]
        _identity(process)
        require(all(process[k] == row.start["launcher"][k] for k in ("boot_id", "pid_namespace")), "process_mismatch")
    return True


def _terminal(profile, row, reservation, data):
    state, verdict, proof = data["state"], data["verdict"], data["proof"]
    require(_encode(row.process) == _encode(data["process"]), "process_mismatch")
    _boot(data["boot_id"])
    started, running = row.start is not None, row.process is not None
    valid = (proof == "group_gone" and running or proof == "launch_failed" and started and not running
             or proof == "never_started" and not started or proof == "owner_statement" and started
             or proof == "other_boot" and started and row.start["launcher"]["boot_id"] != data["boot_id"])
    require(valid and (state in ("stopped", "superseded") or state == "completed" and proof == "group_gone"),
            "end_unproven")
    label(data["cause"], _CAUSES)
    digest, size = data["report_sha256"], data["report_bytes"]
    require((digest is None) == (size is None) and (digest is not None or state != "completed"))
    if digest is not None:
        sha(digest)
        whole(size, 0, 262144)
    if data["returncode"] is not None:
        whole(data["returncode"], -(1 << 31), (1 << 32) - 1)
    served = data["served"]
    if served is not None:
        identifier(served["family"])
        model = served["model"]
        require(type(model) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", model))
    if verdict in ("accept", "request_changes"):
        if served is not None:
            require(served["family"] == reservation.family, "family_mismatch")
        else:
            pinned = team_profile.plan(profile, reservation.vote.role)["pinned"]
            require(not (profile["policy"]["review"]["require_cross_family"] or pinned), "family_unproven")
    checkpoint = data["checkpoint"]
    if checkpoint is not None:
        checkpoint = schedule.WriterCheckpoint(reservation.vote.target, **checkpoint)
    return schedule.TerminalVote(reservation.vote, reservation.host, reservation.reviewer, reservation.family,
                                 data["finished_at"], state, verdict, digest if state == "completed" else None, checkpoint)


def _rows(items, maximum):
    require(type(items) is list)
    require(len(items) <= maximum, "limit_exceeded")
    return items


def _shape(kind, data):
    label(kind, _KEYS)
    closed(data, _KEYS[kind].split())
    if kind == "queue":
        closed(data["target"], ("review_object", "tree", "round_id", "owner", "writer_family"))
    elif kind == "reserve":
        for item in _rows(data["capacity"], team_profile.MAX_HOSTS):
            closed(item, ("host", "reviewer", "family", "slots"))
    elif kind == "end":
        if data["served"] is not None:
            closed(data["served"], ("family", "model"))
        if data["checkpoint"] is not None:
            closed(data["checkpoint"], ("routing_owner", "handoff"))
        if data["process"] is not None:
            _identity(data["process"])
    elif kind == "finding":
        keys = ("consumer", "file", "validator")
        closed(data["finding"], ("lineage", "finding_class", "pass_id", "receipt"))
        for site in _rows(data["expected_consumers"], 64):
            closed(site, keys)
        comparison = data["comparison"]
        if comparison is not None:
            closed(comparison, ("cost", "benefit", "consumers"))
            for item in _rows(comparison["consumers"], 64):
                closed(item, ("site", "lease"))
                closed(item["site"], keys)


def _finding(state, data):
    finding = schedule.FindingPass(**data["finding"])
    expected = tuple(schedule.ConsumerSite(**s) for s in data["expected_consumers"])
    comparison = data["comparison"]
    if comparison is not None:
        admissions = tuple(schedule.ConsumerAdmission(schedule.ConsumerSite(**item["site"]), item["lease"])
                           for item in comparison["consumers"])
        comparison = schedule.Comparison(comparison["cost"], comparison["benefit"], admissions)
    return schedule.record_finding(state, finding, expected_consumers=expected, comparison=comparison)


class _Replay:
    """A call-local cursor. Only scheduler transitions supply the next state."""
    def __init__(self):
        self.resolved = self.state = None
        self.attempts, self.reservations = {}, {}

    def reserve(self, data, at):
        capacity = tuple(schedule.HostCapacity(**item) for item in data["capacity"])
        digest, event = data["profile_sha256"], identifier(data["event"])
        if digest is not None:
            sha(digest)
        profile = None
        if "route_policy" in self.resolved["profile"]["model_settings"]:
            if not any(r.event == event for r in self.reservations.values()):
                require(digest is not None, "profile_generation_required")
                require(digest == profile_digest(self.resolved), "profile_generation_mismatch")
            profile = self.resolved
        return schedule.reserve_vote(self.state, event, capacity, now=at, tier_capacity=data["tier_capacity"],
                                     current_profile=profile)

    def step(self, kind, data, at):
        if kind in ("start", "running", "end"):
            require(type(data) is dict)
            name = identifier(data.get("attempt"))
            row = self.attempts.get(name)
            require(row is not None and sha(data.get("reservation")) == row.reservation, "reservation_mismatch")
        _shape(kind, data)
        require(kind == "open" or self.state is not None, "not_open")
        issued = None
        if kind == "open":
            if self.state is not None:
                require(_encode(data["resolved"]) == _encode(self.resolved), "already_open")
                return False, schedule.create_schedule(self.resolved).effect, None
            self.resolved = data["resolved"]
            result = schedule.create_schedule(self.resolved)
        elif kind == "queue":
            target = schedule.ReviewTarget(**data["target"])
            vote = schedule.VoteAttempt(target, data["attempt"], data["role"], data["retry_of"])
            result = schedule.queue_vote(self.state, vote, now=at)
        elif kind == "reserve":
            result = self.reserve(data, at)
        elif kind == "finding":
            result = _finding(self.state, data)
        else:
            if kind != "end":
                changed = _launch(row, kind, data, at)
                self.attempts[name] = (replace(row, start=data) if kind == "start"
                                       else replace(row, process=data["process"]))
                return changed, None, None
            if row.end is not None:
                require(_encode(row.end) == _encode(data), "terminal_conflict")
                return False, row.effect, None
            terminal = _terminal(self.resolved["profile"], row, self.reservations[name], data)
            result = schedule.settle_vote(self.state, terminal, now=at)
        effect = result.effect
        require(effect.status != "refused", effect.reason)
        if result.state is self.state:
            return False, effect, None
        self.state = result.state
        if kind == "reserve":
            r = effect.reservation
            issued = dict(attempt=r.vote.attempt, role=r.vote.role, host=r.host, reviewer=r.reviewer, family=r.family,
                          issued_at=r.issued_at, deadline=r.deadline, voting=r.voting)
            self.reservations[r.vote.attempt] = r
        elif kind == "end":
            self.attempts[name] = replace(row, end=data, effect=effect)
        return True, effect, issued


def _parse(raw, seq, previous, clock, facts, journal):
    text = json_preflight(raw, max_bytes=MAX_EVENT_BYTES, max_depth=66, max_nodes=MAX_EVENT_BYTES,
                          max_items=MAX_EVENT_BYTES, max_string=MAX_EVENT_BYTES, max_atom=64)
    event = strict_loads(text)
    require(type(event) is dict and _encode(event) == raw and "schema" in event)
    if event["schema"] != _SCHEMA:
        raise RunRefusal("format_unknown")
    closed(event, ("schema", "journal", "seq", "previous", "kind", "at", "data", "issued", "effect"))
    whole(event["seq"], seq, seq)
    require(event["journal"] == journal and event["previous"] == previous)
    whole(event["at"], clock, MAX_TIME)
    kind, data, issued = event["kind"], event["data"], event["issued"]
    _shape(kind, data)
    require((kind == "open") == (seq == 1))
    if kind in ("start", "running"):
        require(event["effect"] is None)
    else:
        sha(event["effect"])
    if kind == "reserve":
        closed(issued, ("attempt", "role", "host", "reviewer", "family", "issued_at", "deadline", "voting"))
        for key in ("attempt", "role", "host", "reviewer", "family"):
            identifier(issued[key])
        whole(issued["issued_at"], 0, MAX_TIME)
        whole(issued["deadline"], 0, MAX_TIME)
        flag(issued["voting"])
        require(issued["attempt"] not in facts)
        facts[issued["attempt"]] = _Attempt(issued, hashlib.sha256(raw).hexdigest())
    else:
        require(issued is None)
    if kind in ("start", "running", "end"):
        name = identifier(data["attempt"])
        row = facts.get(name)
        require(row is not None and row.end is None and sha(data["reservation"]) == row.reservation)
        if kind == "start":
            require(row.start is None)
            _identity(data["launcher"])
            facts[name] = replace(row, start=data)
        elif kind == "running":
            require(row.start is not None and row.process is None)
            _identity(data["process"])
            facts[name] = replace(row, process=data["process"])
        else:
            facts[name] = replace(row, end=data)
    return event


def _load(parent, journal):
    names = set()
    with os.scandir(parent.lend()) as entries:
        for entry in entries:
            if re.fullmatch(r"\.confined-[0-9a-f]{32}", entry.name):
                storage_confined.ConfinedFile(parent, entry.name).remove()
            elif entry.name != ".lock":
                require(len(names) < MAX_EVENTS and re.fullmatch(r"[0-9]{8}\.json", entry.name), "journal_invalid")
                names.add(entry.name)
    events, facts, previous, clock = [], {}, None, 0
    for seq, name in enumerate(sorted(names), 1):
        require(name == "%08d.json" % seq, "journal_invalid")
        try:
            handle = storage_confined.ConfinedFile(parent, name)
            raw, _ = handle.read_checked(MAX_EVENT_BYTES, owner_uid=os.getuid())
            event = _parse(raw, seq, previous, clock, facts, journal)
        except RunRefusal:
            raise
        except (ValueError, ReviewRefusal, RecursionError):
            raise RunRefusal("journal_invalid") from None
        previous, clock = hashlib.sha256(raw).hexdigest(), event["at"]
        events.append(event)

    cursor = _Replay()
    try:
        for event in events:
            changed, effect, issued = cursor.step(event["kind"], event["data"], event["at"])
            require(changed and _encode(issued) == _encode(event["issued"]) and _digest(effect) == event["effect"])
            if issued is not None:
                name = issued["attempt"]
                cursor.attempts[name] = _Attempt(issued, facts[name].reservation)
    except (ReviewRefusal, ValueError):
        return Runs(None, None, False, tuple(events), clock, len(events), previous, facts), None
    return Runs(cursor.resolved, cursor.state, True, tuple(events), clock, len(events), previous, cursor.attempts), cursor


def _private(info):
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "journal_unavailable")


@dataclass(frozen=True)
class ReviewRuns:
    """Use one journal per team in a private owner directory outside repositories.
    After record("reserve", ...), take the digest from read().attempt(name).reservation.
    Retry identical inputs after publication faults, which may follow a successful link.
    Change names only after all reservations end. For outdated journals, recovery must
    return journal_outdated for every open reservation once the program is gone, never
    started or confirmed stopped by the owner. Waiting votes need no recovery. For damaged
    or unknown journals the owner must first confirm that no review runs.
    """
    directory: Path
    name: str

    @contextmanager
    def _held(self, create=False):
        require(storage_confined.descriptor_supported(), "unsupported_platform")
        name = identifier(self.name)
        with storage_confined.open_directory(None, self.directory, policy=_private, retain_ancestors=True) as root:
            try:
                with storage_confined.confined_file(self.directory, (name, ".lock"), create_parents=create) as lock:
                    info = lock.parent_stat()
                    _private(info)

                    def lend():
                        root.check()
                        visible = os.stat(name, dir_fd=root.fd, follow_symlinks=False)
                        require(os.path.samestat(info, visible), "journal_unavailable")
                        return lock.parent_fd

                    parent = storage_confined.ConfinedParent(self.directory, (name,), lend)
                    with storage.file_lock(Path(".lock"), timeout=5.0, dir_fd=parent.lend()):
                        yield parent
                        parent.lend()
            except storage_confined.ConfinedFileError as error:
                if error.reason == "missing" and not create:
                    raise RunRefusal("not_open") from None
                raise

    def read(self):
        with _refusals(), self._held() as parent:
            runs, _ = _load(parent, self.name)
            require(runs.count, "not_open")
            return runs

    def record(self, kind, data, *, now):
        with _refusals(), self._held(type(kind) is str and kind == "open") as parent:
            runs, cursor = _load(parent, self.name)
            require(runs.current, "journal_outdated")
            at = max(whole(now, 0, MAX_TIME), runs.clock)
            _budget(data)
            data = strict_loads(_encode(data))
            changed, effect, issued = cursor.step(kind, data, at)
            if changed:
                require(runs.count < MAX_EVENTS, "journal_full")
                event = dict(schema=_SCHEMA, journal=self.name, seq=runs.count + 1, previous=runs.last,
                             kind=kind, at=at, data=data, issued=issued, effect=_digest(effect))
                _budget(event)
                storage_confined.ConfinedFile(parent, "%08d.json" % event["seq"]).publish_bytes(_encode(event))
            return effect
