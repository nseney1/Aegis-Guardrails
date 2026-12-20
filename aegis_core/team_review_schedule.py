"""Pure review scheduling over a resolved profile and trusted runner records.

The caller owns the clock, capacity measurements and terminal record authority.
Store each returned state atomically against its predecessor before acting on
an effect. An effect records scheduling evidence and grants no process or
disposition authority.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import json
import re
from threading import RLock
from typing import Optional

from aegis_core import model_select, team_hosts, team_profile, team_route_policy
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.team_review import FormalReviewRound
from aegis_core.team_review_control import ReviewRefusal, identifier, label, require, sha, tree_oid, whole
from aegis_core.team_profile_schema import MAX_ROUTE_TIERS, MAX_ROUTE_TIMESTAMP

__all__ = [
    "Comparison", "ConsumerAdmission", "ConsumerSite", "Effect", "FindingPass", "HostCapacity",
    "Reservation", "ReviewTarget", "RouteAuthority", "Settlement", "Skip", "TerminalVote", "Transition", "VoteAttempt",
    "Wait", "WriterCheckpoint", "create_schedule", "queue_vote", "record_finding", "reserve_vote", "settle_vote",
]

_DEFAULT_VOTE_DEADLINE_S = 3600
_DEFAULT_RECURRENCE_THRESHOLD = 2
_MAX_TIME = (1 << 63) - 1
_MAX_ATTEMPTS = 256
_MAX_PENDING = 64
_MAX_FINDINGS = 1024
_MAX_CONSUMERS = 64
_MAX_COUNT = 1000000
_MAX_FILE = 256
_REVIEW_FILE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z")
_CORRECTNESS = "reviewer.correctness"
_SECURITY = "reviewer.security"
_MODEL_ROUTE_FIELDS = ("tier", "host", "family", "class", "model", "intent", "effort", "effort_encoding")
_ROUTE_IDENTITY = ("attempt", "event", "role", "voting", "disposition", "deadline", "tier", "host", "intent")
_FORMAL_REVIEW_ROLES = {("T4", "primary"): _CORRECTNESS, ("T5", "primary"): _SECURITY,
                        ("T6", "correctness"): _CORRECTNESS, ("T6", "security"): _SECURITY}


@dataclass(frozen=True)
class ReviewTarget:
    review_object: str
    tree: str
    round_id: str
    owner: str
    writer_family: str


@dataclass(frozen=True)
class VoteAttempt:
    target: ReviewTarget
    attempt: str
    role: str
    retry_of: Optional[str] = None


@dataclass(frozen=True)
class HostCapacity:
    """Host-wide slots including this scheduler's existing reservations."""

    host: str
    reviewer: str
    family: str
    slots: int


@dataclass(frozen=True)
class WriterCheckpoint:
    target: ReviewTarget
    routing_owner: str
    handoff: Optional[str]


@dataclass(frozen=True)
class TerminalVote:
    vote: VoteAttempt
    host: str
    reviewer: str
    family: str
    finished_at: int
    state: str
    verdict: Optional[str] = None
    evidence: Optional[str] = None
    checkpoint: Optional[WriterCheckpoint] = None


@dataclass(frozen=True)
class Skip:
    host: Optional[str]
    reason: str
    family: Optional[str] = None


@dataclass(frozen=True)
class Wait:
    vote: VoteAttempt
    wait_s: int
    reason: str
    skips: tuple[Skip, ...] = ()


@dataclass(frozen=True)
class Reservation:
    event: str
    vote: VoteAttempt
    host: str
    reviewer: str
    family: str
    issued_at: int
    deadline: int
    wait_s: int
    voting: bool
    skips: tuple[Skip, ...]
    binding: tuple[tuple[str, object], ...] = ()
    provenance: tuple[tuple[str, tuple[str, ...], str], ...] = ()


@dataclass(frozen=True)
class Settlement:
    reservation: Reservation
    terminal: TerminalVote
    verdict: str
    retry_allowed: bool
    checkpoint: Optional[WriterCheckpoint]


@dataclass(frozen=True)
class FindingPass:
    lineage: str
    finding_class: str
    pass_id: str
    receipt: str


@dataclass(frozen=True)
class ConsumerSite:
    consumer: str
    file: str
    validator: str


@dataclass(frozen=True)
class ConsumerAdmission:
    site: ConsumerSite
    lease: str


@dataclass(frozen=True)
class Comparison:
    cost: int
    benefit: int
    consumers: tuple[ConsumerAdmission, ...]


@dataclass(frozen=True)
class Effect:
    status: str
    reason: str = ""
    reservation: Optional[Reservation] = None
    settlement: Optional[Settlement] = None
    waits: tuple[Wait, ...] = ()
    comparison: Optional[Comparison] = None
    next_action: str = ""
    disposition: str = ""
    formal_round: Optional[FormalReviewRound] = None

    @property
    def route(self):
        """Return the binding for a newly issued attempt, after publishing its state."""
        row = self.reservation
        if self.status == "reserved" and self.disposition == "current" and row.binding:
            return {**{field: value for field, value in row.binding if field in _MODEL_ROUTE_FIELDS},
                    "attempt": row.vote.attempt, "event": row.event, "role": row.vote.role, "voting": row.voting,
                    "disposition": self.disposition, "deadline": row.deadline}
        return None


@dataclass(frozen=True)
class _Route:
    name: str
    voting: bool
    pinned: bool
    entries: tuple[tuple[Optional[str], str], ...]


@dataclass(frozen=True)
class _Policy:
    routes: tuple[_Route, ...]
    families: tuple[tuple[str, str], ...]
    writer_families: frozenset[str]
    cross_family: bool
    slots: int
    review_cap: Optional[int]
    deadline_s: int
    threshold: int
    route_generation: Optional[str]


@dataclass(frozen=True)
class _Pending:
    vote: VoteAttempt
    queued_at: int


@dataclass(frozen=True)
class _Run:
    issued: Effect
    settled: Optional[Effect] = None
    selected: bool = False


@dataclass(frozen=True)
class _Assessment:
    key: tuple[str, str, int]
    effect: Effect


@dataclass(frozen=True)
class _State:
    policy: _Policy
    clock: int = 0
    pending: tuple[_Pending, ...] = ()
    runs: tuple[_Run, ...] = ()
    findings: tuple[FindingPass, ...] = ()
    assessments: tuple[_Assessment, ...] = ()
    target: Optional[ReviewTarget] = None


@dataclass(frozen=True)
class Transition:
    state: Optional[_State]
    effect: Effect


def _route_error(condition, code):
    if not condition:
        raise model_select.ModelSelectionError(code)


class RouteAuthority:
    """Own one live schedule and serialize publication with route consumption."""

    def __init__(self, state):
        _route_error(type(state) is _State, "invalid_route")
        self._state = state
        self._lock = RLock()

    @property
    def state(self):
        with self._lock:
            return self._state

    def publish(self, expect, transition):
        """Publish the successor of the current state, including settlement."""
        with self._lock:
            if self._state is not expect or type(transition) is not Transition or type(transition.state) is not _State:
                return False
            self._state = transition.state
            return True

    def selection(self, route, *, role, voting):
        """Bind the issued route to the requested review role and voting status."""
        keys = set(_MODEL_ROUTE_FIELDS) | set(_ROUTE_IDENTITY)
        _route_error(type(route) is dict and len(route) == len(keys) and route.keys() == keys, "invalid_route")
        _route_error(all(type(value) is str and len(value) <= 128 for key, value in route.items()
                         if key not in ("deadline", "voting"))
                     and type(route["deadline"]) is int and type(route["voting"]) is bool, "invalid_route")
        return _RouteSelection(self, dict(route), role, voting)

    def _current(self, route, now):
        run = _run_for(self._state, route["attempt"])
        record = run.issued.route if run is not None else None
        _route_error(record is not None, "invalid_route")
        _route_error(all(route[key] == record[key] for key in _ROUTE_IDENTITY), "invalid_route")
        _route_error(route == record, "route_binding_mismatch")
        _route_error(run.settled is None and self._state.clock <= now < record["deadline"], "route_not_current")
        _route_error(not run.selected, "route_already_consumed")
        return run

    def _consume(self, route, now):
        with self._lock:
            run = self._current(route, now)
            runs = tuple(replace(item, selected=True) if item is run else item for item in self._state.runs)
            self._state = replace(self._state, runs=runs, clock=now)


class _RouteSelection(model_select.ReviewRoute):
    def __init__(self, authority, route, role, voting):
        self._authority, self._route, self._role, self._voting = authority, route, role, voting
        self.lock = authority._lock

    def __call__(self, task, stage, attempt, author, now):
        route = self._route
        _route_error(route["attempt"] == attempt and type(now) is int and 0 <= now < route["deadline"],
                     "invalid_route")
        _route_error(task in ("T4", "T5", "T6", "T8") and type(stage) is str and type(self._role) is str
                     and type(self._voting) is bool, "route_role_mismatch")
        formal = _FORMAL_REVIEW_ROLES.get((task, stage))
        _route_error((route["role"], route["voting"]) == (self._role, self._voting)
                     and (formal is None or (self._role, self._voting) == (formal, True)), "route_role_mismatch")
        with self._authority._lock:
            run = self._authority._current(route, now)
            _route_error(author == run.issued.reservation.vote.target.writer_family, "route_role_mismatch")
        return dict(route), lambda: self._authority._consume(route, now)


def _refused(state, reason):
    return Transition(state if type(state) is _State else None, Effect("refused", reason))


def _profile_route(profile, name):
    plan = team_profile.plan(profile, name)
    entries = tuple((entry.get("host"), entry.get("terminal", "")) for entry in plan["entries"])
    return _Route(name, plan["voting"], plan["pinned"], entries)


def _route_generation(resolved):
    if "route_policy" not in resolved["profile"]["model_settings"]:
        return None
    return hashlib.sha256(json.dumps(resolved, sort_keys=True).encode("ascii")).hexdigest()


def create_schedule(resolved, *, target=None):
    """Bind scheduling policy and, if given a target, admit one formal round."""
    try:
        team_profile.validate_resolved(resolved)
        profile = resolved["profile"]
        settings, review = profile["model_settings"], profile["policy"]["review"]
        families = {host: team_profile.PRESET_DATA["hosts"][rule["kind"]]["family"]
                    for host, rule in settings["hosts"].items()}
        names = [name for name, rule in settings["roles"].items()
                 if rule["hosts"] and (name.startswith("reviewer.") or name == "lens.extra")]
        names.extend(lens["name"] for lens in review["lenses"])
        routes = tuple(_profile_route(profile, name) for name in names)
        writer = settings["roles"].get("writer", {})
        writer_route = _profile_route(profile, "writer") if writer.get("hosts") else None
        writer_families = frozenset(families[name] for name in _route_hosts(writer_route))
        policy = _Policy(
            routes, tuple(families.items()), writer_families, review["require_cross_family"],
            profile["run_config"]["limits"]["votes_max"], review["cap"],
            review.get("vote_deadline_s", _DEFAULT_VOTE_DEADLINE_S),
            review.get("recurrence_threshold", _DEFAULT_RECURRENCE_THRESHOLD),
            _route_generation(resolved),
        )
        formal = None
        if target is not None:
            _target(target)
            require(target.writer_family in writer_families, "writer_family_mismatch")
            pin = next((route for route in routes if route.name == _SECURITY and route.pinned), None)
            security_family = families[_route_hosts(pin)[0]] if pin is not None else None
            formal = FormalReviewRound(target.review_object, target.round_id, target.tree, target.owner,
                                       target.writer_family, policy.cross_family, security_family, policy.review_cap,
                                       review["mode"], tuple((lens["name"], lens["voting"]) for lens in review["lenses"]))
    except team_profile.ProfileError:
        return _refused(None, "invalid_profile")
    except ReviewRefusal as refused:
        return _refused(None, refused.code)
    return Transition(_State(policy, target=target), Effect("ready", formal_round=formal))


def _route_hosts(route):
    if route is None:
        return ()
    hosts = tuple(host for host, reason in route.entries if host is not None)
    return hosts[:1] if route.pinned else hosts


def _route(state, name):
    return next((route for route in state.policy.routes if route.name == name), None)


def _target(value):
    require(type(value) is ReviewTarget)
    identifier(value.review_object)
    tree_oid(value.tree)
    identifier(value.round_id)
    identifier(value.owner)
    identifier(value.writer_family)


def _attempt(value):
    require(type(value) is VoteAttempt)
    _target(value.target)
    identifier(value.attempt)
    identifier(value.role)
    if value.retry_of is not None:
        identifier(value.retry_of)


def _run_for(state, attempt):
    return next((run for run in state.runs if run.issued.reservation.vote.attempt == attempt), None)


def _round(target):
    return target.review_object, target.round_id


def _known_votes(state):
    return (*(item.vote for item in state.pending), *(run.issued.reservation.vote for run in state.runs))


def _admit_attempt(state, vote, known):
    require(state.target is None or vote.target == state.target, "round_mismatch")
    require(_route(state, vote.role) is not None, "unknown_role")
    require(vote.target.writer_family in state.policy.writer_families, "writer_family_mismatch")
    if vote.retry_of is not None:
        previous = _run_for(state, vote.retry_of)
        require(previous is not None and previous.settled is not None, "retry_not_authorized")
        origin = previous.issued.reservation.vote
        require(previous.settled.settlement.retry_allowed and origin.target == vote.target
                and origin.role == vote.role and not any(item.retry_of == vote.retry_of for item in known),
                "retry_not_authorized")
    for item in known:
        if _round(item.target) != _round(vote.target):
            continue
        require((item.target.tree, item.target.writer_family) == (vote.target.tree, vote.target.writer_family),
                "round_mismatch")
        require(item.role != vote.role or item.attempt == vote.retry_of, "duplicate_vote")
    require(len(known) < _MAX_ATTEMPTS and len(state.pending) < _MAX_PENDING, "limit_exceeded")


def queue_vote(state, vote, *, now):
    """Append one eligible request in arrival order, or replay the same request."""
    try:
        require(type(state) is _State)
        _attempt(vote)
        whole(now, 0, _MAX_TIME)
        known = _known_votes(state)
        previous = next((item for item in known if item.attempt == vote.attempt), None)
        if previous is not None:
            require(previous == vote, "attempt_mismatch")
            return Transition(state, Effect("queued"))
        require(now >= state.clock, "clock_regressed")
        _admit_attempt(state, vote, known)
        return Transition(replace(state, clock=now, pending=(*state.pending, _Pending(vote, now))), Effect("queued"))
    except ReviewRefusal as refused:
        return _refused(state, refused.code)


def _live_capacity(state, snapshot):
    require(type(snapshot) is tuple)
    require(len(snapshot) <= team_profile.MAX_HOSTS, "limit_exceeded")
    families, live = dict(state.policy.families), {}
    for row in snapshot:
        require(type(row) is HostCapacity)
        identifier(row.host)
        identifier(row.reviewer)
        identifier(row.family)
        whole(row.slots, 0, _MAX_COUNT)
        require(row.host in families and row.host not in live, "invalid_capacity")
        live[row.host] = row
    return live, families


def _correctness_owed(state, target):
    target_round = _round(target)
    correctness_runs = [
        run for run in state.runs if run.issued.reservation.voting
        and run.issued.reservation.vote.role == _CORRECTNESS
        and _round(run.issued.reservation.vote.target) == target_round
    ]
    if any(run.settled is None or run.settled.settlement.verdict != "incomplete" for run in correctness_runs):
        return False
    return not correctness_runs or any(
        entry.vote.role == _CORRECTNESS and _round(entry.vote.target) == target_round for entry in state.pending
    )


def _review_limit(state, vote, route):
    limit = state.policy.review_cap
    if limit is None or not route.voting:
        return False
    issued = sum(1 for run in state.runs if run.issued.reservation.voting
                 and run.issued.reservation.vote.target.review_object == vote.target.review_object)
    if issued >= limit:
        return True
    if route.name == _CORRECTNESS or _route(state, _CORRECTNESS) is None:
        return False
    # Keep one cap entry for each known round that still owes correctness.
    rounds = {_round(item.target): item.target for item in (vote, *_known_votes(state))
              if item.target.review_object == vote.target.review_object}
    owed = sum(1 for target in rounds.values() if _correctness_owed(state, target))
    return limit - issued <= owed


def _independence(state, route):
    return (route.voting and state.policy.cross_family
            and not (route.name == "reviewer.security" and route.pinned))


def _host_status(host, room, live, families, excluded):
    current = live.get(host)
    if current is None:
        return "capacity_unknown"
    if current.family != families[host]:
        return "family_mismatch"
    if current.family == excluded:
        return "family_not_independent"
    return "" if room[host] > 0 else "capacity_exhausted"


def _protected_hosts(state, vote, route, families, eligible):
    if route.name == _CORRECTNESS:
        return ()
    if eligible is not None:
        return tuple(dict.fromkeys(host for hosts in eligible.values() for host in hosts))
    correctness = _route(state, _CORRECTNESS)
    if correctness is None:
        return ()
    pending = tuple(row.vote for row in state.pending if row.vote.role == _CORRECTNESS)
    candidates = (*pending, vote)
    targets = tuple(candidate.target for candidate in candidates
                    if _correctness_owed(state, candidate.target) and not _review_limit(state, candidate, correctness))
    cross_family = _independence(state, correctness)
    return tuple(host for host in _route_hosts(correctness)
                 if any(not cross_family or families[host] != target.writer_family for target in targets))


def _host_options(state, vote, route, live, families, room, active, eligible=None):
    protected = _protected_hosts(state, vote, route, families, eligible)
    remaining = sum(room[host] for host in protected
                    if host in live and live[host].family == families[host])
    last_slot = state.policy.slots - len(active) == 1
    last_hosts = protected if remaining == 1 else ()
    if eligible is not None and route.name != _CORRECTNESS:
        last_hosts = {host for hosts in eligible.values() if sum(room[item] for item in hosts) == 1 for host in hosts}
    excluded = vote.target.writer_family if _independence(state, route) else None
    for host, declared in route.entries:
        if host is None:
            yield None, "declared_" + declared
            return
        reason = _host_status(host, room, live, families, excluded)
        if not reason and protected and (last_slot or host in last_hosts):
            reason = "correctness_reserved"
        yield host, reason
        if route.pinned:
            return


def _select_host(state, vote, route, live, families, room, active):
    skips = []
    for host, reason in _host_options(state, vote, route, live, families, room, active):
        if not reason:
            return live[host], tuple(skips)
        skips.append(Skip(host, reason, live[host].family if host in live else None))
    return None, tuple(skips)


def _advice_for_vote(profile, vote, measurements, now, deadline):
    return team_hosts.route_advice(
        profile, vote.role, measurements, {"id": vote.attempt, "status": "current", "deadline": deadline},
        now=now, writer_family=vote.target.writer_family)


def _select_routed_host(profile, measurements, vote, now, deadline, live, options):
    allowed = {host for host, reason in options if not reason}
    skips = tuple(Skip(host, reason, live[host].family if host in live else None)
                  for host, reason in options if reason)
    advice = _advice_for_vote(profile, vote, measurements, now, deadline)
    if advice["decision"] == "route" and advice["binding"]["host"] not in allowed:
        tiers = profile["profile"]["model_settings"]["route_policy"]["tiers"]
        available = {tier["name"]: measurements[tier["name"]] for tier in tiers
                     if tier["host"] in allowed and tier["name"] in measurements}
        advice = _advice_for_vote(profile, vote, available, now, deadline)
    if advice["decision"] != "route":
        return None, skips, advice
    if ((advice["attempt"], advice["role"], advice["disposition"]) != (vote.attempt, vote.role, "current")
            or advice["binding"]["host"] not in allowed):
        return None, skips, None
    return live[advice["binding"]["host"]], skips, advice


def _route_snapshot(state, profile, measurements):
    pinned = state.policy.route_generation
    if profile is not None:
        try:
            team_profile.validate_resolved(profile)
        except team_profile.ProfileError:
            require(False, "invalid_profile")
        require(_route_generation(profile) == pinned, "profile_generation_mismatch")
    elif pinned is not None:
        require(False, "profile_generation_required")
    if pinned is None:
        require(measurements is None, "invalid_tier_capacity")
        return None, {}
    if measurements is None:
        return profile, {}
    require(type(measurements) is dict and len(measurements) <= MAX_ROUTE_TIERS, "invalid_tier_capacity")
    tiers = profile["profile"]["model_settings"]["route_policy"]["tiers"]
    declared = {tier["name"] for tier in tiers}
    require(all(team_route_policy.identifier(tier) and tier in declared for tier in measurements),
            "invalid_tier_capacity")
    return profile, measurements


def _routed_reservation(reservation, advice):
    return replace(reservation, binding=tuple(advice["binding"].items()),
                   provenance=tuple((field, tuple(source["path"]), source["layer"])
                                    for field, source in advice["provenance"].items()))


def _correctness_routes(state, live, families, room, active, profile, measurements, now, deadline):
    """Find every host usable by correctness for each review round still owing it."""
    decisions, eligible = {}, {}
    correctness = _route(state, _CORRECTNESS)
    if correctness is None:
        return decisions, eligible
    queued = {_round(entry.vote.target): entry.vote for entry in state.pending if entry.vote.role == _CORRECTNESS}
    for entry in state.pending:
        target = entry.vote.target
        key = _round(target)
        if key in eligible or not _correctness_owed(state, target):
            continue
        vote = queued.get(key, replace(entry.vote, role=_CORRECTNESS, retry_of=None))
        if _review_limit(state, vote, correctness):
            continue
        options = tuple(_host_options(state, vote, correctness, live, families, room, active))
        selected = _select_routed_host(profile, measurements, vote, now, deadline, live, options)
        if key in queued:
            decisions[vote.attempt] = selected
        hosts = []
        while selected[0] is not None:
            hosts.append(selected[0].host)
            options = tuple((host, reason) for host, reason in options if host != hosts[-1])
            if not any(not reason for _, reason in options):
                break
            selected = _select_routed_host(profile, measurements, vote, now, deadline, live, options)
        eligible[key] = tuple(hosts)
    return decisions, eligible


def _issue(state, event, now, live, families, profile, measurements):
    active = tuple(run.issued.reservation for run in state.runs if run.settled is None)
    usage = Counter(row.host for row in active)
    room = {host: max(0, live[host].slots - usage[host]) if host in live else 0 for host in families}
    planned, eligible = {}, None
    if profile is not None and state.pending and len(active) < state.policy.slots:
        deadline = whole(now + state.policy.deadline_s, 0, MAX_ROUTE_TIMESTAMP)
        planned, eligible = _correctness_routes(
            state, live, families, room, active, profile, measurements, now, deadline,
        )
    waits = []
    for index, entry in enumerate(state.pending):
        vote, wait = entry.vote, now - entry.queued_at
        route = _route(state, vote.role)
        if len(active) >= state.policy.slots:
            waits.append(Wait(vote, wait, "vote_capacity_exhausted"))
            continue
        if _review_limit(state, vote, route):
            waits.append(Wait(vote, wait, "review_cap"))
            continue
        advice = None
        if profile is None:
            host, skips = _select_host(state, vote, route, live, families, room, active)
        elif vote.attempt in planned:
            host, skips, advice = planned[vote.attempt]
        else:
            options = tuple(_host_options(state, vote, route, live, families, room, active, eligible))
            host, skips, advice = _select_routed_host(profile, measurements, vote, now, deadline, live, options)
        if host is None:
            reason = {"hold": "tier_held", "refused": "route_refused"}.get(
                advice["decision"] if advice is not None else None, "route_unavailable")
            waits.append(Wait(vote, wait, reason, skips))
            continue
        deadline = whole(now + state.policy.deadline_s, 0, _MAX_TIME)
        reservation = Reservation(event, vote, host.host, host.reviewer, host.family, now, deadline,
                                  wait, route.voting, skips)
        if advice is not None:
            reservation = _routed_reservation(reservation, advice)
        effect = Effect("reserved", reservation=reservation, waits=tuple(waits),
                        disposition="current" if advice is not None else "")
        pending = state.pending[:index] + state.pending[index + 1:]
        return Transition(replace(state, clock=now, pending=pending, runs=(*state.runs, _Run(effect))), effect)
    return Transition(state, Effect("waiting", waits=tuple(waits), next_action="refresh_capacity"))


def reserve_vote(state, event, capacity, *, now, tier_capacity=None, current_profile=None):
    """Issue to the oldest eligible waiter using the caller's current tier readings.

    New routed events require the current resolved profile. Replay reports
    attempt status, and settlement releases occupied slots.
    """
    try:
        require(type(state) is _State)
        identifier(event)
        whole(now, 0, _MAX_TIME)
        live, families = _live_capacity(state, capacity)
        for run in state.runs:
            row = run.issued.reservation
            if row.event == event:
                if not row.binding:
                    return Transition(state, run.issued)
                current = run.settled is None and max(now, state.clock) < row.deadline
                return Transition(state, replace(run.issued, status="replayed",
                                                 disposition="current" if current else "historical"))
        require(now >= state.clock, "clock_regressed")
        profile, measurements = _route_snapshot(state, current_profile, tier_capacity)
        return _issue(state, event, now, live, families, profile, measurements)
    except ReviewRefusal as refused:
        return _refused(state, refused.code)


def _validate_terminal(record):
    require(type(record) is TerminalVote)
    _attempt(record.vote)
    identifier(record.host)
    identifier(record.reviewer)
    identifier(record.family)
    whole(record.finished_at, 0, _MAX_TIME)
    label(record.state, ("completed", "stopped", "superseded"))
    if record.state == "completed":
        label(record.verdict, ("accept", "request_changes", "incomplete"))
        sha(record.evidence)
    else:
        require(record.verdict is None and record.evidence is None)
    if record.checkpoint is not None:
        checkpoint = record.checkpoint
        require(type(checkpoint) is WriterCheckpoint)
        _target(checkpoint.target)
        identifier(checkpoint.routing_owner)
        if checkpoint.handoff is not None:
            sha(checkpoint.handoff)


def _settlement(reservation, record):
    expired = record.finished_at >= reservation.deadline
    require(record.state != "stopped" or expired, "deadline_not_reached")
    verdict = record.verdict if record.state == "completed" and not expired else "incomplete"
    retry = expired and record.state != "superseded" and reservation.voting and reservation.vote.retry_of is None
    return Settlement(reservation, record, verdict, retry, record.checkpoint)


def settle_vote(state, record, *, now):
    """Release one matching terminal reservation, keeping its complete evidence."""
    try:
        require(type(state) is _State)
        whole(now, 0, _MAX_TIME)
        _validate_terminal(record)
        run = _run_for(state, record.vote.attempt)
        require(run is not None, "reservation_mismatch")
        row = run.issued.reservation
        require((row.vote, row.host, row.reviewer, row.family) ==
                (record.vote, record.host, record.reviewer, record.family), "reservation_mismatch")
        if record.checkpoint is not None:
            require(record.checkpoint.target == row.vote.target, "checkpoint_mismatch")
        if run.settled is not None:
            require(run.settled.settlement.terminal == record, "terminal_conflict")
            return Transition(state, run.settled)
        require(now >= state.clock, "clock_regressed")
        require(row.issued_at <= record.finished_at <= now, "invalid_terminal_time")
        settlement = _settlement(row, record)
        checkpoint = settlement.checkpoint
        action = "request_replacement_vote" if settlement.retry_allowed else ""
        if checkpoint is not None and checkpoint.handoff is None:
            action = "route_writer_checkpoint"
        effect = Effect("settled", settlement=settlement, next_action=action)
        runs = tuple(replace(item, settled=effect) if item is run else item for item in state.runs)
        return Transition(replace(state, clock=now, runs=runs), effect)
    except ReviewRefusal as refused:
        return _refused(state, refused.code)


def _consumer_site(site):
    require(type(site) is ConsumerSite, "comparison_required")
    identifier(site.consumer)
    identifier(site.validator)
    path = site.file
    require(type(path) is str and len(path) <= _MAX_FILE and _REVIEW_FILE.fullmatch(path) is not None
            and not {".", ".."}.intersection(path.split("/"))
            and receipt_value(path, limit=_MAX_FILE, identifier=True) == path, "comparison_required")


def _require_comparison(expected, comparison):
    require(type(expected) is tuple and type(comparison) is Comparison, "comparison_required")
    require(type(comparison.consumers) is tuple, "comparison_required")
    require(len(expected) <= _MAX_CONSUMERS and len(comparison.consumers) <= _MAX_CONSUMERS, "limit_exceeded")
    require(0 < len(expected) == len(comparison.consumers), "comparison_required")
    whole(comparison.cost, 0, _MAX_TIME)
    whole(comparison.benefit, 0, _MAX_TIME)
    for site in expected:
        _consumer_site(site)
    require(len(set(expected)) == len(expected), "comparison_required")
    admitted = set()
    for admission in comparison.consumers:
        require(type(admission) is ConsumerAdmission and admission.lease is not None, "comparison_required")
        _consumer_site(admission.site)
        identifier(admission.lease)
        admitted.add(admission.site)
    require(admitted == set(expected), "comparison_required")


def _finding_key(finding):
    return finding.lineage, finding.finding_class


def record_finding(state, finding, *, expected_consumers=(), comparison=None):
    """Record one finding pass, requesting coordinator disposition at the threshold.

    Pass identity survives receipt revisions. The trusted run inventory supplies
    the consumer sites against which the measured comparison is checked.
    """
    try:
        require(type(state) is _State and type(finding) is FindingPass)
        identifier(finding.lineage)
        identifier(finding.finding_class)
        identifier(finding.pass_id)
        sha(finding.receipt)
        lineage = _finding_key(finding)
        threshold = state.policy.threshold
        key = (*lineage, threshold)
        for recorded in state.assessments:
            if recorded.key == key:
                return Transition(state, recorded.effect)
        history = [item for item in state.findings if _finding_key(item) == lineage]
        if any(item.pass_id == finding.pass_id for item in history):
            return Transition(state, Effect("recorded"))
        require(len(state.findings) < _MAX_FINDINGS, "limit_exceeded")
        findings = (*state.findings, finding)
        if len(history) + 1 < threshold:
            return Transition(replace(state, findings=findings), Effect("recorded"))
        _require_comparison(expected_consumers, comparison)
        effect = Effect("comparison_recorded", comparison=comparison, next_action="request_coordinator_disposition")
        assessments = (*state.assessments, _Assessment(key, effect))
        return Transition(replace(state, findings=findings, assessments=assessments), effect)
    except ReviewRefusal as refused:
        return _refused(state, refused.code)
