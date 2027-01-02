# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Join a writer's original charge to independently confirmed lease history."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Callable, Optional, Tuple

from aegis_core import gitsafe, team, team_mailbox_primitives as mailbox, team_paths

__all__ = ("Origin", "Attempt", "AttemptDecision", "AttemptRefusal", "verify_origin",
           "prepare_attempt", "evaluate_attempt")
R = Tuple[Tuple[str, object], ...]

_STATE = "state_unavailable"
_LEASE = "lease_unavailable"
_SETUP = ("schema", "initiative", "mailbox_root", "source_commit", "source_tree")
_REPO = ("root", "workspace_id", "git_dir_id", "common_dir_id")
_ENTRY = ("lane", "claim_id", "gen", "oid", "receipt_sha256")
_ATOM = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}")


@dataclass(frozen=True)
class Origin:
    """Evidence only. Use verify_origin to establish agreement."""
    governing: R
    owner: R
    receipt: R
    current: R


class AttemptRefusal(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = self.reason = code
        self.next_action = ("Reconcile the original claim and attempt records." if code == _STATE
                            else "Check the original repository and lease history.")


def _require(condition, code=_STATE):
    if not condition:
        raise AttemptRefusal(code) from None


def _checked(code, function, *args):
    try:
        return function(*args)
    except (ValueError, OverflowError, OSError):
        raise AttemptRefusal(code) from None


def _pair(pair):
    return type(pair) is tuple and len(pair) == 2 and type(pair[0]) is str


def _row(row, keys, code=_STATE):
    _require(type(row) is tuple and len(row) == len(keys), code)
    for pair, key in zip(row, keys):
        _require(_pair(pair) and pair[0] == key, code)
    return dict(row)


def _text(value, limit=mailbox.MAX_BYTES):
    return (type(value) is str and 1 <= len(value) <= limit and value.isprintable()
            and not value.isspace() and len(value.encode("utf-8")) <= mailbox.MAX_BYTES)


def _hex(value, *widths):
    return type(value) is str and len(value) in widths and re.fullmatch("[0-9a-f]+", value) is not None


def _oid(value):
    return _hex(value, 40, 64)


def _path(value):
    return (_text(value, 32740) and value.startswith("/") and "\\" not in value and value.count("/") <= 128
            and (value == "/" or all(part not in ("", ".", "..") for part in value[1:].split("/"))))


def _identity(value):
    return (type(value) is tuple and len(value) == 2
            and all(type(n) is int and 0 <= n < 2 ** 64 for n in value))


def _lane(endpoint, initiative):
    _require(type(endpoint) is str and len(endpoint) <= 166)
    parts = endpoint.split("/")
    _require(len(parts) == 3 and parts[:2] == [initiative, "lane"] and _ATOM.fullmatch(parts[2]))
    lane = initiative + "-" + parts[2]
    _require(team.valid_lane(lane))
    return lane


def _setup(values):
    _require(type(values["schema"]) is str and values["schema"] == "aegis.hierarchy-provision/v1")
    _require(type(values["initiative"]) is str and _ATOM.fullmatch(values["initiative"]))
    _require(_path(values["mailbox_root"]) and _oid(values["source_commit"]) and _oid(values["source_tree"]))


def _scope(paths):
    _require(type(paths) is tuple and 1 <= len(paths) <= mailbox.MAX_JSON_ITEMS)
    remaining = team.MAX_LEASE_BYTES
    for path in paths:
        _require(_text(path, remaining))
        remaining -= len(path)
    _require(_checked(_STATE, team_paths.claim_paths, paths).raw == paths)


def _valid_entry(entry, lane):
    return (type(entry["lane"]) is str and entry["lane"] == lane and _hex(entry["claim_id"], 16)
            and type(entry["gen"]) is int and 1 <= entry["gen"] <= 2 ** 53 and _oid(entry["oid"]))


def _select(lanes, initiative, endpoint):
    _require(type(lanes) is tuple and 1 <= len(lanes) <= mailbox.MAX_RECORDS)
    seen, derived = set(), set()
    selected = None
    for pair in lanes:
        _require(_pair(pair))
        key, value = pair
        lane = _lane(key, initiative)
        _require(key not in seen and lane not in derived)
        seen.add(key)
        derived.add(lane)
        entry = _row(value, _ENTRY)
        _require(_hex(entry["receipt_sha256"], 64))
        if key == endpoint:
            selected = entry
        else:
            _require(_valid_entry(entry, lane))
    _require(selected is not None)
    return selected


def _admit(governing, owner):
    setup = _row(governing, _SETUP + ("writer_claims",))
    claims = _row(setup["writer_claims"], ("version", "repository", "plan_sha256", "lanes"))
    repo = _row(claims["repository"], _REPO)
    local = _row(owner, ("setup", "project", "endpoint", "plan_sha256", "branch", "paths", "done"))
    admitted = _row(local["setup"], _SETUP)
    done = _row(local["done"], ("lease", "oid", "writer_claim_sha256"))
    _setup(setup)
    _setup(admitted)
    _require(governing[:5] == local["setup"])
    _require(type(claims["version"]) is int and claims["version"] == 1)
    _require(_hex(claims["plan_sha256"], 64) and _hex(local["plan_sha256"], 64)
             and claims["plan_sha256"] == local["plan_sha256"])
    _require(_path(repo["root"]) and _path(local["project"]))
    lane = _lane(local["endpoint"], setup["initiative"])
    branch = local["branch"]
    _require(_text(branch, team.LABEL_MAX) and not any(c.isspace() for c in branch))
    _scope(local["paths"])
    entry = _select(claims["lanes"], setup["initiative"], local["endpoint"])
    return setup, claims, repo, local, done, lane, entry


def _pin(setup, claims, repo, endpoint, entry):
    pin = dict(version=claims["version"], repository=repo, plan_sha256=claims["plan_sha256"],
               initiative=setup["initiative"], source_commit=setup["source_commit"],
               source_tree=setup["source_tree"], mailbox=setup["mailbox_root"], endpoint=endpoint,
               entry=entry)
    raw = json.dumps(pin, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("ascii")).hexdigest()


def _saved(receipt, entry):
    saved = _row(receipt, ("raw", "index_sha256"))
    raw = saved["raw"]
    _require(type(raw) is bytes and 1 <= len(raw) <= mailbox.MAX_BYTES)
    digest = sha256(raw).hexdigest()
    _require(_hex(saved["index_sha256"], 64) and digest == saved["index_sha256"])
    _require(digest == entry["receipt_sha256"])
    reply = _checked(_STATE, mailbox.strict_json, raw)
    required = {"source", "aegis_version", "checked_at", "scope", "schema", "status", "previous",
                "lease", "caller", "warnings"}
    _require(type(reply) is dict and reply.keys() - {"oid"} == required)
    _require(reply["source"] == "aegis team claim" and reply["schema"] == "aegis.team.claim/v1")
    _require(_text(reply["aegis_version"]) and _text(reply["checked_at"], 64))
    _checked(_STATE, mailbox.parse_time, reply["checked_at"])
    _require((reply["status"] == "claimed" and reply["previous"] is None)
             or (reply["status"] == "taken_over" and _oid(reply["previous"])))
    _require(reply["caller"] is None and type(reply["warnings"]) is list and all(map(_text, reply["warnings"])))
    _require(type(reply["scope"]) is dict and type(reply["lease"]) is dict)
    return reply


def _snapshot(current, repo, lane):
    now = _row(current, ("repository", "top_id", "walk", "ref", "oid", "blob"), _LEASE)
    found = _row(now["repository"], _REPO, _LEASE)
    _require(_path(found["root"]) and all(_identity(found[k]) for k in _REPO[1:]), _LEASE)
    _require(found == repo, _LEASE)
    walk = now["walk"]
    count = 1 if repo["root"] == "/" else 1 + repo["root"].count("/")
    _require(type(walk) is tuple and len(walk) == count and all(map(_identity, walk)), _LEASE)
    _require(len(set(walk)) == count and _identity(now["top_id"])
             and walk[-1] == found["workspace_id"] == now["top_id"], _LEASE)
    _require(_text(now["ref"]) and now["ref"] == team.lane_ref(lane) and _oid(now["oid"]), _LEASE)
    _checked(_LEASE, mailbox.bounded_tree, current[:-1])
    return now


def _view(view, lease):
    overlaps = view.get("overlaps")
    _require(type(overlaps) is list and all(map(team.valid_lane, overlaps))
             and len(set(overlaps)) == len(overlaps), _LEASE)
    clock = view.get("clock_basis")
    _require(type(clock) is dict and type(clock.get("ts")) is int and type(clock.get("ttl_s")) is int
             and type(view.get("gen")) is int, _LEASE)
    expected = _checked(_LEASE, team.lease_view, lease, lease.ts, overlaps)
    for flag in ("expired", "clock_skew"):
        _require(type(view.get(flag)) is bool, _LEASE)
        expected[flag] = view[flag]
    # parse_lease already bounded the clock and generation. Compare the closed
    # view including both integers, the exact expiry stamp and ordered paths.
    _require(view == expected, _LEASE)


def _compare(current, repo, local, entry, reply):
    lane = entry["lane"]
    now = _snapshot(current, repo, lane)
    _require(reply["scope"] == dict(workspace=local["project"], refs=team.LANES_REF, lane=lane), _LEASE)
    oid = entry["oid"]
    _require(now["oid"] == reply.get("oid") == reply["lease"].get("oid") == oid, _LEASE)
    blob = now["blob"]
    _require(type(blob) is bytes and 1 <= len(blob) <= team.MAX_LEASE_BYTES, _LEASE)
    _require(_checked(_LEASE, gitsafe.blob_id, blob, len(oid)) == oid, _LEASE)
    lease = _checked(_LEASE, team.parse_lease, blob, lane, oid)
    _require(lease.lane == lane and lease.role == "implementer" and lease.owner == local["endpoint"]
             and lease.claim_id == entry["claim_id"] and lease.gen == entry["gen"]
             and lease.branch == local["branch"] and lease.paths == local["paths"], _LEASE)
    _view(reply["lease"], lease)


def verify_origin(governing: R, owner: R, receipt: R, current: R) -> Origin:
    """Verify only the initial claim, preserving refusal precedence across records."""
    setup, claims, repo, local, done, lane, entry = _admit(governing, owner)
    _require(all(_identity(repo[key]) for key in _REPO[1:]), _LEASE)
    _require(_valid_entry(entry, lane), _LEASE)
    _require(type(done["lease"]) is str and team.valid_lane(done["lease"]) and _oid(done["oid"]), _LEASE)

    _checked(_STATE, mailbox.bounded_tree, governing)
    _require(type(done["writer_claim_sha256"]) is str)
    _checked(_STATE, mailbox.bounded_tree, owner)
    _require(_hex(done["writer_claim_sha256"], 64)
             and done["writer_claim_sha256"] == _pin(setup, claims, repo, local["endpoint"], entry))

    _require(local["project"] == repo["root"] and done["lease"] == lane and done["oid"] == entry["oid"], _LEASE)
    reply = _saved(receipt, entry)
    _compare(current, repo, local, entry, reply)
    return Origin(governing, owner, receipt, current)


_EVIDENCE = "evidence_unavailable"
_SUBJECT = ("job_id", "attempt_id", "reservation_id", "charged_paths", "request_id",
            "operation_id", "wake_id", "endpoint", "host", "session", "source_commit",
            "start_generation", "ownership_generation", "binding_generation", "writer_claim_sha256")
_GRANT = ("request_id", "initiative", "kind", "holder", "state", "granted_at")
_OBSERVATION = ("governing", "owner", "receipt", "current", "custody", "expected",
                "fence", "observed_fence", "observation_id", "authority", "holds", "effect", "prior",
                "attachment", "binding", "probe", "members", "complete", "handback")
_STOP_ADVICE = "Check separate authority for handback or reassignment."


@dataclass(frozen=True)
class Attempt:
    """Original evidence, reverified before each survey."""
    origin: Origin
    custody: R


@dataclass(frozen=True)
class AttemptDecision:
    """Advice about a single survey. No decision authorizes an effect."""
    state: str
    reason: str
    next_action: str


def _same(value, original):
    """Use the verified original to bound recursion and exclude equality across types."""
    if type(value) is not type(original):
        return False
    if type(original) is tuple:
        return len(value) == len(original) and all(_same(a, b) for a, b in zip(value, original))
    return value == original


def _match_subject(value, subject, code):
    _require(_same(value, subject), code)
    _checked(code, mailbox.bounded_tree, value)


def _custody(origin, custody):
    record = _row(custody, ("subject", "active", "grant", "intent"))
    subject = record["subject"]
    facts = _row(subject, _SUBJECT)
    governing, owner = dict(origin.governing), dict(origin.owner)
    for key in ("job_id", "attempt_id", "reservation_id", "request_id", "operation_id", "wake_id",
                "host", "session"):
        _require(_text(facts[key]))
    for key in ("start_generation", "ownership_generation", "binding_generation"):
        _require(type(facts[key]) is int and 1 <= facts[key] <= 2 ** 53)
    _lane(facts["endpoint"], governing["initiative"])
    _require(_oid(facts["source_commit"]) and _hex(facts["writer_claim_sha256"], 64))
    _scope(facts["charged_paths"])
    _checked(_STATE, mailbox.bounded_tree, subject)
    active = record["active"]
    _require(type(active) is tuple and len(active) == 1)
    _match_subject(active[0], subject, _STATE)
    _match_subject(record["intent"], subject, _STATE)
    grant = _row(record["grant"], _GRANT)
    _require(_text(grant["granted_at"], 64))
    _checked(_STATE, mailbox.parse_time, grant["granted_at"])

    _require(facts["endpoint"] == owner["endpoint"] and facts["charged_paths"] == owner["paths"]
             and facts["source_commit"] == governing["source_commit"]
             and facts["writer_claim_sha256"] == dict(owner["done"])["writer_claim_sha256"])
    expected = (facts["request_id"], governing["initiative"], "writer", facts["endpoint"], "granted")
    _require(_same(tuple(grant.values())[:-1], expected))
    _checked(_STATE, mailbox.bounded_tree, custody)
    return subject


def prepare_attempt(origin: Origin, custody: R) -> Attempt:
    """Join the original claim to a unique active charge, grant and launch intent."""
    _require(type(origin) is Origin)
    verify_origin(origin.governing, origin.owner, origin.receipt, origin.current)
    _custody(origin, custody)
    return Attempt(origin, custody)


_RENEWAL = ("subject", "transaction_id", "action", "outcome", "previous", "previous_gen",
            "now", "oid", "blob", "binding")


def _successor(link, previous, subject, transactions):
    item = _row(link, _RENEWAL, _LEASE)
    _match_subject(item["subject"], subject, _LEASE)
    transaction = item["transaction_id"]
    _require(_text(transaction) and transaction not in transactions, _LEASE)
    _require(_same(item["action"], "renewed") and _same(item["outcome"], "committed"), _LEASE)
    _require(_same(item["previous"], previous.oid) and _same(item["previous_gen"], previous.gen), _LEASE)
    now, oid, blob = item["now"], item["oid"], item["blob"]
    _require(type(now) is int and 0 <= now <= 253402300799 - team.MAX_TTL_S
             and not previous.expired(now), _LEASE)
    _require(_hex(oid, len(previous.oid)) and oid != previous.oid, _LEASE)
    _require(type(blob) is bytes and 1 <= len(blob) <= team.MAX_LEASE_BYTES, _LEASE)
    binding = item["binding"]
    _require(type(binding) is tuple and len(binding) == 4, _LEASE)
    _require(_same(binding[:3], (previous.lane, previous.claim_id, previous.gen + 1)), _LEASE)
    _checked(_LEASE, _process, binding[3])
    # The subject has its own budget. The raw lease and wide process ticks are not JSON metadata.
    _checked(_LEASE, mailbox.bounded_tree, link[1:8] + (("binding", binding[:3]),))
    _require(_checked(_LEASE, gitsafe.blob_id, blob, len(oid)) == oid, _LEASE)
    lease = _checked(_LEASE, team.parse_lease, blob, previous.lane, oid)
    _require(lease.ts == now and lease.gen == previous.gen + 1 and lease.claim_id == previous.claim_id
             and lease.owner == previous.owner and lease.role == previous.role
             and lease.branch == previous.branch and lease.paths == previous.paths, _LEASE)
    transactions.add(transaction)
    return lease, binding


def _follow(history, initial, subject):
    previous, process = initial, None
    transactions = set()
    for link in history:
        previous, binding = _successor(link, previous, subject, transactions)
        _require(process is None or _same(binding[3], process), _LEASE)
        process = binding[3]


def _confirmed(attempt, current, chain):
    _require(type(current) is tuple and current and _pair(current[-1]) and current[-1][0] == "renewals", _LEASE)
    confirmed = current[-1][1]
    _require(type(confirmed) is tuple and len(confirmed) == len(chain), _LEASE)
    stored = dict(attempt.origin.current)
    lane = dict(dict(attempt.origin.owner)["done"])["lease"]
    initial = _checked(_LEASE, team.parse_lease, stored["blob"], lane, stored["oid"])
    subject = dict(attempt.custody)["subject"]
    _follow(chain, initial, subject)
    _follow(confirmed, initial, subject)
    _require(_same(chain, confirmed), _LEASE)
    return dict(chain[-1])


def _refresh(attempt, observation, final=None):
    original = attempt.origin
    fresh = verify_origin(observation["governing"], observation["owner"],
                          observation["receipt"], original.current if final else observation["current"])
    # The owner's pin covers the selected entry. Other valid lanes may have changed.
    _require(_same(fresh.owner, original.owner) and _same(fresh.receipt, original.receipt))
    if final:
        repo = dict(dict(original.current)["repository"])
        current = observation["current"]
        snapshot = _snapshot(current, repo, final["binding"][0])
        _require(_same(current[:4], original.current[:4]) and _same(snapshot["oid"], final["oid"])
                 and _same(snapshot["blob"], final["blob"]), _LEASE)
    else:
        _require(_same(fresh.current, original.current), _LEASE)
    subject = _custody(fresh, observation["custody"])
    _require(_same(observation["custody"], attempt.custody))
    _match_subject(observation["expected"], subject, _STATE)
    return subject


def _authority(observation, subject):
    fence = observation["fence"]
    _require(_text(fence) and _same(observation["observed_fence"], fence), _EVIDENCE)
    _require(_text(observation["observation_id"]), _EVIDENCE)
    _match_subject(observation["authority"], subject, _EVIDENCE)
    # An empty tuple is the only admissible collection. Never traverse rejected holds.
    _require(_same(observation["holds"], ()), _EVIDENCE)


def _ticks(value):
    return type(value) is int and 0 <= value < 10 ** 20


def _process(value):
    _require(type(value) is tuple and len(value) == 4, _EVIDENCE)
    boot, namespace, pid, ticks = value
    _require(type(boot) is str and len(boot) == 36
             and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot), _EVIDENCE)
    _require(type(namespace) is str and len(namespace) <= 26
             and re.fullmatch(r"pid:\[[0-9]{1,20}\]", namespace), _EVIDENCE)
    _require(type(pid) is int and 1 <= pid <= 2147483647 and _ticks(ticks), _EVIDENCE)


def _journal(observation, subject):
    attachment = observation["attachment"]
    _require(type(attachment) is tuple and len(attachment) == 2, _EVIDENCE)
    _match_subject(attachment[0], subject, _EVIDENCE)
    _process(attachment[1])
    expected = (dict(subject)["operation_id"], attachment)
    for key in ("effect", "prior"):
        effect = observation[key]
        if key == "prior" and effect is None:
            continue
        _require(_same(effect, expected), _EVIDENCE)
        _checked(_EVIDENCE, mailbox.bounded_tree, effect[1][0])
    return attachment[1]


def _binding(origin, binding, attached):
    _require(type(binding) is tuple and len(binding) == 4, _EVIDENCE)
    _process(binding[3])
    governing = dict(origin.governing)
    lanes = dict(governing["writer_claims"])["lanes"]
    entry = _select(lanes, governing["initiative"], dict(origin.owner)["endpoint"])
    # Exact equality inherits the verified lane syntax, claim width and generation bounds.
    _require(_same(binding[:3], (entry["lane"], entry["claim_id"], entry["gen"])), _LEASE)
    _require(_same(binding[3], attached), _EVIDENCE)


def _members(observation):
    _require(observation["complete"] is True, _EVIDENCE)
    members = observation["members"]
    _require(type(members) is tuple and len(members) <= mailbox.MAX_RECORDS, _EVIDENCE)
    seen = set()
    for member in members:
        _process(member)
        _require(member[:3] not in seen, _EVIDENCE)
        seen.add(member[:3])
    return set(members)


def _probe(observation, binding):
    probe = observation["probe"]
    _require(type(probe) is tuple and len(probe) == 4 and _same(probe[:3], binding[3][:3]), _EVIDENCE)
    ticks = probe[3]
    if ticks is not None and not _ticks(ticks):
        _require(_same(ticks, ("quiescent", observation["observation_id"], binding)), _EVIDENCE)
    return ticks


def _decide(observation, subject):
    binding = observation["binding"]
    process = binding[3]
    members = _members(observation)
    ticks = _probe(observation, binding)
    handback = observation["handback"]
    if handback is not None:
        _require(type(handback) is tuple and len(handback) == 3 and _text(handback[0]), _EVIDENCE)
        _match_subject(handback[1], subject, _EVIDENCE)
        _require(_same(handback[2], binding) and not members and ticks != process[3], _EVIDENCE)
        return AttemptDecision("stopped", "named_handback", _STOP_ADVICE)

    if ticks == process[3] and process in members:
        return AttemptDecision("live", "writer_live", "Recheck authority and expiry before renewal.")
    _require(not members and ticks != process[3] and type(ticks) is not tuple, _EVIDENCE)
    reason = "writer_absent" if ticks is None else "writer_replaced"
    return AttemptDecision("stopped", reason, _STOP_ADVICE)


def _unknown(refusal):
    if refusal.code == _EVIDENCE:
        return AttemptDecision("unknown", _EVIDENCE, "Retain the charge and reconcile the original attempt.")
    return AttemptDecision("unknown", refusal.code, refusal.next_action)


def evaluate_attempt(attempt: Optional[Attempt], read_current: Callable[[Attempt], R],
                     *, chain: Tuple[R, ...] = ()) -> AttemptDecision:
    """Evaluate one independently fenced observation under the caller's action lock."""
    try:
        _require(type(attempt) is Attempt)
        prepare_attempt(attempt.origin, attempt.custody)
    except AttemptRefusal as refusal:
        return _unknown(refusal)

    try:
        current = read_current(attempt)
    except OSError:
        return _unknown(AttemptRefusal(_EVIDENCE))

    try:
        _require(type(chain) is tuple and len(chain) <= mailbox.MAX_RECORDS, _LEASE)
        final = None
        if chain:
            final = _confirmed(attempt, current, chain)
            _require(len(current) == len(_OBSERVATION) + 1, _EVIDENCE)
            current = current[:-1]
        observation = _row(current, _OBSERVATION, _EVIDENCE)
        subject = _refresh(attempt, observation, final)
        _authority(observation, subject)
        attached = _journal(observation, subject)
        if final:
            _require(_same(attached, final["binding"][3])
                     and _same(observation["binding"], final["binding"]), _LEASE)
        else:
            _binding(attempt.origin, observation["binding"], attached)
        return _decide(observation, subject)
    except AttemptRefusal as refusal:
        return _unknown(refusal)
