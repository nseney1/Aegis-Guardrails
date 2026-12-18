"""Bind immutable review evidence and reduce the current checked votes."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
from copy import deepcopy
from dataclasses import dataclass, replace
from types import MappingProxyType

from aegis_core.primitives import envelope
from aegis_core.team_review_control import (
    LENSES as _LENSES,
    MAX_CONTROL_INCARNATION as _MAX_CONTROL_INCARNATION,
    RETRY_STATES as _RETRY_STATES,
    ReviewRefusal as _Refuse,
    check_correction as _check_correction,
    closed as _closed,
    flag as _flag,
    identifier as _identifier,
    label as _label,
    launch_value as _launch_value,
    require as _require,
    sha as _sha,
    site_set as _site_set,
    tree_oid as _tree_oid,
    validate_items as _validate_items,
    validate_ruling as _validate_ruling,
    validate_signed_request as _validate_signed_request,
    verified_value as _verified_value,
    whole as _whole,
)

__all__ = [
    "DEFAULT_POLICY",
    "EXIT_CODES",
    "FORMAL_VOTING_ROLES",
    "FormalReviewRound",
    "GATE_NEXT",
    "NEXT",
    "REFUSALS",
    "ReviewLedger",
    "authorize_vote",
    "authorize_waiver",
    "bind_report",
    "gate_review_outcome",
    "notify_waiter",
    "release_hold",
    "repair_copy",
    "review_record",
    "served_identity",
    "settle_review",
]

_RECORD_SCHEMA = "aegis.team.review.record/v1"
_MAX_OBJECTS = 128
_MAX_ROUNDS = 32
_MAX_EVENTS = 4 * _MAX_ROUNDS
_MAX_FINDINGS = 64
_MAX_UNCHANGED = 10000
FORMAL_VOTING_ROLES = frozenset(("reviewer.correctness", "reviewer.security"))
_COVERS = frozenset(("cross_family", "cap", "both"))
_CANONICAL_DISPOSITIONS = {
    b"VERDICT: ACCEPT": "accept",
    b"VERDICT: ACCEPT\n": "accept",
    b"VERDICT: REQUEST CHANGES": "request_changes",
    b"VERDICT: REQUEST CHANGES\n": "request_changes",
    b"VERDICT: FIX FIRST": "fix_first",
    b"VERDICT: FIX FIRST\n": "fix_first",
}
_REPORT_BREAK = re.compile(r"\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]")
_MARKDOWN = re.compile(r"^(?:#{1,6}[ \t]+|[-+*][ \t]+|[0-9]{1,6}[.)][ \t]+)")
_CLAIM_LINE = re.compile(
    r'(?i)(?P<mark>\*{1,3}|_{1,3}|`{1,3}|")?(?P<label>verdict|checked-site)'
    r"(?(mark)(?:(?P=mark)\s*:|\s*:(?P=mark))|\s*:)\s*(?P<value>.*)\Z"
)
_VERDICT_LABEL = re.compile(r"(?i)(?<![^\W_])verdict(?![^\W_])")
_VERDICT_TERM = r"(?<![^\W_])(?:ACCEPT|INCOMPLETE|(?i:request[\W_]+changes|fix[\W_]+first))(?![^\W_])"
_BARE_VERDICT = re.compile(_VERDICT_TERM)
_VERDICT_WORDS = re.compile(_VERDICT_TERM, re.IGNORECASE)
_FIELD_VALUE = re.compile(r"(?:^|[:=：])(?:[^\w:=：]|_)*" + _VERDICT_TERM, re.IGNORECASE)
_CONTEXT_TERM = r"(?<![^\W_])(?:decision|outcome|recommendation)(?![^\W_])"
_CONTEXT_LABEL = re.compile(_CONTEXT_TERM, re.IGNORECASE)
_CONTEXT_FIELD = re.compile(
    r"^[\W_]*" + _CONTEXT_TERM + r"[\W_]*\Z|" + _CONTEXT_TERM + r"[\W_]*[:=：–—]",
    re.IGNORECASE,
)
_CONTEXT_VALUE = re.compile(_CONTEXT_TERM + r"\s+(?:is|was)\s+" + _VERDICT_TERM, re.IGNORECASE)
_VERDICT_VALUES = {
    "accept": "accept", "request changes": "request_changes", "fix first": "request_changes",
    "incomplete": "incomplete",
}
_REJECTION = re.compile(r"(?i)(?:request changes|fix first)(?:\Z|[ \t]*[.:;–—]|[ \t]+-[ \t]+)")
_SOURCE_LOCATION = re.compile(r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_-]+\.[A-Za-z0-9]+:[1-9][0-9]*")
_TABLE_HEADER = re.compile(r"(?i)\|\s*(?:field\s*\|\s*value|:?-+:?\s*\|\s*:?-+:?)\s*\|")
_FINDING = re.compile(r"(?i)^[*_]*\[?(p[0-3])\b[\]*_ \t]*(?:line[ \t]+([1-9][0-9]{0,6})(?![0-9]))?")

DEFAULT_POLICY = MappingProxyType({
    "max_report_bytes": 262144,
    "window_lines": 200,
    "require_cross_family": False,
    "review_cap": None,
    "mode": "full",
    "advisory_prereview": False,
    "second_family_reviewer": False,
    "content_filter_retries": 1,
})
REFUSALS = MappingProxyType({
    "invalid_input": "review input is missing or the wrong type",
    "malformed_report": "review report is not bounded text",
    "stale_report": "review report does not match the current tree, round or ruling",
    "limit_exceeded": "review report exceeds the configured bound",
    "unauthorized_waiver": "review observations do not authorize waivers",
    "unauthorized_disposition": "review recovery and hold settlement are handled by the coordinator",
    "multiline_signed_value": "a signed review value must be a single line",
    "not_provenance_bound": "a completed observation requires served family and model",
    "incomplete_evidence": "the current observation lacks complete checked evidence",
    "hold_mismatch": "this request has no matching waiter or round owner",
    "unknown_review": "no review record is bound to that object",
})
NEXT = MappingProxyType({
    "invalid_input": "submit the launch, tree, report bytes and round",
    "malformed_report": "submit a bounded text report",
    "stale_report": "bind the report that matches the current tree and ruling",
    "limit_exceeded": "submit a report inside the profile limit",
    "unauthorized_waiver": "ask the coordinator to review the waiver request",
    "unauthorized_disposition": "ask the coordinator to handle the review disposition",
    "multiline_signed_value": "submit the signed value as a single line",
    "not_provenance_bound": "submit the served family and model for the completed review",
    "incomplete_evidence": "obtain a checked receipt for the current report and all declared sites",
    "hold_mismatch": "ask the coordinator to review the round and owner",
    "unknown_review": "bind a review for that object before reading it",
})
GATE_NEXT = MappingProxyType({
    "evidence_only": "ask the coordinator to review the recorded observation",
    "refuse": "ask the coordinator to review the observed refusal",
    "ambiguous": "ask the coordinator for an unambiguous verdict",
    "integrity": "ask the coordinator to verify the review copy",
    "peer_refusal": "ask the coordinator to resolve the current round's refusal",
    "policy_stop": "ask the coordinator for an authorized disposition of the policy stop",
    "check_incomplete": "ask the coordinator for a complete checked receipt",
    "cross_family": "ask the coordinator for a checked vote from another served family",
    "pass": "use the checked votes for the current review round",
    "superseded": "read the current review round",
})
_USAGE = frozenset(("invalid_input", "limit_exceeded", "multiline_signed_value", "not_provenance_bound"))
EXIT_CODES = MappingProxyType({code: (2 if code in _USAGE else 1) for code in REFUSALS})


@dataclass(frozen=True)
class FormalReviewRound:
    """Owner-side snapshot captured at admission. Pass it outside report data."""

    review_object: str
    round_id: str
    tree: str
    owner: str
    writer_family: str
    require_cross_family: bool
    security_family: str = None
    cap: int = None
    mode: str = "full"
    lenses: tuple = ()

    def __post_init__(self):
        for value in (self.review_object, self.round_id, self.owner, self.writer_family):
            _identifier(value)
        _tree_oid(self.tree)
        _flag(self.require_cross_family)
        if self.security_family is not None:
            _identifier(self.security_family)
        _require(self.cap is None or type(self.cap) is int and 1 <= self.cap <= 1000000)
        _label(self.mode, ("full", "delta"))
        _require(type(self.lenses) is tuple and len(self.lenses) <= _MAX_ROUNDS - len(FORMAL_VOTING_ROLES))
        names = set(FORMAL_VOTING_ROLES) | {"lens.extra"}
        for lens in self.lenses:
            _require(type(lens) is tuple and len(lens) == 2)
            name, voting = lens
            _identifier(name)
            _flag(voting)
            _require(name not in names)
            names.add(name)

    @property
    def voting_roles(self):
        return FORMAL_VOTING_ROLES | {role for role, voting in self.lenses if voting}

    def gate_policy(self, tree, supplied, validated):
        """Project the frozen policy and check any redundant gate assertions."""
        names, roles, cross, writers, pin = validated
        expected = ({name for name, _ in self.lenses}, self.voting_roles, self.require_cross_family,
                    (self.writer_family,), self.security_family)
        matches = tree == self.tree and writers in ((), expected[3]) and pin in (None, self.security_family)
        if supplied is not None:
            matches &= (("lenses" not in supplied or (names, roles) == expected[:2])
                        and ("require_cross_family" not in supplied or cross is self.require_cross_family)
                        and supplied.get("cap", self.cap) == self.cap and supplied.get("mode", self.mode) == self.mode)
        return matches, expected


def gate_review_outcome(groups, policy, *, withdrawal, require_reviews, formal):
    """Reduce validated review attempts. Each group belongs to one role."""
    _lenses, required, cross_family, writers, security_pin = policy
    unavailable, accepted, families, blocked = [], set(), set(), False
    for role, attempts in groups:
        latest = max(order for order, _, _ in attempts)
        current = [(family, verdict) for order, family, verdict in attempts if order == latest]
        if role in required:
            pin = security_pin if role == "reviewer.security" else None
            blocked |= any(verdict == "reject" or (not withdrawal and verdict == "confirmed") for _, verdict in current)
            served = {family for family, _ in current}
            if (not formal or len(served) == 1) and all(
                verdict == "accept" and (family == pin if pin is not None else
                                         not cross_family or (writers and family not in writers))
                for family, verdict in current
            ):
                accepted.add(role)
                families.update(served)
        else:
            # Only a strictly later decisive verdict can clear a confirmed block.
            decisive = [(order, verdict == "confirmed") for order, _, verdict in attempts
                        if verdict in ("confirmed", "accept", "reject")]
            blocked |= not withdrawal and bool(decisive) and max(decisive)[1]
            if any(verdict in ("unavailable", "skipped") for _, verdict in current):
                unavailable.append(role)
    if blocked or (require_reviews and (required - accepted or (formal and cross_family and len(families) < 2))):
        return ("review_blocked" if blocked else "review_unavailable"), []
    return ("review_unavailable" if require_reviews and not (formal or withdrawal) else "ok"), unavailable


def _policy_value(value):
    if value is None or value is DEFAULT_POLICY:
        value = dict(DEFAULT_POLICY)
    base = _closed(value, DEFAULT_POLICY)
    policy = {
        "max_report_bytes": _whole(base["max_report_bytes"], 1, 1048576),
        "window_lines": _whole(base["window_lines"], 1, 1000),
        "require_cross_family": _flag(base["require_cross_family"]),
        "review_cap": None if base["review_cap"] is None else _whole(base["review_cap"], 1, 1000000),
        "mode": base["mode"],
        "advisory_prereview": _flag(base["advisory_prereview"]),
        "second_family_reviewer": _flag(base["second_family_reviewer"]),
        "content_filter_retries": _whole(base["content_filter_retries"], 0, 1),
    }
    _label(policy["mode"], ("full", "delta"))
    return policy

def _round_value(value):
    body = _closed(value, ("review_object", "round_id", "owner", "number", "expected_generation"))
    return {
        "review_object": _identifier(body["review_object"]),
        "round_id": _identifier(body["round_id"]),
        "owner": _identifier(body["owner"]),
        "number": _whole(body["number"], 1, 1000000),
        "expected_generation": _whole(body["expected_generation"], 0, 1000000000),
    }

def _copy_value(value):
    if value is None:
        return None
    body = _closed(value, ("ok", "tree", "manifest_sha256"))
    return {"ok": _flag(body["ok"]), "tree": _tree_oid(body["tree"]), "manifest_sha256": _sha(body["manifest_sha256"])}

def _unchanged_value(value):
    if value is None:
        return ()
    _require(type(value) in (list, tuple))
    _require(len(value) <= _MAX_UNCHANGED, "limit_exceeded")
    submitted = value[:_MAX_UNCHANGED + 1]
    _require(len(submitted) <= _MAX_UNCHANGED, "limit_exceeded")
    lines = tuple(_whole(item, 1, 10000000) for item in submitted)
    if not lines:
        return ()
    # Keep the exact verification scope in the version without retaining every line in the journal.
    raw = json.dumps(lines, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()

def _qualification_value(value):
    if value is None:
        return None
    body = _closed(value, ("tree", "review_object", "lens", "qualified"))
    lens = body["lens"]
    _label(lens, _LENSES)
    return {
        "tree": _tree_oid(body["tree"]),
        "review_object": _identifier(body["review_object"]),
        "lens": lens,
        "qualified": _flag(body["qualified"]),
    }

def _decode(report):
    try:
        text = report.decode("utf-8")
    except UnicodeError:
        raise _Refuse("malformed_report") from None
    _require("\x00" not in text, "malformed_report")
    return text

def _report_lines(text, limit):
    start = int(text.startswith("\ufeff"))
    for _ in range(limit):
        if start >= len(text):
            return
        boundary = _REPORT_BREAK.search(text, start)
        if boundary is None:
            yield text[start:]
            return
        yield text[start:boundary.start()]
        start = boundary.end()
    if start < len(text):
        yield None


def _unemphasize(value):
    for mark in ('***', '___', '```', '**', '__', '``', '*', '_', '`', '"'):
        if len(value) > 2 * len(mark) and value.startswith(mark) and value.endswith(mark):
            return value[len(mark):-len(mark)].strip()
    return value


def _claim_on(line):
    if line.startswith("|"):
        name, _, remainder = line[1:].partition("|")
        value, end, tail = remainder.partition("|")
        if end and not tail.strip():
            name = name.strip()
            if name.endswith(":"):
                name = _unemphasize(name[:-1].rstrip())
            else:
                name = _unemphasize(name).removesuffix(":").rstrip()
            name = name.lower()
            if name in ("verdict", "checked-site"):
                return name, _unemphasize(value.strip())
    match = _CLAIM_LINE.fullmatch(line)
    if match is None:
        match = _CLAIM_LINE.fullmatch(_unemphasize(line))
        if match is not None and match["mark"] is not None:
            return None, line
    if match is None:
        return None, line
    return match["label"].lower(), _unemphasize(match["value"].strip())


def _has_verdict_claim(line):
    # These cues preserve ambiguity in the read record.
    if _VERDICT_LABEL.search(line) or _BARE_VERDICT.search(line) or _FIELD_VALUE.search(line):
        return True
    if "|" in line:
        return _CONTEXT_LABEL.search(line) is not None or _VERDICT_WORDS.search(line) is not None
    return _CONTEXT_FIELD.search(line) is not None or _CONTEXT_VALUE.search(line) is not None


def _verdict_value(value):
    observed = _VERDICT_VALUES.get(value.lower())
    if observed is not None:
        return observed
    refusal = _REJECTION.match(value)
    if refusal is not None and not _has_verdict_claim(value[refusal.end():]):
        return "request_changes"
    return "ambiguous"


def _parse_report(text, limit):
    """Collect bounded diagnostic observations and indicate unread text."""
    verdicts, findings = set(), []
    overflow = False
    for raw in _report_lines(text, limit):
        if raw is None:
            overflow = True
            break
        line = _MARKDOWN.sub("", raw.strip(), count=1)
        if not line or _TABLE_HEADER.fullmatch(line):
            continue
        label, value = _claim_on(line)
        if label == "verdict":
            verdicts.add(_verdict_value(value))
            continue
        if label == "checked-site":
            continue
        if not line.startswith(">") and not _SOURCE_LOCATION.fullmatch(line) and _has_verdict_claim(line):
            verdicts.add("ambiguous")
        finding = _FINDING.match(line)
        if finding is not None and finding[2] is not None and len(findings) < _MAX_FINDINGS:
            findings.append((finding[1].lower(), int(finding[2])))
    if "ambiguous" in verdicts or len(verdicts) > 1:
        note = "unparsed_block" if "ambiguous" in verdicts else "conflict"
        return "ambiguous", note, tuple(findings), overflow
    if not verdicts:
        note = "window_exceeded" if overflow else "no_verdict" if text else "empty"
        return "incomplete", note, (), overflow
    verdict, = verdicts
    if overflow and verdict == "accept":
        return verdict, "window_exceeded", tuple(findings), overflow
    return verdict, "unanimous", tuple(findings), overflow


def _version(payload, previous, operation):
    versioned = payload if previous is None else {**payload, "previous": previous, "operation": operation}
    raw = json.dumps(versioned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class _Observation:
    origin: int
    bound_origin: int
    payload: dict
    version: str
    parsed_verdict: str
    note: str
    disposition: str
    findings: tuple
    overflow: bool
    previous: str = None
    operation: str = "bound"

    @property
    def round_id(self):
        return self.payload["round_id"]

    @property
    def number(self):
        return self.payload["number"]

    @property
    def family(self):
        return self.payload["launch"]["family"]

    @property
    def vote_key(self):
        return (self.payload["role"],) if "role" in self.payload else (self.payload["launch"]["lens"], self.family)

    @property
    def expected_sites(self):
        return self.payload.get("expected_sites", ())

    @property
    def refuses(self):
        return self.disposition in ("request_changes", "fix_first")

    @property
    def voting(self):
        lens = self.payload["launch"]["lens"]
        return self.payload.get("voting", lens == "gating" or
                                (lens == "second_family" and self.payload["policy"]["second_family_reviewer"]))

    @property
    def gating(self):
        if "role" in self.payload:
            return self.payload["role"] == "reviewer.correctness"
        return self.payload["launch"]["lens"] == "gating"


@dataclass(frozen=True)
class _Vote:
    origin: int
    version: str
    sites: tuple

def _prepare(launch, tree, report, review_round, policy, copy_evidence, verified, unchanged_lines, qualification,
             previous, expected_sites, namespace, formal, role):
    launch = _launch_value(launch)
    tree = _tree_oid(tree)
    identity = _round_value(review_round)
    expected = identity.pop("expected_generation")
    if formal is None:
        _require(role is None)
    else:
        _identifier(role)
        _require((identity["review_object"], tree, identity["owner"]) ==
                 (formal.review_object, formal.tree, formal.owner), "stale_report")
        _require(role in formal.voting_roles or role == "lens.extra" or role in dict(formal.lenses), "stale_report")
        owner_policy = dict(DEFAULT_POLICY, require_cross_family=formal.require_cross_family,
                            review_cap=formal.cap, mode=formal.mode)
        _require(policy is None or _policy_value(policy) == owner_policy, "stale_report")
        policy = owner_policy
    policy = _policy_value(policy)
    _require(type(report) is bytes)
    _require(len(report) <= policy["max_report_bytes"], "limit_exceeded")
    copy = _copy_value(copy_evidence)
    verification = _verified_value(verified)
    unchanged = _unchanged_value(unchanged_lines)
    qualification = _qualification_value(qualification)
    sites = () if expected_sites is None else _site_set(expected_sites, "bind")
    if previous is not None:
        _sha(previous)

    state = launch["state"]
    if state == "completed":
        _require(launch["family"] is not None and launch["model"] is not None, "not_provenance_bound")
    text = _decode(report)
    if state != "completed":
        disposition = "unavailable" if state == "error" else state
        parsed, note, findings, overflow = disposition, "not_scored", (), False
    elif not launch["brief_seen"]:
        disposition = "incomplete"
        parsed, note, findings, overflow = disposition, "brief_unseen", (), False
    else:
        disposition = _CANONICAL_DISPOSITIONS.get(report, "incomplete")
        parsed, note, findings, overflow = _parse_report(text, policy["window_lines"])
    for witness in (copy, verification):
        _require(witness is None or witness["tree"] == tree, "stale_report")

    digest = hashlib.sha256(report).hexdigest()
    payload = {
        **identity, "launch": launch, "tree": tree, "report_sha256": digest, "policy": policy, "copy": copy,
        "verified": verification, "unchanged": unchanged, "qualification": qualification,
    }
    if formal is not None:
        payload.update(formal_round_id=formal.round_id, role=role, voting=role in formal.voting_roles)
    if sites:
        payload["expected_sites"] = sites
    if namespace is not None:
        payload["ledger_namespace"] = namespace
    operation = "bound" if previous is None else "corrected"
    return _Observation(expected, expected, payload, _version(payload, previous, operation), parsed, note,
                        disposition, findings, overflow, previous, operation)


def _row(observation, reason, *, counted=False, obsolete=False):
    payload = observation.payload
    launch, copy, tree = payload["launch"], payload["copy"], payload["tree"]
    qualification = payload["qualification"]
    qualified = (qualification is not None and qualification["qualified"] and qualification["tree"] == tree
                 and qualification["review_object"] == payload["review_object"] and qualification["lens"] == launch["lens"])
    return {
        **{key: payload[key] for key in ("review_object", "round_id", "owner", "number", "tree", "report_sha256")},
        "launch": deepcopy(launch), "evidence_version": observation.version,
        "parsed_verdict": observation.parsed_verdict, "parse_note": observation.note,
        "effective_gate": reason if reason in ("pass", "refuse") else "hold", "gate_reason": reason,
        "authorized_waiver": None, "waiver_history": [], "follow_ups": [],
        "findings": [{"severity": severity, "line": line} for severity, line in observation.findings],
        "counted": counted, "eligible_retry": False, "preferred_independent": False, "obsolete": obsolete,
        "copy_ok": copy["ok"] if copy is not None else None, "copy_evidence": deepcopy(copy),
        "qualification_retained": qualified,
    }

class _ReviewState:
    def __init__(self, events, managed, formal):
        self.generation = len(events)
        self.managed = managed
        self.formal = formal
        self.observations = {event.version: event for event in events if isinstance(event, _Observation)}
        self.authorizations = {event.version: event for event in events if isinstance(event, _Vote)}
        self.rounds = {event.round_id: event for event in self.observations.values()}
        self.latest = max(self.rounds.values(), key=lambda row: (row.number, row.bound_origin), default=None)
        self.number = self.latest.number if self.latest is not None else 0
        self.active = sorted((row for row in self.rounds.values() if row.number == self.number and row.voting),
                             key=lambda row: row.bound_origin)
        self.by_lens_family = {row.vote_key: row for row in self.active}
        current = [row for row in self.observations.values() if row.number == self.number and row.voting]
        tree = self.latest.payload["tree"] if self.latest is not None else None
        self.refusals = self._unresolved(row for row in current if row.refuses)
        self.unread = self._unresolved((row for row in current if row.overflow), refusal_disposes=True)
        self.policy_stop = any(row.voting and row.disposition == "content_filter" and row.payload["tree"] == tree
                               for row in self.observations.values())
        self.counted = {
            row.version for row in self.by_lens_family.values()
            if row.version in self.authorizations and self._can_count(row)
        }
        self.accept_reason = self._accept_reason(current)

    def hold(self, row):
        return {**{key: row.payload[key] for key in ("review_object", "round_id", "owner", "tree")},
                "evidence_version": row.version, "incarnation": row.origin + 1,
                "state": "cancelled" if row.refuses else "open"}

    def _unresolved(self, history, *, refusal_disposes=False):
        pending = {row.round_id for row in history}
        return {
            row.round_id for row in self.active if row.round_id in pending
            and not (refusal_disposes and row.refuses)
            and not (row.disposition == "accept" and row.version in self.authorizations)
        }

    def _can_count(self, row):
        return self.managed or row.disposition == "request_changes" or not (self.refusals or self.policy_stop)

    def _needs_independent_gating(self, current, counted_gating):
        successful = [row for row in current if row.disposition == "accept" and row.version in self.authorizations]
        failures = (row for row in self.active if row.gating and row.disposition in ("unavailable", "timeout", "cancelled"))
        for failed in failures:
            # Authorization, repair and correction may arrive after the failure.
            prior = {row.family for row in successful if row.bound_origin < failed.bound_origin}
            prior.add(failed.family)
            if not any(row.bound_origin > failed.bound_origin and row.family not in prior for row in counted_gating):
                return True
        return False

    def _accept_reason(self, current):
        if self.refusals:
            return "peer_refusal"
        if self.policy_stop:
            return "policy_stop"
        if self.unread or any(row.payload["launch"]["state"] == "completed" and row.version not in self.authorizations
                              for row in (self.by_lens_family.values() if self.formal else self.active)):
            return "check_incomplete"
        counted_gating = [row for row in self.active if row.gating and row.version in self.counted]
        if not counted_gating or (self.formal is None and self._needs_independent_gating(current, counted_gating)):
            return "check_incomplete"
        if self.formal and self.formal.voting_roles - {
                row.payload["role"] for row in self.active if row.version in self.counted}:
            return "check_incomplete"
        if self.latest.payload["policy"]["require_cross_family"] and len({
                row.family for row in self.active if row.version in self.counted}) < 2:
            return "cross_family"
        return "pass"

    def row(self, row):
        counted = row.version in self.counted
        obsolete = row.number != self.number
        copy = row.payload["copy"]
        if row.refuses or (row.number == self.number and row.round_id in self.refusals):
            reason = "refuse"
        elif row.disposition == "content_filter":
            reason = "policy_stop"
        elif obsolete:
            reason = "superseded"
        elif row.voting and self.policy_stop:
            reason = "policy_stop"
        elif row.version in self.authorizations and self.by_lens_family.get(row.vote_key) is row:
            reason = self.accept_reason
        elif copy is not None and not copy["ok"] and row.expected_sites:
            reason = "integrity"
        else:
            reason = "evidence_only"
        return _row(row, reason, counted=counted, obsolete=obsolete)

    def record(self, review_object):
        rounds = sorted(self.rounds.values(), key=lambda row: (row.number, row.round_id))
        attempts = [_attempt(row, versioned=self.managed) for row in (self.observations.values() if self.managed else rounds)
                    if row.payload["launch"]["state"] != "completed"]
        votes = [
            _vote_record(row, self.authorizations[row.version]) for row in rounds if row.version in self.counted
        ]
        return {
            "schema": _RECORD_SCHEMA, "review_object": review_object, "generation": self.generation,
            "manual_flag": False, "qualification_voided": False, "rounds": [self.row(row) for row in rounds],
            "history": self.history(),
            "holds": [self.hold(row) for row in self.active] if self.managed else [],
            "votes": votes, "attempts": attempts,
        }

    def history(self):
        events = []
        for row in self.observations.values():
            if self.rounds[row.round_id] is not row:
                reason = "refuse" if row.refuses else "superseded"
                body = _row(row, reason, obsolete=True)
            elif row.previous is not None:
                body = {key: row.payload[key] for key in ("review_object", "round_id", "owner", "tree")}
                body["evidence_version"] = row.version
            else:
                continue
            events.append(dict(body, generation=row.origin + 1, operation=row.operation, previous=row.previous))
        events.extend(
            dict(_vote_record(self.observations[version], vote, counted=False), operation="authorized")
            for version, vote in self.authorizations.items() if version not in self.counted
        )
        return sorted(events, key=lambda event: event["generation"])


def _attempt(row, *, versioned):
    launch = row.payload["launch"]
    detail = {
        "family": launch["family"], "model": launch["model"], "round_id": row.round_id,
        "tree": row.payload["tree"], "lens": launch["lens"], "state": row.disposition,
    }
    if versioned:
        detail.update(host=launch["host"], owner=row.payload["owner"], evidence_version=row.version,
                      review_object=row.payload["review_object"], generation=row.origin + 1)
    return detail


def _vote_record(row, vote, *, counted=True):
    return {
        **_identity(row, counted), "number": row.number, "owner": row.payload["owner"],
        "tree": row.payload["tree"], "report_sha256": row.payload["report_sha256"],
        "evidence_version": row.version, "generation": vote.origin + 1, "verdict": row.disposition,
        "checked_sites": list(vote.sites),
    }


def _success(verb, effect, review_object, state, round_id):
    record = state.record(review_object)
    affected = next(row for row in record["rounds"] if row["round_id"] == round_id)
    payload = envelope("aegis team review " + verb, {"review_object": review_object},
                       schema="aegis.team.review." + verb + "/v1")
    payload.update(refused=False, reason="", next_action=GATE_NEXT[affected["gate_reason"]], exit_code=0,
                   effect=effect, record=record, round=affected)
    return payload

def _refusal(verb, code):
    payload = envelope("aegis team review " + verb, {}, schema="aegis.team.review." + verb + "/v1")
    payload.update(refused=True, reason=code, next_action=NEXT[code], exit_code=EXIT_CODES[code],
                   effect="refused", record=None, round=None)
    return payload

class ReviewLedger:
    """An in-memory append-only ledger of review observations."""

    def __init__(self, *, owner_keys=None, formal_round=None):
        # Preserve the managed-mode selection without retaining signing keys.
        _require(owner_keys is None or type(owner_keys) is dict and len(owner_keys) <= _MAX_OBJECTS)
        owners = dict(owner_keys or {})
        for owner, key in owners.items():
            _identifier(owner)
            _require(type(key) is bytes and len(key) == 32)
        _require(formal_round is None or type(formal_round) is FormalReviewRound)
        self._namespace = secrets.token_hex(32) if owners or formal_round is not None else None
        self._formal_round = formal_round
        self._lock = threading.Lock()
        self._objects = {}

    def _append(self, verb, effect, review_object, round_id, events, event):
        _require(len(events) < _MAX_EVENTS, "limit_exceeded", verb)
        proposed = (*events, event)
        result = _success(verb, effect, review_object, self._state(proposed), round_id)
        self._objects[review_object] = proposed
        return result

    def _bind(self, row):
        supplied = row.payload
        review_object, owner = supplied["review_object"], supplied["owner"]
        with self._lock:
            events = self._objects.get(review_object)
            if events is None:
                _require(len(self._objects) < _MAX_OBJECTS, "limit_exceeded")
                events = ()
            state = self._state(events)
            if state.managed and events:
                first = events[0]
                _require(row.number == first.number and supplied["tree"] == first.payload["tree"], "stale_report")
            current = state.rounds.get(row.round_id)
            if current is not None:
                _require(current.payload["owner"] == owner, "hold_mismatch")
                _require(current.number == row.number == state.number, "stale_report")
                if row.operation == "corrected" and current.voting:
                    _require(state.by_lens_family.get(current.vote_key) is current, "stale_report")
                if current.version == row.version:
                    _require((current.operation, current.previous, current.payload)
                             == (row.operation, row.previous, row.payload)
                             and row.origin in (current.origin, state.generation), "stale_report")
                    return _success("bind", "already", review_object, state, row.round_id)
                if state.managed:
                    _require(current.disposition != "content_filter" and (not current.voting or
                             (not current.refuses and current.disposition not in _RETRY_STATES)), "incomplete_evidence")
                _check_correction(current, row)
                row = replace(row, bound_origin=current.bound_origin)
            else:
                _require(row.previous is None and row.number >= state.number, "stale_report")
                if row.number == state.number:
                    reference = state.latest.payload
                    _require(supplied["tree"] == reference["tree"] and supplied["policy"] == reference["policy"],
                             "stale_report")
                    _require(not state.managed or state.formal is not None or not row.voting
                             or row.vote_key not in state.by_lens_family, "stale_report")
                _require(len(state.rounds) < _MAX_ROUNDS, "limit_exceeded")
            _require(row.origin == state.generation, "stale_report")
            return self._append("bind", row.operation, review_object, row.round_id, events, row)

    def _target(self, review_object, round_id, owner, verb):
        events = self._objects.get(review_object)
        _require(events is not None, "unknown_review", verb)
        state = self._state(events)
        current = state.rounds.get(round_id)
        _require(current is not None, "stale_report", verb)
        _require(current.payload["owner"] == owner, "hold_mismatch", verb)
        return events, state, current

    def _state(self, events):
        return _ReviewState(events, self._namespace is not None, self._formal_round)

    def _authorize(self, review_object, round_id, owner, vote, settlement):
        verb = "vote"
        with self._lock:
            events, state, current = self._target(review_object, round_id, owner, verb)
            _require(current.version == vote.version and current.number == state.number, "stale_report", verb)
            _require(current.voting, "incomplete_evidence", verb)
            _require(state.by_lens_family.get(current.vote_key) is current, "stale_report", verb)
            _require(_settlement_matches(current, settlement, self._formal_round), "not_provenance_bound", verb)
            previous = state.authorizations.get(vote.version)
            if previous is not None:
                _require(previous.sites == vote.sites and vote.origin in (previous.origin, state.generation),
                         "stale_report", verb)
                return _success(verb, "already", review_object, state, round_id)
            _require(vote.origin == state.generation, "stale_report", verb)
            verification, copy = current.payload["verified"], current.payload["copy"]
            _require(current.disposition in ("accept", "request_changes") and current.expected_sites
                     and current.expected_sites == vote.sites
                     and verification is not None and verification["verified"] and (copy is None or copy["ok"]),
                     "incomplete_evidence", verb)
            return self._append(verb, "authorized", review_object, round_id, events, vote)

    def _repair(self, review_object, round_id, owner, previous, expected, copy):
        verb = "repair"
        with self._lock:
            events, state, current = self._target(review_object, round_id, owner, verb)
            old_copy = current.payload["copy"]
            if current.operation == "repaired" and current.previous == previous and copy == old_copy:
                _require(expected in (current.origin, state.generation), "stale_report", verb)
                return _success(verb, "already", review_object, state, round_id)
            _require(expected == state.generation and current.version == previous, "stale_report", verb)
            if state.managed:
                _require(current.disposition != "content_filter" and (not current.voting or
                         current.disposition not in _RETRY_STATES), "incomplete_evidence", verb)
            _require(old_copy is not None and not old_copy["ok"] and copy == {**old_copy, "ok": True},
                     "stale_report", verb)
            payload = {**current.payload, "copy": copy}
            repaired = replace(current, origin=expected, payload=payload, version=_version(payload, previous, "repaired"),
                               previous=previous, operation="repaired")
            return self._append(verb, "repaired", review_object, round_id, events, repaired)

    def read(self, review_object):
        try:
            _identifier(review_object, "read")
        except _Refuse as refused:
            return _refusal(refused.verb, refused.code)
        with self._lock:
            events = self._objects.get(review_object)
            if events is None:
                return _refusal("read", "unknown_review")
            state = self._state(events)
            return _success("read", "read", review_object, state, state.latest.round_id)

    def identities(self, tree):
        try:
            _tree_oid(tree, "read")
        except _Refuse as refused:
            return _refusal(refused.verb, refused.code)
        with self._lock:
            states = (self._state(events) for events in self._objects.values())
            rows = [_identity(row, row.version in state.counted) for state in states for row in state.rounds.values()
                    if row.payload["tree"] == tree]
        rows.sort(key=lambda item: (item["review_object"], item["round_id"]))
        payload = envelope("aegis team review read", {"tree": tree}, schema="aegis.team.review.read/v1")
        payload.update(refused=False, reason="", next_action="", exit_code=0, effect="read",
                       record=None, round=None, tree=tree, identities=rows)
        return payload


def _identity(row, counted):
    launch = row.payload["launch"]
    identity = {
        "family": launch["family"], "model": launch["model"], "host": launch["host"],
        "fallback": deepcopy(launch["fallback"]), "round_id": row.round_id,
        "review_object": row.payload["review_object"], "lens": launch["lens"], "counted": counted,
    }
    identity.update({key: row.payload[key] for key in ("role", "formal_round_id") if key in row.payload})
    return identity


def bind_report(ledger, launch, tree, report, review_round, policy=None, copy_evidence=None,
                verified=None, unchanged_lines=None, qualification=None, *, replaces=None, expected_sites=None, role=None):
    """Bind a report or append a correction naming the current evidence version.

    The trusted caller supplies expected sites for this version independently
    of the report text. A missing or empty sequence binds observation only.
    """
    if type(ledger) is not ReviewLedger:
        return _refusal("bind", "invalid_input")
    try:
        return ledger._bind(_prepare(
            launch, tree, report, review_round, policy, copy_evidence, verified, unchanged_lines, qualification,
            replaces, expected_sites, ledger._namespace, ledger._formal_round, role))
    except _Refuse as refused:
        return _refusal(refused.verb, refused.code)

def _validate_control(ledger, review_object, round_id, owner, generation, verb):
    _require(type(ledger) is ReviewLedger, verb=verb)
    _identifier(review_object, verb)
    _identifier(round_id, verb)
    _identifier(owner, verb)
    _whole(generation, 0, 1000000000, verb)

def settle_review(ledger, review_object, round_id, owner, expected_generation, *, tree, evidence_version,
                  incarnation, action, ruling, signature, items=(), basis=None):
    """Validate a disposition request and refer it to the coordinator."""
    return _signed_control(ledger, "settle", (review_object, round_id, owner, expected_generation),
                           tree, evidence_version, incarnation, action, ruling, signature, items, basis)


def _signed_control(ledger, verb, target, tree, evidence_version, incarnation, action, ruling, signature,
                    items=(), basis=None):
    try:
        _validate_control(ledger, *target, verb)
        _validate_signed_request(verb, tree, evidence_version, incarnation, action, ruling, signature, items, basis)
    except _Refuse as refused:
        return _refusal(verb, refused.code)
    return _refusal(verb, "unauthorized_disposition")


def _settlement_matches(row, settlement, formal):
    body = row.payload
    if formal is None:
        return settlement is None
    pin = formal.security_family if body["role"] == "reviewer.security" else None
    if row.disposition == "accept" and (row.family != pin if pin is not None else
                                        formal.require_cross_family and row.family == formal.writer_family):
        return False
    expected = {key: body[key] for key in ("review_object", "tree", "report_sha256", "role")}
    expected.update(round_id=body["formal_round_id"], attempt=row.round_id)
    expected.update({key: body["launch"][key] for key in ("family", "host", "model", "lens")})
    settlement = settlement.copy() if type(settlement) is dict and len(settlement) == len(expected) else None
    return (type(settlement) is dict and len(settlement) == len(expected)
            and all(type(key) is str for key in settlement) and settlement.keys() == expected.keys()
            and all(type(settlement[key]) is str and settlement[key] == value for key, value in expected.items()))


def authorize_vote(ledger, review_object, round_id, owner, evidence_version, expected_generation, checked_sites,
                   *, settlement=None):
    """Record the trusted caller's checks for the exact current observation.

    The checked sites must equal the trusted set bound for a canonical verdict.
    For a formal round, settlement is the independent trusted caller's binding
    of the attempt (the observation round_id), report digest and served identity.
    A later receipt requires a fresh authorization.
    """
    verb = "vote"
    try:
        _validate_control(ledger, review_object, round_id, owner, expected_generation, verb)
        _sha(evidence_version, verb)
        vote = _Vote(expected_generation, evidence_version, _site_set(checked_sites, verb))
        return ledger._authorize(review_object, round_id, owner, vote, settlement)
    except _Refuse as refused:
        return _refusal(verb, refused.code)


def repair_copy(ledger, review_object, round_id, owner, evidence_version, expected_generation, copy_evidence):
    """Bind a verified copy of the same manifest to the selected failed receipt."""
    verb = "repair"
    try:
        _validate_control(ledger, review_object, round_id, owner, expected_generation, verb)
        _sha(evidence_version, verb)
        copy = _copy_value(copy_evidence)
        _require(copy is not None and copy["ok"], verb=verb)
        return ledger._repair(review_object, round_id, owner, evidence_version, expected_generation, copy)
    except _Refuse as refused:
        return _refusal(verb, refused.code)


def authorize_waiver(ledger, review_object, round_id, owner, report_sha256, tree, ruling,
                     deferred_items, known_items, covers, expected_generation, *, evidence_version=None,
                     incarnation=None, signature=None):
    """Validate a waiver request and refer it to the coordinator."""
    verb = "waive"
    try:
        _validate_control(ledger, review_object, round_id, owner, expected_generation, verb)
        _sha(report_sha256, verb)
        _tree_oid(tree, verb)
        if evidence_version is not None:
            _sha(evidence_version, verb)
        _label(covers, _COVERS, verb)
        _validate_ruling(ruling, verb)
        items, known = _validate_items(deferred_items, known_items, verb)
        if signature is not None:
            _require(all(item in known for item in items), "incomplete_evidence", verb)
            action = {"cross_family": "waive", "cap": "waive_cap", "both": "waive_both"}[covers]
            return _signed_control(ledger, verb, (review_object, round_id, owner, expected_generation), tree,
                                   evidence_version, incarnation, action, ruling, signature, items)
    except _Refuse as refused:
        return _refusal(refused.verb, refused.code)
    return _refusal(verb, "unauthorized_waiver")

def _settle_waiter(ledger, verb, target, incarnation, tree, evidence_version, ruling, signature):
    if signature is not None:
        return _signed_control(ledger, verb, target, tree, evidence_version, incarnation, verb, ruling, signature)
    try:
        _validate_control(ledger, *target, verb)
        if incarnation is not None:
            _whole(incarnation, 1, _MAX_CONTROL_INCARNATION, verb)
    except _Refuse as refused:
        return _refusal(refused.verb, refused.code)
    return _refusal(verb, "hold_mismatch")

def notify_waiter(ledger, review_object, round_id, owner, expected_generation, *, incarnation=None, tree=None,
                  evidence_version=None, ruling=None, signature=None):
    """Validate a notification request and refer it to the coordinator."""
    return _settle_waiter(ledger, "notify", (review_object, round_id, owner, expected_generation),
                          incarnation, tree, evidence_version, ruling, signature)

def release_hold(ledger, review_object, round_id, owner, expected_generation, *, incarnation=None, tree=None,
                 evidence_version=None, ruling=None, signature=None):
    """Validate a hold release request and refer it to the coordinator."""
    return _settle_waiter(ledger, "release", (review_object, round_id, owner, expected_generation),
                          incarnation, tree, evidence_version, ruling, signature)

def review_record(ledger, review_object):
    """Read the observations for one review object."""
    if type(ledger) is not ReviewLedger:
        return _refusal("read", "invalid_input")
    return ledger.read(review_object)

def served_identity(ledger, tree):
    """Read the observed served identities for one tree."""
    if type(ledger) is not ReviewLedger:
        return _refusal("read", "invalid_input")
    return ledger.identities(tree)
