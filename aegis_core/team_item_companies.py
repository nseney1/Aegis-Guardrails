# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Replay one item's company history. Every refusal means the item must hold."""
from types import MappingProxyType
from typing import NamedTuple, Optional, Tuple, Union

from aegis_core.team_review_control import (
    ReviewRefusal, closed, flag, identifier, label, require, sha, validate_ruling,
)

__all__ = ["ACTIONS", "CompanyRefusal", "Decision", "Limits", "append_event", "companies"]

ACTIONS = MappingProxyType({
    "invalid_company_limits": "Use positive limits within the format bounds.",
    "invalid_company_record": "Restore the item history from verified records.",
    "invalid_company_event": "Correct the company event and its evidence.",
    "invalid_company_query": "Supply a scope and verified company identifiers.",
    "company_limit": "Hold the item and keep its history. Raise the limit within the format bounds or ask the owner.",
    "person_required": "Obtain a recorded decision from a person.",
    "company_event_conflict": "Read the original event before using a fresh identifier.",
    "exclusion_missing": "Select one active exclusion by its identifier.",
    "excluded for this item": "Read the recorded reason and ask a person for a decision.",
    "own work": "Choose a reviewer that wrote no round of this item.",
})

_FIELDS = MappingProxyType({
    "start": ("family",),
    "safety": ("family", "by", "reason"),
    "exclude": ("family", "scope", "by", "reason"),
    "lift": ("target", "by", "reason"),
    "policy": ("enabled", "by", "reason"),
})


class CompanyRefusal(ValueError):
    def __init__(self, reason):
        self.reason = reason
        self.next_action = ACTIONS[reason]
        super().__init__(reason)


class Limits(NamedTuple):
    events: int = 128
    candidates: int = 128
    text: int = 200


class Decision(NamedTuple):
    writers: Tuple[str, ...]
    active: Tuple[str, ...]
    enabled: bool
    allowed: Tuple[str, ...]
    reasons: Tuple[Tuple[str, str], ...]
    hold: bool


def _name(value):
    require(identifier(value) != "unknown")
    return value


def _event(value, limits, refusal):
    try:
        require(type(value) is dict)
        kind = value.get("kind")
        label(kind, _FIELDS)
        closed(value, ("id", "claim", "kind", *_FIELDS[kind]))
        row = value.copy()
        identifier(row["id"])
        sha(row["claim"])
        if "family" in row:
            _name(row["family"])
        if kind == "exclude":
            label(row["scope"], ("write", "review", "both"))
        elif kind == "lift":
            identifier(row["target"])
        elif kind == "policy":
            flag(row["enabled"])
        if kind != "start":
            _name(row["by"])
            validate_ruling(row["reason"], "bind")
    except ReviewRefusal:
        raise CompanyRefusal(refusal) from None
    if len(row.get("reason", "")) > limits.text:
        raise CompanyRefusal("company_limit")
    return row


def _history(record, limits):
    bounds = Limits()
    if type(limits) is not Limits or len(limits) != len(bounds) or any(
        type(value) is not int or not 1 <= value <= maximum for value, maximum in zip(limits, bounds)
    ):
        raise CompanyRefusal("invalid_company_limits")
    try:
        closed(record, ("version", "events"))
        require(type(record["version"]) is int and record["version"] == 1)
        events = record["events"]
        require(type(events) is list)
    except ReviewRefusal:
        raise CompanyRefusal("invalid_company_record") from None
    if len(events) > limits.events:
        raise CompanyRefusal("company_limit")
    return events


def _replay(record, limits):
    rows = {}
    writers = {}
    active = {}
    enabled = True
    for value in _history(record, limits):
        row = _event(value, limits, "invalid_company_record")
        key, kind = row["id"], row["kind"]
        if key in rows:
            raise CompanyRefusal("invalid_company_record")
        rows[key] = row
        if kind == "start":
            writers[row["family"]] = None
        elif kind in ("safety", "exclude"):
            active[key] = row
        elif kind == "lift":
            if row["target"] not in active:
                raise CompanyRefusal("invalid_company_record")
            del active[row["target"]]
        else:
            enabled = row["enabled"]
    return rows, writers, active, enabled


def append_event(record: dict, event: dict, *, person: bool, limits: Limits = Limits()) -> dict:
    """Return an independent history. An equal result records nothing new.

    A retry never repeats an effect, even a policy switch later reversed.
    Only the trusted caller supplies person. It must never come from an event,
    item author, command argument, report or model. We cannot verify identity.

    A refused safety stop is invisible to companies, which may still allow
    that company. Keep the stop pending and start nothing for this item until
    the event is recorded.
    """
    rows, _, active, _ = _replay(record, limits)
    row = _event(event, limits, "invalid_company_event")
    key, kind = row["id"], row["kind"]
    if kind in ("start", "safety"):
        if person is not False:
            raise CompanyRefusal("invalid_company_event")
    elif person is not True:
        raise CompanyRefusal("person_required")

    if key in rows:
        if rows[key] != row:
            raise CompanyRefusal("company_event_conflict")
    else:
        if kind == "lift" and row["target"] not in active:
            raise CompanyRefusal("exclusion_missing")
        if len(rows) >= limits.events:
            raise CompanyRefusal("company_limit")
        rows[key] = row
    return {"version": 1, "events": list(rows.values())}


def _offers(scope, candidates, limits):
    try:
        label(scope, ("write", "review"))
        if candidates is None:
            return ()
        require(type(candidates) in (list, tuple))
        if len(candidates) > limits.candidates:
            raise CompanyRefusal("company_limit")
        return tuple(dict.fromkeys(_name(name) for name in candidates))
    except ReviewRefusal:
        raise CompanyRefusal("invalid_company_query") from None


def companies(record: dict, scope: str, candidates: Optional[Union[list, tuple]] = None, *,
              limits: Limits = Limits()) -> Decision:
    """Check writing or any review, including security and pinned reviews.

    Without candidates this view grants no permission. Every refusal means
    the item holds. Callers must also check profiles, pins, capacity and logins.
    """
    _, writers, active, enabled = _replay(record, limits)
    offered = _offers(scope, candidates, limits)
    excluded = {row["family"] for row in active.values() if row.get("scope", "both") in (scope, "both")}
    allowed = []
    reasons = []
    for family in offered:
        if family in excluded:
            reasons.append((family, "excluded for this item"))
        elif scope == "review" and enabled and family in writers:
            reasons.append((family, "own work"))
        else:
            allowed.append(family)
    return Decision(tuple(writers), tuple(active), enabled, tuple(allowed), tuple(reasons),
                    candidates is not None and not allowed)
