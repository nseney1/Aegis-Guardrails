"""Bound review evidence and validate requests for coordinator handling."""
from __future__ import annotations

import re

from aegis_core.diagnostic_messages import receipt_value

__all__ = [
    "LENSES",
    "MAX_CONTROL_INCARNATION",
    "RETRY_STATES",
    "ReviewRefusal",
    "check_correction",
    "closed",
    "flag",
    "identifier",
    "label",
    "launch_value",
    "validate_signed_request",
    "require",
    "sha",
    "site_set",
    "tree_oid",
    "validate_items",
    "validate_ruling",
    "verified_value",
    "whole",
]

LENSES = frozenset(("gating", "advisory", "second_family"))
_LAUNCH_KEYS = ("family", "model", "host", "fallback", "lens", "state", "brief_seen")
_STATES = frozenset(("completed", "error", "timeout", "content_filter", "unavailable", "cancelled"))
_FALLBACK_REASONS = frozenset(("capacity", "content_filter", "timeout", "provider_refusal", "declared"))
_SERVED_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_SERVED_MODEL = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_MAX_SITES = 64
MAX_CONTROL_INCARNATION = 320
_MAX_ITEMS = 32
_MAX_KNOWN = 64
_MAX_RULING = 200
RETRY_STATES = ("unavailable", "timeout", "content_filter", "cancelled", "incomplete")
_DEFERRALS = ("defer", "waive_cap", "waive_both")
_ACTIONS = (*_DEFERRALS, "waive", "refute", "retry", "reverse", "withhold", "restore", "notify", "release")
_BREAKS = "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"
_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_TREE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class ReviewRefusal(Exception):
    def __init__(self, code, verb="bind"):
        self.code = code
        self.verb = verb


def require(condition, code="invalid_input", verb="bind"):
    if not condition:
        raise ReviewRefusal(code, verb)


def identifier(value, verb="bind"):
    require(type(value) is str and len(value) <= 64 and _IDENT.fullmatch(value) is not None, verb=verb)
    require(receipt_value(value, limit=64, identifier=True) == value, verb=verb)
    return value


def site_set(value, verb):
    require(type(value) in (tuple, list), verb=verb)
    require(len(value) <= _MAX_SITES, "limit_exceeded", verb)
    submitted = value[:_MAX_SITES + 1]
    require(len(submitted) <= _MAX_SITES, "limit_exceeded", verb)
    sites = {identifier(site, verb) for site in submitted}
    require(len(sites) == len(submitted), verb=verb)
    return tuple(sorted(sites))


def tree_oid(value, verb="bind"):
    require(type(value) is str and len(value) in (40, 64) and _TREE.fullmatch(value) is not None, verb=verb)
    return value


def sha(value, verb="bind"):
    require(type(value) is str and len(value) == 64 and _SHA.fullmatch(value) is not None, verb=verb)
    return value


def closed(value, keys, verb="bind"):
    require(type(value) is dict and len(value) == len(keys), verb=verb)
    require(all(type(key) is str for key in value) and value.keys() == set(keys), verb=verb)
    return value


def flag(value, verb="bind"):
    require(type(value) is bool, verb=verb)
    return value


def whole(value, low, high, verb="bind"):
    require(type(value) is int and low <= value <= high, verb=verb)
    return value


def label(value, allowed, verb="bind"):
    require(type(value) is str and len(value) <= max(map(len, allowed)) and value in allowed, verb=verb)


def validate_ruling(value, verb):
    require(type(value) is str, verb=verb)
    require(len(value) <= _MAX_RULING, "limit_exceeded", verb)
    require(value != "" and not any(char in value for char in _BREAKS), "multiline_signed_value", verb)
    require(receipt_value(value, limit=_MAX_RULING) == value, verb=verb)


def validate_items(deferred_items, known_items, verb):
    require(type(deferred_items) in (list, tuple) and type(known_items) in (list, tuple), verb=verb)
    require(len(deferred_items) <= _MAX_ITEMS and len(known_items) <= _MAX_KNOWN, "limit_exceeded", verb)
    deferred_items, known_items = tuple(deferred_items[:_MAX_ITEMS + 1]), tuple(known_items[:_MAX_KNOWN + 1])
    require(len(deferred_items) <= _MAX_ITEMS and len(known_items) <= _MAX_KNOWN, "limit_exceeded", verb)
    items = {identifier(item, verb) for item in deferred_items}
    require(len(items) == len(deferred_items), verb=verb)
    return tuple(sorted(items)), {identifier(item, verb) for item in known_items}


def check_correction(current, replacement):
    require(replacement.previous == current.version and current.payload["launch"]["state"] == "completed",
             "stale_report")
    require(replacement.payload != current.payload and all(
        replacement.payload[key] == value for key, value in current.payload.items()
        if key not in ("report_sha256", "verified", "expected_sites")
    ), "stale_report")


def validate_signed_request(verb, tree, evidence_version, incarnation, action, ruling, signature, items, basis):
    """Validate the bounded request before returning the coordinator referral."""
    tree_oid(tree, verb)
    sha(evidence_version, verb)
    whole(incarnation, 1, MAX_CONTROL_INCARNATION, verb)
    label(action, _ACTIONS, verb)
    validate_ruling(ruling, verb)
    sha(signature, verb)
    items = site_set(items, verb)
    require(not items or action in _DEFERRALS, verb=verb)
    if basis is not None:
        sha(basis, verb)
    require((basis is not None) == (action == "refute"), verb=verb)


def _served_token(value, pattern=_SERVED_TOKEN):
    require(type(value) is str and len(value) <= 128 and pattern.fullmatch(value) is not None)
    require(receipt_value(value, limit=128, identifier=True) == value)
    return value


def _fallback_value(value):
    if value is None:
        return None
    body = closed(value, ("family", "model", "reason"))
    reason = body["reason"]
    label(reason, _FALLBACK_REASONS)
    return {
        "family": _served_token(body["family"]),
        "model": _served_token(body["model"], _SERVED_MODEL),
        "reason": reason,
    }


def launch_value(value):
    require(type(value) is dict and len(value) <= len(_LAUNCH_KEYS))
    require(all(type(key) is str for key in value))
    state = value.get("state")
    label(state, _STATES)
    if state == "completed":
        value = {"family": None, "model": None, **value}
    body = closed(value, _LAUNCH_KEYS)
    lens = body["lens"]
    label(lens, LENSES)
    family = None if body["family"] is None else _served_token(body["family"])
    model = None if body["model"] is None else _served_token(body["model"], _SERVED_MODEL)
    launch = {
        "family": family,
        "model": model,
        "host": _served_token(body["host"]),
        "fallback": _fallback_value(body["fallback"]),
        "lens": lens,
        "state": state,
        "brief_seen": flag(body["brief_seen"]),
    }
    require(state == "completed" or family is not None)
    return launch


def verified_value(value):
    if value is None:
        return None
    body = closed(value, ("tree", "verified"))
    return {"tree": tree_oid(body["tree"]), "verified": flag(body["verified"])}
