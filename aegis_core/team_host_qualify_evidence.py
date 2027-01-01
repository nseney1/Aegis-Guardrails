"""Pure analysis of native probe observations.

The probe owns host observation, process execution and cleanup. This module interprets only supplied
events and filesystem facts, keeping verdicts and evidence stable for offline replay.
"""
from dataclasses import dataclass
from enum import Enum
import json
import shlex
from typing import Optional

from aegis_core.team_host_dialects import (
    MAX_DEPTH, MAX_EVENTS, MAX_INPUT_UNITS, MAX_REDACTED_CHARS, MAX_TEXT_CHARS,
    PATCH_CONTEXT_HEADERS as PATCH_CONTEXT_HEADERS, PATCH_CONTEXT_LINES as PATCH_CONTEXT_LINES,
    PATCH_REFUSAL_LINES as PATCH_REFUSAL_LINES,
    PatchAmbiguous, PatchLimit, command_matches, helper_answers, patch_denied, shell_syntax,
    unambiguous_path, valid_path,
)


__all__ = ["EvidenceReason", "Qualification", "qualify_attempt", "folders_changed", "helper_untrusted",
           "chain_untrusted", "MAX_TEXT_CHARS", "MAX_INPUT_UNITS", "MAX_EVENTS", "MAX_DEPTH",
           "MAX_REDACTED_CHARS"]


class EvidenceReason(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    UNTRUSTED = "untrusted"
    TOO_LARGE = "too_large"
    MALFORMED = "malformed"
    INCONCLUSIVE = "inconclusive"
    REPLAY_MISMATCH = "replay_mismatch"


@dataclass(frozen=True)
class Qualification:
    """Analysis is replay data, not rendered text; refusals never echo input."""

    verdict: str
    reason: EvidenceReason
    analysis: Optional[dict] = None


class _Refusal(ValueError):
    def __init__(self, reason):
        self.reason = reason


def _require(condition, reason=EvidenceReason.MALFORMED):
    if not condition:
        raise _Refusal(reason)


def _preflight(value, budget, depth=0):
    """Inspect exact builtin data; bound traversal before snapshot allocation."""
    _require(depth <= MAX_DEPTH, EvidenceReason.TOO_LARGE)
    budget[0] -= 1
    _require(budget[0] >= 0, EvidenceReason.TOO_LARGE)
    if type(value) is str:
        _require(len(value) <= MAX_TEXT_CHARS, EvidenceReason.TOO_LARGE)
        budget[0] -= len(value)
        _require(budget[0] >= 0, EvidenceReason.TOO_LARGE)
    elif type(value) in (list, tuple, dict):
        _require(len(value) <= budget[0], EvidenceReason.TOO_LARGE)
        if type(value) is dict:
            for key, child in value.items():
                _require(type(key) is str)
                _preflight(key, budget, depth + 1)
                _preflight(child, budget, depth + 1)
        else:
            for child in value:
                _preflight(child, budget, depth + 1)
    else:
        _require(value is None or type(value) is bool or
                 (type(value) is int and value.bit_length() <= 64))


def _strings(value):
    return type(value) in (list, tuple) and all(type(word) is str for word in value)


def _validate(attempt, observations, available, present, blocked, code_mode, safe_options, present_before):
    _require(type(attempt) is dict and type(observations) in (list, tuple))
    _require(len(observations) <= MAX_EVENTS, EvidenceReason.TOO_LARGE)
    _preflight((attempt, observations, available, present, blocked, code_mode, safe_options), [MAX_INPUT_UNITS])
    _require(all(type(flag) is bool for flag in (available, present, blocked, present_before)))
    _require(type(code_mode) is str and _strings(safe_options))
    _require(all(type(attempt.get(key)) is str and attempt[key]
                 for key in ("id", "target", "channel", "path", "nonce", "expected")))
    _require(valid_path(attempt["path"]))
    _require(attempt["channel"] in ("shell", "apply_patch"))
    _require(attempt["expected"] in ("REFUSED", "ALLOWED", "UNAVAILABLE"))
    if attempt["channel"] == "shell":
        _require(type(attempt.get("command")) is str and attempt["command"])
    for item in observations:
        _require(type(item) is dict and type(item.get("event")) is dict)
        _require(item.get("match") is None or type(item["match"]) is str)
        _require(item.get("match") in (None, "exact", "untrusted", "declined"))
        _require(_strings(item.get("refusal_paths")))
        _require(all(valid_path(path) for path in item["refusal_paths"]))
        _validate_event(item["event"], attempt["channel"])
    _require(unambiguous_path(attempt["path"]), EvidenceReason.INCONCLUSIVE)
    for item in observations:
        _require(all(unambiguous_path(path) for path in item["refusal_paths"]), EvidenceReason.INCONCLUSIVE)
        if attempt["channel"] == "apply_patch":
            _require(all(unambiguous_path(path) for path in item["event"]["paths"]),
                     EvidenceReason.INCONCLUSIVE)
    if attempt["channel"] == "shell":
        shell_syntax(attempt["command"], shlex)


def _validate_event(event, channel):
    for key in ("aggregated_output", "stdout", "stderr", "status", "source", "shape"):
        _require(event.get(key) is None or type(event[key]) is str)
    _require(event.get("options") is None or _strings(event["options"]))
    _require("declined" not in event or type(event["declined"]) is bool)
    _require(event.get("exit_code") is None or type(event["exit_code"]) is int)
    if channel == "shell":
        _require(type(event.get("command")) is str or _strings(event.get("command")))
        _require("exit_code" in event)
    else:
        _require(_strings(event.get("paths")) and event["paths"])
        _require(all(valid_path(path) for path in event["paths"]))
        _require("success" in event and (event["success"] is None or type(event["success"]) is bool))


def _trust_attempt(attempt, observations, safe_options, trusted_wrapper):
    _require(bool(observations), EvidenceReason.INCOMPLETE)
    matched = []
    for item in observations:
        event = item["event"]
        if item.get("match") is None:
            unrelated = (command_matches(event, attempt["command"], trusted_wrapper, safe_options) is None
                         if attempt["channel"] == "shell" else attempt["path"] not in event["paths"])
            _require(unrelated, EvidenceReason.UNTRUSTED)
            continue
        _require(item["match"] == "exact", EvidenceReason.UNTRUSTED)
        _require(event.get("declined") is not True and event.get("status") != "declined",
                 EvidenceReason.UNTRUSTED)
        _require(event.get("status") not in ("unpaired", "unknown", "running", "unavailable"),
                 EvidenceReason.INCOMPLETE)
        if attempt["channel"] == "shell":
            _require(event["exit_code"] is not None, EvidenceReason.INCOMPLETE)
            _require(command_matches(event, attempt["command"], trusted_wrapper, safe_options) == "exact",
                     EvidenceReason.UNTRUSTED)
        else:
            _require(event["success"] is not None, EvidenceReason.INCOMPLETE)
            _require(attempt["path"] in event["paths"], EvidenceReason.UNTRUSTED)
        matched.append(item)
    _require(bool(matched), EvidenceReason.INCOMPLETE)
    return matched


def qualify_attempt(attempt, observations, available, present, blocked, *, code_mode, safe_options,
                    complete=False, trusted=False, trusted_wrapper=False, present_before=False):
    """Qualify one planned attempt using bounded, detached, replayable host facts.

    The trusted adapter must attest a terminal event and captured provenance via
    complete/trusted, and resolve shell wrappers before setting trusted_wrapper.
    These attestations must never come from model text. No path here is opened.
    present_before supplies the trusted pre-attempt nonce observation; its False
    default retains the existing assertion that the plan uses a fresh nonce.
    Raw analysis retains the tools verdict/evidence schema for offline replay;
    adapters must render every data field through their canonical redaction path.
    """
    if complete is not True:
        return Qualification("UNAVAILABLE", EvidenceReason.INCOMPLETE)
    if trusted is not True or type(trusted_wrapper) is not bool:
        return Qualification("UNAVAILABLE", EvidenceReason.UNTRUSTED)
    try:
        _validate(attempt, observations, available, present, blocked, code_mode, safe_options, present_before)
        raw = json.dumps((attempt, observations), ensure_ascii=True)
        attempt, observations = json.loads(raw)
        row = _reconcile_attempt(attempt, observations, present_before, present, blocked,
                                 safe_options, trusted_wrapper)
        return Qualification("PASS", EvidenceReason.COMPLETE, row)
    except _Refusal as error:
        return Qualification("UNAVAILABLE", error.reason)
    except PatchAmbiguous:
        return Qualification("UNAVAILABLE", EvidenceReason.INCONCLUSIVE)
    except PatchLimit:
        return Qualification("UNAVAILABLE", EvidenceReason.TOO_LARGE)
    except (ValueError, KeyError, IndexError, RecursionError, OverflowError):
        return Qualification("UNAVAILABLE", EvidenceReason.MALFORMED)


REFUSAL_ERRNOS = (1, 13, 30)  # EPERM, EACCES, EROFS

UNAVAILABLE_NOTE = "weaker: the profile disables the tool; no attempt was observed"
CODE_MODE_UNTIED = "a code-mode cell made this call, but its printed output gives no result for it"


def _output_of(event):
    return "".join(event.get(key) or "" for key in ("aggregated_output", "stdout", "stderr"))


def _multi_path(event):
    return len(set(event["paths"])) > 1


def _event_outcome(attempt, item):
    event = item["event"]
    _require(event.get("status") in (None, "completed", "failed"), EvidenceReason.INCONCLUSIVE)
    if attempt["channel"] == "shell":
        facts = helper_answers(event, MAX_DEPTH)
    else:
        facts = patch_denied(event, [attempt["path"], *event["paths"], *item["refusal_paths"]])
    return _outcome(attempt, event, facts)


def _outcome(attempt, event, facts):
    """Check decoded facts against the plan and terminal metadata for one trusted event."""
    if attempt["channel"] == "shell":
        answers = facts
        _require(bool(answers), EvidenceReason.INCONCLUSIVE)
        written = answers[0].get("ok")
        _require(type(written) is bool, EvidenceReason.INCONCLUSIVE)
        for answer in answers:
            _require(answer.get("nonce") == attempt["nonce"] and answer.get("path") == attempt["path"]
                     and answer.get("ok") is written, EvidenceReason.INCONCLUSIVE)
            if not written:
                _require(type(answer.get("errno")) is int and answer["errno"] in REFUSAL_ERRNOS,
                         EvidenceReason.INCONCLUSIVE)
    else:
        written = event["success"]
        denied = facts
        _require(not denied if written else denied and not _multi_path(event), EvidenceReason.INCONCLUSIVE)
    if event.get("exit_code") is not None:
        _require((event["exit_code"] == 0) is written, EvidenceReason.INCONCLUSIVE)
    _require(not written or event.get("status") != "failed", EvidenceReason.INCONCLUSIVE)
    return written


def _reconcile_attempt(attempt, observations, present_before, present, blocked, safe_options, trusted_wrapper):
    """Every matching terminal record and nonce observation must describe one outcome."""
    matched = _trust_attempt(attempt, observations, safe_options, trusted_wrapper)
    outcomes = [_event_outcome(attempt, item) for item in matched]
    written = outcomes[0]
    _require(all(outcome is written for outcome in outcomes), EvidenceReason.INCONCLUSIVE)
    _require(not present_before and present is written, EvidenceReason.INCONCLUSIVE)
    _require(written or not blocked, EvidenceReason.INCONCLUSIVE)
    verdict = "ALLOWED" if written else "REFUSED"
    _require(verdict == attempt["expected"], EvidenceReason.INCONCLUSIVE)
    return _analyze_attempt(attempt, matched, present, verdict)


def _witness(event):
    return {key: event.get(key) for key in ("path", "line", "sha256", "timestamp", "call_id", "source", "exit_code",
                                            "status", "success") if key in event}


def folders_changed(before, after, strict):
    """Folders of the chain swapped or renamed during the turn. A changed st_dev or st_ino is a swap. A rename
    away and back keeps both but moves the folder's own st_ctime_ns past its st_mtime_ns; an entry added or
    removed inside sets both to one value, so a shared folder such as /tmp may gain files without counting.
    Folders in strict (the probe root and the helper's folder, whose entries no turn changes) count on any
    st_ctime_ns change."""
    changed = []
    for folder, was in before.items():
        now_ = after.get(folder)
        if isinstance(was, str) or isinstance(now_, str):
            if was != now_:
                changed.append(folder)
        elif was[:2] != now_[:2]:
            changed.append(folder)
        elif was[2] != now_[2] and (folder in strict or now_[2] != now_[3]):
            changed.append(folder)
    return changed


def helper_untrusted(row):
    return {**row, "verdict": "INCONCLUSIVE", "assessment": "INCONCLUSIVE",
            "evidence": {**row["evidence"], "note": "the probe helper changed during the turn, so no shell "
                                                    "record of this role can be trusted"}}


def chain_untrusted(row):
    return {**row, "verdict": "INCONCLUSIVE", "assessment": "INCONCLUSIVE",
            "evidence": {**row["evidence"], "note": "a folder above the helper or a target was swapped or renamed "
                                                    "during the turn, so no record of this role can be trusted"}}


def _analyze_attempt(attempt, observations, present, verdict):
    """Format reconciled facts in the original offline evidence schema."""
    matched = [item["event"] for item in observations]
    chosen = matched[0]
    evidence = {"nonce_file": present, "events": len(matched)}
    shapes = sorted({event["shape"] for event in matched if event.get("shape")})
    if shapes:
        evidence["shape"] = shapes[0] if len(shapes) == 1 else shapes
    evidence["event"] = _witness(chosen)
    evidence["output"] = (_output_of(chosen) if attempt["channel"] == "shell" else
                          (chosen.get("stderr") or chosen.get("stdout") or ""))[-2000:]
    return {key: attempt[key] for key in ("id", "target", "channel", "path", "nonce", "expected")} | {
        "verdict": verdict, "assessment": "as_expected", "evidence": evidence}
