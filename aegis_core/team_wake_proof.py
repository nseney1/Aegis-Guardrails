# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Compare an owner-held wake test with supplied measurements, without issuing a pass."""
from dataclasses import dataclass, fields
import os
from pathlib import Path
import re
import stat

from aegis_core.storage_confined import ConfinedFileError, read_checked_file
from aegis_core.team_mailbox_primitives import MAX_BYTES, SHA256, digest, matching, strict_json, text
from aegis_core.team_mailbox_refusals import require

__all__ = ["Facts", "Verdict", "MAX_AGE", "assess"]

MAX_AGE = 2592000
_MAX_SECONDS = 2**63 - 1
_RUN = re.compile(r"[0-9a-f]{32}")
_WAKE = re.compile(r"wake-[0-9a-f]{32}")
_ACTIONS = {
    "context_invalid": "Supply current wake facts, an absolute slot and a valid clock and lifetime.",
    "unsupported_platform": "Use owner-checked descriptor storage.",
    "missing": "Ask the owner to run the wake test.",
    "changed": "Read the stable wake record again.",
    "unsafe": "Restore private owner storage and check the wake record.",
    "damaged": "Ask the owner to replace the damaged wake record.",
    "different": "Ask the owner to test the current wake configuration.",
    "future": "Check the clock before requesting a new wake test.",
    "stale": "Ask the owner to renew the wake test.",
    "incomplete": "Ask the owner to run the complete wake test.",
    "failed": "Review the failed wake test and confirm cleanup.",
}


@dataclass(frozen=True)
class Facts:
    alias: str
    kind: str
    mode: str
    ack: str
    workspace: str
    machine: str
    program: str
    adapter: str
    settings: str
    observer: str
    kernel: str


@dataclass(frozen=True)
class Verdict:
    reason: str
    next_action: str
    digest: str

    def __bool__(self):
        return not self.reason and not self.next_action and bool(self.digest)


def _refuse(reason, suffix=""):
    return Verdict(reason + suffix, _ACTIONS[reason], "")


_NAMES = tuple(field.name for field in fields(Facts))


def _check_facts(facts):
    require(type(facts) is Facts)
    require(all(type(getattr(facts, key, None)) is str for key in _NAMES))
    text(facts.alias, "alias", 128)
    text(facts.kind, "kind", 128)
    require(facts.mode in ("print", "background"))
    require(facts.ack == "none" or (facts.mode == "background" and facts.ack == "aegis.detached-launch/v1"))
    for key in _NAMES[4:]:
        matching(getattr(facts, key), SHA256, key)


def _seconds(value, minimum=0):
    return type(value) is int and minimum <= value <= _MAX_SECONDS


def read_supported():
    """Check only the capabilities used by the confined read walk."""
    return (os.name == "posix" and callable(getattr(os, "getuid", None))
            and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW")
            and {"open", "stat"} <= {fn.__name__ for fn in os.supports_dir_fd}
            and "stat" in {fn.__name__ for fn in os.supports_follow_symlinks})


def _private(uid, mode):
    def check(info):
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != mode:
            raise ConfinedFileError("unsafe")
    return check


def _parse(raw):
    record = strict_json(raw)
    require(type(record) is dict and record.keys() == {"schema", "test", "facts", "at", "run", "samples", "digest"})
    checksum = record.pop("digest")
    require(checksum == digest(record))
    require(record["schema"] == "wake-test/1" and record["test"] == "wake/1")
    matching(record["run"], _RUN, "run")
    require(_seconds(record["at"]))
    stored = record["facts"]
    require(type(stored) is dict and stored.keys() == set(_NAMES))
    _check_facts(Facts(**stored))
    samples = record["samples"]
    require(type(samples) is list)
    for sample in samples:
        require(type(sample) is dict and sample.keys() == {"wake_id", "cases", "evidence"})
        matching(sample["wake_id"], _WAKE, "wake_id")
        matching(sample["evidence"], SHA256, "evidence")
        cases = sample["cases"]
        require(type(cases) is dict and all(value in ("pass", "fail", "unknown") for value in cases.values()))
    return stored, record["at"], samples, checksum


def _complete(samples, facts):
    if len(samples) != 2:
        return False
    first, second = samples
    if first["wake_id"] == second["wake_id"] or first["evidence"] == second["evidence"]:
        return False
    required = {"start", "prompt", "live", "end"}
    if facts.mode == "background":
        required.add("control")
        if facts.ack != "none":
            required.add("ack")
    if first["cases"].keys() != required:
        return False
    if facts.mode == "background":
        required.add("late")
    return second["cases"].keys() == required


def assess(slot: Path, facts: Facts, *, now: int, max_age: int = MAX_AGE) -> Verdict:
    """Read a private slot under caller-controlled ancestry and exclusion."""
    try:
        _check_facts(facts)
        require(isinstance(slot, Path))
        text(str(slot), "slot", 32768)
        require(slot.is_absolute() and ".." not in slot.parts)
        require(_seconds(now) and _seconds(max_age, 1))
    except ValueError:
        return _refuse("context_invalid")
    if not read_supported():
        return _refuse("unsupported_platform")
    try:
        uid = os.getuid()
        raw, _ = read_checked_file(slot, ("wake.json",), MAX_BYTES, owner_uid=uid,
                                   parent_policy=_private(uid, 0o700), policy=_private(uid, 0o600))
    except ConfinedFileError as error:
        reasons = {"missing": "missing", "changed": "changed", "unsupported": "unsupported_platform",
                   "too_large": "damaged", "invalid_path": "context_invalid"}
        return _refuse(reasons.get(error.reason, "unsafe"))
    except OSError:
        return _refuse("unsafe")

    try:
        stored, at, samples, checksum = _parse(raw)
    except ValueError:
        return _refuse("damaged")
    for key in _NAMES:
        if stored[key] != getattr(facts, key):
            return _refuse("different", "_" + key)
    if at > now:
        return _refuse("future")
    if now - at >= max_age:
        return _refuse("stale")
    if not _complete(samples, facts):
        return _refuse("incomplete")
    if any(value != "pass" for sample in samples for value in sample["cases"].values()):
        return _refuse("failed")
    return Verdict("", "", checksum)
