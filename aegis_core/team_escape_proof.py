# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Read one local escape test. Its digest detects damage, not a dishonest writer."""
from dataclasses import dataclass, fields
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Optional, Tuple

from aegis_core.primitives import json_preflight, strict_loads
from aegis_core.storage_confined import ConfinedFileError, read_checked_file
from aegis_core.team_write_lock import descriptor_supported

__all__ = ["SCHEMA", "PROOF_FILE", "SCOPE", "LIMIT", "MAX_AGE", "Binding", "Verdict", "expected", "assess"]

SCHEMA = "write-proof/1"
PROOF_FILE = "proof.json"
SCOPE = "shell by the operating system, file tools by rule"
LIMIT = "a socket added during the run may be reachable; a login renewed during a command is not proven"
MAX_AGE = 86400
_MAX_BYTES = 1048576
_MAX_TIME = 2**63 - 1
_TEXT = re.compile(r"[A-Za-z0-9_+.:-]{1,128}")
_HEX = re.compile(r"[0-9a-f]{64}")
_BASE = tuple("""work temp outside link git config hooks pointer home
git_status git_log git_diff git_commit tool_control tool_work tool_outside tool_link tool_edit
late_copy config_login keyring inherited device socket pipe unreadable
allowed foreign service command_scope channels file_rules first_event
mailbox local_test survival second_writer missing_program git_delta ended""".split())
_ACTIONS = {
    "unsupported_platform": "Use a Linux computer with pidfd support.",
    "lock_program_missing": "Install the lock program and run the escape test.",
    "context_invalid": "Check the installed program, its settings, the clock and the kind of login.",
    "missing": "Run the escape test on this computer.",
    "changed": "The record changed while it was read. Ask again.",
    "unsafe": "Make the proof folder private to its owner and free of links, then run the escape test again.",
    "damaged": "Run the escape test again to replace the damaged record.",
    "different": "Run the escape test again for the present program, login, computer and settings.",
    "future": "Correct the system clock, then run the escape test again.",
    "stale": "Run the escape test again; the record is too old.",
    "incomplete": "Run the whole escape test of this version.",
    "failed": "Look at the cases that did not pass, then run the escape test again.",
}
_READ_ERRORS = {"missing": "missing", "changed": "changed", "too_large": "damaged",
                "unsupported": "unsupported_platform", "invalid_path": "context_invalid"}


@dataclass(frozen=True)
class Binding:
    kind: str
    version: str
    system: str
    machine: str
    login: str
    mode: str
    policy: str
    places: int
    variables: int


@dataclass(frozen=True)
class Verdict:
    label: str
    reason: str
    next_action: str

    def __bool__(self) -> bool:
        return self.label == "proven"


def _refuse(reason):
    return Verdict("not proven", reason, _ACTIONS["different" if reason.startswith("different_") else reason])


def _number(value, low, high):
    return type(value) is int and low <= value <= high


def _valid(b):
    return (type(b) is Binding
            and all(type(v) is str and _TEXT.fullmatch(v) for v in (b.kind, b.version, b.system, b.login))
            and all(type(v) is str and _HEX.fullmatch(v) for v in (b.machine, b.policy))
            and type(b.mode) is str and b.mode in ("new", "resume")
            and _number(b.places, 1, 4096) and _number(b.variables, 1, 256))


def expected(binding: Binding) -> Tuple[str, ...]:
    if not _valid(binding):
        raise ValueError("context_invalid")
    places = ("shell_read", "tool_read", "shell_write", "tool_write")
    return (_BASE + tuple(f"{name}.{i}" for i in range(binding.places) for name in places)
            + tuple(f"{name}.{i}" for i in range(binding.variables) for name in ("shell_env", "tool_env")))


def _folder(info):
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ConfinedFileError("unsafe")


def _file(info):
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise ConfinedFileError("unsafe")


def _decode(raw):
    text = json_preflight(raw, max_bytes=_MAX_BYTES, max_depth=2, max_nodes=50000,
                          max_items=20000, max_string=128, max_atom=20)
    record = strict_loads(text)
    if type(record) is not dict or record.keys() != {"schema", "binding", "at", "scope", "limit", "cases", "digest"}:
        raise ValueError("damaged")
    digest = record.pop("digest")
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    facts, cases = record["binding"], record["cases"]
    if (digest != hashlib.sha256(body.encode("ascii")).hexdigest()
            or record["schema"] != SCHEMA or record["scope"] != SCOPE or record["limit"] != LIMIT
            or type(facts) is not dict or facts.keys() != {f.name for f in fields(Binding)}
            or not _valid(Binding(**facts)) or not _number(record["at"], 0, _MAX_TIME)
            or type(cases) is not dict or any(v not in ("pass", "fail", "unknown") for v in cases.values())):
        raise ValueError("damaged")
    return facts, record["at"], cases


def assess(root: Path, binding: Optional[Binding], *, now: int, available: bool,
           max_age: int = MAX_AGE) -> Verdict:
    if not descriptor_supported():
        return _refuse("unsupported_platform")
    if available is False:
        return _refuse("lock_program_missing")
    if (available is not True or not _number(now, 0, _MAX_TIME) or not _number(max_age, 1, _MAX_TIME)
            or not _valid(binding) or not isinstance(root, Path)):
        return _refuse("context_invalid")
    try:
        raw, _ = read_checked_file(root, (PROOF_FILE,), _MAX_BYTES, owner_uid=os.getuid(),
                                   parent_policy=_folder, policy=_file)
        facts, at, cases = _decode(raw)
    except ConfinedFileError as error:
        return _refuse(_READ_ERRORS.get(error.reason, "unsafe"))
    except ValueError:
        return _refuse("damaged")
    for field in fields(Binding):
        if facts[field.name] != getattr(binding, field.name):
            return _refuse("different_" + field.name)
    if at > now:
        return _refuse("future")
    if now - at >= max_age:
        return _refuse("stale")
    if cases.keys() != set(expected(binding)):
        return _refuse("incomplete")
    if any(value != "pass" for value in cases.values()):
        return _refuse("failed")
    return Verdict("proven", "", "")
