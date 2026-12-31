# SPDX-License-Identifier: Apache-2.0
"""Owner-supplied wake capabilities, evidence checks and session observers.

Only trusted owner code supplies tables, probes and passes. The owner verifies
the test's currency and coverage before constructing a pass for this attempt.
Planning and stop guidance do not authorize a wake.
"""
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict

from aegis_core.team_host_registry import CLAUDE, CODEX
from aegis_core.team_mailbox_primitives import MAX_RECORDS, SHA256, text

__all__ = [
    "defaults", "select", "supports_background", "admit", "stop_instruction",
    "AdapterRefusal", "ACTIONS", "NEUTRAL", "WakeAdapter", "WakePass",
]

ACTIONS = MappingProxyType({
    "wake_adapter_missing": "Supply the bound host's wake adapter.",
    "invalid_record": "Reconcile the profile or stored session record against its schema.",
    "wake_test_missing": "Supply a current passing wake test for this host and mode.",
    "wake_liveness_missing": "Supply the tested session liveness operation.",
    "wake_liveness_failed": "Restore session observation before retrying.",
})
NEUTRAL = "Use the wake control for this background session."
_MODES = ("print", "background")


class AdapterRefusal(ValueError):
    def __init__(self, reason):
        self.reason = reason
        self.next_action = ACTIONS[reason]
        super().__init__(reason)


@dataclass(frozen=True)
class WakeAdapter:
    host: str
    modes: tuple
    bind: object
    stop: str = NEUTRAL
    label: str = "host"


@dataclass(frozen=True)
class WakePass:
    adapter: WakeAdapter
    mode: str
    digest: str
    passed: bool


def _answer(value):
    if type(value) is not bool:
        raise AdapterRefusal("wake_liveness_failed")
    return value


def _process_only(entry, process, validate, table):
    if not callable(process):
        raise AdapterRefusal("wake_liveness_missing")
    return lambda session: _answer(process(session))


def _process_then_table(entry, process, validate, table):
    if not all(callable(probe) for probe in (process, validate, table)):
        raise AdapterRefusal("wake_liveness_missing")
    snapshot = {"home": {"owner_folder": validate(entry)}}

    def live(session):
        return _answer(process(session)) or _answer(table(session, host_entry=snapshot))

    return live


_DEFAULTS = {
    CODEX: WakeAdapter(CODEX, ("print",), _process_only),
    CLAUDE: WakeAdapter(CLAUDE, _MODES, _process_then_table,
                        "a background claude session stops through claude stop; use the wake tool's control",
                        "claude"),
    "grok-cli": WakeAdapter("grok-cli", (), None),
    "antigravity": WakeAdapter("antigravity", (), None),
}


def defaults() -> Dict[str, WakeAdapter]:
    return _DEFAULTS.copy()


def _valid_host(host):
    try:
        text(host, "host", 128)
    except ValueError:
        return False
    return True


def stop_instruction(host) -> str:
    row = _DEFAULTS.get(host) if _valid_host(host) else None
    return row.stop if row is not None else NEUTRAL


def _valid_mode(mode):
    return type(mode) is str and mode in _MODES


def _check_row(row):
    if type(row) is not WakeAdapter or not _valid_host(row.host):
        raise AdapterRefusal("wake_adapter_missing")
    modes = row.modes
    if (type(modes) is not tuple or len(modes) > len(_MODES)
            or not all(_valid_mode(mode) for mode in modes) or len(set(modes)) != len(modes)):
        raise AdapterRefusal("wake_adapter_missing")
    fixed = _DEFAULTS.get(row.host)
    if (type(row.stop) is not str or type(row.label) is not str
            or row.stop != (fixed.stop if fixed else NEUTRAL)
            or row.label != (fixed.label if fixed else "host")):
        raise AdapterRefusal("wake_adapter_missing")


def select(host, adapters=None) -> WakeAdapter:
    """Look up exactly one host in the supplied table, without binding it."""
    if not _valid_host(host):
        raise AdapterRefusal("wake_adapter_missing")
    rows = _DEFAULTS if adapters is None else adapters
    if type(rows) is not dict or len(rows) > MAX_RECORDS:
        raise AdapterRefusal("wake_adapter_missing")
    row = rows.get(host)
    _check_row(row)
    if row.host != host:
        raise AdapterRefusal("wake_adapter_missing")
    return row


def supports_background(host, adapters=None) -> bool:
    return "background" in select(host, adapters).modes


def admit(row, mode, evidence) -> WakeAdapter:
    """Check one attempt, including rows supplied independently of select."""
    _check_row(row)
    if not _valid_mode(mode) or (row.modes and mode not in row.modes):
        raise AdapterRefusal("invalid_record")
    if (type(evidence) is not WakePass or evidence.adapter is not row
            or type(evidence.mode) is not str or evidence.mode != mode
            or type(evidence.digest) is not str or len(evidence.digest) != 64
            or not SHA256.fullmatch(evidence.digest) or evidence.passed is not True):
        raise AdapterRefusal("wake_test_missing")
    if not callable(row.bind):
        raise AdapterRefusal("wake_liveness_missing")
    if mode not in row.modes:
        raise AdapterRefusal("invalid_record")
    return row
