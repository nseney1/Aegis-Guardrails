# SPDX-License-Identifier: Apache-2.0
"""Frozen evidence-only watch format and public responses. No storage access."""

from aegis_core.storage_confined import ConfinedFileError
from aegis_core.team_mailbox_primitives import bounded_tree, encoded
from aegis_core.team_mailbox_refusals import refusal_boundary

__all__ = [
    "MAX_ATTEMPTS", "MAX_HISTORY", "MAX_RECORD_BYTES", "MAX_OBSERVATION_SECONDS",
    "SCHEMA", "CREATE_TABLES", "WatchRefusal", "advice", "hold", "config_bytes", "initial",
]

MAX_ATTEMPTS = 10000
MAX_HISTORY = 40000
MAX_RECORD_BYTES = 16384
MAX_OBSERVATION_SECONDS = 30
SCHEMA = "aegis.native-watch/v1"
CREATE_TABLES = (
    "CREATE TABLE control (schema TEXT NOT NULL, config_sha256 TEXT NOT NULL, generation INTEGER NOT NULL, "
    "iterations INTEGER NOT NULL, holds TEXT NOT NULL)",
    "CREATE TABLE attempts (operation_id TEXT PRIMARY KEY, request_id TEXT NOT NULL, "
    "request_sha256 TEXT NOT NULL, generation INTEGER NOT NULL, state TEXT NOT NULL, result TEXT NOT NULL)",
    "CREATE TABLE history (sequence INTEGER PRIMARY KEY, operation_id TEXT NOT NULL, "
    "state TEXT NOT NULL, record TEXT NOT NULL)",
)

_FLAGS = {"evidence_only": True, "native_qualified": False, "execution_enabled": False}
_ACTIONS = {
    "unsupported_platform": "Use a POSIX host with directory descriptors and flock.",
    "evidence_only_required": "Declare evidence-only operation.",
    "invalid_input": "Supply a watch ID and an open mailbox.",
    "unsafe_path": "Choose a stable private directory under owner control.",
    "already_exists": "Inspect the existing watch or choose an unused root.",
    "missing_store": "Locate the complete watch store.",
    "unsupported_schema": "Preserve this store and initialize a new watch elsewhere.",
    "invalid_config": "Restore the matching configuration and control record.",
    "invalid_record": "Reconcile the stored records with canonical evidence.",
    "busy": "Wait for the current worker to finish.",
    "invalid_generation": "Supply positive generations one apart for advance.",
    "fenced": "Read status and use the current generation.",
    "lifecycle_unavailable": "Restore the canonical lifecycle and observe again.",
    "database_error": "Preserve the database and check its integrity and availability.",
    "io": "Check private storage and the mailbox clock.",
    "history_limit": "Preserve history and reconcile outstanding operations.",
    "attempt_limit": "Preserve attempts and reconcile outstanding operations.",
    "too_large": "Reduce the record to the watch byte limit.",
    "store_uncertain": "Inspect retained evidence before any further mutation.",
    "invalid_budget": "Use finite watch bounds and a stop event.",
    "unqualified": "Retain the refusal. Native execution is unavailable.",
    "association_missing": "Reconcile the original canonical intent.",
    "poll_unavailable": "Use an observation port for the existing association.",
    "observation_refused": "Inspect the original association before observing again.",
    "settlement_required": "Await exact canonical settlement.",
    "observation_failed": "Repeat the read-only observation.",
    "observation_invalid": "Check the evidence-only observation contract.",
    "observation_timeout": "Observe again within a fresh budget.",
    "bridge_hold": "Recheck fixture readiness.",
    "eligibility_changed": "Read fresh canonical eligibility.",
    "bridge_refused": "Recheck eligibility before another observation.",
    "stopped_before_call": "Observe again before any retry.",
    "effect_unknown": "Reconcile the original operation before proceeding.",
    "running": "Observe the existing association.",
    "lifecycle_hold": "Review the canonical obligation.",
}


def advice(code):
    if type(code) is not str or len(code) > 64 or code not in _ACTIONS:
        raise WatchRefusal("invalid_record")
    return {"reason": code, "next_action": _ACTIONS[code]}


def hold(code):
    return {**_FLAGS, **advice(code), "state": "hold", "code": code, "work_complete": False}


class WatchRefusal(ValueError):
    """The public failure vocabulary contains no caller or storage diagnostics."""

    def __init__(self, code):
        action = advice(code)
        self.code = self.reason = code
        self.next_action = action["next_action"]
        super().__init__(code)

    def as_dict(self):
        return {**hold(self.code), "state": "refused"}


def config_bytes(cfg):
    """Budget escaped bytes before allocating the canonical encoding."""
    with refusal_boundary(passthrough=(WatchRefusal, ConfinedFileError),
                          translate=lambda kind, reason: WatchRefusal(
                              "too_large" if reason == "too_large" else "invalid_config")):
        bounded_tree(cfg, limit=MAX_RECORD_BYTES, ascii_strings=True)
        return encoded(cfg)


def initial(cfg, lc):
    """Project one canonical sample without observing the host or resampling."""
    holds = lc["continuation_holds"]
    return {
        **_FLAGS, "schema": "aegis.watch-status/v1", "state": "observed",
        "watch_id": cfg["watch_id"], "generation": 1, "iterations": 0,
        "observation_error": None, "attempts": [], "history": [],
        "lifecycle_head": lc["head"], "obligations": lc["obligations"],
        "work_complete": lc["work_complete"], "holds": holds,
        "hold_actions": {key: advice("lifecycle_hold") for key in holds},
    }
