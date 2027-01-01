# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Per-item owner evidence. The queue holds the workspace lock for every change."""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
import stat

from aegis_core import storage, team_item_companies as policy
from aegis_core.team_claims import valid_revision
from aegis_core.team_queue_holds import block
from aegis_core.team_queue_json import serialized_size
from aegis_core.workspace.layout import AEGIS_DIRNAME

__all__ = ["History", "validate_arguments"]


def validate_arguments(arguments, valid_key, require):
    expect = arguments["expect"]
    require(valid_key(arguments["identifier"]) and (expect is None or valid_revision(expect)),
            "invalid_arguments")
    require(arguments.get("seed") is None or arguments["event"] is None, "invalid_arguments")


def _parts(identifier):
    name = hashlib.sha256(identifier.encode("ascii")).hexdigest() + ".json"
    return AEGIS_DIRNAME, "state", ".confined-team-companies", name


def _parent(handle):
    info = handle.parent_stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise storage.ConfinedFileError("unsafe")


def _private(info):
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise storage.ConfinedFileError("unsafe")


def _within_limit(condition, reason):
    if not condition:
        raise policy.CompanyRefusal("company_limit")


class History:
    """Bind the current queue checks and limits for one operation."""

    def __init__(self, root, limit, decode, text, shown, refusal, require):
        self.root, self.limit, self.decode = root, limit, decode
        self.text, self.shown, self.refusal, self.require = text, shown, refusal, require

    def _screen(self, events, reason):
        try:
            for event in events:
                for value in event.values():
                    if type(value) is str:
                        self.text(value)
                        if self.shown(value) != value:
                            raise policy.CompanyRefusal(reason)
        except self.refusal:
            raise policy.CompanyRefusal(reason) from None

    def _stored(self, raw, identifier):
        try:
            data = self.decode(raw, "invalid_company_record")
        except self.refusal:
            raise policy.CompanyRefusal("invalid_company_record") from None
        if type(data) is not dict or data.keys() != {"id", "record"} or data["id"] != identifier:
            raise policy.CompanyRefusal("invalid_company_record")
        record = data["record"]
        policy.companies(record, "write")
        self._screen(record["events"], "invalid_company_record")
        return record

    def _lookup(self, stack, identifier):
        try:
            handle = stack.enter_context(storage.confined_file(self.root, _parts(identifier)))
        except storage.ConfinedFileError as error:
            if error.reason == "missing":
                return None, None
            raise
        _parent(handle)
        try:
            raw, _ = handle.read_checked(self.limit, owner_uid=os.geteuid(), policy=_private)
        except storage.ConfinedFileError as error:
            if error.reason == "missing":
                return None, None
            if error.reason == "too_large":
                raise policy.CompanyRefusal("company_limit") from None
            raise
        return handle, self._stored(raw, identifier)

    @contextmanager
    def _history(self, identifier, *, required=False, initial=False):
        try:
            with ExitStack() as stack:
                handle, record = self._lookup(stack, identifier)
                if required and record is None:
                    raise self.refusal("company_history_required",
                                       next_action="Reconcile earlier work with the execution owner.")
                if initial and record is not None:
                    raise self.refusal("already_enrolled",
                                       next_action="Check the recorded history and reconcile the item ID.")
                yield handle, record
        except policy.CompanyRefusal as error:
            raise self.refusal(error.reason, next_action=error.next_action) from None

    def _publish(self, identifier, record, handle=None):
        data = {"id": identifier, "record": record}
        serialized_size(data, self.limit, _within_limit)
        raw = json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        try:
            self.decode(raw, "company_limit")
        except self.refusal:
            raise policy.CompanyRefusal("company_limit") from None
        if handle is None:
            with storage.confined_file(self.root, _parts(identifier), create_parents=True) as new:
                _parent(new)
                new.publish_bytes(raw, mode=0o600)
        else:
            handle.publish_bytes(raw, replace=True, mode=0o600)

    def enroll(self, identifier, tracked):
        with self._history(identifier, initial=True):
            if tracked:
                self._publish(identifier, {"version": 1, "events": []})

    def operate(self, state, write, *, identifier, expect, event=None, person=False, seed=None, limits=None):
        row = state["items"].get(identifier)
        self.require(row is not None or identifier in state["completed"], "item_missing")
        revision = row["revision"] if row is not None else None
        self.require(expect == revision, "stale_revision")
        if seed is not None and person is not True:
            raise self.refusal("person_required", next_action=policy.ACTIONS["person_required"])
        with self._history(identifier, required=seed is None, initial=seed is not None) as (handle, record):
            if seed is not None:
                policy.companies(seed, "write", limits=limits)
                self._screen(seed["events"], "invalid_company_record")
                record = seed
                self._publish(identifier, record)
            elif write:
                updated = policy.append_event(record, event, person=person, limits=limits)
                self._screen([event], "invalid_company_event")
                if updated != record:
                    if event["kind"] in ("exclude", "lift", "policy"):
                        self.require(row is not None and row["state"] != "done", "item_done")
                        self.require(event["claim"] == expect, "stale_revision")
                    record = updated
                    self._publish(identifier, record, handle)
            decision = policy.companies(record, "write")
            status = {"writers": list(decision.writers), "active": list(decision.active), "enabled": decision.enabled}
            return {"item_id": identifier, "revision": revision, "record": record, "company_status": status}

    def check_route(self, identifier, decision, tracked):
        if decision["decision"] != "route":
            return
        with self._history(identifier, required=tracked) as (_, record):
            if record is None:
                return
            role = decision["role"]
            if role == "writer":
                scope = "write"
            elif role in ("reviewer.correctness", "reviewer.security", "lens.extra"):
                scope = "review"
            else:
                raise policy.CompanyRefusal("invalid_company_query")
            result = policy.companies(record, scope, [decision["proposal"]["family"]])
            if result.hold:
                reason = result.reasons[0][1]
                action = policy.ACTIONS[reason]
                raise self.refusal("company_hold", next_action=action, blockers=[block(reason, action)])
            if len(record["events"]) >= policy.Limits().events:
                raise policy.CompanyRefusal("company_limit")
