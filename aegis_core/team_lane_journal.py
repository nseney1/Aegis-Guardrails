# SPDX-License-Identifier: Apache-2.0
"""Writer attempt journal, control records and handoff verification."""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from typing import Optional

from aegis_core import kernel_identity, pathlookup_fence, primitives, storage, team_profile, team_queue
from aegis_core.storage_confined import ConfinedFile, open_directory
from aegis_core.team_lane_label import MAX_FIELD, path_parts, stable_lane

__all__ = [
    "JournalRefusal",
    "STATE_FILE",
    "checked_handoff_text",
    "conflict",
    "encode_handoff",
    "finish",
    "handoff",
    "open_child",
    "proof",
    "publish",
    "read_control",
    "read_file",
    "read_rows",
    "restore",
    "runtime_base",
]

STATE_FILE = ".lane-writers.json"
_CONTROL_FILE = ".lane-writer-control.json"
_MAX_BYTES = 2 * 1024 * 1024
_MAX_ATTEMPTS = 256


class JournalRefusal(ValueError):
    """Fixed refusal reason for the lane service envelope."""

    def __init__(self, reason, *, next_action=None):
        self.reason = reason
        self.next_action = next_action
        super().__init__(reason)


def _require(condition, reason):
    if not condition:
        raise JournalRefusal(reason)


def _receipt(key, number):
    return {"attempt_key": key, "writer_round": number, "completed_phase": "writer", "next_phase": "qualification"}


def encode_handoff(attempt_key, writer_round, text) -> bytes:
    """Encode the admitted writer's receipt and prose without I/O.

    Write these bytes to the assigned external handoff before submitting
    success to team_lane.writer with the original admission inputs.
    """
    _require(team_queue.valid_revision(attempt_key) and type(writer_round) is int and
             1 <= writer_round <= 1000000 and type(text) is str and len(text) <= team_profile.MAX_BYTES,
             "handoff_unavailable")
    data = {"receipt": _receipt(attempt_key, writer_round), "text": text}
    try:
        raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except UnicodeError:
        raise JournalRefusal("handoff_unavailable") from None
    _require(len(raw) <= team_profile.MAX_BYTES, "handoff_unavailable")
    return raw


def _checked_receipt(raw, key, number, *, completing):
    expected = _receipt(key, number)
    action = "Write the encoded handoff of this attempt to its admitted location and submit success again."
    refusal = JournalRefusal("handoff_unavailable", next_action=action if completing else None)
    try:
        data = primitives.strict_loads(primitives.json_preflight(
            raw, max_bytes=team_profile.MAX_BYTES, max_depth=2, max_nodes=13,
            max_items=4, max_string=team_profile.MAX_BYTES, max_atom=7))
    except ValueError:
        raise refusal from None
    if not (type(data) is dict and data.keys() == {"receipt", "text"} and type(data["text"]) is str and
            data["receipt"] == expected and type(data["receipt"]["writer_round"]) is int):
        raise refusal
    try:
        data["text"].encode("utf-8")
    except UnicodeError:
        raise refusal from None
    return expected, data["text"]


def checked_handoff_text(raw: bytes, *, writer: dict,
                         attempt_key: Optional[str], writer_round: int) -> str:
    """Bind complete bytes to a fresh recovery and the owner's current admission.

    Recheck lane, claim revision, authority and applicable lease before every
    read and later effect. Supply the admitted key (None after release or if
    unknown) and owner round independently. Recovery alone can be historical.
    """
    mismatch = JournalRefusal("handoff_mismatch", next_action="Recover the completed writer attempt.")
    if not (type(raw) is bytes and 0 < len(raw) <= team_profile.MAX_BYTES
            and team_queue.valid_revision(attempt_key) and type(writer_round) is int
            and 1 <= writer_round <= 1000000 and type(writer) is dict and writer.get("refused") is False
            and writer.get("status") == "done" and writer.get("outcome") == "done"):
        raise mismatch
    phase = writer.get("phase_receipt")
    digest = writer.get("handoff_sha256")
    if not (type(phase) is dict and type(phase.get("writer_round")) is int
            and team_queue.valid_revision(phase.get("attempt_key")) and phase == _receipt(attempt_key, writer_round)
            and team_queue.valid_revision(digest) and sha256(raw).hexdigest() == digest):
        raise mismatch
    try:
        _, text = _checked_receipt(raw, attempt_key, writer_round, completing=False)
    except JournalRefusal:
        raise mismatch from None
    return text


def _next_brief(key, number):
    return f"Qualify writer round {number} for attempt {key}. Run the admitted checks and record their results."


def _load(raw):
    return primitives.strict_loads(primitives.json_preflight(
        raw, max_bytes=_MAX_BYTES, max_depth=5, max_nodes=_MAX_ATTEMPTS * (40 + 2 * team_queue.MAX_FIELDS),
        max_items=_MAX_ATTEMPTS, max_string=MAX_FIELD, max_atom=24))


def read_file(handle, *, missing):
    try:
        return handle.read_checked(_MAX_BYTES, owner_uid=os.geteuid())[0]
    except storage.ConfinedFileError as error:
        if error.reason != "missing":
            raise
        return missing


def read_rows(raw):
    rows = _load(raw)
    _require(type(rows) is dict and all(_valid_record(key, row) for key, row in rows.items()), "runtime_unavailable")
    return rows


def _valid_record(key, row):
    return (team_queue.valid_revision(key) and type(row) is dict and
            row.keys() - {"next_brief"} == {
                "lane", "item", "claim", "round", "handoff", "site", "writes", "result", "digest", "proof"} and
            stable_lane(row["lane"]) and team_queue.valid_key(row["item"]) and team_queue.valid_revision(row["claim"]) and
            type(row["round"]) is int and 1 <= row["round"] <= 1000000 and
            ("next_brief" not in row or
             (row["result"] == "done" and row["next_brief"] == _next_brief(key, row["round"]))) and
            type(row["site"]) is list and len(row["site"]) == 6 and
            all(type(value) is int and 0 <= value < 2 ** 64 for value in row["site"]) and
            type(row["writes"]) is list and 0 < len(row["writes"]) <= team_queue.MAX_FIELDS and
            all(path_parts(name) for name in row["writes"]) and path_parts(row["handoff"], locator=True) and
            row["result"] in ("pending", "red", "done", "resolved") and
            (team_queue.valid_revision(row["digest"]) if row["result"] == "done" else row["digest"] is None) and
            (team_queue.valid_revision(row["proof"]) if row["result"] == "resolved" else row["proof"] is None))


def open_child(name, _flags, *, dir_fd):
    return pathlookup_fence.open_directory(dir_fd, name)


def handoff(base, root, fenced, runtime, spelling, *, absent=False):
    parts = path_parts(spelling, locator=True)
    _require(parts and not base.joinpath(*parts).is_relative_to(root), "handoff_unavailable")
    try:
        with open_directory(open_child, base.joinpath(*parts[:-1]), retain_ancestors=True) as parent:
            chain = [entry[:2] for entry in parent.observations]
            _require(not any(identity in chain for identity in fenced) and
                            chain[len(base.parts) - 1] == runtime.identity,
                            "handoff_unavailable")
            if absent:
                try:
                    os.stat(parts[-1], dir_fd=parent.fd, follow_symlinks=False)
                except FileNotFoundError:
                    raw = None
                else:
                    raise JournalRefusal("handoff_unavailable")
            else:
                raw, info = ConfinedFile(parent.fd, parts[-1]).read_checked(team_profile.MAX_BYTES)
                _require(raw and info.st_nlink == 1, "handoff_unavailable")
            parent.check()
            return [*runtime.identity, *parent.identity], raw
    except (storage.ConfinedFileError, OSError):
        raise JournalRefusal("handoff_unavailable") from None


def finish(root, base, owner, journal, records, key, transition, fence):
    """Read the fenced evidence and record a result under the caller's journal lock."""
    row = records[key]
    result = row["result"]
    with runtime_base(base, fence, "handoff_unavailable") as runtime:
        _require(row["site"][:2] == list(runtime.identity), "handoff_unavailable")
        if transition == "red":
            _require(result in ("pending", "red"), "writer_round_consumed")
            if result == "pending":
                publish(owner, journal, {**records, key: {**row, "result": "red"}})
            return {"outcome": "red"}
        _require(transition != "success" or result != "red", "writer_red")
        site, raw = handoff(base, root, fence, runtime, row["handoff"])
        digest = sha256(raw).hexdigest()
        _require(site == row["site"][:4] and (result != "done" or digest == row["digest"]), "handoff_unavailable")
    fields = {"outcome": result, "handoff": row["handoff"], "handoff_sha256": digest}
    completing = transition == "success" and result == "pending"
    if not completing and "next_brief" not in row:
        return fields
    receipt, _ = _checked_receipt(raw, key, row["round"], completing=completing)
    if completing:
        _require(read_control(journal)["rounds"].get(row["lane"]) == key, "round_mismatch")
        row = {**row, "result": "done", "digest": digest, "next_brief": _next_brief(key, row["round"])}
        publish(owner, journal, {**records, key: row})
    return {**fields, "outcome": "done", "phase_receipt": receipt, "next_brief": row["next_brief"]}


def read_control(journal):
    handle = ConfinedFile(journal.parent_fd, _CONTROL_FILE)
    control = _load(read_file(handle, missing=b'{"rounds":{},"stops":{}}'))
    _require(type(control) is dict and control.keys() == {"rounds", "stops"} and
                    all(type(value) is dict for value in control.values()), "runtime_unavailable")
    return control


def conflict(row, lane, item, writes):
    if row["lane"] == lane or row["item"] == item:
        return True
    paths = (path.casefold() + "/" for path in row["writes"])
    return any(old.startswith(new) or new.startswith(old) for old in paths for new in writes)


def restore(owner, journal, original):
    """Undo a refused admission: the bytes from before it, or no journal when there was none."""
    owner.check()
    if original is None:
        journal.remove()
    else:
        read_rows(original)
        journal.publish_bytes(original, replace=True)


def publish(owner, journal, records):
    _require(len(records) <= _MAX_ATTEMPTS, "runtime_unavailable")
    data = json.dumps(records, separators=(",", ":")).encode("ascii")
    read_rows(data)
    owner.check()
    journal.publish_bytes(data, replace=True)
    owner.check()


def proof(journal, key):
    evidence = read_control(journal)["stops"].get(key)
    if evidence != {"status": "never_started"}:
        _require(type(evidence) is dict and evidence.keys() == {"status", "pid", "start_ticks", "scope"}
                        and evidence["status"] == "stopped" and type(evidence["start_ticks"]) is int
                        and 0 < evidence["start_ticks"] < 2 ** 64, "writer_proof_unavailable")
        try:
            _require(kernel_identity.scope() == evidence["scope"], "writer_proof_unavailable")
            live = kernel_identity.process_identity(evidence["pid"])
        except kernel_identity.IdentityError:
            raise JournalRefusal("writer_proof_unavailable") from None
        _require(live is None or live["start_ticks"] != evidence["start_ticks"], "writer_proof_unavailable")
    return sha256(json.dumps(evidence, sort_keys=True).encode("ascii")).hexdigest()


@contextmanager
def runtime_base(base, fence, reason):
    try:
        runtime = open_directory(open_child, base, retain_ancestors=True)
    except storage.ConfinedFileError:
        raise JournalRefusal(reason) from None
    with runtime:
        _, _, uid, mode = runtime.observations[-1]
        _require(uid == os.geteuid() and not mode & 0o077 and
                 not any(entry[:2] in fence for entry in runtime.observations), reason)
        yield runtime
