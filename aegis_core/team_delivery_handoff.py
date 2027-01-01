# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Versioned writer requests. Decoding grants no authority to act on them."""
from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Optional

from aegis_core import primitives, team_lane_journal, team_lane_label, team_profile
from aegis_core.team_landing_registry import RegistryRow
from aegis_core.team_lane_journal import JournalRefusal

__all__ = ["Declarations", "encode_declarations", "read_declarations"]

_MAX_ATOM = 64  # Same lexical bound as team_queue.MAX_JSON_ATOM.
_MAX_REGISTRIES = team_profile.JSON_SCHEMA["properties"]["policy"]["properties"]["landing"][
    "properties"]["registries"]["maxItems"]
_FIELDS = {"version", "prose", "requested_tests", "host_reruns", "registry_proposals", "message_paragraphs"}
_ROW_FIELDS = {"path", "owner", "source_revision", "operation", "key", "value"}


@dataclass(frozen=True, repr=False)
class Declarations:
    requested_tests: tuple[str, ...]
    host_reruns: tuple[str, ...]
    registry_proposals: tuple[RegistryRow, ...]
    message_paragraphs: tuple[str, ...]


def _invalid():
    return JournalRefusal("invalid_declarations", next_action="Correct the version 1 declarations.")


def _closed(data, fields):
    if (type(data) is not dict or len(data) != len(fields)
            or any(type(name) is not str for name in data) or data.keys() != fields):
        raise _invalid()


def _array(items, limit=team_profile.MAX_ITEMS):
    if type(items) is not list or len(items) > limit:
        raise _invalid()
    return items


def _text(value, limit=team_profile.MAX_STRING, *, prose=False):
    if type(value) is not str or len(value) > limit:
        raise _invalid()
    try:
        if len(value.encode("utf-8")) > limit:
            raise _invalid()
    except UnicodeEncodeError:
        raise _invalid() from None
    if ("\x00" in value if prose else not value.isprintable() or not value.strip()):
        raise _invalid()
    return value


def _registries(landing):
    if type(landing) is not dict:
        raise _invalid()
    separators = {}
    for entry in _array(landing.get("registries"), _MAX_REGISTRIES):
        if type(entry) is not dict:
            raise _invalid()
        path = _text(entry.get("path"))
        separator = entry.get("separator")
        if path in separators or type(separator) is not str or separator not in ("\t", "|"):
            raise _invalid()
        separators[path] = separator
    return separators


def _proposal(item, separators):
    _closed(item, _ROW_FIELDS)
    path = _text(item["path"])
    if path not in separators:
        label = team_lane_label.display_field(path) or "[REDACTED]"
        raise JournalRefusal("registry_undeclared", next_action=f"Check the declared registry path: {label}.")
    separator = separators[path]
    owner = _text(item["owner"], team_lane_label.MAX_TEXT)
    revision = _text(item["source_revision"], team_lane_label.MAX_TEXT)
    operation = item["operation"]
    if type(operation) is not str or operation not in ("set", "remove"):
        raise _invalid()
    key = _text(item["key"])
    value = item["value"]
    if separator in key or (separator in _text(value) if operation == "set" else value is not None):
        raise _invalid()
    return RegistryRow(path, owner, revision, operation, key, value)


def _selectors(items):
    values = tuple(_text(item) for item in _array(items))
    if len(set(values)) != len(values):
        raise _invalid()
    return values


def _validate(record, landing):
    _closed(record, _FIELDS)
    if type(record["version"]) is not int or record["version"] != 1:
        raise _invalid()
    prose = _text(record["prose"], prose=True)
    separators = _registries(landing)
    requested = _selectors(record["requested_tests"])
    reruns = _selectors(record["host_reruns"])
    rows = tuple(_proposal(item, separators) for item in _array(record["registry_proposals"]))
    paragraphs = tuple(_text(item) for item in _array(record["message_paragraphs"]))
    return prose, Declarations(requested, reruns, rows, paragraphs)


def encode_declarations(attempt_key: str, writer_round: int, record: dict,
                        *, landing: dict) -> bytes:
    """Encode only validated values, including the explicitly supplied empty lists."""
    prose, requests = _validate(record, landing)
    data = dict(version=1, prose=prose, requested_tests=requests.requested_tests,
                host_reruns=requests.host_reruns, registry_proposals=[vars(row) for row in requests.registry_proposals],
                message_paragraphs=requests.message_paragraphs)
    text = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return team_lane_journal.encode_handoff(attempt_key, writer_round, text)


def read_declarations(raw: bytes, *, writer: dict, attempt_key: Optional[str],
                      writer_round: int, landing: dict) -> Declarations:
    """Read requests under the current resolved landing policy.

    Supply fresh recovery and independent owner identity as for checked_handoff_text.
    Recheck currency before any later effect. Corrections need a new admission.
    """
    text = team_lane_journal.checked_handoff_text(
        raw, writer=writer, attempt_key=attempt_key, writer_round=writer_round)
    if not text.lstrip(" \t\r\n").startswith(("{", "[")):
        raise JournalRefusal("declarations_missing", next_action="Supply a version 1 encoded handoff.")
    try:
        record = primitives.strict_loads(primitives.json_preflight(
            text, max_bytes=team_profile.MAX_BYTES, max_depth=team_profile.MAX_DEPTH,
            max_nodes=team_profile.MAX_NODES, max_items=team_profile.MAX_ITEMS,
            max_string=team_profile.MAX_STRING, max_atom=_MAX_ATOM))
    except ValueError:
        raise _invalid() from None
    _, requests = _validate(record, landing)
    return requests
