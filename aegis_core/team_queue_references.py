"""Classify references and recorded obligation evidence in one decoded queue.

Legacy strings and schema-v1 records can coexist. A versioned absorption
promise names a target and a stable lesson revision. An acceptance record on
that target binds a result field and literal expected value to a scoped path,
source item and lesson revision.
A closure record binds their acceptance digest to a receipt and the done row
revision. This projection reports those links without authenticating receipts.
"""

import hashlib
import json
import re

from aegis_core import team_paths
from aegis_core.team_claims import valid_revision
from aegis_core.team_queue_holds import block

__all__ = ["ITEM_FIELDS", "absorption_targets", "audit_references", "retain_reference_source", "validate_references", "validate_strings"]

_LIST_FIELDS = ("scope_rulings", "product_absorption", "acceptance_refs", "closure_evidence")
ITEM_FIELDS = frozenset(_LIST_FIELDS)
_RULING_FIELDS = {"follow_up_item", "rule", "by", "at"}
_ACCEPTANCE_FIELDS = {"source", "revision", "path", "field", "expected"}
_RESULT_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z", re.ASCII)
_CLOSURE_FIELDS = {"source", "revision", "acceptance_sha256", "target_revision", "receipt"}
_DESTINATION_REASONS = {"after": "dangling_after", "follow_up_item": "dangling_follow_up",
                        "absorption": "dangling_absorption"}
_ACTIONS = {
    "dangling_after": "File the prerequisite or correct its queue ID.",
    "dangling_follow_up": "File the follow-up or correct its queue ID.",
    "dangling_absorption": "File the implementing item or correct its queue ID.",
    "destination_not_open": "Record the disposition or point the promise to an open successor.",
    "malformed_reference": "Use a valid queue ID and the documented reference fields.",
    "unsupported_reference": "Review the structured reference and replace unknown fields.",
    "name_only": "Record the promised acceptance criterion and its scoped path on the implementing item.",
    "unresolvable_acceptance": "Reconcile the promise revision with one scoped acceptance record.",
    "closure_evidence_unavailable": "Recover closure evidence for this promise or record a live successor.",
    "invalid_closure_evidence": "Bind the receipt to the closed item revision and the scoped acceptance record.",
}


def validate_strings(value, *, require, check_key, check_text, limit, paths=False):
    require(type(value) is list and len(value) <= limit)
    for entry in value:
        if not paths:
            require(check_key(entry))
        check_text(entry, 256)
        if paths:
            require("\\" not in entry and ":" not in entry)
    require(len(set(value)) == len(value))
    if paths and value:
        try:
            team_paths.claim_paths(value)
        except team_paths.LeasePathError:
            require(False)
    return value


def validate_references(item, *, require, check_text, limit):
    """Bound stored declarations while leaving semantic errors visible to audit."""
    for field in _LIST_FIELDS:
        entries = item.get(field, [])
        require(type(entries) is list and len(entries) <= limit)
        for entry in entries:
            if type(entry) is str and field in ("scope_rulings", "product_absorption"):
                check_text(entry, empty=field == "product_absorption")
                continue
            require(type(entry) is dict and len(entry) <= 8)
            for key, value in entry.items():
                check_text(key, 64)
                if type(value) is int:
                    require(-2**63 <= value < 2**63)
                elif value is not None and type(value) is not bool:
                    check_text(value, empty=True)


def _declared(item):
    for value in item.get("after", ()):
        yield "after", "legacy", value, value, None
    for value in item.get("scope_rulings", ()):
        if type(value) is dict:
            known = "follow_up_item" in value and value.keys() <= _RULING_FIELDS
            yield "follow_up_item" if known else None, "v1", value, value.get("follow_up_item"), None
        else:
            prefix, separator, target = value.partition(":")
            if separator and prefix in ("follow_up_item", "absorbs"):
                yield "absorption" if prefix == "absorbs" else prefix, "legacy", value, target, None
    for value in item.get("product_absorption", ()):
        if type(value) is dict:
            kind = "absorption" if value.keys() <= {"target", "revision"} else None
            yield kind, "v1", value, value.get("target"), value.get("revision")
        else:
            yield "absorption", "v1", value, value, None


def _absorption_declarations(items):
    for source, row in items.items():
        for kind, _, raw, target, revision in _declared(row["item"]):
            if kind == "absorption":
                yield (target, source, revision), raw


def absorption_targets(items):
    """Keep the body named by any retained absorption declaration."""
    return {target for (target, _, _), _ in _absorption_declarations(items) if target in items}


def _valid_destination(kind, target, revision, raw, valid_key):
    return valid_key(target) and (kind != "absorption" or type(raw) is not dict or valid_key(revision))


def _destination(kind, target, revision, raw, items, completed, valid_key):
    if kind is None:
        return "unsupported", "unsupported_reference"
    if target == "-" and kind == "follow_up_item":
        return "sentinel", None
    if not _valid_destination(kind, target, revision, raw, valid_key):
        return "malformed", "malformed_reference"
    row = items.get(target)
    if row is None and target not in completed:
        return "missing", _DESTINATION_REASONS[kind]
    if row is not None and row["state"] != "done":
        return "open", None
    return ("closed" if row is not None else "compacted"), (None if kind == "after" else "destination_not_open")


def _finding(reason, detail):
    return {"code": reason.upper().replace("_", "-"), **block(reason, _ACTIONS[reason]), **detail}


def _scoped_criterion(record, scope):
    path, field = record["path"], record["field"]
    return (type(path) is str and 0 < len(path) <= 256
            and not any(char in path for char in "\\:*?[]")
            and all(part not in ("", ".", "..") for part in path.split("/"))
            and type(field) is str and len(field) <= 64 and _RESULT_FIELD.fullmatch(field) is not None
            and type(record["expected"]) in (bool, int)
            and team_paths.first_match(scope, path) is not None)


def _evidence_records(rows, field):
    for identifier, row in rows.items():
        for record in row["item"].get(field, ()):
            yield (identifier, record.get("source"), record.get("revision")), record


def _link_issue(key, record, fields, promises, valid_key):
    _, source, revision = key
    if not valid_key(source) or "revision" not in record or (revision is not None and not valid_key(revision)):
        return "invalid_link"
    if key not in promises:
        return "promise_missing"
    return "invalid_record" if record.keys() != fields else None


def _evidence_finding(state, key, record, reason, issue, valid_key):
    target, source, _ = key
    source_state, _ = _destination("after", source, None, None, state["items"], state["completed"], valid_key)
    return _finding(reason, {"item_id": target, "raw": record, "source_state": source_state, "evidence_issue": issue})


def _unique_evidence(state, records, reason, findings, valid_key):
    unique = {}
    for key, entries in records.items():
        if len(entries) == 1:
            unique[key] = entries[0]
        else:
            findings.extend(_evidence_finding(state, key, entry, reason, "ambiguous_record", valid_key)
                            for entry in entries)
    return unique


def _acceptance_index(state, queue_paths, promises, findings, valid_key):
    records, declared = {}, set()
    for key, record in _evidence_records(state["items"], "acceptance_refs"):
        if valid_key(key[1]):
            declared.add(key[:2])
        issue = _link_issue(key, record, _ACCEPTANCE_FIELDS, promises, valid_key)
        if issue is None and not _scoped_criterion(record, queue_paths[key[0]]):
            issue = "criterion_unresolved"
        if issue:
            findings.append(_evidence_finding(state, key, record, "unresolvable_acceptance", issue, valid_key))
        else:
            records.setdefault(key, []).append(record)
    return _unique_evidence(state, records, "unresolvable_acceptance", findings, valid_key), declared


def _closure_index(state, promises, acceptances, findings, valid_key):
    records = {}
    for key, record in _evidence_records(state["items"], "closure_evidence"):
        row = state["items"][key[0]]
        issue = _link_issue(key, record, _CLOSURE_FIELDS, promises, valid_key)
        if issue is None:
            if (row["state"] != "done" or record["target_revision"] != row["revision"]
                    or not valid_revision(record["acceptance_sha256"]) or not valid_key(record["receipt"])):
                issue = "invalid_receipt_binding"
            elif key not in acceptances or acceptances[key]["sha256"] != record["acceptance_sha256"]:
                issue = "acceptance_mismatch"
        if issue:
            findings.append(_evidence_finding(state, key, record, "invalid_closure_evidence", issue, valid_key))
        else:
            records.setdefault(key, []).append(record)
    return _unique_evidence(state, records, "invalid_closure_evidence", findings, valid_key)


def _evidence_index(state, queue_paths, valid_key):
    promises = {key for key, raw in _absorption_declarations(state["items"])
                if _valid_destination("absorption", key[0], key[2], raw, valid_key)}
    findings = []
    records, declared = _acceptance_index(state, queue_paths, promises, findings, valid_key)
    acceptances = {}
    for key, record in records.items():
        data = json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        acceptances[key] = {"path": record["path"], "field": record["field"], "expected": record["expected"],
                            "sha256": hashlib.sha256(data.encode("ascii")).hexdigest()}
    closures = _closure_index(state, promises, acceptances, findings, valid_key)
    for key, record in records.items():
        if state["items"][key[0]]["state"] == "done" and key not in closures:
            findings.append(_evidence_finding(state, key, record, "unresolvable_acceptance", "closure_missing", valid_key))
    return acceptances, declared, closures, findings


def _obligation(detail, key, acceptances, declared, closures):
    if detail["target_state"] == "compacted":
        detail["obligation_status"] = "closure_evidence_unavailable"
        return "closure_evidence_unavailable"
    acceptance = acceptances.get(key)
    if acceptance is None:
        reason = "unresolvable_acceptance" if key[:2] in declared else "name_only"
        detail["obligation_status"] = reason
        return reason
    detail["acceptance"] = acceptance
    if detail["target_state"] == "open":
        detail["obligation_status"] = "scoped_acceptance"
        return None
    closure = closures.get(key)
    if closure is not None:
        detail.update(obligation_status="recorded_closure", closure_receipt=closure["receipt"])
        return None
    # A criterion without a matching receipt can have been added after close.
    detail["obligation_status"] = "acceptance_unbound_at_closure"
    return "unresolvable_acceptance"


def audit_references(state, queue_paths, *, valid_key, full):
    """Project typed references and findings without consulting live paths or state."""
    items, completed = state["items"], state["completed"]
    acceptances, declared, closures, findings = _evidence_index(state, queue_paths, valid_key)
    references = []
    for identifier, row in sorted(items.items()):
        item = row["item"]
        if item.get("product_absorption") == []:
            findings.append(_finding("unresolvable_acceptance", {"item_id": identifier, "raw": [], "kind": "absorption"}))
        for kind, encoding, raw, target, revision in _declared(item):
            status, reason = _destination(kind, target, revision, raw, items, completed, valid_key)
            detail = {"item_id": identifier, "source_revision": row["revision"], "kind": kind,
                      "encoding": encoding, "raw": raw, "target_state": status}
            if valid_key(target):
                detail["target_id"] = target
            if valid_key(revision):
                detail["lesson_revision"] = revision
            if kind == "absorption" and status in ("open", "closed", "compacted"):
                obligation = _obligation(detail, (target, identifier, revision), acceptances, declared, closures)
                if obligation:
                    findings.append(_finding(obligation, detail))
            if reason:
                findings.append(_finding(reason, detail))
            if full:
                references.append(detail)
    return references, findings


def retain_reference_source(item, items, completed):
    """Keep durable evidence and promises whose destinations may still change."""
    if any(field in item for field in ("product_absorption", "acceptance_refs", "closure_evidence")):
        return True
    for kind, _, _, target, _ in _declared(item):
        if kind == "after":
            if target not in completed and items.get(target, {}).get("state") != "done":
                return True
        elif kind != "follow_up_item" or target != "-":
            return True
    return False
