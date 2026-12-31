# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Compare already-read workspace evidence. Only landing has a watermark."""
import re

from aegis_core import events, primitives, team_queue, team_source

__all__ = ["observe"]

_RECEIPT_LIMIT = 256
_LIMITS = dict(items=team_queue.MAX_ITEMS, receipts=_RECEIPT_LIMIT, events=2048, findings=2048)
_MAX_SERIAL = (1 << 63) - 1
_OPERAND = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./@+-]*")
_EFFECTS = ("before_oid", "after_oid", "journal_request_id", "marker_attempt_id")
_ITEM = ("revision", "state", "lane", "lease_expired", "expires_at")
_LANDING = ("operation_id", "subject", "before_revision")
_TRANSITIONS = {
    "add": ((None,), "queued"),
    "claim": (("queued", "claimed"), "claimed"),
    "release": (("claimed",), "queued"),
    "unclaim": (("claimed",), "queued"),
    "done": (("claimed",), "done"),
}
_MISSING = ("event_offset", "workspace_binding", "grant", "original_attempt", "generation",
            "independent_effect", "duty_owner", "due_clear", "verifier_output", "window_forecast")
_ACTIONS = {
    "invalid_limits": "Supply positive integer limits within the observation ceilings.",
    "observation_limit": "Supply a bounded observation.",
    "disk_unknown": "Measure workspace free space again.",
    "below_floor": "Free space to meet the workspace floor.",
    "effect_ids_missing": "Obtain the effect identifiers.",
    "effect_unresolved": "Reconcile the unknown effect.",
    "intent_pending": "Check the pending reservation.",
    "event_offset": "Obtain a durable event position.",
    "workspace_binding": "Confirm the workspace of each feed.",
    "grant": "Check the original grant.",
    "original_attempt": "Locate the originating attempt.",
    "generation": "Confirm the applicable generation.",
    "independent_effect": "Seek an independent effect observation.",
    "duty_owner": "Identify the duty owner.",
    "due_clear": "Verify duty deadlines and clearance.",
    "verifier_output": "Obtain the verifier output.",
    "window_forecast": "Measure coverage for the remaining window.",
    "source_page": "Supply a source page reference.",
    "cursor_conflict": "Reconcile the cursor with live landing history.",
    "shared_evidence": "Restore the full audit, live landing status and readable event feed.",
    "incomplete_source": "Reconcile missing entries in the event log.",
    "evidence_gaps": "Review the evidence gaps before acting.",
    "malformed_record": "Replace this malformed record.",
    "finding_unpaired": "Reconcile this finding with the full audit.",
    "unclaim_fields_unavailable": "Check the former holder against the unclaim receipt.",
    "event_missing": "Locate evidence for this revision.",
    "event_duplicate": "Reconcile repeated events for this revision.",
    "event_mismatch": "Compare the transition with the stored claim.",
}


def _gap(source, index, reason):
    return dict(source=source, index=index, reason=reason, next_action=_ACTIONS[reason])


def _fields(record, fields):
    return {name: record[name] for name in fields}


def _expiry(value):
    return type(value) is int and 0 <= value <= 4102531200


def _valid_item(item):
    if type(item) is not dict or not team_queue.valid_key(item.get("id")):
        return False
    state, expired = item.get("state"), item.get("lease_expired")
    if (not team_queue.valid_revision(item.get("revision")) or type(expired) is not bool
            or type(state) is not str or state not in ("queued", "claimed", "done")
            or (expired and state != "queued")):
        return False
    lane, expiry = item.get("lane", ""), item.get("expires_at", "")
    if state == "queued" and not expired:
        return lane is None and expiry is None
    if state == "done":
        return (lane is None or team_queue.valid_lane(lane)) and (expiry is None or _expiry(expiry))
    return team_queue.valid_lane(lane) and _expiry(expiry)


def _literal(value, expected):
    return type(value) is str and len(value) == len(expected) and value == expected


def _valid_audit(audit):
    if (audit.get("refused") is not False or not _literal(audit.get("status"), "done")
            or not _literal(audit.get("schema"), "aegis.team.queue.audit/v1")
            or not _literal(audit.get("view", "full"), "full")):
        return False
    seen = set()
    for item in audit["items"]:
        if not _valid_item(item) or item["id"] in seen:
            return False
        seen.add(item["id"])
    return True


def _operand(value):
    if type(value) is not str or not 0 < len(value) <= 128 or not _OPERAND.fullmatch(value):
        return False
    clean = primitives.sanitize_display(value, max_len=None)
    return clean == value and primitives.redact_display_secrets(clean, limit=128) == value


def _oid(value):
    return type(value) is str and len(value) == 40 and re.fullmatch("[0-9a-f]{40}", value) is not None


def _effects(fields):
    if type(fields) is not dict or len(fields) > len(_EFFECTS):
        return False
    for key, value in fields.items():
        if type(key) is not str or key not in _EFFECTS or not _operand(value):
            return False
        if key.endswith("_oid") and not (_oid(value) or team_queue.valid_revision(value)):
            return False
    return True


def _serial(value):
    if team_queue.valid_revision(value):
        number = int(value, 16)
        if number <= _MAX_SERIAL:
            return number
    return None


def _landing_window(landing):
    """Check every pair against the live base, including the final half pair."""
    serial = _serial(landing.get("revision"))
    if (not _literal(landing.get("status"), "status") or landing.get("refused") is not False
            or serial is None or "intent" not in landing or "checkpoint" not in landing):
        return None
    receipts, pending = landing["receipts"], landing["intent"] is not None
    base = serial - 2 * len(receipts) - pending
    checkpoint = landing["checkpoint"]
    if (base < 0 or base % (2 * _RECEIPT_LIMIT) or len(receipts) + pending > _RECEIPT_LIMIT
            or (checkpoint is not None if base == 0 else not team_queue.valid_revision(checkpoint))):
        return None
    seen, blocked = set(), set()
    for i in range(len(receipts) + pending):
        before = base + 2 * i
        intent = i == len(receipts)
        record = landing["intent"] if intent else receipts[i]
        if type(record) is not dict:
            return None
        operation, subject = record.get("operation_id"), record.get("subject")
        if (not _operand(operation) or not _operand(subject) or operation in seen or subject in blocked
                or _serial(record.get("before_revision")) != before):
            return None
        seen.add(operation)
        if intent:
            if before + 2 > _MAX_SERIAL or _serial(record.get("reservation_revision")) != serial:
                return None
            continue
        outcome = record.get("outcome")
        if (_serial(record.get("after_revision")) != before + 2 or not _effects(record.get("effect_ids"))
                or type(outcome) is not str or outcome not in ("done", "not_applied", "set_aside", "unknown")):
            return None
        if outcome == "unknown":
            blocked.add(subject)
    return base, serial


def _valid_event(event, detail):
    if type(detail) is not dict or detail.get("queue") is not True:
        return False
    action, ts = detail.get("action"), event.get("ts")
    if not (type(action) is str and len(action) <= 7 and action in _TRANSITIONS
            and _literal(event.get("result"), "queue_" + action)
            and _literal(event.get("event"), "lease_claimed")
            and type(event.get("v")) is int and event["v"] == 1
            and type(ts) is str and len(ts) <= 20 and primitives.parse_utc(ts) is not None
            and team_queue.valid_key(detail.get("item_id"))
            and team_queue.valid_revision(detail.get("to_revision"))):
        return False
    origins, target = _TRANSITIONS[action]
    origin = detail.get("from_state", "")
    if ((origin is not None and type(origin) is not str) or origin not in origins
            or not _literal(detail.get("to_state"), target)):
        return False
    if action == "add":
        if detail.get("from_revision", "") is not None:
            return False
    elif not team_queue.valid_revision(detail.get("from_revision")):
        return False
    if action == "unclaim":
        return team_queue.valid_lane(detail.get("lane")) and "to_holder" not in detail and "expires_at" not in detail
    if target == "claimed":
        return team_queue.valid_lane(detail.get("to_holder")) and _expiry(detail.get("expires_at"))
    return detail.get("to_holder", "") is None and detail.get("expires_at", "") is None


def _index(rows, malformed):
    index = {}
    for position, event in enumerate(rows):
        result = event.get("result") if type(event) is dict else None
        detail = event.get("detail") if type(event) is dict else None
        if type(result) is str and result and len(result) <= 64:
            if result == "queue_compact":
                continue
            if not result.startswith("queue_") and type(detail) is dict and "queue" not in detail:
                continue
        if not _valid_event(event, detail):
            malformed.append(_gap("source", position, "malformed_record"))
            continue
        key = (detail["item_id"], detail["to_revision"])
        index.setdefault(key, []).append((position, event))
    return index


def _comparison(item, hits):
    if not hits:
        return "missing"
    if len(hits) > 1:
        return "duplicate"
    detail = hits[0][1]["detail"]
    stored = "claimed" if item["lease_expired"] else item["state"]
    if detail["to_state"] != stored:
        return "mismatch"
    if detail["to_state"] == "claimed" and (
            detail["to_holder"] != item["lane"] or detail["expires_at"] != item["expires_at"]):
        return "mismatch"
    return "match"


def _queue(items, index, gaps):
    rows, unavailable = [], set()
    for position, item in enumerate(items):
        key = (item["id"], item["revision"])
        hits = index.get(key, [])
        comparison = _comparison(item, hits)
        if comparison != "match":
            gaps.append(_gap("audit", position, "event_" + comparison))
        event = hits[0][1] if len(hits) == 1 else {}
        detail = event.get("detail", {})
        if detail.get("action") == "unclaim":
            unavailable.add(hits[0][0])
        rows.append(dict(kind="queue", source="audit", index=position, subject=item["id"],
                         **_fields(item, _ITEM), comparison=comparison, findings=[],
                         event_indices=[i for i, _ in hits], action=detail.get("action"),
                         from_revision=detail.get("from_revision"), ts=event.get("ts")))
    gaps.extend(_gap("source", i, "unclaim_fields_unavailable") for i in sorted(unavailable))
    return rows


def _findings(records, rows, gaps):
    by_id = {row["subject"]: row["findings"] for row in rows}
    seen = set()
    for i, record in enumerate(records):
        if type(record) is not dict or not all(team_queue.valid_key(record.get(k))
                                               for k in ("item_id", "code", "reason")):
            gaps.append(_gap("findings", i, "malformed_record"))
            continue
        key = record["item_id"], record["code"], record["reason"]
        subject, code, reason = key
        if subject not in by_id:
            gaps.append(_gap("findings", i, "finding_unpaired"))
        elif key not in seen:
            by_id[subject].append(dict(index=i, code=code, reason=reason))
            seen.add(key)


def _receipts(landing, gaps):
    rows = []
    for position, record in enumerate(landing["receipts"]):
        unresolved = record["outcome"] == "unknown"
        if unresolved:
            gaps.append(_gap("landing", position, "effect_unresolved"))
        elif record["outcome"] == "done" and not record["effect_ids"]:
            gaps.append(_gap("landing", position, "effect_ids_missing"))
        rows.append(dict(kind="landing", source="landing", index=position,
                         **_fields(record, _LANDING), after_revision=record["after_revision"],
                         outcome=record["outcome"], effect_ids=dict(record["effect_ids"]), unresolved=unresolved))
    intent = landing["intent"]
    if intent is not None:
        rows.append(dict(kind="intent", source="landing", index=None, **_fields(intent, _LANDING),
                         reservation_revision=intent["reservation_revision"], unresolved=True))
        gaps.append(_gap("landing", None, "intent_pending"))
    return rows


def _unknown():
    return dict(state="unknown", free_bytes=None, floor_mib=None)


def _capacity(disk, gaps):
    if type(disk) is dict:
        free, floor = disk.get("free_bytes"), disk.get("floor_mib")
        if (type(free) is int and 0 <= free < 2**93
                and type(floor) is int and 0 <= floor <= _MAX_SERIAL):
            state = "healthy" if free >= floor * 1024 * 1024 else "below_floor"
            if type(disk.get("state")) is str and disk["state"] == state:
                if state == "below_floor":
                    gaps.append(_gap("disk", None, state))
                return dict(state=state, free_bytes=free, floor_mib=floor)
    gaps.append(_gap("disk", None, "disk_unknown"))
    return _unknown()


def _line_number(value):
    return type(value) is int and 1 <= value <= team_source.MAX_BLOB_BYTES


def _page(page):
    if type(page) is not dict or not _oid(page.get("commit")) or not _oid(page.get("blob")):
        return None
    start, cut, following = page.get("start_line"), page.get("cut_lines"), page.get("next_start_line")
    if (not _line_number(start) or type(cut) is not list or len(cut) > team_source.MAX_SHOW_LINES
            or not all(_line_number(line) for line in cut)
            or (following is not None and (not _line_number(following) or following <= start))):
        return None
    return dict(kind="page", source="page", index=None, commit=page["commit"], blob=page["blob"],
                partial=start > 1 or bool(cut) or following is not None)


def _refuse(reason):
    return dict(refused=True, reason=reason, next_action=_ACTIONS[reason],
                rows=[], gaps=[], source_cursor=None, capacity=_unknown())


def _loss(source):
    counts = dict(skipped=source.skipped, malformed=source.malformed, unknown_version=source.unknown_version)
    if (source.error is not None or type(source.torn_tail) is not bool
            or any(type(n) is not int or not 0 <= n < 2**63 for n in counts.values())):
        return None
    return dict(counts, torn_tail=source.torn_tail)


def _valid_limits(limits):
    if type(limits) is not dict or len(limits) > len(_LIMITS):
        return False
    return all(type(key) is str and len(key) <= 8 and key in _LIMITS
               and type(n) is int and 0 < n <= _LIMITS[key] for key, n in limits.items())


def _valid_cursor(cursor):
    return (type(cursor) is dict and len(cursor) == 2 and "checkpoint" in cursor
            and _serial(cursor.get("revision")) is not None
            and (cursor["checkpoint"] is None or team_queue.valid_revision(cursor["checkpoint"])))


def observe(snapshot, cursor=None):
    """Recompute all rows from one stable, already-read workspace snapshot.

    A cursor covers only the live landing window. The caller must start
    afresh when changing workspaces. Evidence gaps confer no authority.
    """
    if type(snapshot) is not dict:
        return _refuse("shared_evidence")
    limits = snapshot.get("limits", {})
    if not _valid_limits(limits):
        return _refuse("invalid_limits")
    if cursor is not None and not _valid_cursor(cursor):
        return _refuse("cursor_conflict")
    audit, source, landing = snapshot.get("audit"), snapshot.get("source"), snapshot.get("landing")
    if type(audit) is not dict or type(source) is not events.EventsRead or type(landing) is not dict:
        return _refuse("shared_evidence")
    lists = dict(items=audit.get("items"), receipts=landing.get("receipts"),
                 events=source.rows, findings=audit.get("findings"))
    if any(type(records) is not list for records in lists.values()):
        return _refuse("shared_evidence")
    if any(len(records) > limits.get(key, _LIMITS[key]) for key, records in lists.items()):
        return _refuse("observation_limit")
    if not _valid_audit(audit):
        return _refuse("shared_evidence")
    window = _landing_window(landing)
    if window is None:
        return _refuse("shared_evidence")
    counts = _loss(source)
    if counts is None:
        return _refuse("shared_evidence")
    base, serial = window
    if cursor is not None and (cursor["checkpoint"] != landing["checkpoint"]
                               or not base <= _serial(cursor["revision"]) <= serial):
        return _refuse("cursor_conflict")
    gaps, malformed = [], []
    rows = _queue(audit["items"], _index(source.rows, malformed), gaps)
    gaps.extend(malformed)
    if any(counts.values()):
        gaps.append(dict(_gap("source", None, "incomplete_source"), counts=counts))
    _findings(audit["findings"], rows, gaps)
    rows.extend(_receipts(landing, gaps))
    capacity = _capacity(snapshot.get("disk"), gaps)
    if snapshot.get("page") is not None:
        page = _page(snapshot["page"])
        if page is None:
            gaps.append(_gap("page", None, "malformed_record"))
        else:
            rows.append(page)
    gaps.extend(_gap("observer", None, reason) for reason in _MISSING)
    if snapshot.get("page") is None:
        gaps.append(_gap("observer", None, "source_page"))
    return dict(refused=False, reason="evidence_gaps", next_action=_ACTIONS["evidence_gaps"],
                rows=rows, gaps=gaps, source_cursor=_fields(landing, ("revision", "checkpoint")),
                capacity=capacity)
