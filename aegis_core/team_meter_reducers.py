"""Pure turn accounting for bounded, timestamped host transcript records."""
from datetime import datetime
from itertools import chain

__all__ = ["InvalidRecord", "moment", "span", "codex_turns", "claude_turns"]


class InvalidRecord(ValueError):
    """An event kind is a structured value where a scalar is expected."""


def moment(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def span(start, end):
    start, end = moment(start), moment(end)
    if (start.tzinfo is None) != (end.tzinfo is None):
        raise ValueError("mixed timestamp awareness")
    return max(0.0, (end - start).total_seconds())


def codex_turns(records):
    active, turns, unknown = 0.0, 0, []
    started = started_turn = last = None
    for record in records:
        payload = record.get("payload") if record.get("type") == "event_msg" else None
        kind = payload.get("type") if isinstance(payload, dict) else None
        if type(kind) in (list, dict):
            raise InvalidRecord("event kind must be scalar")
        if kind == "task_started":
            if started is not None:
                unknown.append({"started_at": started, "last_record_at": last})
            started = record["timestamp"]
            turn_id = payload.get("turn_id")
            started_turn = turn_id if type(turn_id) is str else None
        elif (kind in ("task_complete", "turn_aborted") and started is not None
              and (started_turn is None or payload.get("turn_id") in (None, started_turn))):
            active += span(started, record["timestamp"])
            turns += 1
            started = started_turn = None
        last = record["timestamp"]
    open_turn = started is not None
    if open_turn:
        unknown.append({"started_at": started, "last_record_at": last})
    return active, turns, unknown, open_turn


def _claude_prompt(record):
    if record.get("type") != "user" or record.get("isMeta"):
        return False
    message = record.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if isinstance(content, str):
        return True
    return isinstance(content, list) and any(isinstance(part, dict) and part.get("type") == "text" for part in content)


def claude_turns(records):
    active, turns, unknown = 0.0, 0, []
    started = last = None
    replied = open_turn = False
    for record in chain(records, (None,)):
        if record is None or _claude_prompt(record):
            if started is not None:
                if replied:
                    active += span(started, last)
                    turns += 1
                else:
                    unknown.append({"started_at": started, "last_record_at": last})
                    open_turn = record is None
            if record is not None:
                started, last, replied = record["timestamp"], record["timestamp"], False
            continue
        if started is not None and record.get("type") in ("assistant", "user"):
            last = record["timestamp"]
            replied = replied or record.get("type") == "assistant"
    return active, turns, unknown, open_turn
