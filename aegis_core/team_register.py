# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Immutable team register: one file per record, and views derived on each read.

A record is written once and is never changed. Nothing about a state is stored.
This part does not check a signature, so every decision stays pending. A stored
secret cannot be taken back, so text that the redaction rule would change is
refused, including an ordinary sentence such as "The API key is rotated every
90 days." A secret is replaced by the word REDACTED without brackets. In an
ordinary sentence the word after "is" is replaced in the same way, and source
names the place of the full text. "The API key is REDACTED every 90 days." can
be stored. The square-bracket form cannot. Removing a record file that no
other record names shows only in Git history. A person with write access to
the repository can write a well-formed record with false words.
"""

import hashlib
import json
import os
import re
import stat

from aegis_core import primitives, storage
from aegis_core.redaction import redact_command_secrets
from aegis_core.storage_confined import ConfinedFile
from aegis_core.workspace.layout import AEGIS_DIRNAME


__all__ = ["MAX_RECORD_BYTES", "MAX_RECORDS", "MAX_TOTAL_BYTES", "add", "audit", "view"]

MAX_RECORD_BYTES = 131072
MAX_RECORDS = 10000
MAX_TOTAL_BYTES = 67108864

_SOURCE = "aegis team register"
_SCHEMA = "aegis.team.register.record/v1"
_MAX_CLOCK = 4102444800
_PROBE = (AEGIS_DIRNAME, "team", "register", "probe")
_CHANGED = object()
_ID = re.compile(r"^[dq]-[0-9a-f]{32}\Z")
_RECORD_NAME = re.compile(r"^[dq]-[0-9a-f]{32}\.json\Z")
_LICENCE = re.compile(r"^[dq]-[0-9a-f]{32}\.json\.license\Z")
_DECISION = {"type", "subject", "words", "source", "needed_actor", "supersedes", "answers", "signatures"}
_QUESTION = {"type", "subject", "words", "source", "needed_actor", "supersedes", "about"}
_ROLES = ("owner", "coordinator", "lane")
_HEX = "0123456789abcdef"
_HOLD = {
    "register_missing", "unreadable_record", "unknown_schema", "id_mismatch",
    "foreign_entry", "dangling_supersedes", "supersede_conflict", "register_too_large",
    "unsupported_platform", "unsafe_store", "read_failed", "busy",
}
_EXIT2 = {"invalid_request", "invalid_text", "credential_like_text"}
_RANK = {"unsafe_store": 0, "read_failed": 1, "unreadable_record": 4, "unknown_schema": 5, "id_mismatch": 6}
_NEXT = {
    "unsupported_platform": "Use a platform supporting descriptor-relative no-follow file operations.",
    "credential_like_text": (
        "Replace a secret with the word REDACTED without brackets. In an ordinary "
        'sentence, replace the word after "is" in the same way, and name the place of '
        "the full text in source."
    ),
    "write_failed": "Repeat the same call; it finds the record or writes it.",
    "invalid_request": "Send a decision or question with the documented fields and a whole clock from 0 to 4102444800, or a view named policy, questions, governance or all.",
    "invalid_text": "Remove disallowed characters and stay inside each text length limit.",
    "register_missing": "Record the first decision or question; a view needs at least one record.",
    "unreadable_record": "Replace the unreadable record file with the original recorded bytes.",
    "unknown_schema": "Read the register with the Aegis version that wrote the record, or restore the recorded file from Git history.",
    "id_mismatch": "Restore the register folder from Git history; do not rename or edit a record.",
    "foreign_entry": "Remove the register-folder name that is not a record file.",
    "dangling_supersedes": "Restore every record named by supersedes, with the same type, before using the register.",
    "supersede_conflict": "Record one new item that supersedes every listed end; repeat while the hold stays.",
    "register_too_large": "Keep the register within the record count and the total byte limit.",
    "unsafe_store": "Replace the link, pipe or folder with a regular record file, and replace anything else in the place of the register folder with the folder.",
    "read_failed": "Retry the read when the register folder can be listed again and every record file can be read.",
    "busy": "Retry after the register listing stops changing or when no other command uses the workspace.",
    "already_superseded": "Name the current end instead of a record that already has a successor.",
    "already_answered": "Supersede the current answer in the same decision, or leave the question unchanged.",
    "unknown_record": "Name a record of the required type that is already in the register.",
}


def _clock_ok(now):
    return type(now) is int and 0 <= now <= _MAX_CLOCK


def _moment(now):
    if now is None or _clock_ok(now):
        return now
    return 0


def _cap(checked):
    return sorted({item for item in checked if type(item) is str})[:16]


def _done(kind, now):
    head = primitives.envelope(_SOURCE, {}, schema="aegis.team.register.%s/v1" % kind, now=now)
    head["refused"] = False
    head["status"] = "done"
    head["exit_code"] = 0
    return head


def _fail(kind, reason, now, checked=()):
    head = primitives.envelope(
        _SOURCE, {}, schema="aegis.team.register.%s/v1" % kind, now=_moment(now))
    head["refused"] = True
    head["status"] = "hold" if reason in _HOLD else "refused"
    head["exit_code"] = 2 if reason in _EXIT2 else 1
    head["reason"] = reason
    head["next_action"] = _NEXT[reason]
    head["records"] = _cap(checked)
    return head


def _prepare(kind, now):
    if not storage.confined_descriptor_supported():
        return _fail(kind, "unsupported_platform", now)
    if now is not None and not _clock_ok(now):
        return _fail(kind, "invalid_request", 0)
    return None


def _bad(value, single):
    for char in value:
        code = ord(char)
        if code in (9, 10):
            if single:
                return True
            continue
        if code <= 31 or 127 <= code <= 159:
            return True
        if code in (0x2028, 0x2029) or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            return True
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _hex(value, size):
    if type(value) is not str or len(value) != size:
        return False
    for char in value:
        if char not in _HEX:
            return False
    return True


def _text(value, single, limit, low, secrets):
    if type(value) is not str:
        return "invalid_request"
    if len(value) < low or len(value) > limit or _bad(value, single):
        return "invalid_text"
    if secrets and redact_command_secrets(value) != value:
        return "credential_like_text"
    return None


def _subject(value, secrets):
    if type(value) is not dict or "ref" not in value or not set(value) <= {"ref", "sha256"}:
        return None, "invalid_request"
    reason = _text(value["ref"], True, 512, 1, secrets)
    if reason:
        return None, reason
    subject = {"ref": value["ref"]}
    if "sha256" not in value:
        return subject, None
    reason = _text(value["sha256"], True, 64, 1, secrets)
    if reason:
        return None, reason
    if not _hex(value["sha256"], 64):
        return None, "invalid_request"
    subject["sha256"] = value["sha256"]
    return subject, None


def _sources(value, secrets):
    if type(value) is not list or not 1 <= len(value) <= 16:
        return None, "invalid_request"
    built = []
    for item in value:
        subject, reason = _subject(item, secrets)
        if reason:
            return None, reason
        if subject in built:
            return None, "invalid_request"
        built.append(subject)
    return built, None


def _ids(value):
    if type(value) is not list or not 1 <= len(value) <= 16:
        return "invalid_request"
    seen = []
    for item in value:
        if type(item) is not str or _ID.fullmatch(item) is None or item in seen:
            return "invalid_request"
        seen.append(item)
    return None


def _sigs(value):
    if type(value) is not list or not 1 <= len(value) <= 16:
        return "invalid_request"
    seen = []
    for item in value:
        if type(item) is not str or len(item) not in (40, 64) or not _hex(item, len(item)) or item in seen:
            return "invalid_request"
        seen.append(item)
    return None


def _body_from(value, kind, secrets):
    subject, reason = _subject(value.get("subject"), secrets)
    if reason:
        return reason
    reason = _text(value.get("words"), False, 16384, 1, secrets)
    if reason:
        return reason
    source, reason = _sources(value.get("source"), secrets)
    if reason:
        return reason
    body = {"type": kind, "subject": subject, "words": value["words"], "source": source}
    if kind == "question" and "needed_actor" not in value:
        return "invalid_request"
    if "needed_actor" in value:
        actor = value["needed_actor"]
        if type(actor) is not str or actor not in _ROLES or _bad(actor, True):
            return "invalid_request"
        body["needed_actor"] = actor
    for key in ("supersedes", "answers"):
        if key in value:
            reason = _ids(value[key])
            if reason:
                return reason
            body[key] = list(value[key])
    if "about" in value:
        about = value["about"]
        if type(about) is not str or _ID.fullmatch(about) is None:
            return "invalid_request"
        body["about"] = about
    if "signatures" in value:
        reason = _sigs(value["signatures"])
        if reason:
            return reason
        body["signatures"] = list(value["signatures"])
    return body


def _request(value):
    if type(value) is not dict:
        return "invalid_request"
    if "schema" in value or "id" in value or "recorded_at" in value:
        return "invalid_request"
    kind = value.get("type")
    if kind not in ("decision", "question"):
        return "invalid_request"
    allowed = _DECISION if kind == "decision" else _QUESTION
    if not set(value) <= allowed:
        return "invalid_request"
    return _body_from(value, kind, True)


def _time_ok(value):
    if type(value) is not str:
        return False
    parsed = primitives.parse_utc(value)
    if parsed is None:
        return False
    return primitives.utc_stamp(parsed) == value


def _stored_ok(value):
    kind = value.get("type")
    if kind not in ("decision", "question"):
        return False
    allowed = set(_DECISION if kind == "decision" else _QUESTION)
    allowed.update(("schema", "recorded_at"))
    required = {"schema", "type", "recorded_at", "subject", "words", "source"}
    if not required <= set(value) or not set(value) <= allowed or not _time_ok(value.get("recorded_at")):
        return False
    return type(_body_from(value, kind, False)) is dict


def _record_id(record):
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(payload.encode("ascii")).hexdigest()[:32]
    prefix = "d" if record.get("type") == "decision" else "q"
    return "%s-%s" % (prefix, digest)


def _names(fd):
    """Every entry name, or None once there are more than a register may hold."""
    found, records = [], 0
    with os.scandir(fd) as listing:
        for entry in listing:
            found.append(entry.name)
            records += _RECORD_NAME.fullmatch(entry.name) is not None
            if records > MAX_RECORDS or len(found) > 3 * MAX_RECORDS:
                return None
    return found


def _sync_folder(fd):
    # The first publication can fail on this same folder flush after the file is linked.
    os.fsync(fd)


def _blank():
    return {
        "hold": None,
        "checked": [],
        "records": {},
        "total": 0,
        "states": {},
        "actors": {},
        "direct": {},
        "about_by": {},
        "answered_by": {},
        "answer_records": {},
        "answer_approval": {},
        "findings": [],
    }


def _hold_snap(reason, checked=()):
    snap = _blank()
    snap["hold"] = reason
    snap["checked"] = list(checked)
    return snap


def _open_hold(error):
    if error.reason == "missing":
        return _hold_snap("register_missing")
    if error.reason == "unsafe":
        return _hold_snap("unsafe_store")
    if error.reason == "unsupported":
        return _hold_snap("unsupported_platform")
    return _hold_snap("read_failed")


def _classify(names):
    records = []
    foreign = []
    for name in names:
        if name[:1] == ".":
            continue
        if _LICENCE.fullmatch(name):
            continue
        if _RECORD_NAME.fullmatch(name):
            records.append(name)
        else:
            foreign.append(name)
    return records, foreign


def _mark(info):
    return info.st_dev, info.st_ino, info.st_mode, storage.file_generation(
        info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _stat_names(fd, names, marks):
    sizes = {}
    unsafe = []
    failed = []
    for name in names:
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return "changed", None
        except OSError:
            failed.append(name[:-5])
            continue
        marks[name] = _mark(info)
        if stat.S_ISREG(info.st_mode):
            sizes[name] = info.st_size
        else:
            unsafe.append(name[:-5])
    if unsafe:
        return "unsafe_store", unsafe
    if failed:
        return "read_failed", failed
    return "sizes", sizes


def _parse_one(fd, name, stem):
    try:
        raw = ConfinedFile(fd, name).read_bytes(MAX_RECORD_BYTES)
    except storage.ConfinedFileError as error:
        if error.reason == "missing":
            return _CHANGED
        if error.reason == "too_large":
            return "unreadable_record"
        if error.reason == "unsafe":
            return "unsafe_store"
        return "read_failed"
    except OSError:
        return "read_failed"
    try:
        text = primitives.json_preflight(
            raw, max_bytes=MAX_RECORD_BYTES, max_depth=32, max_nodes=4096,
            max_items=4096, max_string=MAX_RECORD_BYTES)
        value = primitives.strict_loads(text)
    except RecursionError:
        return "unreadable_record"
    except ValueError:
        return "unreadable_record"
    if type(value) is not dict:
        return "unreadable_record"
    if value.get("schema") != _SCHEMA:
        return "unknown_schema"
    if not _stored_ok(value):
        return "unreadable_record"
    if _record_id(value) != stem:
        return "id_mismatch"
    return value


def _parse_all(fd, sizes):
    best = None
    checked = []
    parsed = {}
    for name, size in sizes.items():
        stem = name[:-5]
        if size > MAX_RECORD_BYTES:
            outcome = "unreadable_record"
        else:
            outcome = _parse_one(fd, name, stem)
        if outcome is _CHANGED:
            return _CHANGED
        if type(outcome) is dict:
            parsed[stem] = outcome
            continue
        if best is None or _RANK[outcome] < _RANK[best]:
            best = outcome
            checked = [stem]
        elif _RANK[outcome] == _RANK[best]:
            checked.append(stem)
    if best is not None:
        return _hold_snap(best, checked)
    snap = _blank()
    snap["records"] = parsed
    snap["total"] = sum(sizes.values())
    _derive(snap)
    return snap


def _inspect(fd, names, marks):
    records, foreign = _classify(names)
    kind, payload = _stat_names(fd, records, marks)
    if kind == "changed":
        return _CHANGED
    if kind in ("unsafe_store", "read_failed"):
        return _hold_snap(kind, payload)
    if sum(payload.values()) > MAX_TOTAL_BYTES:
        return _hold_snap("register_too_large", [name[:-5] for name in records])
    if foreign:
        return _hold_snap("foreign_entry")
    if not records:
        return _hold_snap("register_missing")
    return _parse_all(fd, payload)


def _second(root, first, names_first, marks):
    """Whether the folder, its names or one of the records changed since the first look."""
    try:
        with storage.confined_file(root, _PROBE) as again:
            second, names_second = os.fstat(again.parent_fd), _names(again.parent_fd)
            if (second.st_dev, second.st_ino) != (first.st_dev, first.st_ino):
                return True
            return names_second is None or set(names_second) != set(names_first) or any(
                _mark(os.stat(name, dir_fd=again.parent_fd, follow_symlinks=False)) != mark
                for name, mark in marks.items())
    except FileNotFoundError:
        return True
    except storage.ConfinedFileError as error:
        if error.reason == "missing":
            return True
        raise


def _attempt(root):
    try:
        with storage.confined_file(root, _PROBE) as directory:
            first = os.fstat(directory.parent_fd)
            names_first, marks = _names(directory.parent_fd), {}
            if names_first is None:
                return _hold_snap("register_too_large")
            outcome = _inspect(directory.parent_fd, names_first, marks)
            changed = _second(root, first, names_first, marks)
        if changed or outcome is _CHANGED:
            return _CHANGED
        return outcome
    except storage.ConfinedFileError as error:
        return _open_hold(error)
    except OSError:
        return _hold_snap("read_failed")


def _load(root):
    for _index in range(3):
        outcome = _attempt(root)
        if outcome is not _CHANGED:
            return outcome
    return _hold_snap("busy")


def _successors(snap):
    records = snap["records"]
    succ = {rid: [] for rid in records}
    dangling = set()
    for rid, record in records.items():
        for target in record.get("supersedes", ()):
            other = records.get(target)
            if other is None or other.get("type") != record.get("type"):
                dangling.add(target)
            else:
                succ[target].append(rid)
    if dangling:
        return sorted(dangling)
    for followers in succ.values():
        followers.sort()
    snap["direct"] = succ
    return []


def _fill_ends(snap):
    records, succ = snap["records"], snap["direct"]
    remaining = {rid: len(succ[rid]) for rid in records}
    queue = [rid for rid in records if not remaining[rid]]
    rep, multi, index = {}, set(), 0
    while index < len(queue):
        rid = queue[index]
        index += 1
        followers = succ[rid]
        seen = {rep[item] for item in followers if item in rep}
        if followers and (len(seen) != 1 or any(item in multi for item in followers)):
            multi.add(rid)
        elif followers:
            rep[rid] = next(iter(seen))
        else:
            rep[rid] = rid
        for older in records[rid].get("supersedes", ()):
            if older in remaining:
                remaining[older] -= 1
                if not remaining[older]:
                    queue.append(older)
    # A circle cannot arise: a record id hashes the ids it names, and the reader compares both.
    snap["rep"] = rep
    snap["multi"] = multi


def _span(snap, seeds, backward, limit=None):
    records, succ = snap["records"], snap["direct"]
    seen, stack = set(), list(seeds)
    while stack:
        rid = stack.pop()
        if rid in seen or rid not in records or (limit is not None and rid not in limit):
            continue
        seen.add(rid)
        links = records[rid].get("supersedes", ()) if backward else succ.get(rid, ())
        stack.extend(item for item in links if item in records and (limit is None or item in limit))
    return seen


def _ends_from(snap, roots):
    return [rid for rid in _span(snap, roots, False) if not snap["direct"].get(rid)]


def _fill_actors(snap):
    records = snap["records"]
    incoming = {rid: 0 for rid in records}
    for rid, record in records.items():
        for older in record.get("supersedes", ()):
            if older in records:
                incoming[rid] += 1
    queue = [rid for rid in records if incoming[rid] == 0]
    actors = {}
    index = 0
    while index < len(queue):
        rid = queue[index]
        index += 1
        names = set()
        own = records[rid].get("needed_actor")
        if type(own) is str:
            names.add(own)
        for older in records[rid].get("supersedes", ()):
            if older in actors:
                names.update(actors[older])
        actors[rid] = names
        for newer in snap["direct"][rid]:
            incoming[newer] -= 1
            if incoming[newer] == 0:
                queue.append(newer)
    snap["actors"] = actors


def _note_about(snap, findings):
    records = snap["records"]
    about_by = {rid: [] for rid in records}
    for rid, record in records.items():
        if record.get("type") != "question" or "about" not in record:
            continue
        target = record["about"]
        if target not in records:
            findings.append({"finding": "dangling_about", "record": rid, "target": target})
        else:
            about_by[target].append(rid)
    for rid in about_by:
        about_by[rid].sort()
    snap["about_by"] = about_by


def _note_answers(snap, findings):
    records = snap["records"]
    answer_records = {}
    for rid, record in records.items():
        if record.get("type") != "decision":
            continue
        for target in record.get("answers", ()):
            other = records.get(target)
            if other is None or other.get("type") != "question":
                findings.append({"finding": "dangling_answers", "record": rid, "target": target})
            else:
                answer_records.setdefault(target, []).append(rid)
    for target in answer_records:
        answer_records[target].sort()
    snap["answer_records"] = answer_records
    return answer_records


def _close_answers(snap, findings, answer_records):
    answered_by = {}
    answer_approval = {}
    multi = snap["multi"]
    for rid, record in snap["records"].items():
        if record.get("type") != "question":
            continue
        decisions = answer_records.get(rid, ())
        blocked = any(item in multi for item in decisions)
        reps = set() if blocked else {snap["rep"].get(item, item) for item in decisions}
        if len(reps) == 1:
            answered_by[rid] = next(iter(reps))
            answer_approval[rid] = "pending"
            continue
        answered_by[rid] = None
        answer_approval[rid] = None
        if blocked or len(reps) < 2:
            continue
        for target in sorted(reps):
            findings.append({"finding": "answer_conflict", "record": rid, "target": target})
    snap["answered_by"] = answered_by
    snap["answer_approval"] = answer_approval


def _finding_key(item):
    return item["finding"], item["record"], item["target"]


def _fill_answers(snap):
    findings = []
    _note_about(snap, findings)
    answer_records = _note_answers(snap, findings)
    _close_answers(snap, findings, answer_records)
    findings.sort(key=_finding_key)
    snap["findings"] = findings


def _fill_states(snap):
    states = {}
    for rid, record in snap["records"].items():
        if snap["direct"].get(rid):
            states[rid] = "superseded"
        elif record.get("type") == "decision":
            states[rid] = "current"
        elif snap["answered_by"].get(rid):
            states[rid] = "answered"
        else:
            states[rid] = "open"
    snap["states"] = states


def _mark_conflict(snap):
    contested = _ends_from(snap, snap["multi"])
    if not contested:
        return
    pivot = min(contested)
    snap["hold"] = "supersede_conflict"
    snap["checked"] = _ends_from(snap, _span(snap, [pivot], True))


def _derive(snap):
    dangling = _successors(snap)
    if dangling:
        snap["hold"] = "dangling_supersedes"
        snap["checked"] = dangling
        return
    _fill_ends(snap)
    _fill_actors(snap)
    _fill_answers(snap)
    _fill_states(snap)
    _mark_conflict(snap)


def _canon(value):
    kept = []
    for char in value:
        if not _bad(char, False):
            kept.append(char)
    return "".join(kept)


def _show(value, limit):
    shown = redact_command_secrets(_canon(value))
    if len(shown) > limit:
        shown = shown[:limit]
    return shown, shown != value


def _show_subject(subject):
    ref, changed = _show(subject["ref"], 512)
    shown = {"ref": ref}
    if "sha256" in subject:
        digest, flag = _show(subject["sha256"], 64)
        shown["sha256"] = digest
        changed = changed or flag
    return shown, changed


def _show_source(source):
    shown = []
    changed = False
    for item in source:
        subject, flag = _show_subject(item)
        shown.append(subject)
        changed = changed or flag
    return shown, changed


def _row(snap, rid, record):
    words, word_flag = _show(record["words"], 16384)
    subject, subject_flag = _show_subject(record["subject"])
    source, source_flag = _show_source(record["source"])
    row = {}
    for key in record:
        row[key] = record[key]
    row["words"] = words
    row["subject"] = subject
    row["source"] = source
    row["id"] = rid
    row["state"] = snap["states"][rid]
    row["superseded_by"] = snap["direct"][rid]
    row["about_by"] = snap["about_by"].get(rid, [])
    row["needed_actors"] = sorted(snap["actors"].get(rid, ()))
    row["redacted"] = bool(word_flag or subject_flag or source_flag)
    if record.get("type") == "decision":
        row["approval"] = "pending"
        row["approval_reason"] = "not_checked" if record.get("signatures") else "unsigned"
    else:
        row["answered_by"] = snap["answered_by"].get(rid)
        row["answer_records"] = snap["answer_records"].get(rid, [])
        row["answer_approval"] = snap["answer_approval"].get(rid)
    return row


def _rows(snap):
    ordered = []
    for rid, record in snap["records"].items():
        subject = record["subject"]
        ordered.append((subject["ref"], subject.get("sha256", ""), record["recorded_at"], rid, record))
    ordered.sort()
    return [_row(snap, item[3], item[4]) for item in ordered]


def _hash_ids(records):
    lines = "".join(rid + "\n" for rid in sorted(records))
    return hashlib.sha256(lines.encode("ascii")).hexdigest()


def _counts(snap):
    counts = {
        "decision": {"current": 0, "superseded": 0},
        "question": {"open": 0, "answered": 0, "superseded": 0},
    }
    for rid, state in snap["states"].items():
        counts[snap["records"][rid]["type"]][state] += 1
    return counts


def _unapproved(snap):
    total = 0
    for rid, state in snap["states"].items():
        if state == "answered" and snap["answer_approval"].get(rid) == "pending":
            total += 1
    return total


def _keep(name, row):
    if name == "all":
        return True
    if name == "policy":
        return row["type"] == "decision" and row["state"] == "current"
    if name == "questions":
        return row["state"] == "open"
    return row["type"] == "decision" and row["state"] == "current" and bool(row["needed_actors"])


def _project(snap, name, now):
    chosen = [row for row in _rows(snap) if _keep(name, row)]
    head = _done("view", now)
    head["rows"] = chosen
    head["count"] = len(chosen)
    head["total_records"] = len(snap["records"])
    head["findings"] = snap["findings"]
    head["register_sha256"] = _hash_ids(snap["records"])
    if name == "questions":
        head["answered_unapproved"] = _unapproved(snap)
    return head


def _audit_body(snap, now):
    head = _done("audit", now)
    head["status"] = "findings" if snap["findings"] else "clean"
    head["exit_code"] = 1 if snap["findings"] else 0
    head["counts"] = _counts(snap)
    head["total_records"] = len(snap["records"])
    head["findings"] = snap["findings"]
    head["register_sha256"] = _hash_ids(snap["records"])
    return head


def _plain_match(snap, body):
    found = []
    for rid, record in snap["records"].items():
        plain = {key: item for key, item in record.items() if key not in ("schema", "recorded_at")}
        if plain == body:
            found.append(rid)
    if not found:
        return None
    found.sort()
    return found[0]


def _repairs(snap, body):
    named = [item for item in body.get("supersedes", ())
             if item in snap["records"] and not snap["direct"].get(item)]
    chosen = set(named)
    for item in named:
        ends = _ends_from(snap, _span(snap, [item], True))
        if len(chosen.intersection(ends)) >= 2:
            return True
    return False


def _one_target(snap, target, kind):
    record = snap["records"].get(target)
    if record is None or record.get("type") != kind:
        return "unknown_record", [target]
    if not snap["direct"].get(target):
        return None
    ends = _ends_from(snap, [target]) if target in snap["multi"] else [snap["rep"].get(target, target)]
    return "already_superseded", sorted(set(ends))


def _admit(snap, body):
    kind = body["type"]
    for target in body.get("supersedes", ()):
        problem = _one_target(snap, target, kind)
        if problem is not None:
            return problem
    if kind != "decision":
        return None
    named = set(body.get("supersedes", ()))
    for target in body.get("answers", ()):
        problem = _one_target(snap, target, "question")
        if problem is not None:
            return problem
        terminals = _ends_from(snap, snap["answer_records"].get(target, ()))
        if not set(terminals) <= named:
            return "already_answered", sorted(terminals)
    return None


def _materialize(body, now):
    record = {"schema": _SCHEMA, "recorded_at": primitives.utc_stamp(now)}
    record.update(body)
    rid = _record_id(record)
    text = json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    return rid, record, text.encode("utf-8")


def _too_big(snap, size):
    if snap["hold"] == "register_missing":
        count, total = 0, 0
    else:
        count, total = len(snap["records"]), snap["total"]
    return count + 1 > MAX_RECORDS or total + size > MAX_TOTAL_BYTES


def _publish(root, rid, data):
    relative = (AEGIS_DIRNAME, "team", "register", rid + ".json")
    with storage.confined_file(root, relative, create_parents=True) as handle:
        handle.publish_bytes(data)


def _flush_register(root):
    with storage.confined_file(root, _PROBE) as directory:
        _sync_folder(directory.parent_fd)


def _replay(root, snap, rid, now):
    try:
        _flush_register(root)
    except (OSError, storage.ConfinedFileError, storage.PathTraversalError):
        return _fail("add", "write_failed", now)
    return _success(rid, snap["states"][rid], True, now)


def _joined_state(snap, rid, record):
    merged = _blank()
    merged["records"] = dict(snap["records"])
    merged["records"][rid] = record
    _derive(merged)
    return merged["states"][rid]


def _success(rid, state, already, now):
    head = _done("add", now)
    head["id"] = rid
    head["state"] = state
    head["path"] = "/".join((AEGIS_DIRNAME, "team", "register", rid + ".json"))
    head["already_recorded"] = already
    return head


def _add_locked(root, body, now):
    snap = _load(root)
    hold = snap["hold"]
    if hold not in (None, "register_missing", "supersede_conflict"):
        return _fail("add", hold, now, snap["checked"])
    if hold != "register_missing":
        matched = _plain_match(snap, body)
        if matched is not None:
            return _replay(root, snap, matched, now)
    if hold == "supersede_conflict" and not _repairs(snap, body):
        return _fail("add", "supersede_conflict", now, snap["checked"])
    problem = _admit(snap, body)
    if problem is not None:
        reason, checked = problem
        return _fail("add", reason, now, checked)
    rid, record, data = _materialize(body, now)
    if _too_big(snap, len(data)):
        return _fail("add", "register_too_large", now)
    try:
        _publish(root, rid, data)
    except (OSError, storage.ConfinedFileError, storage.PathTraversalError, storage.LockOrderError):
        return _fail("add", "write_failed", now)
    return _success(rid, _joined_state(snap, rid, record), False, now)


def view(root, name, *, now=None):
    """Return one derived view, or a refusal that carries no rows."""
    early = _prepare("view", now)
    if early is not None:
        return early
    if name not in ("policy", "questions", "governance", "all"):
        return _fail("view", "invalid_request", now)
    snap = _load(root)
    if snap["hold"]:
        return _fail("view", snap["hold"], now, snap["checked"])
    return _project(snap, name, now)


def audit(root, *, now=None):
    """Count derived states. Findings do not hide the register."""
    early = _prepare("audit", now)
    if early is not None:
        return early
    snap = _load(root)
    if snap["hold"]:
        return _fail("audit", snap["hold"], now, snap["checked"])
    return _audit_body(snap, now)


def add(root, request, *, now=None):
    """Record one request, or report the record already stored with the same content."""
    early = _prepare("add", now)
    if early is not None:
        return early
    built = _request(request)
    if type(built) is str:
        return _fail("add", built, now)
    try:
        with storage.locked(root, timeout=5.0):
            return _add_locked(root, built, now)
    except storage.LockTimeoutError:
        return _fail("add", "busy", now)
    except (OSError, storage.ConfinedFileError, storage.PathTraversalError, storage.LockOrderError):
        return _fail("add", "write_failed", now)
