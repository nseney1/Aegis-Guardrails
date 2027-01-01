# SPDX-License-Identifier: Apache-2.0
"""Checked reference reads and one shared host-plan decision per request."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat

import aegis_core.team_host_plan as host_plan
import aegis_core.team_mailbox_primitives as mailbox
import aegis_core.team_path_guard as guard_api
import aegis_core.team_path_proof as proof

__all__ = [
    "safe_path", "directory_names", "bounded_json", "private_paths", "read_reference",
    "file_ref", "recheck_reference", "planned_base", "remember_plan", "ReferenceRefused",
    "UnverifiedAttachment", "MAX_LIST_ENTRIES", "MAX_LIST_BYTES", "MAX_LIFECYCLE_EVIDENCE_BYTES",
]

MAX_LIST_ENTRIES = mailbox.MAX_RECORDS
MAX_LIST_BYTES = MAX_LIST_ENTRIES * 1024
MAX_LIFECYCLE_EVIDENCE_BYTES = proof.MAX_EVIDENCE_BYTES
_CHUNK = 65536
_RAW_LIMIT = 1048576
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}")
_NEXT = {
    "list_entries": "Reduce the directory listing.",
    "list_bytes": "Reduce the directory listing.",
    "invalid_json": "Correct the input record.",
    "invalid_raw": "Correct the input record.",
    "input_depth": "Simplify the input structure.",
    "input_nodes": "Simplify the input structure.",
    "not_regular": "Supply a regular file within the byte limit.",
    "input_too_large": "Supply a regular file within the byte limit.",
    "reference_open_changed": "Capture the reference again.",
    "cache_changed": "Capture the reference again.",
    "hash_changed": "Capture the reference again.",
    "reference_growth": "Capture the reference again.",
    "promotion_changed": "Capture the reference again.",
    "unverified_attachment": "Verify the attachment and message.",
    "invalid_message_id": "Verify the attachment and message.",
}

class ReferenceRefused(ValueError):
    """Fixed reference refusal. Arguments and text never carry caller input."""

    def __init__(self, code):
        if type(code) is not str or code not in _NEXT:
            raise ValueError("unknown reference refusal code")
        self.code = code
        self.reason = "reference refused: " + code.replace("_", " ")
        self.next_action = _NEXT[code]
        super().__init__(self.reason)

    def as_dict(self):
        return {"status": "refused", "reason": self.reason, "code": self.code,
                "next_action": self.next_action}

class UnverifiedAttachment(ReferenceRefused):
    """An attachment the request has not checked. message_id is a slug or None."""

    def __init__(self, *, message_id=None):
        if message_id is not None and (type(message_id) is not str or _SLUG.fullmatch(message_id) is None):
            raise ReferenceRefused("invalid_message_id") from None
        super().__init__("unverified_attachment")
        self.message_id = message_id

def _absolute(value):
    path = guard_api.lexical_path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise proof.PathRefusal("path_not_absolute") from None
    return path

def safe_path(value):
    """Return the lexical path after the active guard has checked it."""
    path = _absolute(value)
    guard_api.operation_guard().check(path)
    return Path(path)

def directory_names(directory):
    """List one borrowed directory descriptor. The caller keeps and closes it."""
    if type(directory) is not int:
        raise TypeError("directory must be an open descriptor")
    names, used = [], 0
    with os.scandir(directory) as entries:
        for entry in entries:
            if len(names) >= MAX_LIST_ENTRIES:
                raise ReferenceRefused("list_entries") from None
            name = entry.name
            if len(name) > MAX_LIST_BYTES - used:
                raise ReferenceRefused("list_bytes") from None
            size = len(os.fsencode(name)) + 1
            if size > MAX_LIST_BYTES - used:
                raise ReferenceRefused("list_bytes") from None
            used += size
            names.append(name)
    return tuple(sorted(names))

def _charge(pending, used, depth, extra):
    if depth > proof.MAX_INPUT_DEPTH:
        raise ReferenceRefused("input_depth") from None
    if used > proof.MAX_INPUT_NODES or len(pending) + used + extra > proof.MAX_INPUT_NODES:
        raise ReferenceRefused("input_nodes") from None

def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result

def _nonfinite(_value):
    raise ValueError("non-finite JSON is not supported")

def _finite(text):
    value = float(text)
    return _nonfinite(text) if abs(value) == float("inf") else value

def _loads(raw, code):
    if type(raw) not in (str, bytes, bytearray):
        raise ReferenceRefused(code) from None
    try:
        return json.loads(raw, object_pairs_hook=_pairs, parse_constant=_nonfinite, parse_float=_finite)
    except RecursionError:
        raise ReferenceRefused("input_depth") from None
    except ReferenceRefused:
        raise
    except ValueError:
        raise ReferenceRefused(code) from None

def bounded_json(raw):
    """Parse once, then refuse depth or node count before walking children."""
    value = _loads(raw, "invalid_json")
    pending, used = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        used += 1
        _charge(pending, used, depth, 0)
        if type(item) is dict:
            children = tuple(item.values())
        elif type(item) is list:
            children = tuple(item)
        else:
            continue
        _charge(pending, used, depth, len(children))
        pending.extend((child, depth + 1) for child in reversed(children))
    return value

def _raw_child(item):
    raw, digest = item.get("raw"), item.get("sha256")
    if type(raw) is not str or not raw or len(raw) > _RAW_LIMIT or "\x00" in raw:
        raise ReferenceRefused("invalid_raw") from None
    if type(digest) is not str or _SHA256.fullmatch(digest) is None:
        raise ReferenceRefused("invalid_raw") from None
    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError:
        raise ReferenceRefused("invalid_raw") from None
    if hashlib.sha256(encoded).hexdigest() != digest:
        raise ReferenceRefused("invalid_raw") from None
    return _loads(raw, "invalid_raw")

def _schedule_dict(item, depth, pending, used, inert, paths):
    if inert is not None and set(item) == {"path", "sha256"}:
        inert(item)
        return
    decoded = _raw_child(item) if set(item) == {"raw", "sha256"} else None
    extra = (2 * len(item)) + (1 if decoded is not None else 0)
    _charge(pending, used, depth, extra)
    if decoded is not None:
        pending.append((decoded, depth + 1))
    pending.extend((key, depth + 1) for key in reversed(tuple(item)))
    pending.extend((child, depth + 1) for child in reversed(tuple(item.values())))

def _schedule(item, depth, pending, used, inert, paths):
    if type(item) is dict:
        _schedule_dict(item, depth, pending, used, inert, paths)
    elif type(item) is list:
        _charge(pending, used, depth, len(item))
        pending.extend((child, depth + 1) for child in reversed(item))
    elif type(item) is str:
        paths(item)

def private_paths(value, *, inert=None, paths=None):
    """Visit every string, including decoded raw children, within the same bounds."""
    if paths is None:
        paths = guard_api.operation_guard().refuse
    pending, used = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        used += 1
        _charge(pending, used, depth, 0)
        _schedule(item, depth, pending, used, inert, paths)
    return None

@contextmanager
def _owned(fd, active):
    pending = None
    try:
        yield fd
    except BaseException as exc:
        pending = exc
        raise
    finally:
        guard_api.close_reference_directory(fd, guard=active, error=pending)

def _guard(guard):
    return guard if guard is not None else guard_api.operation_guard()

def _admitted(path, directory, ancestors, checked, active, limit):
    if not path.name:
        raise ReferenceRefused("not_regular") from None
    info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
    active.check_identity(path, info)
    if stat.S_ISLNK(info.st_mode) or proof.reparse(info):
        raise proof.SymlinkPathError(path)
    if not stat.S_ISREG(info.st_mode):
        raise ReferenceRefused("not_regular") from None
    mark = proof.reference_mark(info)
    fresh = checked is not None and proof.same_mark(proof.reference_mark(checked[0]), mark)
    if not fresh or not proof.same_ancestors(checked[1], ancestors):
        raise ReferenceRefused("reference_open_changed") from None
    if limit is not None and info.st_size > limit:
        raise ReferenceRefused("input_too_large") from None
    return info, mark

def _cache_hit(cache, path, mark, ancestors, capture):
    if cache is None or capture:
        return None
    found = cache.get(path, {}).get(mark)
    if found is None:
        return None
    if not proof.same_ancestors(ancestors, found[1]):
        raise ReferenceRefused("cache_changed") from None
    return found

def _opened(path, leaf, mark, active):
    info = os.fstat(leaf)
    active.check_identity(path, info)
    opened = proof.reference_mark(info)
    if not stat.S_ISREG(info.st_mode) or proof.reparse(info) or not proof.same_mark(opened, mark):
        raise ReferenceRefused("reference_open_changed") from None

def _confirm(path, ancestors, mark, active, *, after):
    code = "hash_changed" if after else "reference_open_changed"
    directory, observed = guard_api.reference_parent(path.parent, guard=active)
    with _owned(directory, active):
        if not path.name:
            raise ReferenceRefused(code) from None
        info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        active.check_identity(path, info)
        if not proof.same_ancestors(observed, ancestors) or not proof.same_mark(proof.reference_mark(info), mark):
            raise ReferenceRefused(code) from None

def _recheck_held(path, directory, mark, active):
    if not path.name:
        raise ReferenceRefused("hash_changed") from None
    info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
    active.check_identity(path, info)
    if not proof.same_mark(proof.reference_mark(info), mark):
        raise ReferenceRefused("hash_changed") from None

def _before_probe(leaf, mark, size):
    info = os.fstat(leaf)
    if info.st_size > size:
        raise ReferenceRefused("reference_growth") from None
    if not proof.same_mark(proof.reference_mark(info), mark):
        raise ReferenceRefused("hash_changed") from None

def _after_probe(leaf, mark):
    info = os.fstat(leaf)
    if not proof.same_mark(proof.reference_mark(info), mark):
        raise ReferenceRefused("hash_changed") from None

def _hash_leaf(leaf, size, mark, capture):
    digest, kept, remaining = hashlib.sha256(), [], size
    while remaining:
        requested = _CHUNK if remaining > _CHUNK else remaining
        chunk = os.read(leaf, requested)
        if len(chunk) != requested:
            raise ReferenceRefused("hash_changed") from None
        remaining -= len(chunk)
        digest.update(chunk)
        if capture:
            kept.append(chunk)
    _before_probe(leaf, mark, size)
    if os.read(leaf, 1):
        raise ReferenceRefused("reference_growth") from None
    _after_probe(leaf, mark)
    return digest.hexdigest(), b"".join(kept) if capture else None

def _publish(path, mark, ancestors, digest, payload, witness, cache):
    if witness is not None:
        witness.update(path=path, mark=mark, ancestors=ancestors, anchored=True)
    if cache is not None:
        cache.setdefault(path, {})[mark] = (digest, ancestors)
    return {"path": str(path), "sha256": digest}, payload

def read_reference(path, *, limit=proof.MAX_EVIDENCE_BYTES, capture=False, witness=None, guard=None, cache=None):
    """Hash one regular leaf through its checked parent. Publish only after cleanup."""
    path = _absolute(path)
    active = _guard(guard)
    checked = active.check(path)
    try:
        directory, ancestors = guard_api.reference_parent(path.parent, guard=active)
        with _owned(directory, active):
            before, mark = _admitted(path, directory, ancestors, checked, active, limit)
            hit = _cache_hit(cache, path, mark, ancestors, capture)
            if hit is None:
                leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                with _owned(leaf, active):
                    _opened(path, leaf, mark, active)
                    _confirm(path, ancestors, mark, active, after=False)
                    digest, payload = _hash_leaf(leaf, before.st_size, mark, capture)
            else:
                digest, payload = hit[0], None
            _recheck_held(path, directory, mark, active)
            _confirm(path, ancestors, mark, active, after=True)
        active.current()
        return _publish(path, mark, ancestors, digest, payload, witness, cache)
    except (ValueError, OSError) as exc:
        proof.disposition(exc, guard=active, seam="read", path=path)
        proof.walk_error(exc, path, guard=active, seam="read")

def file_ref(path):
    return read_reference(path)[0]

def _observe(path, active):
    directory, ancestors = guard_api.reference_parent(path.parent, guard=active)
    with _owned(directory, active):
        if not path.name:
            raise ReferenceRefused("promotion_changed") from None
        try:
            info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            raise ReferenceRefused("promotion_changed") from None
        active.check_identity(path, info)
        return proof.reference_mark(info), ancestors

def recheck_reference(witness, *, guard=None):
    """Compare the recorded chain with both fresh metadata walks. Do not read bytes."""
    if type(witness) is not dict or witness.get("anchored") is not True:
        raise ReferenceRefused("promotion_changed") from None
    raw = witness.get("path")
    if not isinstance(raw, (str, Path)):
        raise ReferenceRefused("promotion_changed") from None
    path = _absolute(raw)
    active = _guard(guard)
    checked = active.check(path)
    observed = _observe(path, active)
    recorded_mark, recorded = witness.get("mark"), witness.get("ancestors")
    if checked is None or type(recorded_mark) is not tuple or type(recorded) is not list:
        raise ReferenceRefused("promotion_changed") from None
    for mark, ancestors in ((proof.reference_mark(checked[0]), checked[1]), observed):
        if not proof.same_mark(mark, recorded_mark) or not proof.same_ancestors(ancestors, recorded):
            raise ReferenceRefused("promotion_changed") from None
    return None

def _close_marked(exc):
    if isinstance(exc, OSError) and getattr(exc, "close_fault", False):
        return True
    cause = getattr(exc, "__cause__", None)
    return (isinstance(exc, proof.ProofPathError) and isinstance(cause, OSError)
            and getattr(cause, "close_fault", False))

def _load_plan(path, team, guard, witness):
    _ref, raw = read_reference(path, limit=host_plan.MAX_BYTES, capture=True, witness=witness, guard=guard)
    if type(raw) is not bytes:
        raise ReferenceRefused("invalid_json") from None
    plan = host_plan.validate_plan(bounded_json(raw.decode("utf-8")))
    if plan["hierarchy"] != team:
        raise ValueError()
    return witness

def _first_plan(path, team, guard):
    witness = {}
    try:
        return _load_plan(path, team, guard, witness)
    except (ValueError, OSError) as exc:
        proof.raise_global(exc, guard=guard)
        if _close_marked(exc):
            raise
        return None

def _register(guard):
    if _verify_host_plans not in guard.callbacks:
        guard.callbacks.append(_verify_host_plans)

def _seed(path, witness):
    if type(witness) is not dict or witness.get("anchored") is not True:
        raise ReferenceRefused("promotion_changed") from None
    if witness.get("path") != path or "mark" not in witness or "ancestors" not in witness:
        raise ReferenceRefused("promotion_changed") from None
    return witness

def remember_plan(guard, base, team, witness):
    """Keep the first decision for this base and team. Register before a positive."""
    path = _absolute(Path(base) / host_plan.PLAN_FILE)
    key = (path, team)
    with guard.snapshot_lock:
        guard.current()
        if key in guard.host_plan_witnesses:
            return guard.host_plan_witnesses[key] is not None
        if not guard_api.reference_descriptors() or witness is None:
            stored = None
        else:
            stored = _seed(path, witness)
        if stored is not None:
            _register(guard)
        guard.host_plan_witnesses[key] = stored
        return stored is not None

def planned_base(guard, base, team):
    """Return the first plan decision. Unsupported platforms do no discovery."""
    if not guard_api.reference_descriptors():
        return False
    path = _absolute(Path(base) / host_plan.PLAN_FILE)
    with guard.snapshot_lock:
        guard.current()
        key = (path, team)
        if key in guard.host_plan_witnesses:
            return guard.host_plan_witnesses[key] is not None
        witness = _first_plan(path, team, guard)
        return remember_plan(guard, base, team, witness)

def _verify_host_plans(guard):
    with guard.snapshot_lock:
        for witness in list(guard.host_plan_witnesses.values()):
            if witness is None:
                continue
            try:
                recheck_reference(witness, guard=guard)
            except (ValueError, OSError) as exc:
                proof.raise_global(exc, guard=guard)
                raise guard.latch_global(proof.CapturedPolicyError("host_plan_changed")) from exc
