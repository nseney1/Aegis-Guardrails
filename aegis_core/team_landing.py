"""Workspace compare-and-swap for landing receipts.

Only a fresh ``reserved`` result authorizes the caller to start its effect.
Callers enter the service without holding the workspace lock themselves.
After an interruption the owner must establish that the original caller is
quiescent, observe the real result, and pass that observation to ``finalize``.
Neither the effect nor its observation is a callback inside this service.
``status`` and the receipt fields are structured data for the future adapters.
The caller supplies the trusted, physical workspace root, shared by its lanes.
"""

from contextlib import ExitStack, contextmanager, nullcontext
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
from stat import S_IMODE, S_ISDIR, S_ISLNK, S_ISREG

from aegis_core import primitives, storage, team_queue
from aegis_core.errors import AegisError, LockTimeoutError
from aegis_core.merge_queue_types import Review
from aegis_core.storage import confined_file
from aegis_core.storage_confined import ConfinedFile
from aegis_core.team_landing_registry import LandingProof
from aegis_core.team_review import FormalReviewRound
from aegis_core.workspace.layout import WorkspaceLayout

__all__ = ["descriptor_supported", "finalize", "metadata_preflight", "reserve", "status"]

_LIMIT = 256
_MAX_BYTES = 1024 * 1024
_MAX_SERIAL = (1 << 63) - 1
_MAX_TEXT = 128
_MAX_ARGV = 8
_MAX_LENSES = 11
_MAX_ROUNDS = 32
_MAX_LENS_TEXT = 600
_REVISION = re.compile(r"[0-9a-f]{64}")
_OID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_OPERAND = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./@+-]*")
_LINE_BREAK = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
_REQUEST = {"operation_id", "subject", "expected_old", "expected_new"}
_INTENT = _REQUEST | {"before_revision", "reservation_revision"}
_OBSERVATION = {"outcome", "effect_ids", "resume_argv"}
_RECEIPT = _REQUEST | _OBSERVATION | {"before_revision", "after_revision"}
_REVIEW = {"families", "require_cross_family"}
_LIVE = {"version", "revision", "base_revision", "checkpoint", "receipts", "intent"}
_ARCHIVE = {"version", "previous", "receipts"}
_ARCHIVE_DIR = "landing-archive"
_EFFECT_IDS = {"before_oid", "after_oid", "journal_request_id", "marker_attempt_id"}
_RESOLVED = {"done", "not_applied", "set_aside"}
_MAX_GENERATION_PATH = 1024
_MAX_GENERATION_DEPTH = 32
_MAX_GENERATION_ENTRIES = 16 * _LIMIT
_MAX_GENERATION_BYTES = 16 * _MAX_BYTES
_PREFLIGHT_DISPLAY_LIMIT = 256
_ACTIONS = {
    "invalid_arguments": "aegis team land status",
    "multiline_value": "aegis team land status",
    "credential_like_text": "aegis team land status",
    "unsupported_platform": "aegis team land status",
    "stale_revision": "aegis team land status",
    "request_conflict": "aegis team land status",
    "effect_unconfirmed": "aegis team land recover",
    "state_unavailable": "aegis team land status",
    "landing_lock_timeout": "aegis team land status",
    "checkpoint_missing": "aegis team land status",
    "generation_drift": "Refresh the active generation evidence and retry preflight.",
    "byte_drift": "Refresh the approved byte manifest and retry preflight.",
    "mode_mismatch": "Reconcile the observed mode with the approved manifest.",
    "missing_entry": "Restore the declared resource and retry preflight.",
    "undeclared_writable": "Reconcile the writable resource with the approved manifest.",
    "unreadable_resource": "Restore access to the resource and retry preflight.",
    "unsafe_entry": "Restore a regular file or physical directory and retry preflight.",
    "preflight_limit": "Reduce the generation or manifest to the preflight limits.",
    "receipt_conflict": "Use the original generation and manifest or record fresh preflight evidence.",
}


class _Refusal(ValueError):
    def __init__(self, reason, *, checkpoint=None):
        super().__init__(reason)
        self.reason = reason
        self.checkpoint = checkpoint


def descriptor_supported():
    """Whether no-follow receipt storage operations are available."""
    return storage.confined_descriptor_supported()


def _require(condition, reason="state_unavailable"):
    if not condition:
        raise _Refusal(reason)


def _fields(value, fields, reason):
    _require(type(value) is dict and len(value) == len(fields) and value.keys() == fields, reason)


def _revision(serial):
    return format(serial, "064x")


def _hex(value):
    return type(value) is str and len(value) == 64 and _REVISION.fullmatch(value) is not None


def _serial(value, reason="state_unavailable"):
    _require(_hex(value), reason)
    serial = int(value, 16)
    _require(serial <= _MAX_SERIAL, reason)
    return serial


def _line(value, reason):
    _require(type(value) is str and 0 < len(value) <= _MAX_TEXT, reason)
    if _LINE_BREAK.search(value):
        raise _Refusal("multiline_value" if reason == "invalid_arguments" else reason)
    _require(value.isprintable(), reason)
    if not value.isascii():
        size = sum(len(char.encode("utf-8")) for char in value)
        _require(size <= _MAX_TEXT, reason)
    _screen_credentials(value, reason, limit=_MAX_TEXT)


def _screen_credentials(value, reason, *, limit):
    canonical = primitives.sanitize_display(value, max_len=None)
    redacted = primitives.redact_display_secrets(canonical, limit=limit)
    if canonical != redacted:
        raise _Refusal("credential_like_text" if reason == "invalid_arguments" else reason)


def _operand(text, reason):
    _line(text, reason)
    _require(_OPERAND.fullmatch(text) is not None, reason)


def _operands(value, reason):
    for field in _REQUEST:
        _operand(value[field], reason)


def _record_fields(value, fields, reason):
    # A landing without review evidence omits the key, as every older row does.
    if type(value) is dict and "review" in value:
        _review(value["review"], reason)
        fields = fields | {"review"}
    _fields(value, fields, reason)


def _review(value, reason):
    _fields(value, _REVIEW, reason)
    families, cross_family = value["families"], value["require_cross_family"]
    _require(type(families) is dict and 1 <= len(families) <= _MAX_LENSES and type(cross_family) is bool, reason)
    size = 0
    for role, family in families.items():
        _operand(role, reason)
        _operand(family, reason)
        size += len(role) + len(family)
    _require(size <= _MAX_LENS_TEXT, reason)
    _require(not cross_family or len(set(families.values())) > 1, reason)


def _record_rows(value, fields, reason):
    # As the review ledger keeps them: a list with one dict per round or vote,
    # whose fields read here are text. Nothing else becomes a dict or set key.
    _require(type(value) is list and len(value) <= _MAX_ROUNDS, reason)
    _require(all(type(row) is dict and all(type(row.get(field)) is str for field in fields) for row in value), reason)
    return value


def _review_evidence(request, review):
    """Reduce one delivery and its passed formal round to the evidence a receipt keeps."""
    reason = "invalid_arguments"
    _require(type(review) is tuple and len(review) == 3, reason)
    proof, formal, result = review
    _require(type(proof) is LandingProof and type(formal) is FormalReviewRound
             and type(result) is dict and result.get("refused") is False, reason)
    record, reviews = result.get("record"), proof.reviews
    _require(type(record) is dict and type(reviews) is tuple
             and all(type(item) is Review and type(getattr(item, "tree", None)) is str for item in reviews), reason)
    votes = _record_rows(
        record.get("votes"), ("role", "family", "round_id", "review_object", "formal_round_id", "tree"), reason)
    rounds = _record_rows(record.get("rounds"), ("round_id", "gate_reason"), reason)
    reviewed = {item.tree for item in reviews}
    families = {vote["role"]: vote["family"] for vote in votes}
    # Read the gate of each vote's own round: the record's latest round may be
    # an advisory lens, which never carries the gate.
    gates = {row["round_id"]: row["gate_reason"] for row in rounds}
    _require(all(vote["round_id"] in gates for vote in votes), reason)
    bound = [(vote["review_object"], vote["formal_round_id"], vote["tree"], gates[vote["round_id"]])
             for vote in votes]
    _require((proof.target_ref, proof.target_oid, proof.commit, proof.stack)
             == (request["subject"], request["expected_old"], request["expected_new"], ()), reason)
    # proof.tree is the landed merge. It differs from the reviewed tree as soon
    # as the target has moved, so only the reviews bind the round's tree.
    _require(reviewed == {formal.tree} and families.keys() == formal.voting_roles
             and bound == [(formal.review_object, formal.round_id, formal.tree, "pass")] * len(families), reason)
    evidence = {"families": families, "require_cross_family": formal.require_cross_family}
    _review(evidence, reason)
    return evidence


def _intent(value, reason):
    _record_fields(value, _INTENT, reason)
    _operands(value, reason)
    before = _serial(value["before_revision"], reason)
    _require(before % 2 == 0 and before + 2 <= _MAX_SERIAL, reason)
    reserved = value["reservation_revision"]
    _require(_hex(reserved) and reserved == _revision(before + 1), reason)
    return before


def _observation(value, reason):
    outcome, effect_ids, argv = value["outcome"], value["effect_ids"], value["resume_argv"]
    _require(type(outcome) is str and len(outcome) <= 11 and
             (outcome in _RESOLVED or outcome == "unknown"), reason)
    _require(type(effect_ids) is dict and len(effect_ids) <= len(_EFFECT_IDS) and
             effect_ids.keys() <= _EFFECT_IDS, reason)
    for field, text in effect_ids.items():
        _line(text, reason)
        pattern = _OID if field.endswith("_oid") else _OPERAND
        _require(pattern.fullmatch(text) is not None, reason)
    _require(type(argv) is list and 1 <= len(argv) <= _MAX_ARGV, reason)
    for arg in argv:
        _line(arg, reason)
    _screen_credentials(" ".join(argv), reason, limit=_MAX_ARGV * (_MAX_TEXT + 1) - 1)


def _validate_receipts(receipts, base, *, archived=False):
    _require(type(receipts) is list and len(receipts) <= _LIMIT)
    if archived:
        _require(len(receipts) == _LIMIT)
    seen = set()
    blocked = set()
    for index, row in enumerate(receipts):
        _record_fields(row, _RECEIPT, "state_unavailable")
        _operands(row, "state_unavailable")
        _observation(row, "state_unavailable")
        operation = row["operation_id"]
        before = base + 2 * index
        _require(operation not in seen and row["before_revision"] == _revision(before)
                 and row["after_revision"] == _revision(before + 2))
        subject = row["subject"]
        _require(subject not in blocked)
        if row["outcome"] == "unknown":
            _require(not archived)
            blocked.add(subject)
        seen.add(operation)
    return seen


def _validate_live(value):
    _fields(value, _LIVE, "state_unavailable")
    _require(type(value["version"]) is int and value["version"] == 1)
    base, serial = _serial(value["base_revision"]), _serial(value["revision"])
    checkpoint, intent, receipts = value["checkpoint"], value["intent"], value["receipts"]
    _require(base % (2 * _LIMIT) == 0 and (checkpoint is None if base == 0 else _hex(checkpoint)))
    seen = _validate_receipts(receipts, base)
    end = base + 2 * len(receipts)
    if intent is None:
        _require(serial == end)
    else:
        _require(len(receipts) < _LIMIT and _intent(intent, "state_unavailable") == end)
        _require(serial == end + 1 and intent["operation_id"] not in seen)
        _require(not _blocked(receipts, intent["subject"]))


def _empty():
    return {"version": 1, "revision": _revision(0), "base_revision": _revision(0),
            "checkpoint": None, "receipts": [], "intent": None}


def _decode(raw):
    text = primitives.json_preflight(raw, max_bytes=_MAX_BYTES, max_depth=5, max_nodes=16384,
                                     max_items=_LIMIT, max_string=_MAX_TEXT, max_atom=16)
    return primitives.strict_loads(text)


def _encode(document):
    # A row has at most 16 bounded operands, effect IDs and argv values, plus
    # fixed status and revision fields and the capped review evidence. Even with
    # JSON escapes it fits below 4 KiB and 64 nodes, so bounding row count and
    # field sizes reserves terminal space.
    raw = bytearray()
    encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    for chunk in encoder.iterencode(document):
        encoded = chunk.encode("utf-8")
        _require(len(encoded) <= _MAX_BYTES - len(raw))
        raw.extend(encoded)
    return bytes(raw)


def _live_parts(layout):
    return layout.state_dir.relative_to(layout.root).parts + ("landing.json",)


def _archive_parts(layout, checkpoint):
    return _live_parts(layout)[:-1] + (_ARCHIVE_DIR, checkpoint + ".json")


def _load_live(handle):
    try:
        raw, _ = handle.read_checked(_MAX_BYTES)
    except storage.ConfinedFileError as error:
        if error.reason != "missing":
            raise
        return _empty()
    value = _decode(raw)
    _validate_live(value)
    return value


def _read_live(layout):
    try:
        with confined_file(layout.root, _live_parts(layout)) as handle:
            return _load_live(handle)
    except storage.ConfinedFileError as error:
        if error.reason != "missing":
            raise
    # Distinguish a fresh workspace from a missing root without creating it.
    with confined_file(layout.root, (layout.aegis_dir.name,)):
        return _empty()


def _parent_identity(handle):
    info = handle.parent_stat()
    return info.st_dev, info.st_ino


def _check_archive_parent(live, archive):
    entry = os.stat(_ARCHIVE_DIR, dir_fd=live.parent_fd, follow_symlinks=False)
    _require(S_ISDIR(entry.st_mode) and (entry.st_dev, entry.st_ino) == _parent_identity(archive))


def _lock_ready(layout, live):
    # locked() initializes these files when absent. Check by descriptor
    # before entering it, so a refused operation on fresh state is read-only.
    ready = True
    for path in (layout.lock_file, layout.state_gitignore):
        try:
            entry = os.stat(path.name, dir_fd=live.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            ready = False
        else:
            _require(S_ISREG(entry.st_mode))
    return ready


def _validate_initializer(initial, expect):
    _require(expect is not None, "request_conflict")
    _require(expect == _revision(0), "stale_revision")
    # Only a validated first reservation may initialize fresh state. Read
    # again under the lock in case another initializer won the race.
    _validate_live(initial)
    _encode(initial)


@contextmanager
def _locked_live(layout, *, initial=None, expect=None):
    with ExitStack() as stack:
        identity = None
        try:
            live = stack.enter_context(confined_file(layout.root, _live_parts(layout)))
        except storage.ConfinedFileError as error:
            if error.reason != "missing":
                raise
            with confined_file(layout.root, (layout.aegis_dir.name,)):
                _validate_initializer(initial, expect)
        else:
            identity = _parent_identity(live)
            if not _lock_ready(layout, live) and _load_live(live) == _empty():
                _validate_initializer(initial, expect)
        with team_queue.locked(layout.root):
            with confined_file(layout.root, _live_parts(layout)) as current:
                _require(identity is None or _parent_identity(current) == identity)
                yield current


def _checkpoint(state):
    archive = {"version": 1, "previous": state["checkpoint"], "receipts": state["receipts"]}
    raw = _encode(archive)
    return hashlib.sha256(raw).hexdigest(), raw


def _checkpoints(layout, state):
    end = _serial(state["base_revision"])
    checkpoint = state["checkpoint"]
    while checkpoint is not None:
        base = end - 2 * _LIMIT
        _require(base >= 0 and _hex(checkpoint))
        with confined_file(layout.root, _archive_parts(layout, checkpoint)) as handle:
            raw, _ = handle.read_checked(_MAX_BYTES)
        _require(hashlib.sha256(raw).hexdigest() == checkpoint)
        archive = _decode(raw)
        _fields(archive, _ARCHIVE, "state_unavailable")
        _require(type(archive["version"]) is int and archive["version"] == 1)
        previous = archive["previous"]
        _require(previous is None if base == 0 else _hex(previous))
        _validate_receipts(archive["receipts"], base, archived=True)
        yield checkpoint, archive["receipts"]
        end, checkpoint = base, previous


def _find(layout, state, operation):
    for row in state["receipts"]:
        if row["operation_id"] == operation:
            return row
    # Point replay can reach all checkpoints. Only one bounded group is
    # loaded at a time and each predecessor must move back exactly one group.
    for _, rows in _checkpoints(layout, state):
        for row in rows:
            if row["operation_id"] == operation:
                return row
    return None


def _blocked(receipts, subject):
    return any(row["subject"] == subject and row["outcome"] == "unknown" for row in receipts)


def _same_request(left, right):
    return all(left[field] == right[field] for field in _REQUEST)


def _result(status, committed=(), *, reason=None, resume_checkpoint=None, **fields):
    if reason is None:
        code = 0
    elif reason in ("invalid_arguments", "multiline_value", "credential_like_text"):
        code = 2
    else:
        code = 1
    result = {"refused": reason is not None, "status": status, "reason": reason, "exit_code": code,
              "committed": {"kind": "landing", "ids": list(committed), "unchanged": not committed},
              **fields}
    if resume_checkpoint is not None:
        result["next_action"] = "aegis team land status --checkpoint " + resume_checkpoint
    elif reason is not None:
        result["next_action"] = _ACTIONS[reason]
    return result


def _call(root, operation, *operands):
    committed = []
    try:
        _require(descriptor_supported(), "unsupported_platform")
        spelling = str(root) if isinstance(root, Path) else root
        _require(team_queue.valid_workspace_spelling(spelling), "invalid_arguments")
        path = Path(spelling)
        _require(path.is_absolute(), "invalid_arguments")
        return operation(WorkspaceLayout(path), committed, *operands)
    except _Refusal as error:
        return _result("refused", committed, reason=error.reason, resume_checkpoint=error.checkpoint)
    except LockTimeoutError:
        return _result("refused", committed, reason="landing_lock_timeout")
    except storage.ConfinedFileError as error:
        reason = "unsupported_platform" if error.reason == "unsupported" else "state_unavailable"
        return _result("refused", committed, reason=reason)
    except (AegisError, OSError, ValueError, RuntimeError):
        return _result("refused", committed, reason="state_unavailable")


def _destination_matches(handle, raw):
    try:
        existing, _ = handle.read_checked(_MAX_BYTES)
    except storage.ConfinedFileError:
        return False
    return existing == raw


def _publish(layout, live, raw, committed, identifier, *, archive=False):
    target = nullcontext(live)
    if archive:
        try:
            os.mkdir(_ARCHIVE_DIR, 0o700, dir_fd=live.parent_fd)
        except FileExistsError:
            pass
        os.fsync(live.parent_fd)
        target = confined_file(layout.root, _archive_parts(layout, identifier))
    with target as handle:
        if archive:
            _check_archive_parent(live, handle)
        try:
            handle.publish_bytes(raw, replace=not archive, mode=0o600)
        except storage.ConfinedFileError as error:
            if archive and error.reason == "exists":
                existing, _ = handle.read_checked(_MAX_BYTES)
                _require(existing == raw)
                os.fsync(handle.parent_fd)
            else:
                if error.reason == "durability" and _destination_matches(handle, raw):
                    # Both flush stages can fail. Report only visible bytes
                    # and retain the refusal because durability is uncertain.
                    committed.append(identifier)
                raise
        else:
            committed.append(identifier)
        if archive:
            _check_archive_parent(live, handle)


def _replay(live, row, request, review, *, before=None, observation=None):
    _require(_same_request(row, request) and row.get("review") == review
             and (before is None or row["before_revision"] == before), "request_conflict")
    if observation is not None:
        _require(all(row[field] == observation[field] for field in _OBSERVATION), "request_conflict")
    _require(row["outcome"] != "unknown", "effect_unconfirmed")
    os.fsync(live.parent_fd)
    return _result("replayed", receipt=row, revision=row["after_revision"])


def _reserved_document(state, request, review):
    expect = state["revision"]
    serial = _serial(expect)
    _require(serial + 2 <= _MAX_SERIAL)
    revision = _revision(serial + 1)
    pending = dict(request, before_revision=expect, reservation_revision=revision)
    if review is not None:
        pending["review"] = review
    return dict(state, revision=revision, intent=pending)


def _reserve(layout, committed, expect, request, review):
    _require(_hex(expect), "invalid_arguments")
    _fields(request, _REQUEST, "invalid_arguments")
    _operands(request, "invalid_arguments")
    if review is not None:
        review = _review_evidence(request, review)
    with _locked_live(layout, initial=_reserved_document(_empty(), request, review), expect=expect) as live:
        state = _load_live(live)
        intent, receipts = state["intent"], state["receipts"]
        prior = _find(layout, state, request["operation_id"])
        if prior is not None:
            return _replay(live, prior, request, review)
        if intent is not None:
            _require(intent["subject"] != request["subject"] and intent["operation_id"] != request["operation_id"],
                     "request_conflict")
        _require(expect == state["revision"], "stale_revision")
        _require(not _blocked(receipts, request["subject"]), "effect_unconfirmed")
        full = len(receipts) + (intent is not None) == _LIMIT
        checkpoint = None
        if full:
            checkpoint, archive = _checkpoint(state)
            if intent is not None or any(row["outcome"] not in _RESOLVED for row in receipts):
                raise _Refusal("landing_history_limit", checkpoint=checkpoint)
            state = dict(state, checkpoint=checkpoint, base_revision=expect, receipts=[])
        _require(intent is None, "request_conflict")
        candidate = _reserved_document(state, request, review)
        revision, pending = candidate["revision"], candidate["intent"]
        _validate_live(candidate)
        raw = _encode(candidate)
        if checkpoint is not None:
            _publish(layout, live, archive, committed, checkpoint, archive=True)
        _publish(layout, live, raw, committed, revision)
    return _result("reserved", committed, revision=revision, intent=pending)


def reserve(root, *, expect, request, review=None):
    """Compare-and-swap an intent into a slot, or replay existing evidence.

    ``review`` is None or the ``(LandingProof, FormalReviewRound, review_record
    result)`` of this landing. The receipt then keeps ``review``: the round's
    ``require_cross_family`` and the served family of each voting role.
    """
    return _call(root, _reserve, expect, request, review)


def _finalize(layout, committed, reservation, observation):
    before = _intent(reservation, "invalid_arguments")
    try:
        _fields(observation, _OBSERVATION, "invalid_arguments")
        _observation(observation, "invalid_arguments")
    except _Refusal:
        # Preserve evidence of an existing intent without provisioning a
        # lock or changing state for an invalid observation.
        if _read_live(layout)["intent"] == reservation:
            committed.append(reservation["reservation_revision"])
        raise
    with _locked_live(layout) as live:
        state = _load_live(live)
        if state["intent"] != reservation:
            prior = _find(layout, state, reservation["operation_id"])
            _require(prior is not None, "request_conflict")
            return _replay(live, prior, reservation, reservation.get("review"),
                           before=reservation["before_revision"], observation=observation)
        committed.append(reservation["reservation_revision"])
        revision = _revision(before + 2)
        # The stored intent supplies every fixed field, with its review evidence.
        row = {field: value for field, value in state["intent"].items() if field != "reservation_revision"}
        row.update(observation, after_revision=revision)
        candidate = dict(state, revision=revision, intent=None, receipts=[*state["receipts"], row])
        _validate_live(candidate)
        _publish(layout, live, _encode(candidate), committed, revision)
    if row["outcome"] == "unknown":
        return _result("unknown", committed, reason="effect_unconfirmed", revision=revision)
    return _result(row["outcome"], committed, receipt=row, revision=revision)


def finalize(root, *, reservation, observation):
    """Settle that exact reservation using an observation made outside the lock."""
    return _call(root, _finalize, reservation, observation)


def _status(layout, committed, checkpoint):
    _require(checkpoint is None or _hex(checkpoint), "invalid_arguments")
    state = _read_live(layout)
    if checkpoint is not None:
        for identifier, receipts in _checkpoints(layout, state):
            if identifier == checkpoint:
                return _result("checkpoint", receipts=receipts, checkpoint_id=checkpoint)
        used = len(state["receipts"]) + (state["intent"] is not None)
        if used == _LIMIT and _checkpoint(state)[0] == checkpoint:
            return _result("blocked_checkpoint", receipts=state["receipts"],
                           intent=state["intent"], checkpoint_id=checkpoint)
        raise _Refusal("checkpoint_missing")
    return _result("status", revision=state["revision"], intent=state["intent"],
                   receipts=state["receipts"], checkpoint=state["checkpoint"])


def status(root, *, checkpoint=None):
    """Read the live reservation or one exact checkpoint without writing."""
    return _call(root, _status, checkpoint)


class _PreflightHold(ValueError):
    def __init__(self, reason, path=None):
        super().__init__(reason)
        self.reason = reason
        self.path = path


def _generation_path(value):
    spelling = str(value) if isinstance(value, Path) else value
    if (type(spelling) is not str or not 0 < len(spelling) <= _MAX_GENERATION_PATH
            or not spelling.isprintable() or not team_queue.valid_workspace_spelling(spelling)
            or len(os.fsencode(spelling)) > _MAX_GENERATION_PATH):
        raise _PreflightHold("invalid_arguments")
    path = Path(spelling)
    if not path.is_absolute() or len(path.parts) > _MAX_GENERATION_DEPTH:
        raise _PreflightHold("invalid_arguments")
    return path


def _approved_manifest(manifest):
    if type(manifest) is not dict or not manifest:
        raise _PreflightHold("invalid_arguments")
    if len(manifest) > _LIMIT:
        raise _PreflightHold("preflight_limit")
    approved = {}
    for name, row in manifest.items():
        if (type(name) is not str or not 0 < len(name) <= _MAX_GENERATION_PATH
                or not name.isprintable() or "\\" in name or len(os.fsencode(name)) > _MAX_GENERATION_PATH):
            raise _PreflightHold("invalid_arguments")
        parts = name.split("/")
        if (len(parts) > _MAX_GENERATION_DEPTH
                or any(part in ("", ".", "..") or len(os.fsencode(part)) > 255 for part in parts)
                or type(row) not in (tuple, list) or len(row) != 2
                or not _hex(row[0]) or type(row[1]) is not int or not 0 <= row[1] <= 0o7777):
            raise _PreflightHold("invalid_arguments", name)
        if len(approved) == _LIMIT:
            raise _PreflightHold("preflight_limit")
        approved[name] = tuple(row)
    return approved


def _entry_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def _preflight_resource(path, *, missing="unreadable_resource"):
    try:
        yield
    except storage.ConfinedFileError as error:
        reason = {"changed": "generation_drift", "missing": missing, "too_large": "preflight_limit",
                  "unsupported": "unsupported_platform", "unsafe": "unsafe_entry"}
        raise _PreflightHold(reason.get(error.reason, "unreadable_resource"), path) from None
    except FileNotFoundError:
        raise _PreflightHold(missing, path) from None
    except OSError:
        raise _PreflightHold("unreadable_resource", path) from None


@contextmanager
def _generation_directory(root, parts=()):
    # The leaf is never opened. Confined storage holds its physical parent
    # for enumeration and for the checked reads that borrow that descriptor.
    with confined_file(root, (*parts, "generation-entry")) as directory:
        yield directory


def _public_link_stamp(parent, link, root, *, expected=None):
    label = str(link)
    with _preflight_resource(label, missing="generation_drift" if expected else "unreadable_resource"):
        if expected is not None:
            with _generation_directory(link.parent) as current:
                if _parent_identity(current) != _parent_identity(parent):
                    raise _PreflightHold("generation_drift", label)
        info = os.stat(link.name, dir_fd=parent.parent_fd, follow_symlinks=False)
        stamp = _entry_stamp(info)
        if not S_ISLNK(info.st_mode) or (expected is not None and stamp != expected):
            raise _PreflightHold("generation_drift", label)
        if info.st_size > _MAX_GENERATION_PATH:
            raise _PreflightHold("preflight_limit", label)
        target = os.readlink(link.name, dir_fd=parent.parent_fd)
        if len(os.fsencode(target)) > _MAX_GENERATION_PATH:
            raise _PreflightHold("preflight_limit", label)
        # A direct absolute or relative pointer can be proved against the
        # held spellings. Do not collapse arbitrary intermediate '..' hops.
        if (Path(target) not in (root, Path(os.path.relpath(root, link.parent)))
                or _entry_stamp(os.stat(link.name, dir_fd=parent.parent_fd, follow_symlinks=False)) != stamp):
            raise _PreflightHold("generation_drift", label)
        return stamp


def _readable(parent, name, info, owner):
    # Bits first: a privileged caller, who can read everything, gets the answer of the generation's owner.
    # Then the access of the credentials that open files, which are not the real ones in a set-user-ID process.
    rights = os.R_OK | os.X_OK if S_ISDIR(info.st_mode) else os.R_OK
    needed = rights << 6 if info.st_uid == owner else rights
    return info.st_mode & needed == needed and os.access(name, rights, dir_fd=parent, effective_ids=True)


class _GenerationScan:
    def __init__(self, root, approved, owner, previous=None):
        self.root = root
        self.approved = approved
        self.owner = owner
        self.previous = previous
        self.stamps = {}
        self.observed = {}
        self.remaining = _MAX_GENERATION_BYTES

    def walk(self, directory, parts=()):
        label = "/".join(parts) if parts else str(self.root)
        with _preflight_resource(label):
            info = directory.parent_stat()
            if info.st_mode & 0o500 != 0o500:
                raise _PreflightHold("unreadable_resource", label)
            before = _entry_stamp(info)
            budget = _MAX_GENERATION_ENTRIES - len(self.stamps)
            with os.scandir(directory.parent_fd) as entries:
                names = [child.name for child in itertools.islice(entries, budget + 1)]
            if len(names) > budget:
                raise _PreflightHold("preflight_limit", label)
            for name in sorted(names, key=os.fsencode):
                self.entry(directory.parent_fd, parts, name)
            if _entry_stamp(directory.parent_stat()) != before:
                raise _PreflightHold("generation_drift", label)

    def entry(self, parent, parts, name):
        if (len(self.stamps) == _MAX_GENERATION_ENTRIES
                or sum(map(len, parts)) + len(parts) + len(name) > _MAX_GENERATION_PATH):
            raise _PreflightHold("preflight_limit", name)
        path = "/".join((*parts, name))
        if len(os.fsencode(path)) > _MAX_GENERATION_PATH:
            raise _PreflightHold("preflight_limit", path)
        if path in self.stamps:
            raise _PreflightHold("generation_drift", path)
        with _preflight_resource(path, missing="generation_drift"):
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            stamp = _entry_stamp(info)
            if self.previous is not None and self.previous.get(path) != stamp:
                raise _PreflightHold("generation_drift", path)
            self.stamps[path] = stamp
            declared = self.approved.get(path)
            if declared is not None:
                if not S_ISREG(info.st_mode):
                    raise _PreflightHold("unsafe_entry", path)
                if self.previous is None:
                    self.read(parent, name, path, info, declared)
            elif not (S_ISDIR(info.st_mode) or S_ISREG(info.st_mode)):
                raise _PreflightHold("unsafe_entry", path)
            elif info.st_mode & 0o222:
                raise _PreflightHold("undeclared_writable", path)
            elif not _readable(parent, name, info, self.owner):
                raise _PreflightHold("unreadable_resource", path)
            elif S_ISDIR(info.st_mode):
                self.descend(parent, (*parts, name), path, stamp)

    def descend(self, parent, parts, path, stamp):
        if len(parts) >= _MAX_GENERATION_DEPTH:
            raise _PreflightHold("preflight_limit", path)
        # Compare the reopened child to the entry of the borrowed parent
        # before reading anything through it, and repeat after enumeration.
        with _generation_directory(self.root, parts) as child:
            if _entry_stamp(child.parent_stat()) != stamp:
                raise _PreflightHold("generation_drift", path)
            self.walk(child, parts)
            if _entry_stamp(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)) != stamp:
                raise _PreflightHold("generation_drift", path)

    def read(self, parent, name, path, info, declared):
        digest, mode = declared
        actual_mode = S_IMODE(info.st_mode)
        if mode != actual_mode:
            raise _PreflightHold("mode_mismatch", path)
        if not _readable(parent, name, info, self.owner):
            raise _PreflightHold("unreadable_resource", path)
        maximum = min(self.remaining, _MAX_BYTES)
        # Do not pass an exhausted zero budget to the shared checked reader.
        if info.st_size > maximum:
            raise _PreflightHold("preflight_limit", path)
        raw, observed = ConfinedFile(parent, name).read_checked(max(1, maximum), expected=info)
        actual = hashlib.sha256(raw).hexdigest()
        if actual != digest:
            raise _PreflightHold("byte_drift", path)
        self.remaining -= len(raw)
        self.observed[path] = (actual, S_IMODE(observed.st_mode))


def _generation_evidence(root, link, approved):
    with ExitStack() as stack, _preflight_resource(str(root)):
        directory = stack.enter_context(_generation_directory(root))
        identity = directory.parent_stat()
        if link is not None:
            with _preflight_resource(str(link)):
                parent = stack.enter_context(_generation_directory(link.parent))
            pointer = _public_link_stamp(parent, link, root)
        scan = _GenerationScan(root, approved, identity.st_uid)
        scan.walk(directory)
        missing = approved.keys() - scan.observed.keys()
        if missing:
            raise _PreflightHold("missing_entry", min(missing))
        check = _GenerationScan(root, approved, identity.st_uid, scan.stamps)
        check.walk(directory)
        missing = scan.stamps.keys() - check.stamps.keys()
        if missing:
            raise _PreflightHold("generation_drift", min(missing))
        with _generation_directory(root) as current:
            if _entry_stamp(current.parent_stat()) != _entry_stamp(identity):
                raise _PreflightHold("generation_drift", str(root))
        if link is not None:
            _public_link_stamp(parent, link, root, expected=pointer)
        return {
            "version": 1, "device": identity.st_dev, "inode": identity.st_ino,
            "link_sha256": None if link is None else hashlib.sha256(os.fsencode(link)).hexdigest(),
            "manifest_sha256": hashlib.sha256(_encode(approved)).hexdigest(),
            "observed_sha256": hashlib.sha256(_encode(scan.observed)).hexdigest(),
        }


def _preflight_replay(receipt, observed, root):
    if receipt is None:
        return
    if (type(receipt) is not dict or len(receipt) != len(observed)
            or any(type(key) is not str or len(key) > _MAX_TEXT for key in receipt)
            or receipt.keys() != observed.keys()):
        raise _PreflightHold("receipt_conflict", str(root))
    for key, value in observed.items():
        prior = receipt[key]
        if (type(prior) is not type(value) or (type(prior) is str and not _hex(prior)) or prior != value):
            raise _PreflightHold("receipt_conflict", str(root))


def metadata_preflight(generation_root, *, manifest, public_link=None, receipt=None):
    """Return PASS evidence for an owner-supplied generation and approved file pins.

    Supply the physical absolute root, an optional direct public symlink,
    and a dictionary of relative file names to (SHA-256, original mode).
    A supplied receipt is checked against fresh evidence. This service
    reads the generation and returns evidence for the caller to retain.
    """
    try:
        if (not descriptor_supported() or "scandir" not in {func.__name__ for func in os.supports_fd}
                or "access" not in {func.__name__ for func in os.supports_effective_ids}
                or (public_link is not None
                    and "readlink" not in {func.__name__ for func in os.supports_dir_fd})):
            raise _PreflightHold("unsupported_platform")
        root = _generation_path(generation_root)
        link = None if public_link is None else _generation_path(public_link)
        approved = _approved_manifest(manifest)
        observed = _generation_evidence(root, link, approved)
        _preflight_replay(receipt, observed, root)
        return _result("pass", receipt=observed)
    except _PreflightHold as error:
        label = error.path
        if label is not None:
            canonical = primitives.sanitize_display(label, max_len=None)
            label = primitives.redact_display_secrets(canonical, limit=len(canonical))[:_PREFLIGHT_DISPLAY_LIMIT]
        return _result("hold", reason=error.reason, path=label)
    except (OSError, ValueError, RuntimeError):
        return _result("hold", reason="state_unavailable", path=None)
