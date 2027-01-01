"""Mailbox refusal families, fixed recovery advice and wire rendering."""

from contextlib import contextmanager
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
import re
from types import MappingProxyType

from aegis_core.primitives import sanitize_display
from aegis_core.redaction import clip_rendered_text, guidance_value

__all__ = [
    "BOUNDARY_ERRORS", "refusal_boundary",
    "BusyError", "MailboxReasonError", "MailboxRefusal", "RecordRefusal",
    "render_mailbox_refusal", "rebuild_mailbox_refusal", "manifest_field", "cursor_repair_refusal", "error_result",
    "MAX_BYTES", "MAX_CHARS", "NEXT_ACTIONS", "OWNER_EVIDENCE_LOCK",
    "LockAdvice", "lock_display", "require", "safe_path",
]

MAX_BYTES = 262144
MAX_CHARS = 60000
OWNER_EVIDENCE_LOCK = "team-mailbox-evidence.lock"
BOUNDARY_ERRORS = (ValueError, KeyError, UnicodeError, RecursionError, OverflowError)


_NEXT = {
    "busy": "Wait for the current writer; inspect an abandoned lock before a bounded retry.",
    "unauthorized": "Use a caller role admitted for this operation.",
    "unsupported_platform": "Use a platform with descriptor-relative no-follow storage.",
    "unknown_host": "Select a host in the injected host table.",
    "host_unavailable": "Provide a qualified host observation port, then retry.",
    "invalid_profile": "Review the team profile with aegis team config show --json, then retry.",
    "delivery_context_required": "Configure the owner-selected delivery roots before writing evidence.",
    "too_large": "Reduce the input or reconcile retained history before retrying.",
    "unsafe_path": "Restore regular, singly linked records under the trusted root.",
    "missing": "Restore the required record from trusted evidence before retrying.",
    "exists": "Read the current history before retrying with a new identifier.",
    "closed": "Open a new mailbox context.",
    "invalid_record": "Reconcile the input and stored history against the mailbox schema.",
    "rate_limited": "Wait for the rate window to pass before retrying the post or disposition.",
    "scope": "choose a permitted route and message role for this endpoint",
    "binding": "refresh the connection from the current acknowledged endpoint binding",
    "reference": "Use a validated existing message or record reference.",
    "history": "ask the owner to resolve the mailbox history limit",
    "io": "Check storage availability and read current history before retrying.",
}


_MANIFEST_REPAIR_ACTIONS = {
    "manifest": "Restore a bounded manifest with schema, writer_limit, endpoints and counterparts before retrying.",
    "schema": "Repair the manifest schema field to use aegis.hierarchy-pilot/v1 before retrying.",
    "writer_limit": "Repair the manifest writer_limit field to use an integer within the owner writer ceiling before retrying.",
    "endpoints": "Repair the manifest endpoints field: check endpoint names, lane kinds and required hierarchy roles before retrying.",
    "counterparts": "Repair the manifest counterparts field: check endpoint pairs, cross-hierarchy roles and unique membership before retrying.",
}


_CURSOR_REPAIR_ACTIONS = MappingProxyType({
    "unsafe_path": (
        "Ambiguous legacy cursor. The owner must identify the pair from trusted evidence before moving it."
    ),
    "exists": (
        "Two cursor files exist for one pair. The owner must reconcile their progress and keep one canonical file."
    ),
})


def cursor_repair_refusal(reason):
    """Return fixed owner advice for a board cursor migration conflict."""
    refusal = MailboxRefusal(reason)
    action = _CURSOR_REPAIR_ACTIONS.get(reason)
    if action is None:
        _refusal_error(reason, consumption=True)
    refusal.next_action = action
    return refusal


@contextmanager
def refusal_boundary(*, passthrough=(), translate=None):
    """Render mailbox failures first, preserving domain errors and programming errors."""
    try:
        yield
    except MailboxRefusal as error:
        if translate is None:
            raise rebuild_mailbox_refusal(error) from None
        raise translate("refusal", render_mailbox_refusal(error)["reason"]) from None
    except passthrough:
        raise
    except OSError:
        if translate is None:
            raise MailboxRefusal("io") from None
        raise translate("io", "io") from None
    except BOUNDARY_ERRORS:
        if translate is None:
            raise MailboxRefusal("invalid_record") from None
        raise translate("invalid", "invalid_record") from None


@contextmanager
def manifest_field(field):
    """Attach only source-selected advice; legacy labels may contain input values."""
    try:
        yield
    except MailboxRefusal as error:
        payload = render_mailbox_refusal(error)
        refusal = MailboxRefusal(payload["reason"])
        refusal.next_action = _MANIFEST_REPAIR_ACTIONS[field]
        raise rebuild_mailbox_refusal(refusal) from None


class MailboxReasonError(Exception):
    """Programming error: a refusal reason has no fixed recovery advice."""


_RECORD_ADVICE = MappingProxyType({
    "E_FORMAT": "Supply a valid canonical record and matching retry arguments.",
    "E_HASH": "Restore the record bytes from trusted evidence.",
    "E_AUTH": "Use the current binding and granted record references.",
    "E_REF": _NEXT["reference"],
    "E_SELECTOR": "Select fields present in the record schema.",
    "E_SPAN": "Select spans present in the validated record.",
    "E_LIMIT": "Reduce the record, selection or retained history.",
})


def _refusal_error(reason, *, consumption=False):
    shown = (guidance_value(reason, limit=160, canonicalize=sanitize_display)
             if type(reason) is str else "<non-string>")
    shown = clip_rendered_text(shown, limit=160, canonicalize=sanitize_display)
    message = ("mailbox refusal advice does not match reason: " if consumption
               else "mailbox refusal reason has no advice: ")
    raise MailboxReasonError(message + (shown or "<empty>")) from None


def _refusal_policy(cls):
    table = getattr(cls, "advice_table", None)
    if table is MailboxRefusal.advice_table:
        table = _NEXT
    contract = getattr(cls, "advice_contract", None)
    if (type(table) not in (dict, MappingProxyType) or not 0 < len(table) <= 128
            or type(contract) is not str or contract not in {"mailbox", "busy", "record_codec"}):
        raise MailboxReasonError("invalid mailbox refusal advice declaration") from None
    for key, value in table.items():
        if (type(key) is not str or not 0 < len(key) <= 160
                or type(value) is not str or not 0 < len(value) <= MAX_BYTES):
            raise MailboxReasonError("invalid mailbox refusal advice declaration") from None
    return table, contract


def _record_advice(state, reason, action, *, initializing=False):
    record = state.get("record_error")
    if type(record) is not dict or len(record) > 128:
        _refusal_error(reason, consumption=True)
    detail = record.get("error")
    if type(detail) is not dict or len(detail) > 128:
        _refusal_error(reason, consumption=True)
    if initializing:
        reason = detail.get("code")
    if (type(reason) is not str or reason not in _RECORD_ADVICE
            or type(detail.get("code")) is not str or detail["code"] != reason):
        _refusal_error(reason, consumption=True)
    selected = detail.get("next_action", _RECORD_ADVICE[reason])
    if initializing:
        action = selected
    if (type(selected) is not str or not 0 < len(selected) <= MAX_BYTES
            or action not in (selected, _RECORD_ADVICE[reason])):
        _refusal_error(reason, consumption=True)
    # Retain envelope bytes while making its advice fields an independent snapshot.
    return {**record, "error": dict(detail)}


def _refusal_state(error):
    state = object.__getattribute__(error, "__dict__")
    table, contract = _refusal_policy(type(error))
    return _refusal_values(state, table, contract)


def _refusal_values(state, table, contract):
    reason, action = state.get("reason"), state.get("next_action")
    code, status = state.get("code"), state.get("status")
    if (type(reason) is not str or type(action) is not str or not 0 < len(action) <= MAX_BYTES
            or type(code) is not int or code != 1 or type(status) is not str or status != "refused"):
        _refusal_error(reason, consumption=True)
    record = None
    if contract == "record_codec":
        record = _record_advice(state, reason, action)
    else:
        if reason not in table or contract == "busy" and reason != "busy":
            _refusal_error(reason, consumption=True)
        allowed = action == table[reason]
        if not allowed and contract == "mailbox" and table is _NEXT:
            allowed = (action == _CURSOR_REPAIR_ACTIONS.get(reason)
                       or (reason in {"invalid_record", "too_large"}
                           and action in _MANIFEST_REPAIR_ACTIONS.values()))
        if contract == "busy" and (advice := state.get("_busy_advice")) is not None:
            allowed = type(advice) is LockAdvice and action == advice.busy_action
        if not allowed:
            _refusal_error(reason, consumption=True)
    return {"status": status, "reason": reason, "next_action": action, "code": code}, record, contract


def _checked_refusal(error):
    """Select a trusted family and validate raw state without subclass hooks."""
    family = None
    for base in type.__getattribute__(type(error), "__mro__"):
        if base is BusyError or base is MailboxRefusal or base is RecordRefusal:
            family = base
            break
    if family is None:
        _refusal_error(None, consumption=True)
    contract = ("busy" if family is BusyError else
                "record_codec" if family is RecordRefusal else "mailbox")
    state = object.__getattribute__(error, "__dict__")
    payload, envelope, _contract = _refusal_values(state, _NEXT, contract)
    return family, contract, payload, envelope, state.get("_busy_advice")


def rebuild_mailbox_refusal(error):
    """Return a fresh base-family exception for the caller to raise."""
    family, contract, payload, envelope, advice = _checked_refusal(error)
    refusal = ValueError.__new__(family)
    refusal.reason, refusal.next_action = payload["reason"], payload["next_action"]
    refusal.code, refusal.status = payload["code"], payload["status"]
    if contract == "record_codec":
        refusal.record_error = envelope
    if contract == "busy":
        refusal._busy_advice = advice
    ValueError.__init__(refusal, _refusal_message(payload, contract))
    return refusal


def render_mailbox_refusal(error, *, record=False):
    """Project checked state without invoking instance serializers."""
    _, contract, payload, envelope, _ = _checked_refusal(error)
    return envelope if record and contract == "record_codec" else payload


def _refusal_message(payload, contract):
    prefix = "record refused: " if contract == "record_codec" else "mailbox refused: "
    return prefix + payload["reason"]


class MailboxRefusal(ValueError):
    """Operational refusal: code 1, fixed reason and a concrete next action.

    Advice is checked before construction and again at consumption. Subclasses
    overriding initialization must declare their own table or advice contract.
    The dictionary, text and public payload fields share one validation boundary.
    """
    advice_table = _NEXT
    advice_contract = "mailbox"

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if any(name in cls.__dict__ for name in ("as_dict", "__str__", "__repr__", "__getattribute__")):
            raise MailboxReasonError("mailbox refusal consumption methods cannot be overridden") from None
        if "__init__" in cls.__dict__ and not any(
                name in cls.__dict__ for name in ("advice_table", "advice_contract")):
            raise MailboxReasonError("mailbox refusal initializer must declare advice") from None
        _refusal_policy(cls)
        if "__init__" in cls.__dict__:
            initializer = cls.__dict__["__init__"]
            if not callable(initializer):
                raise MailboxReasonError("invalid mailbox refusal advice declaration") from None

            @wraps(initializer)
            def initialize(self, *args, **kwargs):
                state = object.__getattribute__(self, "__dict__")
                depth = state.get("_refusal_initializing", 0)
                if type(depth) is not int or not 0 <= depth < 32:
                    _refusal_error(state.get("reason"), consumption=True)
                state["_refusal_initializing"] = depth + 1
                try:
                    result = initializer(self, *args, **kwargs)
                    if result is not None:
                        raise MailboxReasonError("mailbox refusal initializer must return None") from None
                finally:
                    state["_refusal_initializing"] = depth
                if depth == 0:
                    _refusal_state(self)
            cls.__init__ = initialize

    def __init__(self, reason):
        table, contract = _refusal_policy(type(self))
        table = _RECORD_ADVICE if contract == "record_codec" else table
        if type(reason) is not str or reason not in table:
            _refusal_error(reason)
        self.reason = reason
        self.next_action = table[reason]
        self.code = 1
        self.status = "refused"
        super().__init__("mailbox refused: " + reason)

    def as_dict(self):
        return _refusal_state(self)[0]

    def __getattribute__(self, name):
        if name in {"reason", "next_action", "code", "status", "record_error", "args"}:
            state = object.__getattribute__(self, "__dict__")
            if (name == "record_error" and state.get("_refusal_initializing", 0)
                    and _refusal_policy(type(self))[1] == "record_codec"):
                return _record_advice(state, None, None, initializing=True)
            payload, record, contract = _refusal_state(self)
            if name in payload:
                return payload[name]
            if name == "record_error" and contract == "record_codec":
                return record
            if name == "args":
                return (_refusal_message(payload, contract),)
        return object.__getattribute__(self, name)

    def __str__(self):
        payload, _record, contract = _refusal_state(self)
        return _refusal_message(payload, contract)

    def __repr__(self):
        return type(self).__name__ + "(" + repr(MailboxRefusal.__str__(self)) + ")"


class BusyError(MailboxRefusal):
    """One lock-busy type, shared by every mailbox writer."""
    advice_table = _NEXT
    advice_contract = "busy"

    def __init__(self, path=None):
        super().__init__("busy")
        if path is not None:
            self._busy_advice = path if type(path) is LockAdvice else LockAdvice(path)
            self.next_action = self._busy_advice.busy_action


class RecordRefusal(MailboxRefusal):
    """Typed operational refusal retaining the codec's fixed wire envelope."""
    advice_contract = "record_codec"

    def __init__(self, error, tool):
        self.record_error = error_result(error, tool=tool, max_chars=MAX_CHARS)
        detail = self.record_error["error"]
        self.reason, self.code, self.status = error.code, 1, "refused"
        self.next_action = detail.get("next_action", _RECORD_ADVICE[error.code])
        ValueError.__init__(self, "record refused: " + self.reason)


NEXT_ACTIONS = {
    "binding": _NEXT["binding"],
    "reference": "cite only records sent, received or delegated to this endpoint",
    "cited_reference": "select fields without refs (e.g. body) or ask the sender to delegate the cited records",
    "lock": "inspect <parent>/.records-store.lock and <store>/.publish.lock for abandoned reservations before retrying",
    "mailbox_lock": "inspect the mailbox .write.lock before retrying",
    "scope": _NEXT["scope"],
    "identity": "restore the complete .root-id from a trusted backup; initialize a fresh root separately",
    "attribution": "read the original code-published stub for this record",
    "message_id": "choose a new message_id for this sender binding",
}
# Cursor advice is only for a later inbox row that does not fit. A single ordinary row,
# a record view, a ref, an invalid option, and a history limit each name their own repair.
DIGEST_PAGE_NEXT = ("reduce limit, keep after_message_id, and read an individually oversized "
                    "ordinary message through the inbox path")
DIGEST_INBOX_NEXT = "read the ordinary message through the inbox path"
DIGEST_VIEW_NEXT = ("request fewer refs, or narrow fields (for example body) or outline, "
                    "or use mailbox_read_record with narrower fields")
# The codec measures this envelope before any selected field, so a narrower
# selector cannot satisfy it. The repair is a larger max_chars.
DIGEST_VIEW_MINIMUM_NEXT = ("pass max_chars large enough for the record view, as an integer from 0 to "
                            + str(MAX_CHARS))


_HISTORY_NEXT = _NEXT["history"]


def error_result(error, *, tool, max_chars):
    if isinstance(error, MailboxRefusal):
        return render_mailbox_refusal(error, record=True)
    publishing = tool == "mailbox_publish_record"
    result = error.as_dict()
    if error.code == "E_SELECTOR" and not error.detail and tool in ("mailbox_read_record", "mailbox_digest"):
        result["error"]["message"] = (
            "invalid record view. Use up to 16 `fields` selectors of 1 to 1024 characters, at most 8 levels deep. "
            "Use dotted paths, indices, one-level * or row projection (findings.*.{id,severity,file,line}). "
            "Pass `outline` as a boolean."
        )
        return result
    if error.code == "E_AUTH" and error.detail in NEXT_ACTIONS:
        result["error"]["message"] = {
            "binding": "endpoint binding refused", "reference": "record authorization refused",
            "lock": "publication lock timed out", "scope": "mailbox route or role refused",
            "mailbox_lock": "mailbox writer lock timed out",
            "identity": "record root identity unavailable or invalid",
            "attribution": "record attribution does not match mailbox message",
            "message_id": "message_id belongs to another sender binding; choose a new message_id",
            "cited_reference": "cited record access refused",
        }[error.detail]
        result["error"]["next_action"] = NEXT_ACTIONS[error.detail]
    if tool == "mailbox_digest" and error.code == "E_LIMIT" and error.detail == "digest_limit":
        result["error"]["message"] = "invalid limit"
        result["error"]["next_action"] = "pass limit as an integer from 1 to 100"
    elif tool == "mailbox_digest" and error.code == "E_LIMIT" and error.detail == "digest_max_chars":
        result["error"]["message"] = "invalid max_chars"
        result["error"]["next_action"] = "pass max_chars as an integer from 0 to " + str(max_chars)
    elif tool == "mailbox_digest" and error.code == "E_LIMIT" and error.detail == "digest_page":
        result["error"]["message"] = "digest output limit exceeded"
        result["error"]["next_action"] = DIGEST_PAGE_NEXT
    elif tool == "mailbox_digest" and error.code == "E_LIMIT" and error.detail == "digest_inbox":
        result["error"]["message"] = "digest output limit exceeded"
        result["error"]["next_action"] = DIGEST_INBOX_NEXT
    elif tool == "mailbox_digest" and error.code == "E_LIMIT" and error.detail == "digest_view":
        result["error"]["message"] = "digest output limit exceeded"
        result["error"]["next_action"] = DIGEST_VIEW_NEXT
    elif tool == "mailbox_digest" and error.code == "E_LIMIT" and error.detail == "digest_view_minimum":
        result["error"]["message"] = "digest output limit exceeded"
        result["error"]["next_action"] = DIGEST_VIEW_MINIMUM_NEXT
    elif tool == "mailbox_digest" and error.code == "E_LIMIT" and error.detail == "digest_floor":
        result["error"]["message"] = "digest output limit exceeded"
        result["error"]["next_action"] = ("pass max_chars large enough for the digest page, as an integer from 0 to "
                                          + str(max_chars))
    elif error.code == "E_LIMIT" and error.detail != "record" and (publishing or error.detail in ("grants", "history")):
        message, action = {
            "grants": ("record grant limit exceeded", "reduce delegated references or ask the owner to inspect the grant index"),
            "history": ("mailbox history limit reached", _HISTORY_NEXT),
        }.get(error.detail, ("record publication limit exceeded", "split the record or reduce its body or references"))
        result["error"].update(message=message, next_action=action)
    if tool == "mailbox_digest" and error.code == "E_LIMIT" and hasattr(error, "budget_advice"):
        result["error"].update(error.budget_advice)
    return result


def require(condition, message="", *, reason="invalid_record"):
    # Legacy validation labels are deliberately never exposed as diagnostics.
    if not condition:
        raise MailboxRefusal(reason)


def safe_path(value):
    spelling = str(value) if isinstance(value, Path) else value
    require(type(spelling) is str and 0 < len(spelling) <= 32768, reason="unsafe_path")
    require("\x00" not in spelling and "\\" not in spelling, reason="unsafe_path")
    path = Path(spelling)
    require(path.is_absolute() and ".." not in path.parts and len(path.parts) <= 128,
            reason="unsafe_path")
    for part in path.parts[1:]:
        require(len(part) <= 255 and not any(0xD800 <= ord(c) <= 0xDFFF for c in part),
                reason="unsafe_path")
        require(len(part.encode("utf-8")) <= 255, reason="unsafe_path")
    return path


def lock_display(path):
    return _lock_display(safe_path(path))


def _lock_display(path):
    # Generated lock names are public identifiers, separate from the untrusted parent.
    structured = path.name in {".write.lock", OWNER_EVIDENCE_LOCK} or re.fullmatch(r"\.witness-[0-9a-f]{64}\.lock", path.name)
    limit = 1023 - len(path.name) if structured else 1024
    shown = guidance_value(str(path.parent if structured else path), limit=limit, canonicalize=sanitize_display)
    shown = clip_rendered_text(shown, limit=limit, canonicalize=sanitize_display)
    return shown.rstrip("/") + "/" + path.name if structured else shown


@dataclass(frozen=True)
class LockAdvice:
    """Prepare output from a validated lock path for one reservation."""

    __slots__ = ("path", "display")
    path: Path
    display: str

    def __init__(self, path):
        path = safe_path(path)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "display", _lock_display(path))

    @property
    def busy_action(self):
        return ("Inspect the current writer or abandoned lock at " + self.display
                + "; retry only after release.")
