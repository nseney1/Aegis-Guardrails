"""Wire vocabulary for protected canonical decision commands and results."""

from types import MappingProxyType

__all__ = [
    "COMMAND_FIELDS", "CORRELATION_FIELDS", "NEXT_ACTION", "RECEIPT_FIELDS",
    "RESULT_FIELDS", "RESULT_SCHEMA", "STATE_EFFECTS",
]

CORRELATION_FIELDS = ("event_id", "request_id", "request_sha256")
COMMAND_FIELDS = frozenset((*CORRELATION_FIELDS, "decision", "reason"))
RESULT_FIELDS = frozenset((*CORRELATION_FIELDS, "schema", "state", "effect", "code", "reason",
                           "receipt", "native_qualified"))
RECEIPT_FIELDS = frozenset(("event_id", "sequence", "event_sha256", "execution_enabled"))
RESULT_SCHEMA = "aegis.protected-decision-commit/v1"
STATE_EFFECTS = MappingProxyType({
    "recorded": "canonical_decision", "recovered": "none", "refused": "none", "unknown": "possible",
})
NEXT_ACTION = "Reconcile original canonical evidence before retrying."
