"""Fixed public advice and I/O codes for lifecycle refusals."""

import errno
from types import MappingProxyType

__all__ = ["CONTINUATION_ADVICE", "MAX_CONTINUATION_REASON_LENGTH", "OS_REFUSAL_CODES"]

CONTINUATION_ADVICE = MappingProxyType({
    "a delegation authorizes the Decider, not work": "Publish a fresh, correctly scoped work request for approval.",
    "actor cumulative active cap reached": "Use authorized actor succession or escalate the cap to the owner.",
    "bounded authority exhausted": "Publish a fresh, correctly scoped request with starts available for approval.",
    "bounded authority expired": "Publish a fresh, correctly scoped request with a current expiry for approval.",
    "canonical request is denied": "Publish a fresh, correctly scoped request and register its small-change plan for approval.",
    "invalid small-change participant generation": "Bind the plan to the current participants and their generations.",
    "no approved bounded authority": (
        "Obtain approval if the eligible authority request awaits its first decision. "
        "If authority is missing or denied, publish a fresh, correctly scoped request for approval."
    ),
    "prerequisite lacks accepted delivery": "After acceptance and delivery, record each prerequisite's canonical completion.",
    "prerequisite has been superseded": (
        "Publish a fresh dependent request with corrected prerequisites and register a fresh plan where applicable, "
        "then obtain approval. If corrected prerequisites need an owner decision, record a hold and escalate to the owner."
    ),
    "request is outside approved continuation": "Publish a fresh request with scope covering this work for approval.",
    "small-change participant generation mismatch": "Bind the plan to the current participants and their generations.",
    "small-change participant is no longer current": (
        "Before dispatch, publish a fresh request and register a plan with current participants. "
        "For already-started work, record the canonical disposition."
    ),
    "small-change participant role mismatch": "Bind the plan to the current participants and their generations.",
    "small-change plan lacks admission": "Record admission for the approved small-change plan.",
    "small-change plan lacks approval": (
        "Obtain approval if the eligible plan awaits its first decision. "
        "If denied, publish a fresh, correctly scoped request and register its plan for approval."
    ),
    "small-change reviewer must be independent": "Bind an independent reviewer to the small-change plan.",
})
MAX_CONTINUATION_REASON_LENGTH = max(map(len, CONTINUATION_ADVICE))

OS_REFUSAL_CODES = MappingProxyType({
    errno.ENOENT: "missing",
    errno.EEXIST: "exists",
    errno.ELOOP: "unsafe_path",
    errno.ENOTDIR: "unsafe_path",
})
