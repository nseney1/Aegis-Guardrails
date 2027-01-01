# SPDX-License-Identifier: Apache-2.0
"""Closed native operator and independent, read-only fixture inspection.

Evidence can substantiate a fixture's claims. It cannot authorize execution.
"""
import hashlib

from aegis_core import team_lifecycle as lifecycle
from aegis_core.storage_confined import confined_file
from aegis_core.team_lifecycle_schema import GATES
from aegis_core.team_native_bridge import BridgeRefusal, correlation
from aegis_core.team_path_proof import MAX_EVIDENCE_BYTES

__all__ = [
    "NATIVE_HOLD", "MAX_EVIDENCE_BYTES", "OperatorRefusal", "answer",
    "verify_refs", "inspect_provider", "NativeProvider", "Operator",
]

NATIVE_HOLD = "authenticated native operator execution is unavailable"
_ADVICE = {
    "unqualified": "Retain the refusal. Native execution is unavailable.",
    "invalid_correlation": "Supply the original request ID and SHA-256.",
    "invalid_provider": "Check the disposable provider and its gates.",
    "invalid_evidence": "Restore the referenced gate evidence and check its digest.",
}


class OperatorRefusal(ValueError):
    """A fixed explanation and recovery action, independent of caller text."""

    def __init__(self, code):
        self.code = code
        self.reason = NATIVE_HOLD if code == "unqualified" else code
        self.next_action = _ADVICE[code]
        super().__init__(self.reason)


def answer(state, effect, reason, intent_id=None, *, code=None, next_action=None):
    result = {"state": state, "effect": effect, "reason": reason,
              "intent_id": intent_id, "native_qualified": False}
    if code is not None:
        result["code"] = code
    if next_action is not None:
        result["next_action"] = next_action
    return result


def _fields(value, required):
    # Exclude foreign keys before any membership test or lookup.
    lifecycle.require(type(value) is dict and len(value) == len(required))
    lifecycle.require(all(type(key) is str for key in value))
    lifecycle.fields(value, required)


@lifecycle.boundary
def _verify(references):
    lifecycle.require(type(references) is list)
    lifecycle.bounded_tree(references, limit=lifecycle.MAX_STATE_BYTES)
    lifecycle.evidence(references)
    for reference in references:
        path = lifecycle.safe_path(reference["path"])
        with confined_file(path.anchor, path.parts[1:]) as handle:
            observed = hashlib.sha256(handle.read_bytes(MAX_EVIDENCE_BYTES))
        lifecycle.require(observed.hexdigest() == reference["sha256"])


def verify_refs(references):
    """Verify every claim against the raw bytes read through a held parent."""
    try:
        _verify(references)
    except lifecycle.LifecycleRefusal:
        raise OperatorRefusal("invalid_evidence") from None


@lifecycle.boundary
def _request_source(request):
    lifecycle.require(type(request) is dict and all(type(key) is str for key in request))
    return request["source"]


@lifecycle.boundary
def _inspect(provider, request, actor, generation):
    source = _request_source(request)
    lifecycle.require(type(source) is dict)
    expected = lifecycle.encoded(source)
    inspect = getattr(provider, "inspect", None)
    lifecycle.require(callable(inspect))
    result = inspect(request, actor, generation)
    _fields(result, {"qualified", "mode", "source", "gates", "reason"})
    lifecycle.require(type(result["mode"]) is str and result["mode"] == "fixture")
    lifecycle.require(result["qualified"] is True and type(result["reason"]) is str)
    # JSON alone merges tuples with lists, Python equality merges booleans with integers.
    supplied = result["source"]
    lifecycle.require(type(supplied) is dict and lifecycle.encoded(supplied) == expected and supplied == source)
    _fields(result["gates"], GATES)
    return result


def inspect_provider(provider, request, actor, generation):
    """Inspect a disposable fixture once, preserving distinct evidence errors."""
    try:
        inspected = _inspect(provider, request, actor, generation)
    except lifecycle.LifecycleRefusal:
        raise OperatorRefusal("invalid_provider") from None
    for references in inspected["gates"].values():
        verify_refs(references)
    return inspected


class NativeProvider:
    """The native provider has no execution authority."""

    def inspect(self, request, actor, generation):
        try:
            source = _request_source(request)
        except lifecycle.LifecycleRefusal:
            raise OperatorRefusal("invalid_provider") from None
        return {"qualified": False, "mode": "native", "source": source, "gates": {},
                "reason": NATIVE_HOLD, "code": "unqualified", "next_action": _ADVICE["unqualified"]}

    def execute(self, request, intent_id):
        raise OperatorRefusal("unqualified")


def _async_reply(request_id, request_sha256):
    code, reason = "unqualified", NATIVE_HOLD
    try:
        correlation(request_id, request_sha256)
    except BridgeRefusal:
        request_id = request_sha256 = None
        code = reason = "invalid_correlation"
    return {
        **answer("refused", "none", reason, code=code, next_action=_ADVICE[code]),
        "schema": "aegis.operator-async-result/v1",
        "request_id": request_id, "request_sha256": request_sha256,
        "original_actor": None, "original_generation": None,
        "association": None, "association_sha256": None,
        "provider_handle": None, "provider_state": "not_started",
        "outcome": None, "exit_code": None, "evidence": [], "terminal_sha256": None,
    }


class Operator:
    """Refuse before consulting storage, a provider or a qualification gate."""

    def __init__(self, lifecycle_root, provider, *, evidence_only=False, qualification_gate=None):
        self.root = lifecycle_root
        self.provider = provider
        self.evidence_only = evidence_only
        self.qualification_gate = qualification_gate

    def execute(self, request_id, actor, generation):
        return answer("refused", "none", NATIVE_HOLD, code="unqualified", next_action=_ADVICE["unqualified"])

    def submit(self, request_id, request_sha256, actor, generation, target):
        return _async_reply(request_id, request_sha256)

    def observe(self, request_id, request_sha256, actor, generation):
        return _async_reply(request_id, request_sha256)

    def cancel(self, request_id, request_sha256, actor, generation, reason):
        return _async_reply(request_id, request_sha256)
