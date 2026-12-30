"""Arbiter: Deterministic divergence detector.

Compares Spec Agent predictions against Code Agent claims, with Layer 1
tool evidence as tiebreaker. Pure set logic — no LLM judgment.

The Arbiter answers three questions:
1. Did the Spec Agent predict a risk that the Code Agent didn't address? (blind spot)
2. Did the Code Agent claim something that Layer 1 tools contradict? (false claim)
3. Did both agree but Layer 1 shows a problem anyway? (shared blind spot)
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional, Sequence

from aegis_core.stats import wilson_ci

from . import (
    ArbitrationResult, Claim, Divergence, Prediction,
    ReviewGaps, RiskCategory, Severity, ToolEvidence, Verdict,
)


def arbitrate(
    predictions: list[Prediction],
    claims: list[Claim],
    layer1_evidence: list[ToolEvidence],
    *,
    spec_agent_failed: bool = False,
    gaps: Optional[ReviewGaps] = None,
) -> ArbitrationResult:
    """Compare predictions vs claims vs tool evidence.

    Divergence detection is pure set operations on RiskCategory enums.
    No natural language comparison. No LLM.

    Returns ArbitrationResult with divergences, convergences, and verdict. ``gaps`` is what
    the review left out; None means it was not tracked and adds no reason.
    """
    divergences: list[Divergence] = []
    convergences: list[RiskCategory] = []

    # Index by category for O(1) lookup
    pred_by_cat: dict[RiskCategory, list[Prediction]] = {}
    for p in predictions:
        pred_by_cat.setdefault(p.category, []).append(p)

    claim_by_cat: dict[RiskCategory, list[Claim]] = {}
    for c in claims:
        claim_by_cat.setdefault(c.category, []).append(c)

    # Index Layer 1 failures by relevance (BUG-078: group by tool to prevent multi-target collisions)
    layer1_failures = [e for e in layer1_evidence if not e.verdict]
    layer1_by_tool: dict[str, list[ToolEvidence]] = {}
    for e in layer1_evidence:
        layer1_by_tool.setdefault(e.tool, []).append(e)

    # Map Layer 1 tool names to risk categories they can adjudicate
    TOOL_TO_CATEGORY = {
        "persistence_checker": RiskCategory.PERSISTENCE_GAP,
        "mutation_tester": RiskCategory.TAUTOLOGICAL_TEST,
        "call_graph": RiskCategory.MISSING_WIRE,
        "import_guard": RiskCategory.BOUNDARY_VIOLATION,
    }

    all_categories = set(pred_by_cat.keys()) | set(claim_by_cat.keys())

    for cat in all_categories:
        preds = pred_by_cat.get(cat, [])
        cls = claim_by_cat.get(cat, [])

        # Find relevant Layer 1 evidence for this category
        # If any target file failed for this tool, prioritize that failure
        relevant_evidence = None
        for tool_name, tool_cat in TOOL_TO_CATEGORY.items():
            if tool_cat == cat and tool_name in layer1_by_tool:
                tool_evs = layer1_by_tool[tool_name]
                failing = next((ev for ev in tool_evs if not ev.verdict), None)
                relevant_evidence = failing if failing else tool_evs[0]
                break

        if preds and not cls:
            # Spec Agent predicted a risk, Code Agent didn't address it
            for p in preds:
                divergences.append(Divergence(
                    divergence_type="unmatched_prediction",
                    category=cat,
                    prediction=p,
                    tool_evidence=relevant_evidence,
                    resolution="Code Agent did not address this predicted risk",
                ))

        elif cls and not preds:
            # Code Agent claimed something Spec Agent didn't worry about
            # Low concern — but check Layer 1
            if relevant_evidence and not relevant_evidence.verdict:
                for c in cls:
                    divergences.append(Divergence(
                        divergence_type="contradicted_claim",
                        category=cat,
                        claim=c,
                        tool_evidence=relevant_evidence,
                        resolution="Claim contradicted by Layer 1 tool evidence",
                    ))
            else:
                convergences.append(cat)

        elif preds and cls:
            # Both agents addressed this category
            if relevant_evidence and not relevant_evidence.verdict:
                # Layer 1 FAILS — the claim is wrong despite addressing the risk
                for p in preds:
                    divergences.append(Divergence(
                        divergence_type="confirmed_risk",
                        category=cat,
                        prediction=p,
                        claim=cls[0],
                        tool_evidence=relevant_evidence,
                        resolution="Spec Agent prediction confirmed by Layer 1 failure",
                    ))
            else:
                convergences.append(cat)

    # Check for Layer 1 failures not covered by any prediction or claim
    for evidence in layer1_failures:
        tool_cat = TOOL_TO_CATEGORY.get(evidence.tool)
        if tool_cat and tool_cat not in all_categories:
            divergences.append(Divergence(
                divergence_type="undetected_by_both",
                category=tool_cat,
                tool_evidence=evidence,
                resolution="Neither agent identified this — caught only by Layer 1 tools",
            ))

    # Verdict logic
    verdict = _compute_verdict(divergences, layer1_failures)
    l1_verdict = "FAIL" if layer1_failures else "PASS"
    reasons = _unverified_reasons(predictions, spec_agent_failed, gaps)

    return ArbitrationResult(
        divergences=divergences,
        convergences=convergences,
        verdict=verdict,
        layer1_results=layer1_evidence,
        predictions=predictions,
        claims=claims,
        layer1_verdict=l1_verdict,
        infra_status="unverified" if reasons else "ok",
        llm_predictions=tuple(predictions),
        unverified_reasons=reasons,
    )


def _unverified_reasons(
    predictions: Sequence[Prediction], spec_agent_failed: bool, gaps: Optional[ReviewGaps],
) -> tuple[str, ...]:
    """Why the review cannot be read as complete; empty means it can. These only ever make a
    run 'unverified', never BLOCK."""
    reasons = []
    if spec_agent_failed:
        reasons.append("spec_agent_unparseable")
    if gaps is not None and gaps.code_agent_failed:
        reasons.append("code_agent_unparseable")
    if not predictions:
        reasons.append("no_predictions")
    if gaps is not None:
        if not gaps.reviewed_files:
            reasons.append("no_reviewed_files")
        # Tests, __init__.py and non-Python files are excluded by design: beside a reviewed
        # file they are not a hole, or every change with a test would read 'unverified'.
        skipped = gaps.skipped_files
        if skipped and (not gaps.reviewed_files or any(why == "error" for _, why in skipped)):
            reasons.append(f"skipped:{len(skipped)}")
        if gaps.dropped_entries > 0:
            reasons.append(f"unknown_category:{gaps.dropped_entries}")
    return tuple(reasons)


# A multi-company host such as Antigravity, Cursor or Copilot alone cannot
# identify the company behind the model it served.
_VENDOR_KEYS = {
    "openai": "openai", "codex": "openai",
    "anthropic": "anthropic", "claude": "anthropic",
    "google": "google", "gemini": "google",
    "xai": "xai", "grok": "xai",
}


def _vendor_of(label: Optional[str], provenance: Optional[ModelProvenance]) -> Optional[str]:
    """Match an exact recorded family or the single company named in a label."""
    if provenance is not None:
        return _VENDOR_KEYS.get(provenance.family)
    low = (label or "").lower()
    matches = set()
    for key, vendor in _VENDOR_KEYS.items():
        if key not in low:
            continue
        # Allow version digits (grok4) while excluding ngrok and vertexai.
        if vendor == "xai" and not re.search(rf"(?<![a-z0-9]){key}(?![a-z])", low):
            continue
        matches.add(vendor)
    return matches.pop() if len(matches) == 1 else None


@dataclass(frozen=True)
class ModelProvenance:
    """Caller-recorded family and model IDs, normalized without host inference.

    Family uses MR-3's choice.family vocabulary (aegis_core.model_select), describing
    the model's family, never the serving endpoint (vertex, openrouter or a proxy).
    Each ID must be a nonblank string of at most 256 characters before and after
    normalization (strip and casefold); otherwise construction
    raises ValueError('invalid_model_provenance'). These are attribution, not authentication.
    """

    family: str
    model: str

    def __post_init__(self) -> None:
        for name in ("family", "model"):
            value = getattr(self, name)
            if not isinstance(value, str) or not 0 < len(value) <= 256:
                raise ValueError("invalid_model_provenance")
            normalized = value.strip().casefold()
            if not normalized or len(normalized) > 256:
                raise ValueError("invalid_model_provenance")
            object.__setattr__(self, name, normalized)


def vendor_warning(
    declared: Optional[str], generator_label: Optional[str], *,
    reviewer_provenance: Optional[ModelProvenance] = None,
    generator_provenance: Optional[ModelProvenance] = None,
) -> str:
    """The T6 advisory: resolve each side from its provenance, else its label.

    With a reviewer declared, an unknown or ambiguous label on either side
    leaves independence unverified. A lone recorded family must match a known
    alias exactly. With two records, unlisted families keep their own identities.
    A shared company, family or recorded model ID yields the same-vendor advisory.
    The result never affects the verdict.
    A non-ModelProvenance record raises ValueError('invalid_model_provenance').
    RF-26b owns CLI wiring and adapter tolerance of that refusal to preserve Layer 1 status.
    """
    for record in (reviewer_provenance, generator_provenance):
        if record is not None and not isinstance(record, ModelProvenance):
            raise ValueError("invalid_model_provenance")
    if reviewer_provenance is None and not (declared or "").strip():
        return ""
    reviewer = _vendor_of(declared, reviewer_provenance)
    generator = _vendor_of(generator_label, generator_provenance)
    same_model = False
    if reviewer_provenance is not None and generator_provenance is not None:
        reviewer = reviewer or reviewer_provenance.family
        generator = generator or generator_provenance.family
        same_model = reviewer_provenance.model == generator_provenance.model
    elif ((reviewer_provenance is not None and reviewer is None)
          or (generator_provenance is not None and generator is None)):
        return "Vendor independence unverified: explicit family is not a canonical vendor."
    if generator is None:
        return "Vendor independence unverified: generating host is unknown."
    if reviewer is None:
        return "Vendor independence unverified: the reviewing model's company is unknown."
    if reviewer == generator or same_model:
        return "Same-vendor arbiter provides prompt isolation only, not model independence."
    return ""


def _compute_verdict(
    divergences: list[Divergence],
    layer1_failures: list[ToolEvidence],
) -> Verdict:
    """Deterministic verdict computation. The verdict is advisory (T6 is log-only).

    BLOCK if any Layer 1 tool FAILS or an unmatched prediction is critical.
    REVISE if an unmatched prediction is HIGH. SHIP otherwise.

    A Spec Agent failure is not a verdict: it only sets infra_status 'unverified'.
    The contradicted_claim, confirmed_risk and undetected_by_both divergences each
    need a failing Layer 1 row, so the first check already returns BLOCK for them.
    """
    if layer1_failures:
        return Verdict.BLOCK

    for d in divergences:
        if d.prediction and d.prediction.severity == Severity.CRITICAL:
            return Verdict.BLOCK

    for d in divergences:
        if d.prediction and d.prediction.severity == Severity.HIGH:
            return Verdict.REVISE

    return Verdict.SHIP


# ── T6: Calibration ───────────────────────────────────────────────────────

# Only predictions whose advice did not change the code are scored: a heeded one is a treatment effect.
_SCORED_DISPOSITIONS = ("landed_unchanged", "overridden")


def stamp(predictions: Sequence[Prediction], *, tree: str, backend: str, ts: float) -> list[Prediction]:
    """``predictions`` as one run logs them: the reviewed tree, the backend (a program name), the time,
    a verdict id per run and an id per prediction, unique per run and index, the same when one run is
    stamped again."""
    import dataclasses
    import hashlib

    verdict_id = hashlib.sha256(f"{tree}:{backend}:{ts}".encode("utf-8")).hexdigest()[:12]
    return [dataclasses.replace(p, verdict_id=verdict_id, tree=tree, backend=backend, ts=ts,
                                id=hashlib.sha256(f"{verdict_id}:{i}".encode("utf-8")).hexdigest()[:12])
            for i, p in enumerate(predictions)]


def calibration(rows: Sequence[dict]) -> dict[str, dict[str, Any]]:
    """Calibration per ``backend/kind`` over the rows Aegis resolved (disposition landed_unchanged or
    overridden, outcome hit or miss; void is never scored), each id once: ``{n, hits, wilson_ci,
    brier_skill_score (None below n = 100), status}``. Raises ValueError for a row whose p is not a
    probability."""
    groups: dict[str, list[tuple[float, bool]]] = {}
    seen: set = set()
    for row in rows:
        if row.get("disposition") not in _SCORED_DISPOSITIONS or row.get("outcome") not in ("hit", "miss"):
            continue
        if row.get("id") in seen:
            continue
        seen.add(row.get("id"))
        p = row.get("p")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not 0.0 <= p <= 1.0:
            raise ValueError(f"prediction {str(row.get('id'))[:12]!r} has p {p!r}, not a probability")
        observable = row.get("observable")
        kind = observable.get("kind") if isinstance(observable, dict) else None
        groups.setdefault(f"{row.get('backend') or 'unknown'}/{kind or 'unknown'}", []).append(
            (float(p), row["outcome"] == "hit"))
    out: dict[str, dict[str, Any]] = {}
    for key, pairs in sorted(groups.items()):
        n, hits = len(pairs), sum(1 for _, y in pairs if y)
        bss = None
        climatology = (hits / n) * (1.0 - hits / n)
        if n >= 100 and climatology > 1e-12:  # skill against always predicting the base rate
            bss = 1.0 - (sum((p - (1.0 if y else 0.0)) ** 2 for p, y in pairs) / n) / climatology
        out[key] = {"n": n, "hits": hits, "wilson_ci": list(wilson_ci(hits, n)), "brier_skill_score": bss,
                    "status": f"insufficient (n={n}/25)" if n < 25 else "ok"}
    return out
