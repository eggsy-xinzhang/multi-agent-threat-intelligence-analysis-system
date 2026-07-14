"""Pure metric computation for eval runner — no I/O, no pipeline calls.

compute_case_metrics() takes a completed InvestigationResult (or None for a
crashed run) and the dataset case dict, and returns a CaseMetrics dataclass.
The runner is responsible for timing and for computing enabled_source_count
from the registry (enabled=True sources for the indicator type).

D10 verdict_accuracy semantics (two distinct None meanings — do not conflate):
  - Runner-level None: runner_supports_verdict=False (b0/b1). Decided solely
    by the declared flag, never by inspecting result.verdict.
  - Case-level None: gold label is non-decisive (gold == "unknown"). Only
    applicable for a verdict-supporting runner.
  A system case on decisive gold is ALWAYS scored 0 or 1, never None —
  abstention (verdict=unknown or verdict=None) is a miss, not an exclusion.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from app.models import InvestigationResult, InvestigationStatus, SourceStatus

_ACTIVE = {SourceStatus.queried.value, SourceStatus.failed.value}
_DECISIVE = {"malicious", "suspicious", "benign"}


@dataclass
class CaseMetrics:
    case_id: str
    indicator: str
    pipeline_success: bool
    query_count: int          # total logs with action in {queried, failed}
    source_coverage: float    # distinct queried/failed source names / enabled_source_count
    pivot_fired: bool | None  # None when case["pivot_required"] is False
    verdict_accuracy: float | None  # 0/1 for decisive gold + verdict-supporting runner; else None
    predicted_verdict: str | None   # result.verdict (None if runner doesn't support verdict)
    risk_score: float | None        # from InvestigationResult — calibration raw material
    confidence: float | None        # from InvestigationResult — calibration raw material
    factors: list[dict] = field(default_factory=list)  # FactorScore dicts for L3.5 calibration
    latency_ms: float | None = None
    error: str | None = None        # exception message when pipeline_success is False

    # --- Aggregation raw material (added 2026-07-02 for eval.report) -------------
    # These are per-case facts pulled straight from the result/logs. All aggregation
    # (confusion matrix, FPR, grounding rate, cost) happens in eval.report, never here.
    gold_label: str = "unknown"     # dataset label — needed for confusion matrix / FPR
    stop_reason: str | None = None  # result.stop_reason (adaptive-stop metric)
    iterations: int | None = None   # result.iterations (investigation-depth metric)
    report_present: bool = False    # result.report is not None (format-stability metric)
    claim_count: int | None = None  # len(report.evidence_claims); None when no report
    invalid_ref_count: int | None = None    # claim refs pointing at no valid evidence id
    empty_ref_claim_count: int | None = None  # claims carrying zero evidence refs
    grounding_fallback_count: int = 0        # count of logs with action=grounding_fallback
    prompt_tokens: int | None = None         # summed over llm_metadata logs; None if unlogged
    completion_tokens: int | None = None     # summed over llm_metadata logs; None if unlogged
    total_tokens: int | None = None          # prompt + completion; None if neither logged


def compute_case_metrics(
    result: InvestigationResult | None,
    case: Mapping[str, Any],
    enabled_source_count: int,
    *,
    error: str | None = None,
    latency_ms: float | None = None,
    runner_supports_verdict: bool = False,
) -> CaseMetrics:
    """Compute per-case metrics from a pipeline result.

    Args:
        result: InvestigationResult from the runner, or None if the call raised.
        case: Dataset row dict with at least {"id", "indicator"}.
        enabled_source_count: Number of enabled sources for this indicator type.
        error: Exception message if result is None.
        latency_ms: Wall-clock duration measured by the runner.
        runner_supports_verdict: True only for the 'system' runner (D10). Decided
            at the runner registry level, never inferred from result.verdict.
    """
    if result is None:
        # D10: a system crash on a decisive-gold case is a miss (0.0), never silently excluded.
        # predicted=None (no result) still triggers _score_verdict so anti-gaming holds.
        gold = str(case.get("label", "unknown"))
        return CaseMetrics(
            case_id=case["id"],
            indicator=case["indicator"],
            pipeline_success=False,
            query_count=0,
            source_coverage=0.0,
            pivot_fired=None,
            verdict_accuracy=_score_verdict(
                predicted=None, gold=gold,
                runner_supports_verdict=runner_supports_verdict,
            ),
            predicted_verdict=None,
            risk_score=None,
            confidence=None,
            factors=[],
            latency_ms=latency_ms,
            error=error,
            gold_label=gold,
            stop_reason=None,
            iterations=None,
            report_present=False,
            claim_count=None,
            invalid_ref_count=None,
            empty_ref_claim_count=None,
            grounding_fallback_count=0,
            prompt_tokens=None,
            completion_tokens=None,
            total_tokens=None,
        )

    # L4 T8 fallout: `uncertain` is now a real, frequently-reached terminal status (a
    # stopped investigation with no decisive verdict — see resolve_terminal_status()).
    # pipeline_success measures whether the RUN finished without crashing, a separate
    # concern from verdict_accuracy (decisiveness/correctness). An honest "uncertain"
    # is a successful pipeline run, not a failure — only `failed` (crash) and `running`
    # (never reached a terminal state — a bug elsewhere) are NOT pipeline_success.
    pipeline_success = result.status in (
        InvestigationStatus.completed, InvestigationStatus.uncertain
    )

    query_count = sum(1 for log in result.logs if log.action in _ACTIVE)

    reached: set[str] = {log.component for log in result.logs if log.action in _ACTIVE}
    source_coverage = len(reached) / enabled_source_count if enabled_source_count > 0 else 0.0

    pivot_required: bool = case.get("pivot_required", False)
    if not pivot_required:
        pivot_fired: bool | None = None
    else:
        indicator = case["indicator"]
        pivot_fired = any(ev.derived_from == indicator for ev in result.evidence)

    # D10 verdict accuracy
    verdict_accuracy = _score_verdict(
        predicted=result.verdict,
        gold=str(case.get("label", "unknown")),
        runner_supports_verdict=runner_supports_verdict,
    )
    predicted_verdict = result.verdict if runner_supports_verdict else None

    # Calibration raw material for L3.5
    risk_score = result.risk_score
    confidence = result.confidence
    factors: list[dict] = []
    if result.report is not None:
        factors = [f.model_dump() for f in result.report.risk_factors]

    # Aggregation raw material (2026-07-02) — pulled from result/logs, not re-scored.
    grounding_fallback_count = sum(
        1 for log in result.logs if log.action == "grounding_fallback"
    )
    report_present, claim_count, invalid_ref_count, empty_ref_claim_count = (
        _grounding_counts(result)
    )
    prompt_tokens, completion_tokens, total_tokens = _token_totals(result)

    return CaseMetrics(
        case_id=case["id"],
        indicator=case["indicator"],
        pipeline_success=pipeline_success,
        query_count=query_count,
        source_coverage=source_coverage,
        pivot_fired=pivot_fired,
        verdict_accuracy=verdict_accuracy,
        predicted_verdict=predicted_verdict,
        risk_score=risk_score,
        confidence=confidence,
        factors=factors,
        latency_ms=latency_ms,
        error=None,
        gold_label=str(case.get("label", "unknown")),
        stop_reason=result.stop_reason,
        iterations=result.iterations,
        report_present=report_present,
        claim_count=claim_count,
        invalid_ref_count=invalid_ref_count,
        empty_ref_claim_count=empty_ref_claim_count,
        grounding_fallback_count=grounding_fallback_count,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
    )


def _token_totals(result: InvestigationResult) -> tuple[int | None, int | None, int | None]:
    """Sum prompt/completion tokens across all llm_metadata logs.

    Returns (prompt, completion, total). Each stays None if no llm_metadata log
    carried that field (e.g. B1 with no LLM call, or a provider that returns no
    usage) — None means "not measured", never "zero cost".
    """
    prompt: int | None = None
    completion: int | None = None
    for log in result.logs:
        if log.action != "llm_metadata":
            continue
        try:
            meta = json.loads(log.detail)
        except (ValueError, TypeError):
            continue
        pt = meta.get("prompt_tokens")
        ct = meta.get("completion_tokens")
        if pt is not None:
            prompt = (prompt or 0) + int(pt)
        if ct is not None:
            completion = (completion or 0) + int(ct)
    if prompt is None and completion is None:
        return None, None, None
    return prompt, completion, (prompt or 0) + (completion or 0)


def _grounding_counts(
    result: InvestigationResult,
) -> tuple[bool, int | None, int | None, int | None]:
    """Inspect the FINAL report for grounding health.

    Returns (report_present, claim_count, invalid_ref_count, empty_ref_claim_count).
    A ref is invalid when it points at no evidence id whose fetch succeeded
    (error is None). This measures the report the user actually sees — the
    Reasoning grounding guard runs earlier; grounding_fallback logs count how
    often it fired, this counts what still leaked through.
    """
    if result.report is None:
        return False, None, None, None
    valid_ids = {ev.id for ev in result.evidence if ev.error is None}
    invalid = 0
    empty = 0
    for claim in result.report.evidence_claims:
        if not claim.evidence_refs:
            empty += 1
        for ref in claim.evidence_refs:
            if ref not in valid_ids:
                invalid += 1
    return True, len(result.report.evidence_claims), invalid, empty


def _score_verdict(
    predicted: str | None,
    gold: str,
    runner_supports_verdict: bool,
) -> float | None:
    """Return 0/1 accuracy for one case, or None when scoring is undefined.

    D10 scoring order:
      (1) runner doesn't support verdict → None (runner-level exclusion)
      (2) gold is non-decisive (unknown) → None (case-level exclusion)
      (3) decisive gold: 1.0 if predicted==gold else 0.0
          abstention (predicted==None or predicted=="unknown") is a miss.
    """
    if not runner_supports_verdict:
        return None
    if gold not in _DECISIVE:
        return None
    return 1.0 if predicted == gold else 0.0
