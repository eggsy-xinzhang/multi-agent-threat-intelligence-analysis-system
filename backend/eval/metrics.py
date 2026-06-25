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
        )

    pipeline_success = result.status == InvestigationStatus.completed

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
    )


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
