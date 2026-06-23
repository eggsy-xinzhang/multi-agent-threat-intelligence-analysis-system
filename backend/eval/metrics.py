"""Pure metric computation for eval runner — no I/O, no pipeline calls.

compute_case_metrics() takes a completed InvestigationResult (or None for a
crashed run) and the dataset case dict, and returns a CaseMetrics dataclass.
The runner is responsible for timing and for computing enabled_source_count
from the registry (enabled=True sources for the indicator type).

B1 note: verdict_accuracy is always None because run_fixed_pipeline() sets
verdict=unknown on every Evidence.  Classification accuracy becomes computable
in L3 once the Reasoning agent assigns real verdicts.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.models import InvestigationResult, InvestigationStatus, SourceStatus

_ACTIVE = {SourceStatus.queried.value, SourceStatus.failed.value}


@dataclass
class CaseMetrics:
    case_id: str
    indicator: str
    pipeline_success: bool
    query_count: int          # total logs with action in {queried, failed}
    source_coverage: float    # distinct queried/failed source names / enabled_source_count
    pivot_fired: bool | None  # None when case["pivot_required"] is False
    verdict_accuracy: float | None  # always None for B1
    latency_ms: float | None  # wall-clock time forwarded from caller
    error: str | None         # exception message when pipeline_success is False


def compute_case_metrics(
    result: InvestigationResult | None,
    case: Mapping[str, Any],
    enabled_source_count: int,
    *,
    error: str | None = None,
    latency_ms: float | None = None,
) -> CaseMetrics:
    """Compute per-case metrics from a pipeline result.

    Args:
        result: InvestigationResult from run_fixed_pipeline(), or None if the
                call raised an exception.
        case: Dataset row dict with at least {"id", "indicator", "pivot_required"}.
        enabled_source_count: Number of enabled sources for this indicator type,
                              computed by the runner from SourceRegistry.
        error: Exception message if result is None.
        latency_ms: Wall-clock duration of the pipeline call, measured by runner.
    """
    if result is None:
        return CaseMetrics(
            case_id=case["id"],
            indicator=case["indicator"],
            pipeline_success=False,
            query_count=0,
            source_coverage=0.0,
            pivot_fired=None,
            verdict_accuracy=None,
            latency_ms=latency_ms,
            error=error,
        )

    # A result with status != completed (e.g. B0 controlled failure) is not a success.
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

    return CaseMetrics(
        case_id=case["id"],
        indicator=case["indicator"],
        pipeline_success=pipeline_success,
        query_count=query_count,
        source_coverage=source_coverage,
        pivot_fired=pivot_fired,
        verdict_accuracy=None,
        latency_ms=latency_ms,
        error=None,
    )
