"""Tests for eval.metrics.compute_case_metrics — originally written red in T1.5-1.

These tests define the expected API and semantics of the pure metric function.
Implementation was added in T1.5-2 (eval/metrics.py).

API being specified:

    from eval.metrics import CaseMetrics, compute_case_metrics

    def compute_case_metrics(
        result: InvestigationResult | None,
        case: dict,
        enabled_source_count: int,
        *,
        error: str | None = None,
        latency_ms: float | None = None,
    ) -> CaseMetrics:

    @dataclass
    class CaseMetrics:
        case_id: str
        indicator: str
        pipeline_success: bool
        query_count: int          # logs with action in {queried, failed}
        source_coverage: float    # distinct queried/failed source names / enabled_source_count
        pivot_fired: bool | None  # None when case["pivot_required"] is False
        verdict_accuracy: float | None  # always None for B1 (verdict is always unknown)
        latency_ms: float | None  # forwarded from caller; metrics.py does not measure time
        error: str | None         # exception message when pipeline_success is False
"""

from __future__ import annotations

import pytest

from app.models import (
    AgentLog,
    Evidence,
    IndicatorType,
    InvestigationResult,
    InvestigationStatus,
    Source,
    SourceStatus,
)
from eval.metrics import CaseMetrics, compute_case_metrics


# ---------------------------------------------------------------------------
# Factories
# ---------------------------------------------------------------------------


def _log(component: str, action: str, step: int = 1) -> AgentLog:
    return AgentLog(
        investigation_id="inv-1",
        step=step,
        component=component,
        action=action,
        detail="",
    )


def _evidence(
    source: Source,
    error: str | None = None,
    derived_from: str | None = None,
) -> Evidence:
    return Evidence(
        investigation_id="inv-1",
        source=source,
        error=error,
        derived_from=derived_from,
    )


def _result(
    logs: list[AgentLog],
    evidence: list[Evidence],
    indicator: str = "example.com",
    ind_type: IndicatorType = IndicatorType.domain,
    status: InvestigationStatus = InvestigationStatus.completed,
) -> InvestigationResult:
    return InvestigationResult(
        id="inv-1",
        indicator=indicator,
        type=ind_type,
        status=status,
        evidence=evidence,
        logs=logs,
    )


def _case(
    indicator: str = "example.com",
    ind_type: str = "domain",
    pivot_required: bool = False,
    label: str = "benign",
    case_id: str = "smoke-001",
) -> dict:
    return {
        "id": case_id,
        "indicator": indicator,
        "type": ind_type,
        "split": "smoke",
        "label": label,
        "pivot_required": pivot_required,
        "expected_sources": [],
        "notes": "",
    }


# ---------------------------------------------------------------------------
# query_count — counts queried + failed, ignores skipped
# ---------------------------------------------------------------------------


def test_query_count_includes_queried_and_failed() -> None:
    logs = [
        _log("dns", SourceStatus.queried.value, step=1),
        _log("whois", SourceStatus.queried.value, step=2),
        _log("urlhaus", SourceStatus.failed.value, step=3),
    ]
    m = compute_case_metrics(_result(logs=logs, evidence=[]), _case(), enabled_source_count=3)
    assert m.query_count == 3


def test_query_count_excludes_skipped() -> None:
    logs = [
        _log("dns", SourceStatus.queried.value, step=1),
        _log("abuseipdb", SourceStatus.skipped.value, step=2),
        _log("shodan", SourceStatus.skipped.value, step=3),
    ]
    m = compute_case_metrics(_result(logs=logs, evidence=[]), _case(), enabled_source_count=3)
    assert m.query_count == 1


def test_query_count_is_zero_when_result_is_none() -> None:
    m = compute_case_metrics(None, _case(), enabled_source_count=2, error="crash")
    assert m.query_count == 0


# ---------------------------------------------------------------------------
# source_coverage — distinct source names reached / enabled_source_count
# ---------------------------------------------------------------------------


def test_source_coverage_all_enabled_sources_reached() -> None:
    logs = [
        _log("dns", SourceStatus.queried.value, step=1),
        _log("whois", SourceStatus.queried.value, step=2),
    ]
    m = compute_case_metrics(_result(logs=logs, evidence=[]), _case(), enabled_source_count=2)
    assert m.source_coverage == pytest.approx(1.0)


def test_source_coverage_partial() -> None:
    # dns + whois reached; abuseipdb + shodan skipped → 2 of 4 enabled
    logs = [
        _log("dns", SourceStatus.queried.value, step=1),
        _log("whois", SourceStatus.failed.value, step=2),
        _log("abuseipdb", SourceStatus.skipped.value, step=3),
        _log("shodan", SourceStatus.skipped.value, step=4),
    ]
    m = compute_case_metrics(_result(logs=logs, evidence=[]), _case(), enabled_source_count=4)
    assert m.source_coverage == pytest.approx(0.5)


def test_source_coverage_deduplicates_pivot_repeat() -> None:
    # dns and whois each appear twice (domain + pivot IP) but count as 1 source each
    logs = [
        _log("dns", SourceStatus.queried.value, step=1),
        _log("whois", SourceStatus.queried.value, step=2),
        _log("dns", SourceStatus.failed.value, step=3),    # pivot IP PTR
        _log("whois", SourceStatus.queried.value, step=4),  # pivot IP WHOIS
    ]
    m = compute_case_metrics(_result(logs=logs, evidence=[]), _case(), enabled_source_count=2)
    # distinct queried/failed names = {dns, whois} = 2 / 2
    assert m.source_coverage == pytest.approx(1.0)


def test_source_coverage_is_zero_when_result_is_none() -> None:
    m = compute_case_metrics(None, _case(), enabled_source_count=2, error="crash")
    assert m.source_coverage == pytest.approx(0.0)


# ---------------------------------------------------------------------------
# pivot_fired — derived from evidence.derived_from == case["indicator"]
# ---------------------------------------------------------------------------


def test_pivot_fired_true_when_evidence_has_derived_from() -> None:
    ev = [_evidence(Source.dns, derived_from="example.com")]
    case = _case(indicator="example.com", pivot_required=True)
    m = compute_case_metrics(_result(logs=[], evidence=ev), case, enabled_source_count=2)
    assert m.pivot_fired is True


def test_pivot_fired_false_when_pivot_required_but_no_derived_from() -> None:
    # DNS failed (NXDOMAIN) → no A records → no pivot evidence created
    ev = [_evidence(Source.dns, error="NXDOMAIN")]
    case = _case(indicator="example.com", pivot_required=True)
    m = compute_case_metrics(_result(logs=[], evidence=ev), case, enabled_source_count=2)
    assert m.pivot_fired is False


def test_pivot_fired_none_when_pivot_not_required() -> None:
    # IP indicators never pivot; pivot_required=False → metric is N/A
    case = _case(indicator="1.1.1.1", ind_type="ip", pivot_required=False)
    m = compute_case_metrics(
        _result(logs=[], evidence=[], indicator="1.1.1.1", ind_type=IndicatorType.ip),
        case,
        enabled_source_count=2,
    )
    assert m.pivot_fired is None


# ---------------------------------------------------------------------------
# pipeline_success
# ---------------------------------------------------------------------------


def test_pipeline_success_true_for_completed_result() -> None:
    m = compute_case_metrics(_result(logs=[], evidence=[]), _case(), enabled_source_count=2)
    assert m.pipeline_success is True


def test_pipeline_success_false_when_result_is_none() -> None:
    m = compute_case_metrics(None, _case(), enabled_source_count=2, error="TimeoutError")
    assert m.pipeline_success is False


# ---------------------------------------------------------------------------
# verdict_accuracy — always None for B1 (verdict is always unknown)
# ---------------------------------------------------------------------------


def test_verdict_accuracy_is_always_none_for_b1() -> None:
    # Even when the case label is "malicious", B1 never predicts — accuracy is undefined
    case = _case(label="malicious")
    m = compute_case_metrics(_result(logs=[], evidence=[]), case, enabled_source_count=2)
    assert m.verdict_accuracy is None


def test_verdict_accuracy_none_regardless_of_label() -> None:
    for label in ("benign", "suspicious", "malicious", "unknown"):
        m = compute_case_metrics(
            _result(logs=[], evidence=[]), _case(label=label), enabled_source_count=2
        )
        assert m.verdict_accuracy is None, f"expected None for label={label!r}"


# ---------------------------------------------------------------------------
# CaseMetrics passthrough fields
# ---------------------------------------------------------------------------


def test_case_metrics_carries_case_id_and_indicator() -> None:
    case = _case(indicator="8.8.8.8", case_id="smoke-ip-001")
    m = compute_case_metrics(
        _result(logs=[], evidence=[], indicator="8.8.8.8", ind_type=IndicatorType.ip),
        case,
        enabled_source_count=2,
    )
    assert m.case_id == "smoke-ip-001"
    assert m.indicator == "8.8.8.8"


def test_latency_ms_forwarded_unchanged() -> None:
    m = compute_case_metrics(
        _result(logs=[], evidence=[]),
        _case(),
        enabled_source_count=2,
        latency_ms=123.45,
    )
    assert m.latency_ms == pytest.approx(123.45)


def test_latency_ms_is_none_when_not_provided() -> None:
    m = compute_case_metrics(_result(logs=[], evidence=[]), _case(), enabled_source_count=2)
    assert m.latency_ms is None


def test_error_field_carries_exception_message() -> None:
    m = compute_case_metrics(None, _case(), enabled_source_count=2, error="ConnectionError: timed out")
    assert m.error == "ConnectionError: timed out"
