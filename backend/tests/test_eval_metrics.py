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
    Claim,
    Evidence,
    FactorScore,
    IndicatorType,
    InvestigationResult,
    InvestigationStatus,
    ReportContent,
    RiskLevel,
    Source,
    SourceStatus,
    Verdict,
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
    logs: list[AgentLog] | None = None,
    evidence: list[Evidence] | None = None,
    indicator: str = "example.com",
    ind_type: IndicatorType = IndicatorType.domain,
    status: InvestigationStatus = InvestigationStatus.completed,
    verdict: str | None = None,
    confidence: float | None = None,
    risk_score: float | None = None,
    risk_level: str | None = None,
    report: ReportContent | None = None,
) -> InvestigationResult:
    return InvestigationResult(
        id="inv-1",
        indicator=indicator,
        type=ind_type,
        status=status,
        evidence=evidence or [],
        logs=logs or [],
        verdict=verdict,
        confidence=confidence,
        risk_score=risk_score,
        risk_level=risk_level,
        report=report,
    )


def _report(
    verdict: str = "unknown",
    confidence: float = 0.5,
    risk_score: float = 0.0,
    risk_level: str = "low",
    factors: list[tuple[str, float, float]] | None = None,
) -> ReportContent:
    """Build a minimal ReportContent for tests.
    factors: list of (name, value, weight) tuples.
    """
    risk_factors = [
        FactorScore(name=n, value=v, weight=w, contribution=v * w)
        for n, v, w in (factors or [])
    ]
    return ReportContent(
        verdict=Verdict(verdict),
        confidence=confidence,
        risk_score=risk_score,
        risk_level=RiskLevel(risk_level),
        risk_factors=risk_factors,
        evidence_claims=[],
        evidence_refs=[],
        gaps=[],
        recommended_actions=[],
        rationale="test",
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


def test_t13_evidence_yield_and_failed_calls_are_comparable() -> None:
    logs = [
        _log("otx", SourceStatus.queried.value, step=1),
        _log("virustotal", SourceStatus.failed.value, step=2),
        _log("orchestrator", "strategic_pivot_dispatched", step=3),
    ]
    evidence = [
        _evidence(Source.otx),
        _evidence(Source.virustotal, error="timeout"),
    ]
    m = compute_case_metrics(
        _result(logs=logs, evidence=evidence), _case(), enabled_source_count=2
    )
    assert m.successful_evidence_count == 1
    assert m.failed_query_count == 1
    assert m.evidence_yield == pytest.approx(0.5)
    assert m.strategic_pivot_count == 1


def test_source_reliability_metrics_separate_stale_from_success() -> None:
    live = _evidence(Source.dns)
    live.normalized["_reliability"] = {
        "target": "example.com", "availability": "available",
        "from_cache": False, "cache_stale": False, "latency_ms": 12.0,
    }
    stale = _evidence(Source.whois)
    stale.normalized["_reliability"] = {
        "target": "example.com", "availability": "degraded",
        "from_cache": True, "cache_stale": True, "latency_ms": 20.0,
    }

    metric = compute_case_metrics(
        _result(evidence=[live, stale]), _case(), enabled_source_count=2
    )

    assert metric.successful_evidence_count == 1
    assert metric.live_success_count == 1
    assert metric.stale_cache_count == 1
    assert metric.source_availability_rate == pytest.approx(0.5)
    assert metric.mean_source_latency_ms == pytest.approx(16.0)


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


# ---------------------------------------------------------------------------
# T5 — verdict_accuracy + predicted_verdict + factor breakdown (D10)
# ---------------------------------------------------------------------------


def test_verdict_accuracy_decisive_match() -> None:
    res = _result(verdict="benign", status=InvestigationStatus.completed)
    m = compute_case_metrics(
        res, {"id": "c", "indicator": "x", "label": "benign"}, 2,
        runner_supports_verdict=True,
    )
    assert m.verdict_accuracy == 1.0
    assert m.predicted_verdict == "benign"


def test_verdict_accuracy_decisive_miss() -> None:
    res = _result(verdict="malicious", status=InvestigationStatus.completed)
    m = compute_case_metrics(
        res, {"id": "c", "indicator": "x", "label": "benign"}, 2,
        runner_supports_verdict=True,
    )
    assert m.verdict_accuracy == 0.0
    assert m.predicted_verdict == "malicious"


def test_gold_unknown_is_case_level_none() -> None:
    # Case-level None: gold is non-decisive → accuracy is undefined for this case.
    res = _result(verdict="benign", status=InvestigationStatus.completed)
    m = compute_case_metrics(
        res, {"id": "c", "indicator": "x", "label": "unknown"}, 2,
        runner_supports_verdict=True,
    )
    assert m.verdict_accuracy is None
    # predicted_verdict is still surfaced (for inspection), just not scored
    assert m.predicted_verdict == "benign"


def test_predicted_unknown_on_decisive_gold_is_miss_not_none() -> None:
    # A verdict-supporting runner abstaining on decisive gold is a MISS (0), never dropped.
    res = _result(verdict="unknown", status=InvestigationStatus.completed)
    m = compute_case_metrics(
        res, {"id": "c", "indicator": "x", "label": "benign"}, 2,
        runner_supports_verdict=True,
    )
    assert m.verdict_accuracy == 0.0          # NOT None — abstention does not escape scoring


def test_system_no_verdict_on_decisive_gold_is_miss() -> None:
    # If system somehow produced verdict=None but runner DOES support verdicts,
    # it is still a miss on decisive gold.
    res = _result(verdict=None, status=InvestigationStatus.completed)
    m = compute_case_metrics(
        res, {"id": "c", "indicator": "x", "label": "benign"}, 2,
        runner_supports_verdict=True,
    )
    assert m.verdict_accuracy == 0.0


def test_b1_runner_level_none() -> None:
    # Runner-level None: B1 never emits a verdict → per-case AND predicted_verdict are None.
    res = _result(verdict=None, status=InvestigationStatus.completed)
    m = compute_case_metrics(
        res, {"id": "c", "indicator": "x", "label": "benign"}, 2,
        runner_supports_verdict=False,
    )
    assert m.verdict_accuracy is None
    assert m.predicted_verdict is None


def test_runner_supports_verdict_defaults_to_false() -> None:
    # When runner_supports_verdict is omitted (old callers), behaviour is B1-style.
    res = _result(verdict="benign", status=InvestigationStatus.completed)
    m = compute_case_metrics(res, _case(label="benign"), 2)
    assert m.verdict_accuracy is None
    assert m.predicted_verdict is None


def test_case_metrics_carries_factor_breakdown() -> None:
    rep = _report(
        verdict="suspicious", risk_score=0.5,
        factors=[("malicious_signal", 0.5, 0.55)],
    )
    res = _result(
        verdict="suspicious", risk_score=0.5, confidence=0.7,
        risk_level="medium", report=rep,
    )
    m = compute_case_metrics(
        res, {"id": "c", "indicator": "x", "label": "suspicious"}, 2,
        runner_supports_verdict=True,
    )
    assert m.risk_score == pytest.approx(0.5)
    assert m.confidence == pytest.approx(0.7)
    assert any(f["name"] == "malicious_signal" for f in m.factors)


def test_factors_empty_when_no_report() -> None:
    res = _result(verdict="unknown")
    m = compute_case_metrics(res, _case(), 2, runner_supports_verdict=True)
    assert m.factors == []


def test_risk_score_and_confidence_forwarded_from_result() -> None:
    res = _result(verdict="malicious", risk_score=0.8, confidence=0.9)
    m = compute_case_metrics(res, _case(label="malicious"), 2, runner_supports_verdict=True)
    assert m.risk_score == pytest.approx(0.8)
    assert m.confidence == pytest.approx(0.9)


def test_verdict_accuracy_suspicious_gold_match() -> None:
    res = _result(verdict="suspicious")
    m = compute_case_metrics(res, _case(label="suspicious"), 2, runner_supports_verdict=True)
    assert m.verdict_accuracy == 1.0


def test_verdict_accuracy_malicious_gold_match() -> None:
    res = _result(verdict="malicious")
    m = compute_case_metrics(res, _case(label="malicious"), 2, runner_supports_verdict=True)
    assert m.verdict_accuracy == 1.0


def test_result_none_for_system_decisive_gold_is_miss() -> None:
    # P1 fix: system crash on decisive-gold case is a miss (0.0), NOT silently excluded.
    m = compute_case_metrics(
        None, {"id": "c", "indicator": "x", "label": "benign"}, 2,
        error="ConnectionError", runner_supports_verdict=True,
    )
    assert m.verdict_accuracy == 0.0
    assert m.predicted_verdict is None
    assert m.pipeline_success is False


def test_result_none_for_system_gold_unknown_stays_none() -> None:
    # P1 fix: crash + gold=unknown → still case-level None (not decisive, not scoreable).
    m = compute_case_metrics(
        None, {"id": "c", "indicator": "x", "label": "unknown"}, 2,
        error="crash", runner_supports_verdict=True,
    )
    assert m.verdict_accuracy is None


def test_result_none_for_b1_runner_stays_none() -> None:
    # B1 crash: runner_supports_verdict=False → None regardless of gold.
    m = compute_case_metrics(
        None, {"id": "c", "indicator": "x", "label": "benign"}, 2,
        error="crash", runner_supports_verdict=False,
    )
    assert m.verdict_accuracy is None
