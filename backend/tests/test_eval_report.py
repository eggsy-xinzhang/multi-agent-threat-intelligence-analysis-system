"""Tests for eval.report aggregation (added 2026-07-02).

Covers the four metric groups over eval.metrics.CaseMetrics, plus that
compute_case_metrics extracts the new per-case raw material (tokens, grounding
counts) from a result. No API, no DB — pure functions on in-memory objects.
"""

from __future__ import annotations

import json

import pytest

from app.models import (
    AgentLog,
    Claim,
    Evidence,
    IndicatorType,
    InvestigationResult,
    InvestigationStatus,
    ReportContent,
    RiskLevel,
    Source,
    Verdict,
)
from eval.metrics import CaseMetrics, compute_case_metrics
from eval.report import (
    aggregate_auditability,
    aggregate_cost,
    aggregate_grounding,
    aggregate_stop,
    aggregate_source_reliability,
    aggregate_verdict,
    build_report,
    render_markdown,
)


def _cm(
    case_id: str,
    gold_label: str,
    predicted: str | None,
    *,
    pipeline_success: bool = True,
    error: str | None = None,
    stop_reason: str | None = "sufficient",
    iterations: int | None = 2,
    report_present: bool = True,
    claim_count: int | None = 2,
    invalid_ref_count: int | None = 0,
    empty_ref_claim_count: int | None = 0,
    grounding_fallback_count: int = 0,
    latency_ms: float | None = 100.0,
    total_tokens: int | None = None,
    prompt_tokens: int | None = None,
    completion_tokens: int | None = None,
    query_count: int = 3,
    successful_evidence_count: int = 2,
    failed_query_count: int = 1,
    evidence_yield: float = 2 / 3,
    strategic_pivot_count: int = 0,
    audit_complete: bool | None = None,
    audit_score: float | None = None,
    audit_issue_count: int | None = None,
    audit_checks: dict[str, bool] | None = None,
) -> CaseMetrics:
    verdict_acc = None
    if gold_label in {"malicious", "suspicious", "benign"}:
        verdict_acc = 1.0 if predicted == gold_label else 0.0
    return CaseMetrics(
        case_id=case_id,
        indicator=f"{case_id}.example",
        pipeline_success=pipeline_success,
        query_count=query_count,
        source_coverage=0.5,
        pivot_fired=None,
        verdict_accuracy=verdict_acc,
        predicted_verdict=predicted,
        risk_score=0.4,
        confidence=0.6,
        latency_ms=latency_ms,
        error=error,
        gold_label=gold_label,
        stop_reason=stop_reason,
        iterations=iterations,
        report_present=report_present,
        claim_count=claim_count,
        invalid_ref_count=invalid_ref_count,
        empty_ref_claim_count=empty_ref_claim_count,
        grounding_fallback_count=grounding_fallback_count,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        successful_evidence_count=successful_evidence_count,
        failed_query_count=failed_query_count,
        evidence_yield=evidence_yield,
        strategic_pivot_count=strategic_pivot_count,
        audit_complete=audit_complete,
        audit_score=audit_score,
        audit_issue_count=audit_issue_count,
        audit_checks=audit_checks or {},
    )


# --- group 1: verdict -------------------------------------------------------
def test_confusion_matrix_counts_by_gold_and_pred():
    cases = [
        _cm("a", "malicious", "malicious"),
        _cm("b", "malicious", "benign"),
        _cm("c", "benign", "benign"),
        _cm("d", "benign", "suspicious"),
    ]
    v = aggregate_verdict(cases)
    m = v["confusion_matrix"]
    assert m["malicious"]["malicious"] == 1
    assert m["malicious"]["benign"] == 1
    assert m["benign"]["benign"] == 1
    assert m["benign"]["suspicious"] == 1


def test_fpr_only_from_gold_benign():
    # one benign->suspicious (FP), one benign->benign (TN); malicious noise must not touch FPR
    cases = [
        _cm("fp", "benign", "suspicious"),
        _cm("tn", "benign", "benign"),
        _cm("mal", "malicious", "malicious"),
    ]
    v = aggregate_verdict(cases)
    assert v["counts"]["fp"] == 1
    assert v["counts"]["tn"] == 1
    assert v["fpr"] == 1 / 2


def test_suspicious_and_malicious_merge_as_adverse_positive():
    # gold suspicious predicted malicious => TP (both adverse), not a mismatch
    cases = [_cm("x", "suspicious", "malicious")]
    v = aggregate_verdict(cases)
    assert v["counts"]["tp"] == 1
    assert v["recall"] == 1.0
    # but exact-match accuracy still counts it wrong (suspicious != malicious)
    assert v["accuracy"] == 0.0


def test_unknown_gold_excluded_from_verdict_metrics():
    cases = [
        _cm("dec", "malicious", "malicious"),
        _cm("unk", "unknown", "benign"),
    ]
    v = aggregate_verdict(cases)
    assert v["decisive_count"] == 1  # unknown gold dropped


def test_predicted_unknown_on_decisive_gold_is_miss():
    cases = [_cm("x", "malicious", "unknown")]
    v = aggregate_verdict(cases)
    assert v["accuracy"] == 0.0
    assert v["counts"]["fn"] == 1
    assert v["verdict_coverage"] == 0.0  # abstained


def test_predicted_none_on_decisive_gold_is_miss():
    cases = [_cm("x", "benign", None, report_present=False, claim_count=None)]
    v = aggregate_verdict(cases)
    assert v["accuracy"] == 0.0
    assert v["verdict_coverage"] == 0.0


# --- group 2: grounding -----------------------------------------------------
def test_grounding_counts_invalid_and_empty_refs():
    cases = [
        _cm("a", "malicious", "malicious", invalid_ref_count=1, empty_ref_claim_count=1, claim_count=3),
        _cm("b", "benign", "benign", invalid_ref_count=0, empty_ref_claim_count=0, claim_count=2),
    ]
    g = aggregate_grounding(cases)
    assert g["invalid_ref_count"] == 1
    assert g["empty_ref_claim_count"] == 1
    assert g["grounding_error_count"] == 2
    assert g["total_claims"] == 5


def test_grounding_fallback_case_rate():
    cases = [
        _cm("a", "malicious", "malicious", grounding_fallback_count=2),
        _cm("b", "benign", "benign", grounding_fallback_count=0),
    ]
    g = aggregate_grounding(cases)
    assert g["grounding_fallback_total"] == 2
    assert g["grounding_fallback_case_rate"] == 1 / 2


# --- group 3: stop ----------------------------------------------------------
def test_stop_reason_distribution():
    cases = [
        _cm("a", "malicious", "malicious", stop_reason="sufficient"),
        _cm("b", "benign", "benign", stop_reason="sufficient"),
        _cm("c", "suspicious", "suspicious", stop_reason="max_iterations"),
    ]
    s = aggregate_stop(cases)
    assert s["stop_reason_counts"]["sufficient"] == 2
    assert s["stop_reason_counts"]["max_iterations"] == 1
    assert s["stop_reason_rates"]["sufficient"] == 2 / 3


# --- group 4: cost ----------------------------------------------------------
def test_cost_aggregation_tolerates_missing_tokens():
    cases = [
        _cm("a", "malicious", "malicious", latency_ms=100.0, total_tokens=500,
            prompt_tokens=400, completion_tokens=100, successful_evidence_count=3,
            failed_query_count=0, evidence_yield=1.0, strategic_pivot_count=1),
        _cm("b", "benign", "benign", latency_ms=300.0, total_tokens=None,
            successful_evidence_count=1, failed_query_count=2, evidence_yield=1 / 3),
    ]
    c = aggregate_cost(cases)
    assert c["mean_latency_ms"] == 200.0
    assert c["token_cases"] == 1  # only one case reported tokens
    assert c["mean_total_tokens"] == 500.0
    assert c["sum_total_tokens"] == 500
    assert c["mean_successful_evidence_count"] == 2.0
    assert c["mean_failed_query_count"] == 1.0
    assert c["mean_evidence_yield"] == pytest.approx(2 / 3)
    assert c["mean_strategic_pivot_count"] == 0.5


def test_source_reliability_aggregation_keeps_degraded_separate():
    case = _cm("a", "malicious", "malicious")
    case.source_attempt_count = 4
    case.live_success_count = 1
    case.fresh_cache_count = 1
    case.stale_cache_count = 1
    case.unavailable_attempt_count = 1
    case.retry_recovery_count = 1
    case.mean_source_latency_ms = 25.0

    metrics = aggregate_source_reliability([case])

    assert metrics["answer_rate"] == pytest.approx(0.5)
    assert metrics["degraded_rate"] == pytest.approx(0.25)
    assert metrics["unavailable_rate"] == pytest.approx(0.25)
    assert metrics["retry_recovery_count"] == 1


def test_formal_auditability_aggregation_excludes_non_system_cases():
    cases = [
        _cm(
            "ok", "benign", "benign", audit_complete=True, audit_score=1.0,
            audit_issue_count=0, audit_checks={"trace_sequence": True},
        ),
        _cm(
            "broken", "malicious", "malicious", audit_complete=False,
            audit_score=0.5, audit_issue_count=2,
            audit_checks={"trace_sequence": False},
        ),
        _cm("b1", "unknown", None),
    ]

    audit = aggregate_auditability(cases)

    assert audit["measured_case_count"] == 2
    assert audit["complete_rate"] == 0.5
    assert audit["mean_audit_score"] == 0.75
    assert audit["total_broken_links"] == 2
    assert audit["check_pass_rates"]["trace_sequence"] == 0.5


# --- crash handling ---------------------------------------------------------
def test_crash_case_enters_errors_and_counts_as_miss():
    cases = [
        _cm("ok", "malicious", "malicious"),
        _cm("boom", "benign", None, pipeline_success=False, error="timeout", report_present=False, claim_count=None),
    ]
    report = build_report(cases, runner="system", dataset_path="dev.json")
    assert report["pipeline_success_rate"] == 1 / 2
    assert len(report["errors"]) == 1
    assert report["errors"][0]["case_id"] == "boom"
    # crash on decisive benign is scored, not excluded
    assert report["verdict_metrics"]["decisive_count"] == 2


def test_holdout_report_is_not_mislabeled_as_dev() -> None:
    case = _cm("h", "unknown", "unknown")
    case.split = "holdout"
    report = build_report([case], runner="system", dataset_path="holdout.json")
    markdown = render_markdown(report)
    assert "independent holdout run" in markdown
    assert "dev-set" not in markdown


# --- metrics.py extraction (raw material) -----------------------------------
def _evidence(err: str | None = None) -> Evidence:
    return Evidence(investigation_id="inv-1", source=Source.dns, error=err)


def test_compute_case_metrics_sums_tokens_from_llm_metadata_logs():
    logs = [
        AgentLog(
            investigation_id="inv-1", step=1, component="reasoning",
            action="llm_metadata",
            detail=json.dumps({"prompt_tokens": 100, "completion_tokens": 40}),
        ),
        AgentLog(
            investigation_id="inv-1", step=2, component="reasoning",
            action="llm_metadata",
            detail=json.dumps({"prompt_tokens": 60, "completion_tokens": 10}),
        ),
    ]
    result = InvestigationResult(
        id="inv-1", indicator="x.com", type=IndicatorType.domain,
        status=InvestigationStatus.completed, evidence=[], logs=logs,
    )
    cm = compute_case_metrics(
        result, {"id": "c1", "indicator": "x.com", "label": "benign"},
        enabled_source_count=2, runner_supports_verdict=True,
    )
    assert cm.prompt_tokens == 160
    assert cm.completion_tokens == 50
    assert cm.total_tokens == 210


def test_compute_case_metrics_flags_invalid_claim_ref():
    ev = _evidence()  # valid, error is None
    report = ReportContent(
        verdict=Verdict.benign, confidence=0.5, risk_score=0.0, risk_level=RiskLevel.low,
        evidence_claims=[
            Claim(text="grounded", evidence_refs=[ev.id]),
            Claim(text="dangling", evidence_refs=["does-not-exist"]),
        ],
    )
    result = InvestigationResult(
        id="inv-1", indicator="x.com", type=IndicatorType.domain,
        status=InvestigationStatus.completed, evidence=[ev], logs=[], report=report,
    )
    cm = compute_case_metrics(
        result, {"id": "c1", "indicator": "x.com", "label": "benign"},
        enabled_source_count=2, runner_supports_verdict=True,
    )
    assert cm.report_present is True
    assert cm.claim_count == 2
    assert cm.invalid_ref_count == 1
    assert cm.empty_ref_claim_count == 0
