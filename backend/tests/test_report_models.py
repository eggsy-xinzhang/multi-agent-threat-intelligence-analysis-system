from __future__ import annotations

from app.models import (
    Claim,
    FactorScore,
    IndicatorType,
    InvestigationResult,
    InvestigationStatus,
    ReportContent,
    RiskLevel,
    SourceSignalVerdict,
    Verdict,
)


def test_source_signal_verdict_is_separate_from_final_verdict():
    # P2 fix: source-level signal has `harmless`; the final system Verdict does not.
    assert SourceSignalVerdict.harmless.value == "harmless"
    assert "harmless" not in {v.value for v in Verdict}        # the two enums stay distinct
    assert {v.value for v in SourceSignalVerdict} == {
        "malicious", "suspicious", "benign", "harmless", "unknown"}


def test_report_content_minimal():
    r = ReportContent(
        verdict=Verdict.benign, confidence=0.4, risk_score=0.1, risk_level=RiskLevel.low,
        risk_factors=[], evidence_claims=[], evidence_refs=[], gaps=[],
        recommended_actions=[], rationale="ok")
    assert r.verdict == Verdict.benign and r.risk_level == RiskLevel.low


def test_claim_requires_refs():
    c = Claim(text="DNS resolved example.com to 1.2.3.4", evidence_refs=["ev-1"])
    assert c.evidence_refs == ["ev-1"]


def test_factor_score_carries_breakdown():
    f = FactorScore(name="malicious_signal", value=0.5, weight=0.7857,
                    contribution=0.39, evidence_refs=["ev-1"])
    assert f.name == "malicious_signal" and f.evidence_refs == ["ev-1"]


def test_investigation_result_verdict_fields_default_none():
    r = InvestigationResult(id="x", indicator="1.2.3.4", type=IndicatorType.ip,
        status=InvestigationStatus.completed, evidence=[], logs=[])
    assert r.verdict is None and r.confidence is None and r.report is None
    assert r.risk_score is None and r.risk_level is None
