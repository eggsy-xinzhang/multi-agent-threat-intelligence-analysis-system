from __future__ import annotations

from app.models import Claim, FactorScore, ReportContent, RiskLevel, Verdict


def assemble_report(
    verdict: Verdict,
    confidence: float,
    risk_score: float,
    risk_level: RiskLevel,
    risk_factors: list[FactorScore],
    evidence_claims: list[Claim],
    gaps: list[str],
    recommended_actions: list[str],
    rationale: str,
) -> ReportContent:
    """Assemble a ReportContent, deriving evidence_refs as the union of all referenced ids."""
    all_refs: set[str] = set()
    for f in risk_factors:
        all_refs.update(f.evidence_refs)
    for c in evidence_claims:
        all_refs.update(c.evidence_refs)
    return ReportContent(
        verdict=verdict,
        confidence=confidence,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_factors=risk_factors,
        evidence_claims=evidence_claims,
        evidence_refs=sorted(all_refs),
        gaps=gaps,
        recommended_actions=recommended_actions,
        rationale=rationale,
    )
