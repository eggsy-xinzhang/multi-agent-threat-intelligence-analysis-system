from __future__ import annotations

from app.core.config import ScoringConfig
from app.models import RiskLevel, Verdict


def decide_risk_level(risk_score: float, cfg: ScoringConfig) -> RiskLevel:
    """Risk band derived solely from risk_score, independent of verdict (D3/D5)."""
    if risk_score >= cfg.risk_level.critical:
        return RiskLevel.critical
    if risk_score >= cfg.risk_level.high:
        return RiskLevel.high
    if risk_score >= cfg.risk_level.medium:
        return RiskLevel.medium
    return RiskLevel.low


def decide_verdict(
    risk_score: float,
    confidence: float,
    has_benign_support: bool,
    cfg: ScoringConfig,
    *,
    has_primary_adverse: bool = True,
) -> tuple[Verdict, RiskLevel]:
    """Deterministic verdict + risk_level from scored inputs (D5).

    Verdict ladder (confidence floor gates everything):
      confidence < CONF_FLOOR                      -> unknown
      risk_score >= T_MAL and has_primary_adverse  -> malicious
      risk_score >= T_SUS and has_primary_adverse  -> suspicious
      has_benign_support                           -> benign
      else                                         -> unknown  (low risk / pivot-only adverse)

    has_primary_adverse (L4 2026-07-02, "封顶"): an adverse verdict requires at least one
    adverse signal on the PRIMARY indicator. When every adverse signal comes from a local
    pivot (e.g. a domain's shared hosting IP), the pivot evidence alone cannot convict — the
    verdict caps at unknown regardless of how high the (already down-weighted) risk_score is.
    Defaults to True so callers that do not distinguish origin keep the prior behaviour.

    risk_level is computed from risk_score independently of verdict (D3).
    unknown + high risk_level is a valid, defined state — not a contradiction.
    """
    if confidence < cfg.confidence.floor:
        verdict = Verdict.unknown
    elif risk_score >= cfg.thresholds.malicious and has_primary_adverse:
        verdict = Verdict.malicious
    elif risk_score >= cfg.thresholds.suspicious and has_primary_adverse:
        verdict = Verdict.suspicious
    elif has_benign_support:
        verdict = Verdict.benign
    else:
        verdict = Verdict.unknown

    return verdict, decide_risk_level(risk_score, cfg)
