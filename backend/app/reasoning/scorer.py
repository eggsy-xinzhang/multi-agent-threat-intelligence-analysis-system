from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

from app.core.config import ScoringConfig
from app.models import FactorScore
from app.reasoning.eligibility import counts_toward_vc

# Characteristic decay time for recency (days): signal loses half its recency weight
# at this age.  Not configurable in L3; expose in config.yaml at L3.5 calibration.
_RECENCY_HALFLIFE_DAYS = 30.0


def _local_pivot_weight(summary: dict[str, Any], cfg: ScoringConfig) -> float:
    """Weight an adverse contribution by pivot origin (L4, 2026-07-02).

    A locally-pivoted target (entity_role=pivot, not a strategic pivot) contributes to the
    PRIMARY indicator's adverse signal at cfg.pivot_adverse_discount ("降权"): a domain's
    shared hosting IP reputation should not fully drive the domain verdict. Primary evidence
    (derived_from is None) is unweighted. Strategic pivot is handled by the reasoning gates,
    not here, so it keeps full weight in the raw score.
    """
    is_local_pivot = (
        summary.get("derived_from") is not None
        and summary.get("pivot_scope") != "strategic"
    )
    return cfg.pivot_adverse_discount if is_local_pivot else 1.0


def _recency_value(adverse_signals: list[tuple[str | None, float]], now: datetime) -> float:
    """Exponential decay on the most-recent adverse signal timestamp, scaled by that
    signal's pivot weight.

    Each entry is (signal_time, weight). Returns 0.0 if no eligible signal time is
    available. When the most recent adverse signal is a local pivot, its recency
    contribution is discounted too, so a stale-but-primary signal is not silently
    outweighed by a fresh pivoted one.
    """
    latest: datetime | None = None
    latest_weight = 1.0
    for ts, weight in adverse_signals:
        if ts is None:
            continue
        try:
            dt = datetime.fromisoformat(ts)
            # Normalise to naive UTC so comparisons are safe.
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, OSError):
            continue
        if latest is None or dt > latest:
            latest = dt
            latest_weight = weight
    if latest is None:
        return 0.0
    age_days = max((now - latest).total_seconds() / 86400.0, 0.0)
    return latest_weight * math.exp(-age_days * math.log(2) / _RECENCY_HALFLIFE_DAYS)


def compute_risk_score(
    summaries: list[dict[str, Any]],
    agreement: float,
    cfg: ScoringConfig,
    now: datetime | None = None,
) -> tuple[float, list[FactorScore]]:
    """Deterministic rubric scorer (D3).

    Returns (risk_score ∈ [0,1], factor_breakdown).
    `agreement` is the output of `correlation.compute_agreement`.
    `now` is injectable for testing; defaults to UTC wall clock.
    """
    _now = (now or datetime.now(timezone.utc)).replace(tzinfo=None)
    vc = cfg.source_class.verdict_capable

    # -- malicious_signal: reliability-weighted sum over verdict-capable sources --------
    mal_refs: list[str] = []
    mal_sum = 0.0
    for s in summaries:
        if not counts_toward_vc(s, vc):
            continue
        score = s.get("source_score")
        if score is None:
            continue
        # Local-pivot adverse is down-weighted so a shared hosting IP cannot alone drive
        # the primary verdict (L4 2026-07-02; paired with has_primary_adverse gate).
        mal_sum += float(score) * cfg.reliability(s["source"]) * _local_pivot_weight(s, cfg)
        mal_refs.append(s["evidence_id"])
    mal_val = min(mal_sum, 1.0)

    # -- recency: decay on most-recent adverse (malicious/suspicious) vc signal ---------
    rec_refs: list[str] = []
    adverse_signals: list[tuple[str | None, float]] = []
    for s in summaries:
        if not counts_toward_vc(s, vc):
            continue
        if s.get("source_verdict") in ("malicious", "suspicious"):
            adverse_signals.append((s.get("signal_time"), _local_pivot_weight(s, cfg)))
            rec_refs.append(s["evidence_id"])
    rec_val = _recency_value(adverse_signals, _now)

    # -- infrastructure_context: inactive in L3 (decision B) ----------------------------
    infra_val = 0.0

    # -- conflict_penalty (subtracted, not in active weights) ----------------------------
    conflict_intensity = 1.0 - agreement
    conflict_applied = cfg.conflict_penalty * conflict_intensity
    conflict_refs = [s["evidence_id"] for s in summaries if counts_toward_vc(s, vc)]

    # -- composite score -----------------------------------------------------------------
    mal_w = cfg.effective_weight("malicious_signal")
    rec_w = cfg.effective_weight("recency")
    raw = mal_w * mal_val + rec_w * rec_val - conflict_applied
    risk_score = max(0.0, min(1.0, raw))

    factors: list[FactorScore] = [
        FactorScore(
            name="malicious_signal",
            value=mal_val,
            weight=mal_w,
            contribution=mal_w * mal_val,
            evidence_refs=mal_refs,
        ),
        FactorScore(
            name="recency",
            value=rec_val,
            weight=rec_w,
            contribution=rec_w * rec_val,
            evidence_refs=rec_refs,
        ),
        # Inactive placeholder: kept so FactorScore shape is always stable (D3).
        FactorScore(
            name="infrastructure_context",
            value=infra_val,
            weight=0.0,
            contribution=0.0,
            evidence_refs=[],
        ),
        # Negative contribution; weight = max-penalty config param.
        FactorScore(
            name="conflict_penalty",
            value=conflict_intensity,
            weight=cfg.conflict_penalty,
            contribution=-conflict_applied,
            evidence_refs=conflict_refs,
        ),
    ]

    return risk_score, factors
