from __future__ import annotations

import math
from typing import Any

from app.core.config import ScoringConfig
from app.reasoning.eligibility import is_decision_usable


def compute_confidence(
    summaries: list[dict[str, Any]],
    agreement: float,
    cfg: ScoringConfig,
) -> float:
    """Semi-deterministic confidence formula (D4).

    n_eff = sum of reliability weights over all successful sources.
    Context sources (dns, whois) have reliability 0.0, contributing nothing.
    CONF_FLOOR gating is applied in decide_verdict (D5), not here.

    confidence = clamp( (1 - exp(-K * n_eff)) * agree, 0, 1 )
    """
    # L4 T12: strategic-pivot evidence excluded from n_eff (same logic as scorer /
    # sufficiency via counts_toward_vc). Confidence measures how much PRIMARY-indicator
    # evidence the investigation has gathered; a pivoted target's sources answering a
    # different indicator must not inflate it. Local pivot (pivot_scope=None) counts.
    n_eff = sum(
        cfg.reliability(s["source"])
        for s in summaries
        if is_decision_usable(s) and s.get("pivot_scope") != "strategic"
    )
    raw = (1.0 - math.exp(-cfg.confidence.k * n_eff)) * agreement
    return max(0.0, min(1.0, raw))
