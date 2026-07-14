from __future__ import annotations

from typing import Any

from app.core.config import EarlyStopConfig, ScoringConfig
from app.reasoning.eligibility import counts_toward_vc

_ADVERSE = frozenset({"malicious", "suspicious"})
_BENIGN = frozenset({"benign", "harmless"})


def early_stop_sufficient(
    summaries: list[dict[str, Any]],
    scoring_cfg: ScoringConfig,
    early_stop_cfg: EarlyStopConfig,
) -> bool:
    """Deterministic early-stop sufficiency gate (L4 T1). Pure function: no state/DB/network/LLM.

    True iff >= early_stop_cfg.min_agreeing DISTINCT verdict-capable SOURCE NAMES each report
    an adverse verdict (malicious/suspicious) with source_score >= early_stop_cfg.min_score,
    AND no verdict-capable source reports benign/harmless (any benign signal blocks early
    stop — it is a conflict, not insufficiency, and only the malicious/suspicious direction
    ever early-stops per the L4 decision map).

    Counts ACROSS entity_role (local-pivot evidence counts toward "sources agreeing") via the
    shared `counts_toward_vc` predicate — kept in sync with scorer.py by construction.
    "Distinct sources" means distinct source NAMES, not evidence rows: two rows from the same
    source never count as 2.
    """
    vc = scoring_cfg.source_class.verdict_capable
    eligible = [s for s in summaries if counts_toward_vc(s, vc)]

    if any(s.get("source_verdict") in _BENIGN for s in eligible):
        return False

    agreeing_sources: set[str] = set()
    for s in eligible:
        score = s.get("source_score")
        if (
            s.get("source_verdict") in _ADVERSE
            and score is not None
            and score >= early_stop_cfg.min_score
        ):
            agreeing_sources.add(s["source"])

    return len(agreeing_sources) >= early_stop_cfg.min_agreeing
