from __future__ import annotations

from typing import Any

from app.core.config import ScoringConfig
from app.reasoning.eligibility import counts_toward_vc

_ADVERSE = frozenset({"malicious", "suspicious"})
_FAVORABLE = frozenset({"benign", "harmless"})


def compute_agreement(summaries: list[dict[str, Any]], cfg: ScoringConfig) -> float:
    """Agreement factor in [0, 1] over verdict-capable sources.

    1.0 = no conflict.  0.0 = at least one adverse AND at least one favorable
    signal among successful verdict-capable sources.  `unknown` votes do not conflict.

    Uses the shared `counts_toward_vc` eligibility predicate (kept in sync with scorer.py
    and sufficiency.py — see app/reasoning/eligibility.py). T12 will extend that single
    predicate to exclude strategic-pivot evidence for all three consumers at once.
    """
    vc = cfg.source_class.verdict_capable
    eligible = [s for s in summaries if counts_toward_vc(s, vc)]
    has_adverse = any(s.get("source_verdict") in _ADVERSE for s in eligible)
    has_favorable = any(s.get("source_verdict") in _FAVORABLE for s in eligible)
    return 0.0 if (has_adverse and has_favorable) else 1.0
