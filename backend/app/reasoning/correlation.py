from __future__ import annotations

from typing import Any

from app.core.config import ScoringConfig

_ADVERSE = frozenset({"malicious", "suspicious"})
_FAVORABLE = frozenset({"benign", "harmless"})


def compute_agreement(summaries: list[dict[str, Any]], cfg: ScoringConfig) -> float:
    """Agreement factor in [0, 1] over verdict-capable sources.

    1.0 = no conflict.  0.0 = at least one adverse AND at least one favorable
    signal among successful verdict-capable sources.  `unknown` votes do not conflict.
    """
    vc = cfg.source_class.verdict_capable
    has_adverse = any(
        s.get("source_verdict") in _ADVERSE
        and s.get("source") in vc
        and not s.get("error")
        for s in summaries
    )
    has_favorable = any(
        s.get("source_verdict") in _FAVORABLE
        and s.get("source") in vc
        and not s.get("error")
        for s in summaries
    )
    return 0.0 if (has_adverse and has_favorable) else 1.0
