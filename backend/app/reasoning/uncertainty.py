from __future__ import annotations

from typing import Any

from app.core.config import ScoringConfig
from app.reasoning.correlation import compute_agreement
from app.reasoning.eligibility import is_decision_usable

_NO_EVIDENCE_GATHERED = "no_evidence_gathered"
_CONFLICTING_EVIDENCE = "conflicting_evidence"
_INCONCLUSIVE = "inconclusive"
_DEGRADED_CACHE_ONLY = "degraded_cache_only"


def classify_uncertainty_reason(
    summaries: list[dict[str, Any]], scoring_cfg: ScoringConfig
) -> str:
    """L4 D-a / T8.5 — deterministic three-way classification for a status=uncertain
    report. Never LLM; only called when status is ALREADY uncertain (T8's
    resolve_terminal_status), never to decide status itself.

    Order matters — checked from most to least severe:
      1. no_evidence_gathered: zero evidence rows, or every row errored.
      2. conflicting_evidence: reuses scorer's own conflict signal (compute_agreement()
         returns 0.0 iff a verdict-capable source disagrees with another) — not a
         separately invented notion of "conflict".
      3. inconclusive: evidence exists, no conflict, just not enough signal/coverage.
    """
    if not summaries or all(s.get("error") for s in summaries):
        return _NO_EVIDENCE_GATHERED
    if not any(is_decision_usable(s) for s in summaries):
        return _DEGRADED_CACHE_ONLY
    if compute_agreement(summaries, scoring_cfg) == 0.0:
        return _CONFLICTING_EVIDENCE
    return _INCONCLUSIVE
