from __future__ import annotations

from typing import Any


def counts_toward_vc(summary: dict[str, Any], verdict_capable: frozenset[str]) -> bool:
    """Shared eligibility predicate (L4 T1/T12): is this evidence summary eligible to count
    toward verdict-capable signal aggregation?

    Both `scorer.compute_risk_score` and `sufficiency.early_stop_sufficient` must agree on
    "which evidence counts" — this is the single place that decision lives; both call it
    instead of repeating the inline check.

    Orthogonal exclusion axes (T12):
    - entity_role ("primary" / "pivot"): NOT filtered — local-pivot evidence (domain→IP
      enrichment) counts toward score and early-stop, matching the scorer's pre-L4 behavior.
    - pivot_scope ("strategic" / None): EXCLUDED — evidence collected while investigating a
      strategically-pivoted indicator must not count toward the PRIMARY indicator's
      risk_score or early-stop threshold. Without this, a strategic pivot target's verdict
      would silently inflate or deflate the primary indicator's aggregate score, and
      early_stop_sufficient() could fire on "2 sources agree" where one source is actually
      answering a different indicator. local pivot (pivot_scope=None) still counts.
    """
    return (
        summary.get("source") in verdict_capable
        and not summary.get("error")
        and summary.get("pivot_scope") != "strategic"
    )
