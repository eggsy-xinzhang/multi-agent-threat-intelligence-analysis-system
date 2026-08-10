from __future__ import annotations

import urllib.parse
from typing import Any

from app.core.config import PivotConfig

# Candidate types that map cleanly onto a real investigation target (IndicatorType).
# Only these are promotable to a subgoal — everything else (hash, alert, unknown) is
# skipped rather than producing a corrupted subgoal with a mismatched target_type.
_PROMOTABLE_TYPES = frozenset({"ip", "domain", "url"})


def pivot_target_key(target_type: str, value: str) -> str:
    """Return the canonical strategic-pivot identity used by every safety ledger.

    Domain/IP case and a trailing DNS root dot are cosmetic. For URLs only the scheme
    and authority are case-insensitive; path/query case remains significant. Including
    target_type prevents unlike indicator kinds with the same text from colliding.
    """
    normalized = value.strip()
    if target_type == "url":
        parsed = urllib.parse.urlsplit(normalized)
        normalized = urllib.parse.urlunsplit(
            parsed._replace(scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower())
        )
    else:
        normalized = normalized.rstrip(".").lower()
    return f"{target_type}|{normalized}"


def filter_pivot_candidates(
    candidates: list[dict[str, Any]],
    pivot_cfg: PivotConfig,
    already_pivoted_count: int = 0,
) -> list[dict[str, Any]]:
    """L4 T11 — deterministic pivot harness filter (D-b). Pure function; no LLM, no
    registry, no I/O. Four gates applied in order, each independently testable:

    0. Relation whitelist (reviewer P1): drop any candidate whose `relation` is not in
       `allowed_relations`. T10's extraction layer already enforces this, so in the
       normal code path no forbidden relation should reach here — this is defense-in-depth
       so the filter is self-sufficient as a standalone harness and not silently dependent
       on an upstream invariant.
    1. Selectivity (exclude_shared_infra): drop any candidate whose `group_size` exceeds
       `max_entities_per_attribute` — shared by too many entities to be a meaningful
       pivot (noise, not signal). T10 already reports the TRUE group_size (not the
       materialized-list length), so this gate sees the real number even when T10
       capped how many individual dicts it built.
    2. Dedup: the same candidate_value can surface via multiple relations/pulses; keep
       one entry per value (the lowest group_size = strongest signal instance).
    3. Rank + cap: sort by selectivity (ascending group_size), cap to `max_breadth`, and
       further cap by whatever's left of the investigation's `max_total` budget.
       max_total counts ALL investigation objects including the primary target (doc:
       "含主目标") — callers must pass already_pivoted_count >= 1 to account for it.

    Returns survivors in priority order (strongest/most-selective first). Only candidates
    whose type is promotable to a valid subgoal are returned — unknown types are silently
    dropped here rather than letting build_pivot_subgoal() produce a corrupted subgoal.
    Does NOT construct subgoals itself — that is Orchestrator's job via build_pivot_subgoal().
    """
    # Gate 0: relation whitelist (defense-in-depth; T10 is the first layer)
    in_whitelist = [c for c in candidates if c["relation"] in pivot_cfg.allowed_relations]

    # Gate 0b: promotable type only (reviewer P1-4 / P1-3: skip unknown types here so
    # build_pivot_subgoal() never receives an un-mappable candidate_type)
    promotable = [c for c in in_whitelist if c["candidate_type"] in _PROMOTABLE_TYPES]

    # Gate 1: selectivity
    if pivot_cfg.exclude_shared_infra:
        selective = [
            c for c in promotable
            if c.get("group_size", 0) <= pivot_cfg.max_entities_per_attribute
        ]
    else:
        selective = list(promotable)

    # Gate 2: dedup by canonical target identity, keep the strongest (lowest
    # group_size) instance. This also prevents cosmetic domain/URL variants from
    # fragmenting the global pivot budget.
    best_by_value: dict[str, dict[str, Any]] = {}
    for c in selective:
        value = pivot_target_key(c["candidate_type"], c["candidate_value"])
        existing = best_by_value.get(value)
        if existing is None or c.get("group_size", 0) < existing.get("group_size", 0):
            best_by_value[value] = c
    deduped = list(best_by_value.values())
    deduped.sort(key=lambda c: c.get("group_size", 0))

    # Gate 3: rank + cap (max_total counts primary target — caller passes >= 1)
    remaining_budget = max(pivot_cfg.max_total - already_pivoted_count, 0)
    cap = min(pivot_cfg.max_breadth, remaining_budget)
    return deduped[:cap] if cap > 0 else []


def build_pivot_subgoal(candidate: dict[str, Any]) -> dict[str, Any]:
    """L4 T11/T13 — construct an executable subgoal for a surviving candidate.

    Only call this with candidates that passed filter_pivot_candidates() — those are
    already guaranteed to have a promotable candidate_type (_PROMOTABLE_TYPES), so
    no fallback or type-coercion is needed here (reviewer P1-4: the old "url -> ip"
    fallback was wrong and has been removed in favor of filtering non-promotable types
    upstream).

    Orchestrator adds lineage/depth fields, queues it, and T13 may dispatch it. T12's
    pivot_scope isolation keeps its evidence out of the primary risk score.
    """
    return {
        "target": candidate["candidate_value"],
        "target_type": candidate["candidate_type"],   # guaranteed promotable by filter
        "scope": "strategic_pivot",
        "pivot_relation": candidate["relation"],
        "pivot_source": candidate["source"],
    }
