"""L4 T11 — pivot harness filter (D-b): selectivity, dedup, rank+cap, subgoal planning.

Pure functions only; no LLM, no registry, no I/O.
"""
from __future__ import annotations

import dataclasses

from app.core.config import PivotConfig
from app.reasoning.pivot_filter import build_pivot_subgoal, filter_pivot_candidates

_CFG = PivotConfig(
    enabled=True,
    allowed_relations=frozenset({"same_otx_pulse", "passive_dns_recent"}),
    max_entities_per_attribute=10,
    max_depth=1,
    max_breadth=3,
    max_total=5,
    exclude_shared_infra=True,
)


def _candidate(
    value: str,
    group_size: int,
    relation: str = "same_otx_pulse",
    candidate_type: str = "ip",
) -> dict:
    return {
        "relation": relation,
        "candidate_value": value,
        "candidate_type": candidate_type,
        "source": "otx",
        "group_size": group_size,
        "context": {},
    }


# ---------------------------------------------------------------------------
# Gate 0: relation whitelist (defense-in-depth — reviewer P1-1)
# ---------------------------------------------------------------------------


def test_drops_candidate_with_relation_not_in_allowed_relations():
    # same_asn is explicitly forbidden by the doc; must be dropped even if it
    # somehow reaches the filter (T10 is the first layer — this is the second).
    forbidden = _candidate("1.1.1.1", group_size=1, relation="same_asn")
    allowed = _candidate("2.2.2.2", group_size=1, relation="same_otx_pulse")
    result = filter_pivot_candidates([forbidden, allowed], _CFG)
    assert [c["candidate_value"] for c in result] == ["2.2.2.2"]


def test_empty_allowed_relations_drops_everything():
    cfg = dataclasses.replace(_CFG, allowed_relations=frozenset())
    result = filter_pivot_candidates([_candidate("1.1.1.1", group_size=1)], cfg)
    assert result == []


def test_allowed_relation_survives_whitelist_gate():
    candidates = [_candidate("1.1.1.1", group_size=1, relation="passive_dns_recent")]
    result = filter_pivot_candidates(candidates, _CFG)
    assert len(result) == 1


# ---------------------------------------------------------------------------
# Gate 0b: non-promotable types are dropped (reviewer P1-4)
# ---------------------------------------------------------------------------


def test_drops_candidate_with_non_promotable_type():
    # "hash" and "alert" have no IndicatorType-driven plan — produce a corrupted subgoal
    # if allowed through; drop them here instead.
    result = filter_pivot_candidates(
        [_candidate("deadbeef", group_size=1, candidate_type="hash")], _CFG
    )
    assert result == []


def test_url_type_is_promotable_and_survives():
    result = filter_pivot_candidates(
        [_candidate("http://evil.example.com/x", group_size=1, candidate_type="url")], _CFG
    )
    assert len(result) == 1


# ---------------------------------------------------------------------------
# Gate 1: selectivity (exclude_shared_infra / max_entities_per_attribute)
# ---------------------------------------------------------------------------


def test_drops_candidate_over_selectivity_threshold():
    candidates = [_candidate("1.1.1.1", group_size=5), _candidate("2.2.2.2", group_size=394)]
    result = filter_pivot_candidates(candidates, _CFG)
    assert [c["candidate_value"] for c in result] == ["1.1.1.1"]


def test_keeps_candidate_at_exactly_the_threshold():
    candidates = [_candidate("1.1.1.1", group_size=10)]  # == max_entities_per_attribute
    result = filter_pivot_candidates(candidates, _CFG)
    assert len(result) == 1


def test_exclude_shared_infra_false_disables_the_selectivity_gate():
    cfg = dataclasses.replace(_CFG, exclude_shared_infra=False)
    candidates = [_candidate("2.2.2.2", group_size=394)]
    result = filter_pivot_candidates(candidates, cfg)
    assert len(result) == 1


# ---------------------------------------------------------------------------
# Gate 2: dedup
# ---------------------------------------------------------------------------


def test_dedups_same_value_keeping_strongest_group_size():
    candidates = [
        _candidate("1.1.1.1", group_size=8, relation="same_otx_pulse"),
        _candidate("1.1.1.1", group_size=2, relation="passive_dns_recent"),
    ]
    result = filter_pivot_candidates(candidates, _CFG)
    assert len(result) == 1
    assert result[0]["group_size"] == 2
    assert result[0]["relation"] == "passive_dns_recent"


# ---------------------------------------------------------------------------
# Gate 3: rank + cap (max_breadth / max_total)
# ---------------------------------------------------------------------------


def test_ranks_ascending_group_size_strongest_first():
    candidates = [
        _candidate("a", group_size=9),
        _candidate("b", group_size=1),
        _candidate("c", group_size=5),
    ]
    result = filter_pivot_candidates(candidates, _CFG)
    assert [c["candidate_value"] for c in result] == ["b", "c", "a"]


def test_caps_at_max_breadth():
    cfg = dataclasses.replace(_CFG, max_breadth=2, max_total=10)
    candidates = [_candidate(str(i), group_size=i) for i in range(5)]
    result = filter_pivot_candidates(candidates, cfg)
    assert len(result) == 2
    assert [c["candidate_value"] for c in result] == ["0", "1"]


def test_caps_at_remaining_max_total_budget():
    # already_pivoted_count=4 (1 primary + 3 executed pivots) -> 1 slot left of max_total=5
    cfg = dataclasses.replace(_CFG, max_breadth=10, max_total=5)
    candidates = [_candidate(str(i), group_size=i) for i in range(5)]
    result = filter_pivot_candidates(candidates, cfg, already_pivoted_count=4)
    assert len(result) == 1


def test_max_total_budget_already_exhausted_returns_empty():
    # already_pivoted_count >= max_total -> no slots left
    cfg = dataclasses.replace(_CFG, max_total=5)
    candidates = [_candidate("a", group_size=1)]
    result = filter_pivot_candidates(candidates, cfg, already_pivoted_count=5)
    assert result == []


def test_max_total_includes_primary_target_semantics():
    # Reviewer P2: doc says max_total counts ALL objects "含主目标". With max_total=2
    # and already_pivoted_count=1 (primary), there is exactly 1 pivot slot left.
    cfg = dataclasses.replace(_CFG, max_total=2, max_breadth=10)
    candidates = [_candidate(str(i), group_size=i) for i in range(5)]
    result = filter_pivot_candidates(candidates, cfg, already_pivoted_count=1)
    assert len(result) == 1  # 2 total - 1 primary = 1 pivot slot


def test_no_candidates_is_empty():
    assert filter_pivot_candidates([], _CFG) == []


# ---------------------------------------------------------------------------
# build_pivot_subgoal — planning artifact, not an executable instruction
# ---------------------------------------------------------------------------


def test_build_pivot_subgoal_for_ip_type():
    candidate = _candidate("8.8.8.8", group_size=1)
    subgoal = build_pivot_subgoal(candidate)
    assert subgoal == {
        "target": "8.8.8.8",
        "target_type": "ip",
        "scope": "strategic_pivot",
        "pivot_relation": "same_otx_pulse",
        "pivot_source": "otx",
    }


def test_build_pivot_subgoal_domain_type_preserved():
    candidate = {
        "relation": "passive_dns_recent", "candidate_value": "evil.example.com",
        "candidate_type": "domain", "source": "virustotal", "group_size": 3, "context": {},
    }
    subgoal = build_pivot_subgoal(candidate)
    assert subgoal["target_type"] == "domain"


def test_build_pivot_subgoal_url_type_preserved_not_downgraded_to_ip():
    # Reviewer P1-4: the old code downgraded url -> ip, producing a subgoal with
    # target="http://..." but target_type="ip" (wrong). Now url is promotable and
    # build_pivot_subgoal() preserves the candidate_type as-is.
    candidate = {
        "relation": "same_otx_pulse", "candidate_value": "http://evil.example.com/x",
        "candidate_type": "url", "source": "otx", "group_size": 1, "context": {},
    }
    subgoal = build_pivot_subgoal(candidate)
    assert subgoal["target_type"] == "url"
    assert subgoal["target"] == "http://evil.example.com/x"
