"""
T1 tests for app/reasoning/ pure-function tools.
No LLM, no DB, no network.  ScoringConfig loaded from runnable defaults.
"""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import EarlyStopConfig, _load_scoring
from app.models import Claim, FactorScore, RiskLevel, Verdict
from app.reasoning.confidence import compute_confidence
from app.reasoning.correlation import compute_agreement
from app.reasoning.evidence_claims import build_source_claims
from app.reasoning.grounding import check_claims, claim_floor, merge
from app.reasoning.report import assemble_report
from app.reasoning.scorer import compute_risk_score
from app.reasoning.sufficiency import early_stop_sufficient
from app.reasoning.verdict import decide_risk_level, decide_verdict

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_CFG = _load_scoring({})  # runnable defaults: malicious_signal=0.55, recency=0.15, infra=0.20
_ES_CFG = EarlyStopConfig(min_agreeing=2, min_score=0.5)  # v0 defaults (L4 T1)


def _vc_summary(
    ev_id: str,
    source: str = "abuseipdb",
    source_score: float | None = 0.8,
    source_verdict: str = "malicious",
    signal_time: str | None = None,
    error: str | None = None,
    entity_role: str = "primary",
) -> dict:
    return {
        "evidence_id": ev_id,
        "source": source,
        "source_score": source_score,
        "source_verdict": source_verdict,
        "signal_time": signal_time,
        "categories": [],
        "entity_type": "ip",
        "entity_value": "1.2.3.4",
        "entity_role": entity_role,
        "normalized": {},
        "derived_from": None,
        "error": error,
    }


def _ctx_summary(ev_id: str, source: str = "dns", error: str | None = None) -> dict:
    return {
        "evidence_id": ev_id,
        "source": source,
        "source_score": None,
        "source_verdict": "unknown",
        "signal_time": None,
        "categories": [],
        "entity_type": "domain",
        "entity_value": "example.com",
        "entity_role": "primary",
        "normalized": {},
        "derived_from": None,
        "error": error,
    }


# ---------------------------------------------------------------------------
# correlation.compute_agreement
# ---------------------------------------------------------------------------


def test_agreement_no_vc_sources_is_one():
    summaries = [_ctx_summary("e1"), _ctx_summary("e2", source="whois")]
    assert compute_agreement(summaries, _CFG) == pytest.approx(1.0)


def test_agreement_all_adverse_is_one():
    summaries = [
        _vc_summary("e1", source_verdict="malicious"),
        _vc_summary("e2", source="virustotal", source_verdict="suspicious"),
    ]
    assert compute_agreement(summaries, _CFG) == pytest.approx(1.0)


def test_agreement_conflict_is_zero():
    summaries = [
        _vc_summary("e1", source_verdict="malicious"),
        _vc_summary("e2", source="virustotal", source_verdict="harmless", source_score=0.0),
    ]
    assert compute_agreement(summaries, _CFG) == pytest.approx(0.0)


def test_agreement_error_sources_ignored():
    summaries = [
        _vc_summary("e1", source_verdict="malicious"),
        _vc_summary("e2", source="virustotal", source_verdict="harmless", error="timeout"),
    ]
    # errored favorable source must not count as conflict
    assert compute_agreement(summaries, _CFG) == pytest.approx(1.0)


def test_agreement_unknown_verdict_does_not_conflict():
    summaries = [
        _vc_summary("e1", source_verdict="malicious"),
        _vc_summary("e2", source="virustotal", source_verdict="unknown", source_score=0.0),
    ]
    assert compute_agreement(summaries, _CFG) == pytest.approx(1.0)


# ---------------------------------------------------------------------------
# scorer.compute_risk_score
# ---------------------------------------------------------------------------


def test_scorer_context_only_gives_zero():
    summaries = [_ctx_summary("e1"), _ctx_summary("e2", source="whois")]
    score, factors = compute_risk_score(summaries, 1.0, _CFG)
    assert score == pytest.approx(0.0)
    mal_f = next(f for f in factors if f.name == "malicious_signal")
    assert mal_f.value == pytest.approx(0.0)
    assert mal_f.evidence_refs == []


def test_scorer_single_vc_source_malicious():
    # abuseipdb reliability=0.8, source_score=1.0 -> mal_val=0.8
    # recency=1.0 (fresh signal), conflict=0 (agreement=1.0)
    # risk = 0.7857*0.8 + 0.2143*1.0 ≈ 0.629 + 0.214 = 0.843
    now = datetime.now(timezone.utc)
    ts = (now - timedelta(minutes=1)).isoformat()
    summaries = [_vc_summary("e1", source_score=1.0, source_verdict="malicious", signal_time=ts)]
    score, factors = compute_risk_score(summaries, 1.0, _CFG, now=now)
    assert score > 0.7  # well above malicious threshold
    mal_f = next(f for f in factors if f.name == "malicious_signal")
    assert mal_f.value == pytest.approx(0.8)   # 1.0 * reliability(abuseipdb)=0.8
    assert mal_f.evidence_refs == ["e1"]
    rec_f = next(f for f in factors if f.name == "recency")
    assert rec_f.value == pytest.approx(1.0, abs=0.01)  # fresh → near 1.0


def test_scorer_stale_signal_low_recency():
    # 365 days old → recency ≈ 0.5 (one halflife = 30 days; wait that's strong decay)
    # Actually with halflife=30 days, 365 days = 12.2 halflives → exp(-12.2*ln2) ≈ 0.00017
    now = datetime.now(timezone.utc)
    ts = (now - timedelta(days=365)).isoformat()
    summaries = [_vc_summary("e1", source_score=1.0, source_verdict="malicious", signal_time=ts)]
    _, factors = compute_risk_score(summaries, 1.0, _CFG, now=now)
    rec_f = next(f for f in factors if f.name == "recency")
    assert rec_f.value < 0.01   # very stale → near 0


def test_scorer_conflict_penalty_reduces_score():
    # agreement=0 → full conflict penalty applied
    summaries = [_vc_summary("e1", source_score=0.5)]
    score_no_conflict, _ = compute_risk_score(summaries, 1.0, _CFG)
    score_conflict, _ = compute_risk_score(summaries, 0.0, _CFG)
    assert score_conflict < score_no_conflict


def test_scorer_infra_factor_always_zero():
    summaries = [_vc_summary("e1", source_score=1.0)]
    _, factors = compute_risk_score(summaries, 1.0, _CFG)
    infra_f = next(f for f in factors if f.name == "infrastructure_context")
    assert infra_f.value == pytest.approx(0.0)
    assert infra_f.weight == pytest.approx(0.0)
    assert infra_f.contribution == pytest.approx(0.0)


def test_scorer_active_weights_sum_to_one_in_breakdown():
    # malicious_signal.weight + recency.weight = 1.0 (renormalized); infra=0
    summaries = [_vc_summary("e1")]
    _, factors = compute_risk_score(summaries, 1.0, _CFG)
    active_weight_sum = sum(
        f.weight for f in factors if f.name in ("malicious_signal", "recency")
    )
    assert active_weight_sum == pytest.approx(1.0, abs=1e-4)


def test_scorer_risk_score_clamped_to_one():
    now = datetime.now(timezone.utc)
    summaries = [
        _vc_summary("e1", source="abuseipdb", source_score=1.0, source_verdict="malicious",
                    signal_time=now.isoformat()),
    ]
    score, _ = compute_risk_score(summaries, 1.0, _CFG, now=now)
    assert 0.0 <= score <= 1.0


# ---------------------------------------------------------------------------
# confidence.compute_confidence
# ---------------------------------------------------------------------------


def test_confidence_context_only_near_zero():
    summaries = [_ctx_summary("e1"), _ctx_summary("e2", source="whois")]
    conf = compute_confidence(summaries, 1.0, _CFG)
    # dns/whois reliability=0.0 → n_eff=0 → 1-exp(0)=0
    assert conf == pytest.approx(0.0)


def test_confidence_rises_with_vc_source():
    summaries = [_vc_summary("e1", source_score=1.0)]
    conf = compute_confidence(summaries, 1.0, _CFG)
    # abuseipdb reliability=0.8 → n_eff=0.8 → (1-exp(-0.7*0.8)) ≈ 0.43
    assert conf > 0.0
    assert conf < 1.0


def test_confidence_scaled_by_agreement():
    summaries = [_vc_summary("e1", source_score=1.0)]
    conf_full = compute_confidence(summaries, 1.0, _CFG)
    conf_zero = compute_confidence(summaries, 0.0, _CFG)
    assert conf_zero == pytest.approx(0.0)
    assert conf_full > 0.0


def test_confidence_error_source_excluded():
    summaries = [
        _vc_summary("e1", source_score=1.0),
        _vc_summary("e2", source="virustotal", source_score=1.0, error="timeout"),
    ]
    conf_one = compute_confidence([summaries[0]], 1.0, _CFG)
    conf_both = compute_confidence(summaries, 1.0, _CFG)
    assert conf_both == pytest.approx(conf_one)  # errored source contributes nothing


# ---------------------------------------------------------------------------
# verdict.decide_verdict
# ---------------------------------------------------------------------------


def test_verdict_malicious():
    v, rl = decide_verdict(0.75, 0.9, False, _CFG)   # above T_MAL=0.70
    assert v == Verdict.malicious
    assert rl == RiskLevel.high


def test_verdict_suspicious():
    v, rl = decide_verdict(0.55, 0.9, False, _CFG)   # T_SUS=0.40 <= score < T_MAL=0.70
    assert v == Verdict.suspicious
    assert rl == RiskLevel.medium


def test_verdict_benign():
    v, rl = decide_verdict(0.10, 0.9, True, _CFG)    # low score + benign support
    assert v == Verdict.benign
    assert rl == RiskLevel.low


def test_verdict_unknown_low_risk_no_benign_support():
    v, rl = decide_verdict(0.10, 0.9, False, _CFG)   # low score, no benign support
    assert v == Verdict.unknown
    assert rl == RiskLevel.low


def test_verdict_unknown_below_conf_floor():
    # confidence < CONF_FLOOR (0.2) → always unknown regardless of risk_score
    # risk_score=0.95 → critical band (>=0.90); verdict still unknown due to low confidence
    v, rl = decide_verdict(0.95, 0.05, False, _CFG)
    assert v == Verdict.unknown
    assert rl == RiskLevel.critical   # risk_level derived from risk_score independently


def test_verdict_unknown_high_risk_level_coexist():
    # Thin evidence + adverse signals → unknown verdict, high risk_level (defined, not a contradiction)
    v, rl = decide_verdict(0.72, 0.15, False, _CFG)  # conf < floor, risk in high band
    assert v == Verdict.unknown
    assert rl == RiskLevel.high


def test_verdict_risk_level_bands():
    assert decide_verdict(0.05, 0.9, False, _CFG)[1] == RiskLevel.low
    assert decide_verdict(0.50, 0.9, False, _CFG)[1] == RiskLevel.medium
    assert decide_verdict(0.75, 0.9, False, _CFG)[1] == RiskLevel.high
    assert decide_verdict(0.95, 0.9, False, _CFG)[1] == RiskLevel.critical


def test_decide_risk_level_standalone():
    # decide_risk_level is also exported separately for T3 wiring (called independently of
    # decide_verdict so risk_level is always available even when verdict=unknown).
    assert decide_risk_level(0.05, _CFG) == RiskLevel.low
    assert decide_risk_level(0.40, _CFG) == RiskLevel.medium
    assert decide_risk_level(0.70, _CFG) == RiskLevel.high
    assert decide_risk_level(0.95, _CFG) == RiskLevel.critical


def test_verdict_benign_support_with_adverse_should_not_reach_decide_verdict():
    # This tests that decide_verdict itself is NOT responsible for the no_vc_adverse gate —
    # that gate is assembled in the Reasoning node before calling this function.
    # If a caller incorrectly passes has_benign_support=True with high risk_score,
    # the ladder catches it via the malicious threshold first.
    v, _ = decide_verdict(0.80, 0.9, True, _CFG)    # score above T_MAL → malicious wins
    assert v == Verdict.malicious


# --- L4 T12b: local-pivot adverse down-weight ("降权") + primary-adverse gate ("封顶") ---


def test_scorer_local_pivot_adverse_is_downweighted():
    # Same OTX signal, once as primary, once as a local pivot (derived_from set): the pivot
    # contribution to malicious_signal is scaled by pivot_adverse_discount (default 0.5).
    primary = [_vc_summary("e1", source="otx", source_score=1.0, source_verdict="malicious")]
    pivot_s = _vc_summary("e1", source="otx", source_score=1.0, source_verdict="malicious")
    pivot_s["derived_from"] = "example.com"   # local pivot (pivot_scope absent → not strategic)
    mal_primary = next(f for f in compute_risk_score(primary, 1.0, _CFG)[1] if f.name == "malicious_signal")
    mal_pivot = next(f for f in compute_risk_score([pivot_s], 1.0, _CFG)[1] if f.name == "malicious_signal")
    assert mal_primary.value == pytest.approx(0.6)              # 1.0 * reliability(otx)=0.6
    assert mal_pivot.value == pytest.approx(0.6 * _CFG.pivot_adverse_discount)  # ×0.5


def test_verdict_pivot_only_adverse_capped_to_unknown():
    # High risk_score but no primary adverse → adverse verdict is capped ("不能单独定罪").
    v, rl = decide_verdict(0.95, 0.9, False, _CFG, has_primary_adverse=False)
    assert v == Verdict.unknown
    assert rl == RiskLevel.critical   # risk_level still reflects the (high) score, independent of verdict


def test_verdict_primary_adverse_still_convicts():
    # With primary adverse present, the ladder is unchanged.
    assert decide_verdict(0.95, 0.9, False, _CFG, has_primary_adverse=True)[0] == Verdict.malicious
    assert decide_verdict(0.55, 0.9, False, _CFG, has_primary_adverse=True)[0] == Verdict.suspicious


# ---------------------------------------------------------------------------
# grounding.check_claims
# ---------------------------------------------------------------------------


def test_check_claims_keeps_valid():
    claims = [Claim(text="foo", evidence_refs=["e1", "e2"])]
    kept = check_claims(claims, {"e1", "e2", "e3"})
    assert len(kept) == 1


def test_check_claims_drops_empty_refs():
    claims = [Claim(text="foo", evidence_refs=["e1"]),
              Claim(text="bar", evidence_refs=[])]
    kept = check_claims(claims, {"e1"})
    assert len(kept) == 1 and kept[0].text == "foo"


def test_check_claims_drops_unknown_ref():
    claims = [Claim(text="baz", evidence_refs=["e99"])]
    kept = check_claims(claims, {"e1", "e2"})
    assert kept == []


def test_check_claims_partial_unknown_drops_whole_claim():
    claims = [Claim(text="mix", evidence_refs=["e1", "unknown"])]
    kept = check_claims(claims, {"e1"})
    assert kept == []


# ---------------------------------------------------------------------------
# grounding.claim_floor
# ---------------------------------------------------------------------------


def test_claim_floor_one_per_successful_source():
    summaries = [_ctx_summary("e1"), _ctx_summary("e2", source="whois")]
    floor = claim_floor(summaries)
    assert len(floor) == 2
    assert all(c.evidence_refs for c in floor)


def test_claim_floor_skips_errors():
    summaries = [_ctx_summary("e1"), _ctx_summary("e2", error="timeout")]
    floor = claim_floor(summaries)
    assert len(floor) == 1 and floor[0].evidence_refs == ["e1"]


def test_claim_floor_refs_are_valid_by_construction():
    summaries = [_vc_summary("ev-42")]
    floor = claim_floor(summaries)
    assert floor[0].evidence_refs == ["ev-42"]


def test_source_claims_summarize_virustotal_as_readable_evidence():
    summaries = [
        {
            **_vc_summary("ev-vt", source="virustotal", source_verdict="malicious"),
            "categories": ["C2 server", "malware dropper", "trojan downloader"],
            "normalized": {
                "malicious_engines": 62,
                "total_engines": 93,
                "signal": {"source_verdict": "malicious", "source_score": 62 / 93},
            },
        }
    ]

    claims = build_source_claims(summaries)

    assert len(claims) == 1
    assert claims[0].evidence_refs == ["ev-vt"]
    assert "93 个检测引擎中 62 个标记" in claims[0].text
    assert "C2 server" in claims[0].text
    assert "virustotal queried" not in claims[0].text


def test_source_claims_keep_one_claim_per_successful_source_and_skip_errors():
    summaries = [
        {**_ctx_summary("ev-dns"), "normalized": {"ptr": None, "a_records": []}},
        {**_ctx_summary("ev-whois", source="whois"), "normalized": {"org": "Example ISP", "asn": "AS64500", "country": "US"}},
        _ctx_summary("ev-error", source="dns", error="timeout"),
    ]

    claims = build_source_claims(summaries)

    assert [c.evidence_refs for c in claims] == [["ev-dns"], ["ev-whois"]]
    assert "DNS" in claims[0].text
    assert "WHOIS" in claims[1].text


# ---------------------------------------------------------------------------
# grounding.merge
# ---------------------------------------------------------------------------


def test_merge_floor_always_present():
    floor = [Claim(text="base", evidence_refs=["e1"])]
    merged = merge(floor, [])
    assert len(merged) == 1 and merged[0].text == "base"


def test_merge_adds_llm_claims():
    floor = [Claim(text="base", evidence_refs=["e1"])]
    extra = [Claim(text="extra", evidence_refs=["e2"])]
    merged = merge(floor, extra)
    assert len(merged) == 2
    assert merged[0].text == "base"  # floor first


def test_merge_deduplicates():
    c = Claim(text="dup", evidence_refs=["e1"])
    merged = merge([c], [c])
    assert len(merged) == 1


def test_merge_floor_is_not_conditional_on_kept():
    floor = [Claim(text="floor", evidence_refs=["e1"])]
    kept = [Claim(text="k1", evidence_refs=["e2"]),
            Claim(text="k2", evidence_refs=["e3"])]
    merged = merge(floor, kept)
    assert merged[0].text == "floor"   # floor is first regardless of kept length
    assert len(merged) == 3


# ---------------------------------------------------------------------------
# report.assemble_report
# ---------------------------------------------------------------------------


def test_assemble_report_computes_evidence_refs_union():
    factors = [
        FactorScore(name="malicious_signal", value=0.8, weight=0.7857,
                    contribution=0.63, evidence_refs=["e1"]),
        FactorScore(name="recency", value=1.0, weight=0.2143,
                    contribution=0.21, evidence_refs=["e1", "e2"]),
    ]
    claims = [Claim(text="DNS ok", evidence_refs=["e3"])]
    r = assemble_report(
        verdict=Verdict.malicious, confidence=0.85, risk_score=0.84,
        risk_level=RiskLevel.high, risk_factors=factors, evidence_claims=claims,
        gaps=[], recommended_actions=[], rationale="malicious by rubric",
    )
    assert set(r.evidence_refs) == {"e1", "e2", "e3"}
    assert r.evidence_refs == sorted({"e1", "e2", "e3"})


def test_assemble_report_empty_factors_and_claims():
    r = assemble_report(
        verdict=Verdict.unknown, confidence=0.0, risk_score=0.0,
        risk_level=RiskLevel.low, risk_factors=[], evidence_claims=[],
        gaps=["no verdict-capable sources"], recommended_actions=[], rationale="",
    )
    assert r.evidence_refs == []
    assert r.verdict == Verdict.unknown


# ---------------------------------------------------------------------------
# T1 — early_stop_sufficient() (L4 decision map / 任务拆解 T1)
# ---------------------------------------------------------------------------

def test_early_stop_two_distinct_vc_sources_malicious_sufficient():
    summaries = [
        _vc_summary("e1", source="abuseipdb", source_score=0.8, source_verdict="malicious"),
        _vc_summary("e2", source="virustotal", source_score=0.6, source_verdict="suspicious"),
    ]
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is True


def test_early_stop_single_source_insufficient():
    summaries = [
        _vc_summary("e1", source="abuseipdb", source_score=0.9, source_verdict="malicious"),
    ]
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is False


def test_early_stop_below_min_score_does_not_count():
    summaries = [
        _vc_summary("e1", source="abuseipdb", source_score=0.3, source_verdict="malicious"),
        _vc_summary("e2", source="virustotal", source_score=0.4, source_verdict="suspicious"),
    ]
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is False


def test_early_stop_benign_conflict_blocks_even_with_two_adverse():
    summaries = [
        _vc_summary("e1", source="abuseipdb", source_score=0.8, source_verdict="malicious"),
        _vc_summary("e2", source="virustotal", source_score=0.6, source_verdict="suspicious"),
        _vc_summary("e3", source="otx", source_score=0.9, source_verdict="benign"),
    ]
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is False


def test_early_stop_same_source_twice_does_not_count_as_two():
    summaries = [
        _vc_summary("e1", source="abuseipdb", source_score=0.8, source_verdict="malicious"),
        _vc_summary("e2", source="abuseipdb", source_score=0.9, source_verdict="malicious"),
    ]
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is False


def test_early_stop_primary_plus_pivot_counts_cross_role():
    # T1 decision: counts ACROSS entity_role — local pivot evidence counts toward agreement.
    summaries = [
        _vc_summary("e1", source="virustotal", source_score=0.7, source_verdict="malicious",
                     entity_role="primary"),
        _vc_summary("e2", source="abuseipdb", source_score=0.8, source_verdict="malicious",
                     entity_role="pivot"),
    ]
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is True


def test_early_stop_errored_source_excluded():
    summaries = [
        _vc_summary("e1", source="abuseipdb", source_score=0.8, source_verdict="malicious"),
        _vc_summary("e2", source="virustotal", source_score=0.9, source_verdict="malicious",
                     error="timeout"),
    ]
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is False


def test_stale_cache_cannot_score_raise_confidence_or_trigger_early_stop():
    summaries = [
        _vc_summary("e1", source="abuseipdb", source_score=0.9),
        _vc_summary("e2", source="virustotal", source_score=0.9),
    ]
    for summary in summaries:
        summary["normalized"]["_reliability"] = {
            "availability": "degraded",
            "cache_stale": True,
        }

    score, factors = compute_risk_score(summaries, 1.0, _CFG)

    assert score == pytest.approx(0.0)
    assert compute_confidence(summaries, 1.0, _CFG) == pytest.approx(0.0)
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is False
    assert all(not factor.evidence_refs for factor in factors)


def test_early_stop_context_source_never_counts():
    summaries = [
        _ctx_summary("e1", source="dns"),
        _ctx_summary("e2", source="whois"),
    ]
    assert early_stop_sufficient(summaries, _CFG, _ES_CFG) is False


def test_early_stop_empty_summaries_insufficient():
    assert early_stop_sufficient([], _CFG, _ES_CFG) is False


# ---------------------------------------------------------------------------
# T12 — pivot_scope="strategic" exclusion from scorer + sufficiency
# ---------------------------------------------------------------------------


def _strategic_vc_summary(ev_id: str, **kwargs) -> dict:
    """_vc_summary with pivot_scope="strategic" set."""
    s = _vc_summary(ev_id, **kwargs)
    s["pivot_scope"] = "strategic"
    return s


def test_counts_toward_vc_excludes_strategic_pivot():
    from app.reasoning.eligibility import counts_toward_vc
    vc = frozenset({"abuseipdb"})
    normal = _vc_summary("e1")
    strategic = _strategic_vc_summary("e2")
    assert counts_toward_vc(normal, vc) is True
    assert counts_toward_vc(strategic, vc) is False


def test_counts_toward_vc_includes_local_pivot_entity_role():
    # entity_role="pivot" is local pivot — must still count (doc: "local pivot 仍计入")
    from app.reasoning.eligibility import counts_toward_vc
    vc = frozenset({"abuseipdb"})
    local_pivot = _vc_summary("e1", entity_role="pivot")
    assert local_pivot.get("pivot_scope") is None  # no strategic marker
    assert counts_toward_vc(local_pivot, vc) is True


def test_scorer_excludes_strategic_pivot_evidence():
    # A strategic pivot summary must contribute 0 to risk_score even if it has a high
    # source_score — the primary indicator's score must be unaffected.
    primary = _vc_summary("e1", source_score=0.9, source_verdict="malicious")
    strategic = _strategic_vc_summary("e2", source_score=0.9, source_verdict="malicious",
                                       source="virustotal")
    score_primary_only, _ = compute_risk_score([primary], 1.0, _CFG)
    score_with_strategic, _ = compute_risk_score([primary, strategic], 1.0, _CFG)
    assert score_primary_only == pytest.approx(score_with_strategic, abs=1e-6)


def test_scorer_strategic_evidence_not_in_evidence_refs():
    primary = _vc_summary("e1", source_score=0.9, source_verdict="malicious")
    strategic = _strategic_vc_summary("e2", source_score=0.9, source_verdict="malicious",
                                       source="virustotal")
    _, factors = compute_risk_score([primary, strategic], 1.0, _CFG)
    all_refs = [r for f in factors for r in f.evidence_refs]
    assert "e1" in all_refs
    assert "e2" not in all_refs  # strategic pivot evidence must not appear in any factor


def test_sufficiency_excludes_strategic_pivot_from_agreeing_count():
    # Two sources agree but one is strategic pivot — only 1 genuine source agrees,
    # must NOT trigger early stop (min_agreeing=2).
    primary = _vc_summary("e1", source_verdict="malicious")
    strategic = _strategic_vc_summary("e2", source="virustotal", source_verdict="malicious")
    assert not early_stop_sufficient([primary, strategic], _CFG, _ES_CFG)


def test_sufficiency_two_primary_sources_still_triggers():
    # Baseline: two primary-indicator vc sources agreeing DOES trigger early stop.
    s1 = _vc_summary("e1", source="abuseipdb", source_score=0.8, source_verdict="malicious")
    s2 = _vc_summary("e2", source="virustotal", source_score=0.7, source_verdict="malicious")
    assert early_stop_sufficient([s1, s2], _CFG, _ES_CFG)


def test_local_pivot_evidence_counts_in_sufficiency():
    # entity_role="pivot" (local pivot) must count — the T1/T12 doc says only
    # strategic pivot is excluded; local pivot continues to count on both sides.
    s1 = _vc_summary("e1", source="abuseipdb", source_score=0.8, source_verdict="malicious")
    s2 = _vc_summary("e2", source="virustotal", source_score=0.7, source_verdict="malicious",
                     entity_role="pivot")
    assert early_stop_sufficient([s1, s2], _CFG, _ES_CFG)


# ---------------------------------------------------------------------------
# T12 P2-2 — build_source_claims excludes strategic pivot evidence
# ---------------------------------------------------------------------------

def _claim_summary(ev_id: str, source: str = "abuseipdb",
                   pivot_scope: str | None = None) -> dict:
    """Minimal successful summary for build_source_claims."""
    return {
        "evidence_id": ev_id,
        "source": source,
        "source_verdict": "malicious",
        "source_score": 0.8,
        "pivot_scope": pivot_scope,
        "error": None,
        "normalized": {},
    }


def test_build_source_claims_excludes_strategic_pivot():
    # Strategic-pivot evidence must NOT appear in primary report claims.
    primary = _claim_summary("e1", source="abuseipdb", pivot_scope=None)
    strategic = _claim_summary("e2", source="virustotal", pivot_scope="strategic")
    claims = build_source_claims([primary, strategic])
    ev_ids = [c.evidence_refs[0] for c in claims]
    assert "e1" in ev_ids
    assert "e2" not in ev_ids, "Strategic pivot evidence must not appear in source claims"


def test_build_source_claims_includes_local_pivot():
    # Local pivot (pivot_scope=None, entity_role="pivot") still contributes a claim.
    local = _claim_summary("e1", source="abuseipdb", pivot_scope=None)
    local["entity_role"] = "pivot"
    claims = build_source_claims([local])
    assert len(claims) == 1
    assert claims[0].evidence_refs == ["e1"]


def test_build_source_claims_all_strategic_returns_empty():
    # If every summary is strategic, the claim list is empty.
    s1 = _claim_summary("e1", source="virustotal", pivot_scope="strategic")
    s2 = _claim_summary("e2", source="abuseipdb", pivot_scope="strategic")
    assert build_source_claims([s1, s2]) == []
