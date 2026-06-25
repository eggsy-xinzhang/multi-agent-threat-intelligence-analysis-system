"""
T1 tests for app/reasoning/ pure-function tools.
No LLM, no DB, no network.  ScoringConfig loaded from runnable defaults.
"""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import _load_scoring
from app.models import Claim, FactorScore, RiskLevel, Verdict
from app.reasoning.confidence import compute_confidence
from app.reasoning.correlation import compute_agreement
from app.reasoning.grounding import check_claims, claim_floor, merge
from app.reasoning.report import assemble_report
from app.reasoning.scorer import compute_risk_score
from app.reasoning.verdict import decide_risk_level, decide_verdict

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_CFG = _load_scoring({})  # runnable defaults: malicious_signal=0.55, recency=0.15, infra=0.20


def _vc_summary(
    ev_id: str,
    source: str = "abuseipdb",
    source_score: float | None = 0.8,
    source_verdict: str = "malicious",
    signal_time: str | None = None,
    error: str | None = None,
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
        "entity_role": "primary",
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
