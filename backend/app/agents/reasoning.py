from __future__ import annotations

import json

from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.core.config import get_config
from app.core.llm import LLMCallError, LLMOutputError, complete_json
from app.models import AgentLog, Claim
from app.reasoning import (
    confidence as confidence_mod,
    correlation,
    grounding,
    report as report_mod,
    scorer,
    verdict as verdict_mod,
)
from app.storage.repository import Store

# Boundary: reads state and evidence_summaries only — no network calls, no DB reads.

_GAP_TO_RECOMMENDATION: dict[str, str] = {
    "no evidence gathered":       "recheck_indicator_and_sources",
    "DNS failed — pivot blocked": "retry_dns_or_use_alternative_resolution",
    "pivot IP enrichment failed": "revisit_ip_enrichment",
    "WHOIS unavailable":          "retry_whois",
}

_REASONING_ALLOWED = {"gaps", "recommended_next", "rationale"}
_CLAIMS_ALLOWED = {"claims", "rationale"}


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _deterministic_stop_signal(evidence_count: int, gaps: list[str]) -> bool:
    """Stop iff ≥2 evidence items AND zero gaps. Always deterministic; never from LLM."""
    return evidence_count >= 2 and gaps == []


def _validate_reasoning_output(data: dict) -> tuple[list[str], list[str], str]:
    """Allowlist validation: only gaps/recommended_next/rationale accepted.

    Any extra field (stop_signal, confidence, verdict, risk_score …) raises ValueError
    and triggers rule-mode fallback in the caller.
    """
    extra = set(data) - _REASONING_ALLOWED
    if extra:
        raise ValueError(
            f"LLM reasoning output contains unsupported fields: {sorted(extra)}"
        )
    gaps = data.get("gaps")
    recommended_next = data.get("recommended_next")
    rationale = data.get("rationale")
    if not isinstance(gaps, list) or not all(isinstance(i, str) for i in gaps):
        raise ValueError("LLM reasoning output field 'gaps' must be list[str]")
    if not isinstance(recommended_next, list) or not all(
        isinstance(i, str) for i in recommended_next
    ):
        raise ValueError("LLM reasoning output field 'recommended_next' must be list[str]")
    if not isinstance(rationale, str) or not rationale.strip():
        raise ValueError("LLM reasoning output field 'rationale' must be a non-empty string")
    return gaps, recommended_next, rationale


def _validate_claims_output(data: dict) -> tuple[list[dict], str]:
    """Allowlist validation for the T3 claims call: only {claims, rationale} accepted.

    Any extra field (verdict, confidence, risk_score, infrastructure_context …) raises
    ValueError and triggers claim-floor fallback in the caller.
    """
    extra = set(data) - _CLAIMS_ALLOWED
    if extra:
        raise ValueError(
            f"LLM claims output contains unsupported fields: {sorted(extra)}"
        )
    claims = data.get("claims")
    rationale = data.get("rationale")
    if not isinstance(claims, list):
        raise ValueError("LLM claims output 'claims' must be list[dict]")
    for item in claims:
        if not isinstance(item, dict):
            raise ValueError("each claim must be a dict with 'text' and 'evidence_refs'")
        if not isinstance(item.get("text"), str):
            raise ValueError("each claim 'text' must be str")
        if not isinstance(item.get("evidence_refs"), list) or not all(
            isinstance(r, str) for r in item["evidence_refs"]
        ):
            raise ValueError("each claim 'evidence_refs' must be list[str]")
    if not isinstance(rationale, str) or not rationale.strip():
        raise ValueError("LLM claims output 'rationale' must be a non-empty string")
    return claims, rationale


# ---------------------------------------------------------------------------
# Rule-based assess (L2a logic, always deterministic)
# ---------------------------------------------------------------------------

def _rule_assess(state: SupervisorState) -> tuple[list[str], list[str], str]:
    summaries       = state["evidence_summaries"]
    evidence_count  = state["evidence_count"]
    indicator_type  = state["indicator_type"]
    executor_report = state["executor_report"]

    gaps: list[str] = []

    if evidence_count == 0:
        gaps.append("no evidence gathered")

    primary_dns = [
        s for s in summaries
        if s.get("source") == "dns" and s.get("derived_from") is None
    ]
    if indicator_type == "domain" and any(s.get("error") for s in primary_dns):
        gaps.append("DNS failed — pivot blocked")

    if executor_report.get("local_pivot_performed"):
        pivot_summaries = [s for s in summaries if s.get("derived_from") is not None]
        if any(s.get("error") for s in pivot_summaries):
            gaps.append("pivot IP enrichment failed")

    whois_summaries = [s for s in summaries if s.get("source") == "whois"]
    if whois_summaries and any(s.get("error") for s in whois_summaries):
        gaps.append("WHOIS unavailable")

    stop_signal = _deterministic_stop_signal(evidence_count, gaps)
    rationale = (
        "sufficient: 2+ sources, no gaps"
        if stop_signal
        else f"insufficient: {gaps or 'need more evidence'}"
    )
    recommended_next = [
        _GAP_TO_RECOMMENDATION[g] for g in gaps if g in _GAP_TO_RECOMMENDATION
    ]
    return gaps, recommended_next, rationale


# ---------------------------------------------------------------------------
# LLM prompt builders
# ---------------------------------------------------------------------------

def _llm_messages(state: SupervisorState) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": (
                "You are a threat-intelligence analyst. Analyze ONE indicator using "
                "ONLY the evidence in the user message. Never invent sources, results, "
                "or facts that are absent from evidence_summaries: if a source was not "
                "queried, you have no data from it.\n\n"
                "HOW TO READ THE EVIDENCE\n"
                "Each item in evidence_summaries carries a `normalized` object with "
                "source-specific fields. Interpret them, do not just restate them:\n"
                "- dns.ptr (reverse-DNS name): suffixes like .adsl/.broadband/.dynamic/"
                ".ppp/.dial mark a residential or dynamic endpoint, NOT professional "
                "attack infrastructure (VPS, hosting, C2).\n"
                "- whois.org / whois.asn / whois.country: who owns the address space. A "
                "consumer-ISP AS on a residential netblock implies an end-user device; a "
                "hosting/cloud AS implies server infrastructure.\n"
                "- abuseipdb.categories / source_score: what the IP was reported for and "
                "how strong the signal is. `exploited_host`/`compromised` means the device "
                "is a VICTIM being abused, not necessarily the actor. A low source_score "
                "(e.g. < 0.3) means few or low-trust reporters — the signal is weak, not "
                "absent.\n\n"
                "WHAT TO PRODUCE\n"
                "Synthesize across sources into one coherent picture: what kind of host "
                "this is, what the adverse signal (if any) most plausibly means, and how "
                "much to trust it. Distinguish a compromised victim node from a deliberate "
                "attacker. Calibrate your language to signal strength — do not overclaim "
                "from a single weak report. Name concrete missing sources in `gaps` and "
                "the lookups that would resolve them in `recommended_next`. Do NOT assert "
                "a final verdict, confidence value, or risk score — those are computed "
                "separately.\n\n"
                "OUTPUT\n"
                "Return a single JSON object and nothing else, with exactly these keys:\n"
                '  "gaps":             list[str]  — missing evidence; [] if none\n'
                '  "recommended_next": list[str]  — concrete next lookups; [] if none\n'
                '  "rationale":        str        — non-empty analytic narrative\n'
                "Do NOT include any other key (stop_signal, confidence, risk_score, "
                "verdict, severity, verdict_accuracy, …).\n\n"
                "Example (imitate this style and grounding; it cites only sources that "
                "appear in the input, and lists not-yet-queried sources under gaps):\n"
                '{"gaps": ["no reputation data from VirusTotal or Shodan"],\n'
                ' "recommended_next": ["query_shodan", "query_virustotal"],\n'
                ' "rationale": "The PTR record (…adsl…) and WHOIS (consumer-ISP AS, '
                'residential netblock) identify a residential dynamic IP, not attack '
                'infrastructure. AbuseIPDB reports port_scan and exploited_host activity, '
                'which fits a compromised home device conscripted into a botnet rather '
                'than a deliberate attacker. The abuse score is low, so the signal rests '
                'on few reporters and is uncorroborated; Shodan and VirusTotal would '
                'confirm exposure and reputation."}'
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "indicator": state["indicator"],
                    "indicator_type": state["indicator_type"],
                    "evidence_summaries": state["evidence_summaries"],
                    "executor_report": state["executor_report"],
                },
                ensure_ascii=False,
            ),
        },
    ]


def _llm_claims_messages(
    state: SupervisorState,
    summaries: list[dict],
) -> list[dict[str, str]]:
    valid_ids = [
        s["evidence_id"]
        for s in summaries
        if not s.get("error") and s.get("evidence_id")
    ]
    return [
        {
            "role": "system",
            "content": (
                "You are a threat-intelligence analyst writing a grounded report for "
                "ONE indicator. Use ONLY the evidence in the user message. Never invent "
                "sources, results, or facts absent from evidence_summaries.\n\n"
                "Every claim MUST cite at least one id from valid_evidence_ids; a claim "
                "you cannot tie to a listed id does not belong in the output. Read the "
                "`normalized` fields and interpret them, do not merely restate them:\n"
                "- dns.ptr suffixes .adsl/.broadband/.dynamic/.ppp => residential/dynamic "
                "host, not attack infrastructure.\n"
                "- whois.org/asn/country => owner; a consumer-ISP AS implies an end-user "
                "device, a hosting/cloud AS implies server infrastructure.\n"
                "- abuseipdb.categories => exploited_host/compromised means a VICTIM "
                "device; source_score below ~0.3 means a weak, lightly-reported signal.\n\n"
                "Write claims that synthesize and interpret (what the host is, what the "
                "signal means, how strong it is), and a rationale that ties them together. "
                "Distinguish a compromised victim from a deliberate attacker; calibrate to "
                "signal strength. Do NOT output verdict, confidence, risk_score, gaps, or "
                "recommended_next.\n\n"
                "OUTPUT — a single JSON object and nothing else, with exactly two keys:\n"
                '  "claims":    list[dict] — each {"text": str, "evidence_refs": list[str]}; '
                "text is one analytic claim, evidence_refs are ids from valid_evidence_ids "
                "(every claim must cite >= 1 id).\n"
                '  "rationale": str — non-empty narrative tying the claims together.\n\n'
                "Example (imitate this style and grounding):\n"
                '{"claims": [\n'
                '   {"text": "PTR (…adsl…) and WHOIS (consumer-ISP AS) indicate a '
                'residential dynamic IP, not attack infrastructure.", '
                '"evidence_refs": ["<dns_id>", "<whois_id>"]},\n'
                '   {"text": "AbuseIPDB reports exploited_host/port_scan at a low score, '
                'consistent with a compromised home device rather than a deliberate '
                'actor.", "evidence_refs": ["<abuseipdb_id>"]}\n'
                ' ],\n'
                ' "rationale": "Evidence points to a residential endpoint likely '
                'compromised and used for scanning; the abuse signal is weak and '
                'uncorroborated, so confidence is limited pending further sources."}'
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "indicator": state["indicator"],
                    "indicator_type": state["indicator_type"],
                    "valid_evidence_ids": valid_ids,
                    "evidence_summaries": summaries,
                },
                ensure_ascii=False,
            ),
        },
    ]


# ---------------------------------------------------------------------------
# Node factory
# ---------------------------------------------------------------------------

def make_reasoning_node(store: Store):
    """Factory — binds a Store (for logs) and returns the Reasoning node callable."""

    def reasoning_node(state: SupervisorState) -> SupervisorState:
        inv_id = state["investigation_id"]
        evidence_count = state["evidence_count"]
        summaries = state["evidence_summaries"]
        cfg = get_config()
        scoring_cfg = cfg.scoring
        llm_mode = cfg.reasoning.mode == "llm"
        llm_response = None

        # ---- L2b assess: gaps / recommended_next / rationale (unchanged path) ----
        if llm_mode:
            try:
                llm_response = complete_json(_llm_messages(state), config=cfg)
                gaps, recommended_next, rationale = _validate_reasoning_output(
                    llm_response.data
                )
            except (LLMCallError, LLMOutputError, ValueError) as exc:
                store.add_log(AgentLog(
                    investigation_id=inv_id,
                    step=_next_step(state),
                    component="reasoning",
                    action="llm_fallback",
                    detail=json.dumps({"reason": str(exc)}, ensure_ascii=False),
                ))
                llm_response = None
                gaps, recommended_next, rationale = _rule_assess(state)
        else:
            gaps, recommended_next, rationale = _rule_assess(state)

        stop_signal = _deterministic_stop_signal(evidence_count, gaps)

        # ---- T3: deterministic scoring (always; never from LLM) ----
        agreement = correlation.compute_agreement(summaries, scoring_cfg)
        risk_score, risk_factors = scorer.compute_risk_score(summaries, agreement, scoring_cfg)
        confidence_val = confidence_mod.compute_confidence(summaries, agreement, scoring_cfg)

        # ---- T3: has_benign_support assembled from state (D5) ----
        vc = scoring_cfg.source_class.verdict_capable
        bc = scoring_cfg.source_class.benign_capable
        benign_signal = any(
            s.get("source_verdict") in ("benign", "harmless") and s.get("source") in bc
            for s in summaries
            if not s.get("error")
        )
        benign_coverage = (
            state["source_coverage"] >= scoring_cfg.benign.min_coverage
            and state["successful_verdict_capable_count"] >= scoring_cfg.benign.min_vc_sources
        )
        no_vc_adverse = not any(
            s.get("source_verdict") in ("malicious", "suspicious") and s.get("source") in vc
            for s in summaries
            if not s.get("error")
        )
        has_benign_support = no_vc_adverse and (benign_signal or benign_coverage)

        verdict_val, risk_level = verdict_mod.decide_verdict(
            risk_score, confidence_val, has_benign_support, scoring_cfg
        )

        # ---- T3: LLM claims call (llm_mode only) + grounding ----
        valid_ids: set[str] = {
            s["evidence_id"]
            for s in summaries
            if not s.get("error") and s.get("evidence_id")
        }
        floor_claims = grounding.claim_floor(summaries)
        llm_claims_raw: list[dict] = []
        claims_rationale: str | None = None

        if llm_mode:
            try:
                claims_resp = complete_json(
                    _llm_claims_messages(state, summaries), config=cfg
                )
                llm_claims_raw, claims_rationale = _validate_claims_output(claims_resp.data)
            except (LLMCallError, LLMOutputError, ValueError) as exc:
                store.add_log(AgentLog(
                    investigation_id=inv_id,
                    step=_next_step(state),
                    component="reasoning",
                    action="llm_fallback",
                    detail=json.dumps(
                        {"reason": str(exc), "call": "claims"}, ensure_ascii=False
                    ),
                ))

        llm_claims = [
            Claim(text=c["text"], evidence_refs=c["evidence_refs"])
            for c in llm_claims_raw
        ]
        kept = grounding.check_claims(llm_claims, valid_ids)
        if llm_mode and llm_claims and not kept:
            # All LLM claims were ungrounded (ghost refs) — discard claims_rationale too.
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="reasoning",
                action="grounding_fallback",
                detail=json.dumps({"dropped": len(llm_claims)}, ensure_ascii=False),
            ))
            claims_rationale = None  # paired rationale invalid when claims are ungrounded
        if claims_rationale is not None and kept:
            rationale = claims_rationale  # only accepted when ≥1 claim survived grounding
        final_claims = grounding.merge(floor_claims, kept)

        # ---- T3: assemble report ----
        report = report_mod.assemble_report(
            verdict_val, confidence_val, risk_score, risk_level,
            risk_factors, final_claims, gaps, recommended_next, rationale,
        )

        # ---- write state ----
        state["gaps"]             = gaps
        state["recommended_next"] = recommended_next
        state["stop_signal"]      = stop_signal
        state["rationale"]        = rationale
        state["verdict"]          = verdict_val.value
        state["confidence"]       = confidence_val
        state["risk_score"]       = risk_score
        state["risk_level"]       = risk_level.value
        state["report"]           = report.model_dump(mode="json")

        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component="reasoning",
            action="assess",
            detail=rationale,
        ))

        if llm_mode and llm_response is not None and cfg.logging.log_llm_metadata:
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="reasoning",
                action="llm_metadata",
                detail=json.dumps({
                    "mode": "llm",
                    "model": llm_response.model,
                    "latency_ms": llm_response.latency_ms,
                    "prompt_tokens": llm_response.prompt_tokens,
                    "completion_tokens": llm_response.completion_tokens,
                }, ensure_ascii=False),
            ))

        state["phase"] = OrchestratorPhase.after_reasoning.value
        return state

    return reasoning_node
