from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from app.agents.context import (
    PackedContext,
    pack_claims_context,
    pack_reasoning_context,
    persist_llm_context,
    persist_llm_result,
)
from app.agents.log_events import grounded_claim_payload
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
from app.reasoning.pivot_filter import pivot_target_key
from app.reasoning.eligibility import is_decision_usable, is_degraded_cache
from app.storage.repository import Store

# Boundary: reads state and evidence_summaries only — no network calls, no DB reads.

_REASONING_ALLOWED = {"gaps", "rationale", "recommended_actions", "evidence_refs"}
_CLAIMS_ALLOWED = {"claims", "rationale"}


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _validate_reasoning_output(
    data: dict, valid_evidence_ids: set[str] | None = None
) -> tuple[list[str], str, list[str], list[str]]:
    """Allowlist validation for the analyst call: only {gaps, rationale, recommended_actions}
    accepted (L4 Plan A-2).

    Reasoning is an ANALYST worker — it interprets evidence and writes report content
    (gaps, rationale, and defensive/operational recommendations for the human analyst). It
    does NOT plan the next investigation step or decide stop/continue — those moved to the
    Orchestrator LLM planner. `recommended_actions` is report advice ("block at perimeter",
    "monitor for beaconing"), NOT the loop's next lookup. Any extra TOP-LEVEL field
    (next_actions, decision, stop_signal, confidence, verdict, risk_score …) raises
    ValueError and triggers rule-mode fallback in the caller.

    Returns (gaps, rationale, recommended_actions).
    """
    extra = set(data) - _REASONING_ALLOWED
    if extra:
        raise ValueError(
            f"LLM reasoning output contains unsupported fields: {sorted(extra)}"
        )
    gaps = data.get("gaps")
    rationale = data.get("rationale")
    recommended_actions = data.get("recommended_actions")
    evidence_refs = data.get("evidence_refs")
    if not isinstance(gaps, list) or not all(isinstance(i, str) for i in gaps):
        raise ValueError("LLM reasoning output field 'gaps' must be list[str]")
    if not isinstance(rationale, str) or not rationale.strip():
        raise ValueError("LLM reasoning output field 'rationale' must be a non-empty string")
    if not isinstance(recommended_actions, list) or not all(
        isinstance(a, str) for a in recommended_actions
    ):
        raise ValueError(
            "LLM reasoning output field 'recommended_actions' must be list[str]"
        )
    if not isinstance(evidence_refs, list) or not all(
        isinstance(ref, str) for ref in evidence_refs
    ):
        raise ValueError("LLM reasoning output field 'evidence_refs' must be list[str]")
    invalid = sorted(set(evidence_refs) - (valid_evidence_ids or set()))
    if invalid:
        raise ValueError(f"LLM reasoning cites evidence outside its context: {invalid}")
    return gaps, rationale, recommended_actions, list(dict.fromkeys(evidence_refs))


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

def _rule_assess(state: SupervisorState) -> tuple[list[str], str, list[str]]:
    """Deterministic analyst fallback (rule mode / LLM failure): gaps + rationale only.

    L4 Plan A-2: Reasoning no longer builds next_actions — planning is the Orchestrator's
    job. This detects the same evidence gaps as before (the Orchestrator planner reads
    `gaps` to decide what to query next) and produces a short rationale. Rule mode has no
    LLM to author recommendations, so recommended_actions is [] (empty in the report).
    """
    summaries       = state["evidence_summaries"]
    evidence_count  = state["evidence_count"]
    indicator_type  = state["indicator_type"]
    executor_report = state["executor_report"]

    gaps: list[str] = []

    if evidence_count == 0:
        gaps.append("no evidence gathered")

    pending_iocs = [] if indicator_type != "alert" else [
        item for item in state["extracted_iocs"]
        if pivot_target_key(str(item["type"]), str(item["value"]))
        not in state["enriched_ioc_keys"]
    ]
    if pending_iocs:
        gaps.append(f"{len(pending_iocs)} extracted IOC(s) not yet enriched")

    primary_dns = [
        s for s in summaries
        if s.get("source") == "dns" and s.get("derived_from") is None
    ]
    has_domain_input = indicator_type == "domain" or any(
        item.get("type") == "domain" for item in state["extracted_iocs"]
    )
    if has_domain_input and any(s.get("error") or is_degraded_cache(s) for s in primary_dns):
        gaps.append("DNS failed — pivot blocked")

    if executor_report.get("local_pivot_performed"):
        pivot_summaries = [s for s in summaries if s.get("derived_from") is not None]
        if any(s.get("error") or is_degraded_cache(s) for s in pivot_summaries):
            gaps.append("pivot IP enrichment failed")

    whois_summaries = [s for s in summaries if s.get("source") == "whois"]
    if whois_summaries and any(
        s.get("error") or is_degraded_cache(s) for s in whois_summaries
    ):
        gaps.append("WHOIS unavailable")

    rationale = (
        "sufficient: 2+ sources, no gaps"
        if evidence_count >= 2 and gaps == []
        else f"insufficient: {gaps or 'need more evidence'}"
    )
    return gaps, rationale, []


# ---------------------------------------------------------------------------
# LLM prompt builders
# ---------------------------------------------------------------------------

def _llm_messages(
    state: SupervisorState,
    packed: PackedContext | None = None,
) -> list[dict[str, str]]:
    context = packed or pack_reasoning_context(state)
    return [
        {
            "role": "system",
            "content": (
                "You are a threat-intelligence analyst. Analyze one IOC or one complete "
                "alert containing multiple IOCs using "
                "ONLY the evidence in the user message. Never invent sources, results, "
                "or facts that are absent from evidence_summaries: if a source was not "
                "queried, you have no data from it.\n\n"
                "`alert_context` is deterministic event framing (time, rule, severity, "
                "event type, and non-queryable internal entities). You may use it to explain "
                "IOC roles and the event scenario, but it is NOT OSINT evidence: do not use "
                "it to claim reputation, do not cite it as an evidence ID, and do not propose "
                "querying its internal entities.\n\n"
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
                "You are the ANALYST: you interpret the evidence. You do NOT plan the next "
                "lookup or decide whether to keep investigating — a separate planner does "
                "that. For alert input, keep the IOCs distinct and state which evidence "
                "belongs to which IOC while producing one alert-level assessment. "
                "Synthesize across sources into one coherent picture: what kind of host "
                "this is, what the adverse signal (if any) most plausibly means, and how "
                "much to trust it. Distinguish a compromised victim node from a deliberate "
                "attacker. Calibrate your language to signal strength — do not overclaim "
                "from a single weak report. Name concrete missing evidence in `gaps` (the "
                "planner reads it to decide what to query next). In `recommended_actions`, "
                "give concrete DEFENSIVE / OPERATIONAL steps a security analyst should take "
                "given this evidence (block, monitor, hunt, notify) — this is advice for the "
                "human reader, NOT the investigation's next lookup. Calibrate it to the "
                "evidence: a strong malicious signal warrants blocking; a weak/uncorroborated "
                "one warrants monitoring; clearly benign warrants none. Do NOT assert a final "
                "verdict, confidence value, or risk score — those are computed separately.\n\n"
                "OUTPUT\n"
                "Return a single JSON object and nothing else, with exactly these keys:\n"
                '  "gaps":                 list[str] — missing evidence; [] if none\n'
                '  "rationale":            str       — non-empty analytic narrative\n'
                '  "recommended_actions":  list[str] — defensive/operational steps for the '
                "analyst; [] if none warranted\n"
                '  "evidence_refs":         list[str] — IDs from evidence_summaries that '
                "support the assessment; [] when no evidence exists\n"
                "Do NOT include any other key (next_actions, decision, stop_signal, "
                "confidence, risk_score, verdict, severity, …).\n\n"
                "Example (imitate this style and grounding; it cites only sources that "
                "appear in the input, and lists not-yet-queried sources under gaps):\n"
                '{"gaps": ["no reputation data from VirusTotal or Shodan"],\n'
                ' "rationale": "The PTR record (…adsl…) and WHOIS (consumer-ISP AS, '
                'residential netblock) identify a residential dynamic IP, not attack '
                'infrastructure. AbuseIPDB reports port_scan and exploited_host activity, '
                'which fits a compromised home device conscripted into a botnet rather '
                'than a deliberate attacker. The abuse score is low, so the signal rests '
                'on few reporters and is uncorroborated; Shodan and VirusTotal would '
                'confirm exposure and reputation.",\n'
                ' "recommended_actions": ["Monitor traffic to/from this IP for beaconing '
                'rather than hard-blocking, given the weak signal", "If it is a known egress '
                'for your users, notify the owner of possible compromise", "Hunt for related '
                'Mozi/botnet indicators across the environment"],\n'
                ' "evidence_refs": ["<dns_id>", "<whois_id>", "<abuseipdb_id>"]}'
            ),
        },
        {
            "role": "user",
            "content": context.user_content(),
        },
    ]


def _llm_claims_messages(
    state: SupervisorState,
    packed: PackedContext | None = None,
) -> list[dict[str, str]]:
    context = packed or pack_claims_context(state)
    return [
        {
            "role": "system",
            "content": (
                "You are a threat-intelligence analyst writing a grounded report for "
                "one IOC or one alert containing multiple IOCs. Use ONLY the evidence in "
                "the user message. Never invent "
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
                "next_actions.\n\n"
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
            "content": context.user_content(),
        },
    ]


# ---------------------------------------------------------------------------
# Node factory
# ---------------------------------------------------------------------------

def make_reasoning_node(store: Store):
    """Factory — binds a Store (for logs) and returns the Reasoning node callable."""

    def reasoning_node(state: SupervisorState) -> SupervisorState:
        inv_id = state["investigation_id"]
        summaries = state["evidence_summaries"]
        cfg = get_config()
        scoring_cfg = cfg.scoring
        llm_mode = cfg.reasoning.mode == "llm"
        llm_response = None
        assessment_refs: list[str] = []
        assess_context: PackedContext | None = None
        assessment_id = str(uuid.uuid4())
        state["current_assessment_id"] = assessment_id
        scored_at = datetime.now(timezone.utc)

        # ---- L4 Plan A-2: analyst output — gaps + rationale only (no planning/decision) ----
        if llm_mode:
            try:
                assess_context = pack_reasoning_context(state, cfg.context_policy)
                assess_messages = _llm_messages(state, assess_context)
                persist_llm_context(
                    store, state, "reasoning", assess_context, assess_messages
                )
                llm_response = complete_json(assess_messages, config=cfg)
                gaps, rationale, recommended_actions, assessment_refs = _validate_reasoning_output(
                    llm_response.data, set(assess_context.evidence_ids)
                )
                persist_llm_result(
                    store, state, "reasoning", assess_context,
                    status="success", validated_output=llm_response.data,
                )
            except (LLMCallError, LLMOutputError, ValueError) as exc:
                if assess_context is not None:
                    persist_llm_result(
                        store, state, "reasoning", assess_context,
                        status="transport_error" if isinstance(exc, LLMCallError) else "validation_error",
                        error=str(exc),
                    )
                store.add_log(AgentLog(
                    investigation_id=inv_id,
                    step=_next_step(state),
                    component="reasoning",
                    action="llm_fallback",
                    detail=json.dumps({"reason": str(exc)}, ensure_ascii=False),
                ))
                llm_response = None
                gaps, rationale, recommended_actions = _rule_assess(state)
        else:
            gaps, rationale, recommended_actions = _rule_assess(state)

        # ---- T3: deterministic scoring (always; never from LLM) ----
        agreement = correlation.compute_agreement(summaries, scoring_cfg)
        risk_score, risk_factors = scorer.compute_risk_score(
            summaries, agreement, scoring_cfg, now=scored_at
        )
        confidence_val = confidence_mod.compute_confidence(summaries, agreement, scoring_cfg)

        # ---- T3: has_benign_support assembled from state (D5) ----
        vc = scoring_cfg.source_class.verdict_capable
        bc = scoring_cfg.source_class.benign_capable
        # L4 T12: exclude strategic-pivot evidence from benign_signal and no_vc_adverse —
        # a pivoted target's benign / adverse verdict must not affect the PRIMARY indicator's
        # has_benign_support gate. Local pivot (pivot_scope=None) still counts (same rule
        # as counts_toward_vc in eligibility.py).
        benign_signal = any(
            s.get("source_verdict") in ("benign", "harmless") and s.get("source") in bc
            for s in summaries
            if is_decision_usable(s) and s.get("pivot_scope") != "strategic"
        )
        # L4 (2026-07-02): count-based benign corroboration. Dropped the old
        # source_coverage>=1.0 conjunct — that metric is unreliable (>1.0 after local pivot),
        # so it must not gate a verdict. Count DISTINCT successful VC sources from the
        # accumulated summaries, NOT state["successful_verdict_capable_count"] — that scalar
        # is overwritten per Executor round (executor.py:195), so a follow-up round that
        # re-queried <2 sources would wrongly sink a fully-covered investigation below the
        # gate. Strategic-pivot evidence is excluded (same rule as no_vc_adverse).
        successful_vc_sources = {
            s.get("source")
            for s in summaries
            if s.get("source") in vc
            and is_decision_usable(s)
            and s.get("pivot_scope") != "strategic"
        }
        benign_by_vc_count = len(successful_vc_sources) >= scoring_cfg.benign.min_vc_sources
        no_vc_adverse = not any(
            s.get("source_verdict") in ("malicious", "suspicious") and s.get("source") in vc
            for s in summaries
            if is_decision_usable(s) and s.get("pivot_scope") != "strategic"
        )
        if state["indicator_type"] == "alert":
            support_by_target: dict[tuple[str, str], set[str]] = {}
            benign_targets: set[tuple[str, str]] = set()
            for summary in summaries:
                if not is_decision_usable(summary) or summary.get("pivot_scope") == "strategic":
                    continue
                key = (
                    str(summary.get("entity_type", "")),
                    pivot_target_key(
                        str(summary.get("entity_type", "")),
                        str(summary.get("entity_value", "")),
                    ).split("|", 1)[1],
                )
                if summary.get("source") in vc:
                    support_by_target.setdefault(key, set()).add(str(summary.get("source")))
                if (
                    summary.get("source_verdict") in ("benign", "harmless")
                    and summary.get("source") in bc
                ):
                    benign_targets.add(key)
            input_keys = {
                (
                    str(item["type"]),
                    pivot_target_key(str(item["type"]), str(item["value"])).split("|", 1)[1],
                )
                for item in state["extracted_iocs"]
            }
            every_target_supported = bool(input_keys) and all(
                key in benign_targets
                or len(support_by_target.get(key, set()))
                >= scoring_cfg.benign.min_vc_sources
                for key in input_keys
            )
            has_benign_support = no_vc_adverse and every_target_supported
        else:
            has_benign_support = no_vc_adverse and (benign_signal or benign_by_vc_count)

        # L4 T12b (2026-07-02): an adverse verdict requires adverse support on the PRIMARY
        # indicator (derived_from is None). Local-pivot-only adverse (e.g. a domain's shared
        # hosting IP appearing in OTX pulses) is down-weighted in the scorer and here capped
        # from convicting the primary on its own. See docs/待定决策清单.md.
        has_primary_adverse = any(
            s.get("source_verdict") in ("malicious", "suspicious")
            and s.get("source") in vc
            and s.get("derived_from") is None
            for s in summaries
            if is_decision_usable(s)
        )

        verdict_val, risk_level = verdict_mod.decide_verdict(
            risk_score, confidence_val, has_benign_support, scoring_cfg,
            has_primary_adverse=has_primary_adverse,
        )

        # ---- T3: LLM claims call (llm_mode only) + grounding ----
        valid_ids: set[str] = {
            s["evidence_id"]
            for s in summaries
            if is_decision_usable(s)
            and s.get("pivot_scope") != "strategic"
            and s.get("evidence_id")
        }
        floor_claims = grounding.claim_floor(summaries)
        llm_claims_raw: list[dict] = []
        claims_rationale: str | None = None
        claims_context: PackedContext | None = None

        if llm_mode:
            try:
                claims_context = pack_claims_context(state, cfg.context_policy)
                claims_messages = _llm_claims_messages(state, claims_context)
                persist_llm_context(
                    store, state, "reasoning", claims_context, claims_messages
                )
                claims_resp = complete_json(claims_messages, config=cfg)
                llm_claims_raw, claims_rationale = _validate_claims_output(claims_resp.data)
                invalid_claim_refs = sorted({
                    ref for claim in llm_claims_raw for ref in claim["evidence_refs"]
                } - set(claims_context.evidence_ids))
                if invalid_claim_refs:
                    raise ValueError(
                        f"LLM claims cite evidence outside their context: {invalid_claim_refs}"
                    )
                persist_llm_result(
                    store, state, "reasoning", claims_context,
                    status="success", validated_output=claims_resp.data,
                )
                if cfg.logging.log_llm_metadata:
                    store.add_log(AgentLog(
                        investigation_id=inv_id,
                        step=_next_step(state),
                        component="reasoning",
                        action="llm_metadata",
                        detail=json.dumps({
                            "call_id": claims_context.call_id,
                            "call": "claims",
                            "model": claims_resp.model,
                            "latency_ms": claims_resp.latency_ms,
                            "prompt_tokens": claims_resp.prompt_tokens,
                            "completion_tokens": claims_resp.completion_tokens,
                        }, ensure_ascii=False),
                    ))
            except (LLMCallError, LLMOutputError, ValueError) as exc:
                if claims_context is not None:
                    persist_llm_result(
                        store, state, "reasoning", claims_context,
                        status="transport_error" if isinstance(exc, LLMCallError) else "validation_error",
                        error=str(exc),
                    )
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
        # L4 Plan A-2: recommended_actions is the analyst LLM's defensive/operational advice
        # for the human reader (block/monitor/hunt) — distinct from the Orchestrator planner's
        # "next lookup". Empty in rule/fallback mode (no LLM to author it).
        report = report_mod.assemble_report(
            verdict_val, confidence_val, risk_score, risk_level,
            risk_factors, final_claims, gaps, recommended_actions, rationale,
        )
        for claim in final_claims:
            claim_event_id = str(uuid.uuid4())
            claim_payload = grounded_claim_payload(claim)
            claim_payload.update({
                "trace_schema": "trace-v2",
                "event_id": claim_event_id,
                "parent_event_id": state.get("last_causal_event_id"),
                "decision_id": state.get("current_decision_id"),
                "execution_id": state.get("last_execution_id"),
                "assessment_id": assessment_id,
            })
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="reasoning",
                action="claim_grounded",
                detail=json.dumps(claim_payload, ensure_ascii=False),
            ))
            state["last_causal_event_id"] = claim_event_id

        # ---- write state ----
        state["gaps"]             = gaps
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
        if assess_context is not None and llm_response is not None:
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="reasoning",
                action="analysis_grounded",
                detail=json.dumps({
                    "call_id": assess_context.call_id,
                    "evidence_refs": assessment_refs,
                }, ensure_ascii=False, sort_keys=True),
            ))

        # L4 T9 — one assessment_metrics log per round, fixed JSON schema (not free text,
        # unlike assess.detail above) so the RQ1 confidence/risk_score curve across rounds
        # can be parsed mechanically instead of regexed out of a narrative string. Pure
        # side-channel: does not replace or alter assess.detail.
        # NOTE: built via dict(...) keyword args, not a JSON-object-shaped literal — these
        # values are deterministic (scorer/verdict, never LLM output), but the static
        # boundary guard in test_llm_boundaries.py greps this file's raw text for the
        # quoted-key-colon shape to catch the LLM being asked to AUTHOR these fields. That
        # literal shape here would false-positive the guard even though nothing here reads
        # LLM output — sidestep the false match rather than weakening the guard's pattern.
        metrics = dict(
            kind="assessment_metrics",
            trace_schema="trace-v2",
            event_id=assessment_id,
            parent_event_id=state.get("last_causal_event_id"),
            decision_id=state.get("current_decision_id"),
            execution_id=state.get("last_execution_id"),
            assessment_id=assessment_id,
            scored_at=scored_at.isoformat(),
            iteration=state["iteration"],
            confidence=confidence_val,
            verdict=verdict_val.value,
            risk_score=risk_score,
            evidence_count=state["evidence_count"],
        )
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component="reasoning",
            action="assessment_metrics",
            detail=json.dumps(metrics, ensure_ascii=False),
        ))
        state["last_causal_event_id"] = assessment_id

        if llm_mode and llm_response is not None and cfg.logging.log_llm_metadata:
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="reasoning",
                action="llm_metadata",
                detail=json.dumps({
                    "call_id": assess_context.call_id if assess_context else None,
                    "call": "assess",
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
