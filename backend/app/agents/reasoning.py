from __future__ import annotations

import json

from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.core.config import get_config
from app.core.llm import LLMCallError, LLMOutputError, complete_json
from app.models import AgentLog
from app.storage.repository import Store

# Boundary: reads state and evidence_summaries only — no network calls, no DB reads.

_GAP_TO_RECOMMENDATION: dict[str, str] = {
    "no evidence gathered":       "recheck_indicator_and_sources",
    "DNS failed — pivot blocked": "retry_dns_or_use_alternative_resolution",
    "pivot IP enrichment failed": "revisit_ip_enrichment",
    "WHOIS unavailable":          "retry_whois",
}

_REASONING_ALLOWED = {"gaps", "recommended_next", "rationale"}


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
# LLM-based assess (L2b addition)
# ---------------------------------------------------------------------------

def _llm_messages(state: SupervisorState) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": (
                "You are a threat-intelligence analyst.\n"
                "Respond with a single JSON object and no other text. "
                "The object MUST have exactly these three keys:\n"
                '  "gaps":             array of strings (evidence gaps; use [] if none)\n'
                '  "recommended_next": array of strings (suggested next steps; use [] if none)\n'
                '  "rationale":        non-empty string (your reasoning)\n'
                "Do NOT include any other keys such as stop_signal, confidence, "
                "risk_score, verdict, severity, or verdict_accuracy.\n\n"
                "Example response format:\n"
                '{"gaps": ["WHOIS unavailable"], '
                '"recommended_next": ["retry_whois"], '
                '"rationale": "DNS resolved but WHOIS lookup failed; evidence is incomplete."}'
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


# ---------------------------------------------------------------------------
# Node factory
# ---------------------------------------------------------------------------

def make_reasoning_node(store: Store):
    """Factory — binds a Store (for logs) and returns the Reasoning node callable."""

    def reasoning_node(state: SupervisorState) -> SupervisorState:
        inv_id = state["investigation_id"]
        evidence_count = state["evidence_count"]
        cfg = get_config()
        llm_mode = cfg.reasoning.mode == "llm"
        llm_response = None

        if llm_mode:
            try:
                llm_response = complete_json(_llm_messages(state), config=cfg)
                gaps, recommended_next, rationale = _validate_reasoning_output(
                    llm_response.data
                )
            except (LLMCallError, LLMOutputError, ValueError) as exc:
                # Any LLM failure → fall back to rule mode with an observable log.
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

        # stop_signal is ALWAYS deterministic — LLM can influence it only indirectly
        # through the gaps it produces, never by setting it directly.
        stop_signal = _deterministic_stop_signal(evidence_count, gaps)

        state["gaps"]             = gaps
        state["recommended_next"] = recommended_next
        state["stop_signal"]      = stop_signal
        state["rationale"]        = rationale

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
