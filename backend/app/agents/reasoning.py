from __future__ import annotations

from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.models import AgentLog
from app.storage.repository import Store

# Boundary: reads state and evidence_summaries only — no network calls, no DB reads.

_GAP_TO_RECOMMENDATION: dict[str, str] = {
    "no evidence gathered":       "recheck_indicator_and_sources",
    "DNS failed — pivot blocked": "retry_dns_or_use_alternative_resolution",
    "pivot IP enrichment failed": "revisit_ip_enrichment",
    "WHOIS unavailable":          "retry_whois",
}


def make_reasoning_node(store: Store):
    """Factory — binds a Store (for the assess log) and returns the Reasoning node callable."""

    def reasoning_node(state: SupervisorState) -> SupervisorState:
        summaries        = state["evidence_summaries"]
        evidence_count   = state["evidence_count"]
        indicator_type   = state["indicator_type"]
        executor_report  = state["executor_report"]
        inv_id           = state["investigation_id"]

        # Phase 1 — collect gaps; each rule is independent, order is fixed.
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

        # Phase 2 — sufficiency: both conditions must hold simultaneously.
        stop_signal = (evidence_count >= 2) and (gaps == [])
        rationale = (
            "sufficient: 2+ sources, no gaps"
            if stop_signal
            else f"insufficient: {gaps or 'need more evidence'}"
        )

        # Phase 3 — derive leads from gaps (rule-based, no LLM).
        recommended_next = [
            _GAP_TO_RECOMMENDATION[g] for g in gaps if g in _GAP_TO_RECOMMENDATION
        ]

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

        state["phase"] = OrchestratorPhase.after_reasoning.value
        return state

    return reasoning_node
