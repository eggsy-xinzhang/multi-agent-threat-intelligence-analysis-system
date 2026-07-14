from __future__ import annotations

from enum import Enum
from typing import Any

from typing_extensions import TypedDict

from app.models import IndicatorType, InvestigationStatus


class OrchestratorPhase(str, Enum):
    # Routing-intent phases — set by the Orchestrator; the conditional edge reads these:
    initial         = "initial"          # entry; Orchestrator will issue the subgoal
    to_executor     = "to_executor"      # → route to executor
    to_reasoning    = "to_reasoning"     # → route to reasoning
    terminal        = "terminal"         # → route to END
    # Completion phases — set by worker nodes; signal the Orchestrator who just ran:
    after_executor  = "after_executor"   # set by Executor on completion (edge → orchestrator)
    after_reasoning = "after_reasoning"  # set by Reasoning on completion (edge → orchestrator)


class SupervisorState(TypedDict):
    # Static inputs
    indicator: str
    indicator_type: str           # IndicatorType.value
    investigation_id: str
    max_iterations: int
    # Orchestrator control
    phase: str                    # OrchestratorPhase.value
    iteration: int
    log_step: int                 # monotonic step counter shared by ALL agent/source logs
    current_subgoal: dict[str, Any] | None  # Orchestrator → Executor
    # Executor outputs
    queried_sources: list[list[str]]  # [[source_name, value], ...] dedup ledger
    pivot_done: bool
    pivot_ip: str | None
    executor_report: dict[str, Any]   # Executor → Orchestrator
    # L4 T3 — source catalog for THIS round, written by Executor (持 registry), read-only for
    # Reasoning: registry.plan_for(target_type) UNION (pivot plan if performed) ∩ is_callable().
    # Reasoning never imports the registry; it only sees this list.
    available_source_names: list[str]
    # L4 T8.5 — planned-but-not-callable sources (disabled/no-key), written by Executor
    # (持 registry; Orchestrator does not). = planned UNION pivot plan, minus
    # available_source_names. "planned" is computed ONCE here, the single source of truth
    # (R10) — Orchestrator's terminal finalizer reads this list verbatim into the uncertain
    # report, never re-deriving "what was planned" itself.
    missing_capabilities: list[str]
    # L4 T10 — raw strategic-pivot candidates extracted by Executor (same_otx_pulse /
    # passive_dns_recent), each {relation, candidate_value, candidate_type, source,
    # group_size, context}. Deterministic extraction only; T11's selectivity filter
    # (max_entities_per_attribute, max_breadth, etc.) and Orchestrator's pivot decision
    # are NOT applied here — this is the unfiltered raw list. Empty when
    # cfg.pivot.enabled is False (v0 default).
    pivot_candidates: list[dict[str, Any]]
    # L4 T11 — survivors after Orchestrator's deterministic filter (selectivity/dedup/
    # rank/cap — app/reasoning/pivot_filter.py), in priority order. Planning artifact
    # ONLY: nothing routes the graph to actually execute a pivot on these yet (see
    # PivotConfig's docstring on why — depends on T12's pivot_scope isolation). Written
    # by Orchestrator (the filter is pure/deterministic, no registry needed); empty
    # whenever cfg.pivot.enabled is False (v0 default) or no candidates survive.
    pivot_plan: list[dict[str, Any]]
    # Evidence summary (no raw_data; full evidence lives in DB)
    evidence_count: int
    prev_evidence_count: int
    evidence_summaries: list[dict[str, Any]]
    # L4 T7 (declared now per R1'/N4 — a cross-node flag must have a typed default before
    # its first reader exists, not after). Written by Executor; producer lands in T4c (429
    # tracking). Defaults False until then, so T7's no-new-evidence gate degrades cleanly
    # to "zero new evidence -> stop" with no T4c dependency (R8/N1 forward-compat contract).
    has_pending_retryable: bool
    # L4 T4c (reviewer P1): source NAMES (not full retry keys) with a still-eligible
    # pending retry. has_pending_retryable only blocks Orchestrator from STOPPING — it
    # does NOT guarantee the retry-worthy source appears in next round's subgoal (which
    # is built from next_actions[].source). Orchestrator unions this list into that
    # unconditionally, so a pending retry is never silently dropped when Reasoning
    # recommends nothing. Derived from the SAME rate_limit_rounds pass as
    # has_pending_retryable — the two can never diverge.
    pending_retry_sources: list[str]
    # L4 T4c — the two retry ledgers (R7), keyed by a normalized "{source}|{value}" string
    # (reviewer #6 — shares normalization with the queried_sources dedup key so case/
    # trailing-dot differences can't fragment either ledger). `retry_counts` tracks
    # transient-failure attempts (capped at 2) and permanent failures (jump straight to a
    # sentinel >= cap, never retried again — see executor.py's _PERMANENT_RETRY_SENTINEL).
    # `rate_limit_rounds` tracks 429s separately (capped at 2, never burns the in-call
    # retry budget — see D-e). Both written by Executor; read by Orchestrator (T7) only
    # via has_pending_retryable, never directly — same R1' timing-invariant discipline as
    # prev_evidence_count.
    retry_counts: dict[str, int]
    rate_limit_rounds: dict[str, int]
    # Reasoning outputs (L4 Plan A-2: Reasoning is now an ANALYST worker — it interprets
    # evidence but does NOT plan the next step or decide stop/continue. Those moved to the
    # Orchestrator LLM planner. So Reasoning writes gaps/rationale/verdict/confidence/report
    # only; it no longer writes next_actions/recommended_next/decision.)
    gaps: list[str]              # analyst judgment: what evidence is missing (read by the planner)
    rationale: str
    # L4 Plan A-2 — the Orchestrator LLM planner's routing decision for THIS turn, written by
    # the Orchestrator node and read by route_from_orchestrator. "executor" | "reasoning" |
    # "end". Subordinate to the deterministic guards (max_iterations cap, report_fresh, no
    # consecutive reasoning) which may override it.
    route: str
    plan_reason: str             # the planner's stated reason for `route` (audit)
    # L4 Plan A-2 — True once Reasoning has assessed the CURRENT evidence (set by the
    # after_reasoning handler), reset to False when Executor adds new evidence. Guards use it:
    # END is only allowed when the report is fresh; reasoning is only allowed when it is stale.
    report_fresh: bool
    # L3 verdict/report (written by Reasoning, persisted by Orchestrator terminal)
    verdict: str | None
    confidence: float | None
    risk_score: float | None
    risk_level: str | None
    report: dict[str, Any] | None   # serialized ReportContent, or None
    # Coverage scalars (D5/D8, written by Executor)
    eligible_source_count: int
    successful_source_count: int
    successful_verdict_capable_count: int
    source_coverage: float
    # Terminal
    stop_reason: str | None
    status: str                   # InvestigationStatus.value


def make_initial_state(
    indicator: str,
    indicator_type: IndicatorType,
    investigation_id: str,
    max_iterations: int,
) -> SupervisorState:
    return SupervisorState(
        indicator=indicator,
        indicator_type=indicator_type.value,
        investigation_id=investigation_id,
        max_iterations=max_iterations,
        phase=OrchestratorPhase.initial.value,
        iteration=0,
        log_step=0,
        current_subgoal=None,
        queried_sources=[],
        pivot_done=False,
        pivot_ip=None,
        executor_report={},
        available_source_names=[],
        missing_capabilities=[],
        pivot_candidates=[],
        pivot_plan=[],
        evidence_count=0,
        prev_evidence_count=0,
        evidence_summaries=[],
        has_pending_retryable=False,
        pending_retry_sources=[],
        retry_counts={},
        rate_limit_rounds={},
        gaps=[],
        rationale="",
        route="executor",
        plan_reason="",
        report_fresh=False,
        verdict=None,
        confidence=None,
        risk_score=None,
        risk_level=None,
        report=None,
        eligible_source_count=0,
        successful_source_count=0,
        successful_verdict_capable_count=0,
        source_coverage=0.0,
        stop_reason=None,
        status=InvestigationStatus.running.value,
    )


def _next_step(state: SupervisorState) -> int:
    """Increment and return the shared monotonic log step counter."""
    state["log_step"] += 1
    return state["log_step"]
