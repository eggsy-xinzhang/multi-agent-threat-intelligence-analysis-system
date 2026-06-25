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
    # Evidence summary (no raw_data; full evidence lives in DB)
    evidence_count: int
    prev_evidence_count: int
    evidence_summaries: list[dict[str, Any]]
    # Reasoning outputs
    gaps: list[str]
    recommended_next: list[str]
    rationale: str
    stop_signal: bool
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
        evidence_count=0,
        prev_evidence_count=0,
        evidence_summaries=[],
        gaps=[],
        recommended_next=[],
        rationale="",
        stop_signal=False,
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
