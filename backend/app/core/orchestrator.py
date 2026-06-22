"""LangGraph orchestrator — single agent core (Layer ②).

B3 graph structure (linear; re-plan edge pre-reserved, not triggered until G2):

    plan → execute → store → synthesize ──► report → END
                                        ╰──(replan, dormant)──► plan

Upgrade path per layer:
  L1 (D4): executor calls real fetchers concurrently.
  L2 (E2): plan node calls LLM planner instead of hardcoded source.
  L3 (F1-F3): synthesize node calls correlation + real risk scorer + reasoner.
  G2: activate the re-plan conditional edge.
"""

from typing import Any
from uuid import UUID, uuid4

from langgraph.graph import END, StateGraph

from ..config import settings
from ..models import (
    BudgetState,
    Indicator,
    InvestigationState,
    InvestigationStatus,
    ReportContent,
    RiskAssessment,
    RiskLevel,
    Source,
    SourcePlan,
    StopReason,
)
from ..osint.base import StubFetcher
from ..storage.db import create_tables, get_session, make_engine
from ..storage.repository import Repository

# ---------------------------------------------------------------------------
# Graph state type (TypedDict for LangGraph; Pydantic objects stored in-memory)
# ---------------------------------------------------------------------------

from typing import TypedDict


class _GS(TypedDict, total=False):
    """Internal graph state. Pydantic objects are fine — no checkpointing used."""
    investigation_id: UUID
    indicator: Any          # Indicator
    plan: Any               # SourcePlan | None
    evidence: list          # list[Evidence]
    queried_sources: list   # list[Source]
    risk: Any               # RiskAssessment | None
    status: str             # InvestigationStatus value
    stop_reason: str | None
    report: Any             # ReportContent | None
    iteration: int


# ---------------------------------------------------------------------------
# Node functions
# ---------------------------------------------------------------------------

def _plan_node(state: _GS) -> dict:
    """Plan: choose sources for this iteration.

    B3: hardcodes 1 stub source.
    L2 (E2): replace body with LLM planner call; signature stays the same.
    """
    plan = SourcePlan(
        indicator=state["indicator"],
        selected_sources=[Source.dns],  # B3: single hardcoded stub source
        iteration=state["iteration"],
    )
    return {"plan": plan, "status": InvestigationStatus.running.value}


def _execute_node(state: _GS) -> dict:
    """Execute: invoke fetchers for planned sources.

    B3: calls StubFetcher (no network).
    L1 (D4): replace with Executor.execute(plan) running real fetchers concurrently.
    """
    indicator: Indicator = state["indicator"]
    investigation_id: UUID = state["investigation_id"]

    fetcher = StubFetcher()
    ev = fetcher.fetch(indicator)
    ev.investigation_id = investigation_id  # link to this investigation

    return {
        "evidence": list(state.get("evidence", [])) + [ev],
        "queried_sources": list(state.get("queried_sources", [])) + [ev.source],
    }


def _make_store_node(repo: Repository):
    """Return a store node closed over a Repository instance."""

    def _store_node(state: _GS) -> dict:
        inv_id = str(state["investigation_id"])
        already_stored: set[str] = set()
        for ev in state.get("evidence", []):
            ev_id = str(ev.id)
            if ev_id not in already_stored:
                repo.save_evidence(ev, inv_id)
                already_stored.add(ev_id)
        return {}

    return _store_node


def _synthesize_node(state: _GS) -> dict:
    """Synthesize evidence into risk assessment.

    B3: returns a stub RiskAssessment (score=0, level=low).
    L3 (F1-F3): replace with correlation + real risk scorer + LLM reasoner.

    The conditional edge below is the pre-reserved re-plan hook (G2 activates it).
    """
    risk = RiskAssessment(
        score=0.0,
        level=RiskLevel.low,
        breakdown=[],
        confidence=0.5,
        confidence_basis={"stub": True, "sources": len(state.get("evidence", []))},
    )
    return {"risk": risk}


def _should_replan(state: _GS) -> str:
    """Re-plan routing decision (pre-reserved; always 'report' until G2).

    G2 implementation: check budget + confidence; return 'replan' when warranted.
    """
    return "report"


def _report_node(state: _GS) -> dict:
    """Assemble final ReportContent and mark investigation complete."""
    indicator: Indicator = state["indicator"]
    evidence_list = state.get("evidence", [])
    risk: RiskAssessment = state.get("risk") or RiskAssessment(
        score=0.0, level=RiskLevel.low, breakdown=[], confidence=0.0
    )

    report = ReportContent(
        threat_summary=(
            f"Investigation completed for '{indicator.normalized_value}' "
            f"(type: {indicator.type.value if indicator.type else 'unknown'}). "
            f"{len(evidence_list)} evidence item(s) collected."
        ),
        risk=risk,
        evidence_chain=[],
        timeline=[],
        attribution={},
        recommendations=["Manual analyst review recommended."],
    )
    return {
        "report": report,
        "status": InvestigationStatus.completed.value,
        "stop_reason": StopReason.sources_exhausted.value,
        "iteration": state.get("iteration", 0) + 1,
    }


# ---------------------------------------------------------------------------
# Graph builder
# ---------------------------------------------------------------------------

def _build_graph(repo: Repository):
    """Compile the investigation LangGraph.

    Called once per run in B3. L2+: compile once at startup and reuse.
    """
    graph: StateGraph = StateGraph(_GS)

    graph.add_node("plan", _plan_node)
    graph.add_node("execute", _execute_node)
    graph.add_node("store", _make_store_node(repo))
    graph.add_node("synthesize", _synthesize_node)
    graph.add_node("report", _report_node)

    graph.set_entry_point("plan")
    graph.add_edge("plan", "execute")
    graph.add_edge("execute", "store")
    graph.add_edge("store", "synthesize")
    graph.add_conditional_edges(
        "synthesize",
        _should_replan,
        {"report": "report", "replan": "plan"},  # re-plan edge pre-reserved
    )
    graph.add_edge("report", END)

    return graph.compile()


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def run_investigation(indicator: Indicator) -> InvestigationState:
    """Run the full investigation pipeline and return the final InvestigationState.

    Interface contract (Step9 §1): run(indicator) → report.
    The returned InvestigationState carries .report (ReportContent) and .status.
    """
    investigation_id = uuid4()
    budget = BudgetState(
        max_iterations=settings.max_iterations,
        max_api_calls=settings.max_api_calls,
        max_tokens=settings.max_tokens,
    )

    initial: _GS = {
        "investigation_id": investigation_id,
        "indicator": indicator,
        "plan": None,
        "evidence": [],
        "queried_sources": [],
        "risk": None,
        "status": InvestigationStatus.pending.value,
        "stop_reason": None,
        "report": None,
        "iteration": 0,
    }

    engine = make_engine()
    create_tables(engine)

    with get_session(engine) as session:
        repo = Repository(session)

        # Persist initial record
        initial_state = InvestigationState(
            investigation_id=investigation_id,
            indicator=indicator,
            budget=budget,
        )
        repo.save_investigation(initial_state)
        session.flush()

        # Run graph
        result: _GS = _build_graph(repo).invoke(initial)

        # Build final domain object
        final = InvestigationState(
            investigation_id=investigation_id,
            indicator=indicator,
            plan=result.get("plan"),
            queried_sources=result.get("queried_sources", []),
            evidence=result.get("evidence", []),
            risk=result.get("risk"),
            iteration=result.get("iteration", 0),
            budget=BudgetState(
                max_iterations=budget.max_iterations,
                iterations_used=result.get("iteration", 0),
                max_api_calls=budget.max_api_calls,
                api_calls_used=len(result.get("evidence", [])),
                max_tokens=budget.max_tokens,
            ),
            status=InvestigationStatus(result.get("status", InvestigationStatus.completed.value)),
            stop_reason=StopReason(result["stop_reason"]) if result.get("stop_reason") else None,
            report=result.get("report"),
        )
        repo.save_investigation(final)

    return final
