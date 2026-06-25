from __future__ import annotations

from langgraph.graph import END

from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.models import AgentLog, IndicatorType, InvestigationStatus, ReportContent, StopReason
from app.storage.repository import Store


def make_orchestrator_node(store: Store):
    """Factory — binds a Store and returns the Orchestrator node callable.

    Accepts Store only: no SourceRegistry, no source enumeration.
    """

    def orchestrator_node(state: SupervisorState) -> SupervisorState:
        phase = state["phase"]
        inv_id = state["investigation_id"]

        if phase == OrchestratorPhase.initial.value:
            store.create_investigation(
                id=inv_id,
                indicator=state["indicator"],
                type=IndicatorType(state["indicator_type"]),
                status=InvestigationStatus.running,
            )
            state["current_subgoal"] = {
                "target": state["indicator"],
                "target_type": state["indicator_type"],
                "scope": "enrich",
            }
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="orchestrator",
                action="plan",
                detail=(
                    f"subgoal: enrich {state['indicator']} ({state['indicator_type']})"
                ),
            ))
            state["phase"] = OrchestratorPhase.to_executor.value

        elif phase == OrchestratorPhase.after_executor.value:
            state["iteration"] += 1
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="orchestrator",
                action="route",
                detail="executor done → reasoning",
            ))
            state["phase"] = OrchestratorPhase.to_reasoning.value

        elif phase == OrchestratorPhase.after_reasoning.value:
            iteration = state["iteration"]
            if state["stop_signal"]:
                stop_reason = StopReason.sufficient.value
                status = InvestigationStatus.completed
            elif iteration >= state["max_iterations"]:
                stop_reason = StopReason.max_iterations.value
                status = InvestigationStatus.completed
            else:
                # Strategic pivot slot — RESERVED for L4, no-op in L2a.
                # Log what WOULD be pursued so the trace is informative, but do not execute.
                if state["recommended_next"]:
                    store.add_log(AgentLog(
                        investigation_id=inv_id,
                        step=_next_step(state),
                        component="orchestrator",
                        action="strategic_pivot_considered",
                        detail=f"would pursue: {state['recommended_next']}; not executed in L2a",
                    ))
                stop_reason = StopReason.no_further_leads.value
                status = InvestigationStatus.completed

            # T3/T4: persist report assembled by Reasoning (when present).
            if state.get("report") is not None:
                report = ReportContent.model_validate(state["report"])
                store.save_report(inv_id, report)
                store.add_log(AgentLog(
                    investigation_id=inv_id,
                    step=_next_step(state),
                    component="orchestrator",
                    action="report_finalized",
                    detail=f"verdict={report.verdict.value}",
                ))

            store.update_agent_result(inv_id, iteration, stop_reason, status)
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="orchestrator",
                action="stop",
                detail=f"stop_reason={stop_reason} at iteration={iteration}",
            ))
            state["stop_reason"] = stop_reason
            state["status"] = status.value
            state["phase"] = OrchestratorPhase.terminal.value

        return state

    return orchestrator_node


def route_from_orchestrator(state: SupervisorState) -> str:
    """Conditional edge — pure function of the routing-intent phase."""
    phase = state["phase"]
    if phase == OrchestratorPhase.to_executor.value:
        return "executor"
    if phase == OrchestratorPhase.to_reasoning.value:
        return "reasoning"
    if phase == OrchestratorPhase.terminal.value:
        return END
    raise ValueError(f"route_from_orchestrator: non-routing phase {phase!r}")
