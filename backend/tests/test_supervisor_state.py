from app.agents.state import OrchestratorPhase, SupervisorState, _next_step, make_initial_state
from app.models import IndicatorType


def test_make_initial_state_keys() -> None:
    state = make_initial_state("example.com", IndicatorType.domain, "inv-001", 3)
    required = {
        "indicator", "indicator_type", "investigation_id", "max_iterations",
        "phase", "iteration", "log_step", "current_subgoal", "queried_sources",
        "pivot_done", "pivot_ip", "executor_report", "available_source_names",
        "pivot_candidates", "pivot_plan", "strategic_pivot_history",
        "evidence_count", "prev_evidence_count", "evidence_summaries",
        "gaps", "rationale", "route", "plan_reason", "report_fresh",
        "stop_reason", "status",
    }
    assert required.issubset(state.keys())
    assert "remaining_sources" not in state  # boundary: no source-list field


def test_initial_state_values() -> None:
    state = make_initial_state("example.com", IndicatorType.domain, "i1", 3)
    assert state["phase"] == OrchestratorPhase.initial.value
    assert state["iteration"] == 0
    assert state["pivot_done"] is False
    assert state["pivot_ip"] is None
    assert state["current_subgoal"] is None
    assert state["executor_report"] == {}
    assert state["log_step"] == 0
    assert state["rationale"] == ""
    assert state["stop_reason"] is None
    assert state["available_source_names"] == []
    assert state["route"] == "executor"
    assert state["report_fresh"] is False
    assert state["pivot_plan"] == []
    assert state["strategic_pivot_history"] == []


def test_next_step_is_monotonic() -> None:
    state = make_initial_state("example.com", IndicatorType.domain, "i1", 3)
    assert [_next_step(state) for _ in range(3)] == [1, 2, 3]


def test_orchestrator_phase_values() -> None:
    assert OrchestratorPhase.initial.value         == "initial"
    assert OrchestratorPhase.to_executor.value     == "to_executor"
    assert OrchestratorPhase.after_executor.value  == "after_executor"
    assert OrchestratorPhase.to_reasoning.value    == "to_reasoning"
    assert OrchestratorPhase.after_reasoning.value == "after_reasoning"
    assert OrchestratorPhase.terminal.value        == "terminal"


def test_initial_state_has_report_and_coverage_fields() -> None:
    # T2: state carries L3 verdict/report fields (all None) + coverage scalars (all 0).
    st = make_initial_state("example.com", IndicatorType.domain, "i1", 3)
    for k in ("verdict", "confidence", "risk_score", "risk_level", "report"):
        assert k in st and st[k] is None, f"expected {k!r} to be None in initial state"
    assert st["eligible_source_count"] == 0
    assert st["successful_source_count"] == 0
    assert st["successful_verdict_capable_count"] == 0
    assert st["source_coverage"] == 0.0


def test_routing_intent_phases_are_distinct_from_completion_phases() -> None:
    intent = {
        OrchestratorPhase.to_executor.value,
        OrchestratorPhase.to_reasoning.value,
        OrchestratorPhase.terminal.value,
    }
    completion = {
        OrchestratorPhase.after_executor.value,
        OrchestratorPhase.after_reasoning.value,
    }
    assert intent.isdisjoint(completion)
