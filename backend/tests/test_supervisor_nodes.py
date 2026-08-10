from __future__ import annotations

import dataclasses
import inspect
import json
import urllib.error
from pathlib import Path
from typing import cast

import pytest
from langgraph.graph import END

from app.agents.executor import make_executor_node
from app.agents.orchestrator import (
    make_orchestrator_node,
    resolve_terminal_status,
    route_from_orchestrator,
)
from app.agents.reasoning import _validate_reasoning_output, make_reasoning_node
from app.agents.state import OrchestratorPhase, SupervisorState, make_initial_state
from app.core.config import (
    AppConfig,
    ExecutionBudgetConfig,
    LLMConfig,
    LoggingConfig,
    ReasoningConfig,
    get_config,
)
from app.models import Evidence, IndicatorType, Source
from app.osint.reliability import strict_replay
from app.osint.registry import SourceConfig, SourcePlan, SourceRegistry


def _reasoning_cfg(mode: str = "rule") -> AppConfig:
    return AppConfig(
        llm=LLMConfig(
            model="openai/fake-model",
            api_base="https://example.test/v1",
            api_key_env="UNUSED",
            api_key="fake",
            temperature=0.0,
            max_tokens=100,
            timeout_seconds=5,
            response_format=None,
        ),
        reasoning=ReasoningConfig(mode=mode),  # type: ignore[arg-type]
        logging=LoggingConfig(log_llm_metadata=True),
    )


def _base_state() -> SupervisorState:
    """Fresh initial state for 'example.com', max 3 iterations."""
    return make_initial_state("example.com", IndicatorType.domain, "i1", 3)


def _state(**overrides) -> SupervisorState:
    """Return a base state with the given fields overridden, preserving SupervisorState type."""
    state = _base_state()
    state.update(overrides)  # type: ignore[typeddict-item]
    return state


class TestOrchestrator:

    @pytest.fixture(autouse=True)
    def _pin_rule_mode(self, monkeypatch):
        # L4 Plan A-2: the Orchestrator planner uses an LLM in llm mode. Pin it to rule mode
        # so these routing tests exercise the deterministic _rule_plan path (never the live
        # LLM via ambient config.yaml). Tests that need the LLM planner patch complete_json.
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="rule"))

    def test_orchestrator_initial_routes_to_executor(self, tmp_db_store):
        node = make_orchestrator_node(tmp_db_store)
        result = node(_base_state())
        assert result["phase"] == OrchestratorPhase.to_executor.value
        assert route_from_orchestrator(result) == "executor"

    def test_orchestrator_takes_no_registry(self):
        params = inspect.signature(make_orchestrator_node).parameters
        assert list(params) == ["store"]

    def test_orchestrator_issues_subgoal_not_sources(self, tmp_db_store):
        node = make_orchestrator_node(tmp_db_store)
        result = node(_base_state())
        subgoal = result["current_subgoal"]
        assert subgoal is not None
        assert subgoal["target"] == "example.com"
        assert subgoal["target_type"] == "domain"
        assert subgoal["scope"] == "enrich"
        # No source list anywhere in state — Orchestrator never enumerates sources
        assert "remaining_sources" not in result
        assert "sources" not in subgoal

    def test_orchestrator_after_executor_routes_to_reasoning(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(
            _state(phase=OrchestratorPhase.after_executor.value)
        )
        assert result["phase"] == OrchestratorPhase.to_reasoning.value
        assert route_from_orchestrator(result) == "reasoning"

    def test_orchestrator_after_executor_increments_iteration(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(
            _state(phase=OrchestratorPhase.after_executor.value, iteration=1)
        )
        assert result["iteration"] == 2

    def test_orchestrator_never_sets_pivot_ip(self, tmp_db_store):
        # Even when DNS a_records are visible in evidence_summaries, the Orchestrator
        # must not set pivot_ip — local pivot belongs entirely to the Executor (T4).
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_executor.value,
            evidence_summaries=[
                {"source": "dns", "error": None,
                 "normalized": {"a_records": ["1.2.3.4"]}, "derived_from": None}
            ],
        ))
        assert result.get("pivot_ip") is None
        assert result["phase"] == OrchestratorPhase.to_reasoning.value
        assert route_from_orchestrator(result) == "reasoning"

    def test_after_reasoning_loops_to_executor_when_gaps_and_sources(self, tmp_db_store):
        # L4 Plan A-2 (rule planner): assessment is fresh, gaps remain, and an unqueried
        # source is available -> loop back to Executor on that source.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            gaps=["WHOIS unavailable"],
            available_source_names=["whois"],
        ))
        assert result["phase"] == OrchestratorPhase.to_executor.value
        assert result["stop_reason"] is None
        sub = result["current_subgoal"]
        assert sub is not None
        assert sub["sources"] == ["whois"]
        assert sub["target"] == result["indicator"]

    def test_after_reasoning_ends_when_no_gaps(self, tmp_db_store):
        # Fresh assessment, no open gaps -> conclude. Rule-planner end -> no_further_leads;
        # a decisive verdict maps to status completed.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            gaps=[],
            verdict="malicious",
        ))
        assert result["stop_reason"] == "no_further_leads"
        assert result["status"] == "completed"
        assert result["phase"] == OrchestratorPhase.terminal.value
        assert route_from_orchestrator(result) == END

    def test_after_reasoning_ends_when_gaps_but_no_unqueried_sources(self, tmp_db_store):
        # Gaps remain but every available source has already been queried -> nothing to act
        # on -> end.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            gaps=["WHOIS unavailable"],
            available_source_names=["whois"],
            queried_sources=[["whois", "example.com"]],
        ))
        assert result["stop_reason"] == "no_further_leads"
        assert result["phase"] == OrchestratorPhase.terminal.value

    def test_pending_retry_source_kept_in_subgoal(self, tmp_db_store):
        # A pending-retry source is unioned into the loop-back subgoal even when it is not in
        # available_source_names yet — so a rate-limited source is actually re-attempted.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            gaps=["WHOIS unavailable"],
            available_source_names=[],
            pending_retry_sources=["abuseipdb"],
        ))
        assert result["phase"] == OrchestratorPhase.to_executor.value
        sub = result["current_subgoal"]
        assert sub is not None
        assert sub["sources"] == ["abuseipdb"]

    def test_orchestrator_stop_max_iterations_guard(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            stop_signal=False,
            iteration=3,   # equals max_iterations=3 → guard fires
        ))
        assert result["stop_reason"] == "max_iterations"
        assert result["phase"] == OrchestratorPhase.terminal.value
        assert route_from_orchestrator(result) == END

    def test_route_rejects_non_routing_phase(self):
        with pytest.raises(ValueError):
            route_from_orchestrator(
                _state(phase=OrchestratorPhase.after_executor.value)
            )

    def test_orchestrator_actions_are_investigation_level(self, tmp_db_store):
        # Run all three entry phases and collect every logged action.
        allowed = {"plan", "route_guard", "stop", "report_finalized",
                   "strategic_pivot_planned", "llm_context", "llm_metadata", "plan_fallback",
                   "iocs_extracted"}
        node = make_orchestrator_node(tmp_db_store)

        node(_base_state())
        node(_state(phase=OrchestratorPhase.after_executor.value))
        node(_state(phase=OrchestratorPhase.after_reasoning.value))

        all_logs = tmp_db_store.get_logs("i1")
        assert any(log.component == "input" and log.action == "iocs_extracted" for log in all_logs)
        logs = [log for log in all_logs if log.component == "orchestrator"]
        actions = {log.action for log in logs}
        assert actions.issubset(allowed), f"Unexpected actions: {actions - allowed}"
        for log in logs:
            assert log.component == "orchestrator"

    def test_after_executor_routes_to_reasoning_when_report_stale(self, tmp_db_store):
        # After Executor gathers evidence, the assessment is stale (report_fresh=False), so
        # the rule planner routes to reasoning to interpret it — never straight to END.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_executor.value, iteration=0,
        ))
        assert result["phase"] == OrchestratorPhase.to_reasoning.value
        assert result["report_fresh"] is False

    def test_orchestrator_does_not_loop_past_max_iterations(self, tmp_db_store):
        # Gaps + an unqueried source would normally loop, but iteration is already at
        # max_iterations -> the safety cap fires FIRST and ends the run.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=3,   # == max_iterations=3
            gaps=["WHOIS unavailable"],
            available_source_names=["whois"],
        ))
        assert result["stop_reason"] == "max_iterations"
        assert result["phase"] == OrchestratorPhase.terminal.value

    def test_final_executor_round_is_reasoned_before_budget_stop(self, tmp_db_store):
        # The cap bounds ACT calls, not analysis. Evidence from the last allowed Executor
        # round must reach Reasoning before the report is finalized.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_executor.value,
            iteration=2,  # incremented to max_iterations=3 in the handler
            report_fresh=True,
        ))
        assert result["iteration"] == 3
        assert result["phase"] == OrchestratorPhase.to_reasoning.value
        assert result["stop_reason"] is None

    def test_end_with_none_verdict_is_uncertain_no_assert(self, tmp_db_store):
        # Ending with verdict=None degrades to status=uncertain via resolve_terminal_status,
        # with NO invariant-violation log (the pre-Plan-A sufficiency-invariant path is gone).
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            gaps=[],
            verdict=None,
        ))
        assert result["stop_reason"] == "no_further_leads"
        assert result["status"] == "uncertain"
        assert result["phase"] == OrchestratorPhase.terminal.value
        logs = tmp_db_store.get_logs("i1")
        assert not any(
            l.component == "orchestrator" and l.action == "invariant_violation"
            for l in logs
        )


class TestOrchestratorLLMPlanner:
    """L4 Plan A-2: the Orchestrator LLM planner path (complete_json patched)."""

    def _pin_llm(self, monkeypatch):
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="llm"))

    def _fake_plan(self, data: dict):
        class R:
            def __init__(self, d):
                self.data = d
                self.model = "fake"
                self.latency_ms = 1.0
                self.prompt_tokens = 1
                self.completion_tokens = 1
        return R(data)

    def _patch_plan(self, monkeypatch, data: dict):
        monkeypatch.setattr("app.agents.orchestrator.complete_json",
                            lambda msgs, config=None: self._fake_plan(data))

    def test_planner_end_when_report_fresh_is_llm_stop(self, monkeypatch, tmp_db_store):
        self._pin_llm(monkeypatch)
        self._patch_plan(monkeypatch, {
            "next": "end", "subgoal": None, "plan_reason": "two sources agree",
            "evidence_refs": []})
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value, iteration=1, verdict="malicious",
        ))
        assert result["stop_reason"] == "llm_stop"
        assert result["status"] == "completed"
        context_logs = [
            log for log in tmp_db_store.get_logs("i1")
            if log.component == "orchestrator" and log.action == "llm_context"
        ]
        assert len(context_logs) == 1
        context_detail = json.loads(context_logs[0].detail)
        assert context_detail["call"] == "plan"
        assert context_detail["grounding_complete"] is True

    def test_planner_executor_route_loops_with_whitelisted_sources(self, monkeypatch, tmp_db_store):
        self._pin_llm(monkeypatch)
        self._patch_plan(monkeypatch, {
            "next": "executor", "subgoal": {"sources": ["whois", "shodan"]},
            "plan_reason": "need whois", "evidence_refs": []})
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value, iteration=1,
            available_source_names=["whois"],   # shodan not available -> dropped
        ))
        assert result["phase"] == OrchestratorPhase.to_executor.value
        assert result["current_subgoal"]["sources"] == ["whois"]

    def test_guard_forces_reasoning_when_planner_ends_on_stale_report(self, monkeypatch, tmp_db_store):
        # report_fresh=False (fresh Executor evidence): a planner "end" is overridden to
        # reasoning so the saved report reflects the latest evidence.
        self._pin_llm(monkeypatch)
        self._patch_plan(monkeypatch, {
            "next": "end", "subgoal": None, "plan_reason": "looks done",
            "evidence_refs": []})
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_executor.value, iteration=0,
        ))
        assert result["phase"] == OrchestratorPhase.to_reasoning.value

    def test_guard_forces_end_when_planner_reasons_on_fresh_report(self, monkeypatch, tmp_db_store):
        # report_fresh=True (just assessed): a planner "reasoning" is overridden to end to
        # avoid re-reasoning the same evidence.
        self._pin_llm(monkeypatch)
        self._patch_plan(monkeypatch, {
            "next": "reasoning", "subgoal": None, "plan_reason": "reassess",
            "evidence_refs": []})
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value, iteration=1, verdict="benign",
        ))
        assert result["phase"] == OrchestratorPhase.terminal.value
        assert result["stop_reason"] == "llm_stop"

    def test_invalid_plan_schema_falls_back_to_rule(self, monkeypatch, tmp_db_store):
        self._pin_llm(monkeypatch)
        self._patch_plan(monkeypatch, {
            "next": "sideways", "subgoal": None, "plan_reason": "bad route",
            "evidence_refs": []})
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value, iteration=1, gaps=[],
        ))
        # rule fallback: no gaps -> end (no_further_leads, not llm_stop)
        assert result["stop_reason"] == "no_further_leads"
        assert any(
            l.action == "plan_fallback" for l in tmp_db_store.get_logs("i1")
        )

    def test_planner_can_choose_only_a_pending_strategic_pivot(
        self, monkeypatch, tmp_db_store
    ):
        from app.core.config import PivotConfig

        pivot_cfg = PivotConfig(
            enabled=True,
            allowed_relations=frozenset({"same_otx_pulse"}),
            max_entities_per_attribute=10,
            max_depth=1,
            max_breadth=3,
            max_total=5,
            exclude_shared_infra=True,
        )
        monkeypatch.setattr(
            "app.agents.orchestrator.get_config",
            lambda: dataclasses.replace(_reasoning_cfg(mode="llm"), pivot=pivot_cfg),
        )
        self._patch_plan(monkeypatch, {
            "next": "executor",
            "subgoal": {
                "scope": "strategic_pivot", "target": "9.9.9.9", "target_type": "ip",
            },
            "plan_reason": "selective campaign lead",
            "evidence_refs": [],
        })
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            pivot_candidates=[{
                "relation": "same_otx_pulse", "candidate_value": "9.9.9.9",
                "candidate_type": "ip", "source": "otx", "group_size": 2,
                "context": {},
            }],
        ))
        assert result["current_subgoal"]["scope"] == "strategic_pivot"
        assert result["strategic_pivot_history"][0]["target"] == "9.9.9.9"


class TestResolveTerminalStatus:
    """L4 T8: resolve_terminal_status() pure-function unit tests."""

    def test_none_verdict_is_uncertain(self):
        assert resolve_terminal_status(None) == InvestigationStatus.uncertain

    def test_unknown_verdict_is_uncertain(self):
        assert resolve_terminal_status("unknown") == InvestigationStatus.uncertain

    def test_malicious_verdict_is_completed(self):
        assert resolve_terminal_status("malicious") == InvestigationStatus.completed

    def test_suspicious_verdict_is_completed(self):
        assert resolve_terminal_status("suspicious") == InvestigationStatus.completed

    def test_benign_verdict_is_completed(self):
        assert resolve_terminal_status("benign") == InvestigationStatus.completed

    def test_unrecognized_verdict_raises_loud_not_silently_completed(self):
        # Defensive guard: `verdict` is currently always controlled (Reasoning's
        # Verdict.value or None), so this can't fire today — but if that ever changes,
        # silently mapping garbage to "completed" would launder an upstream bug into a
        # falsely-successful investigation.
        with pytest.raises(ValueError, match="unrecognized verdict"):
            resolve_terminal_status("not_a_real_verdict")


class TestOrchestratorT8:
    """L4 T8: terminal status mapping (uncertain vs completed), wired through Orchestrator.
    Pinned to rule mode so the planner routing is deterministic."""

    @pytest.fixture(autouse=True)
    def _pin_rule_mode(self, monkeypatch):
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="rule"))

    def test_context_only_non_sufficiency_stop_is_uncertain(self, tmp_db_store):
        # end (no gaps) with verdict="unknown" (context-only evidence) -> uncertain.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            gaps=[],
            verdict="unknown",
        ))
        assert result["stop_reason"] == "no_further_leads"
        assert result["status"] == "uncertain"

    def test_verdict_none_non_sufficiency_stop_is_uncertain(self, tmp_db_store):
        # max_iterations stop with verdict=None (never computed) -> uncertain, not
        # silently reported as completed.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=3,   # == max_iterations=3
            verdict=None,
        ))
        assert result["stop_reason"] == "max_iterations"
        assert result["status"] == "uncertain"

    def test_decisive_verdict_non_sufficiency_stop_is_completed(self, tmp_db_store):
        # max_iterations stop, but a decisive verdict WAS reached -> completed, even
        # though the stop reason is a budget gate, not sufficiency.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=3,
            verdict="malicious",
        ))
        assert result["stop_reason"] == "max_iterations"
        assert result["status"] == "completed"

    def test_end_with_decisive_verdict_is_completed(self, tmp_db_store):
        # An end (no open gaps) with a decisive verdict resolves to completed via
        # resolve_terminal_status.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            gaps=[],
            verdict="malicious",
        ))
        assert result["stop_reason"] == "no_further_leads"
        assert result["status"] == "completed"


class TestOrchestratorT11:
    """L4 T11/T13: filtered strategic leads are queued and actually dispatched."""

    def _state_with_candidates(self, **overrides) -> SupervisorState:
        base = dict(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            evidence_count=2,
            prev_evidence_count=0,
            next_actions=[],
            verdict="unknown",
            pivot_candidates=[
                {"relation": "same_otx_pulse", "candidate_value": "9.9.9.9",
                 "candidate_type": "ip", "source": "otx", "group_size": 2, "context": {}},
            ],
        )
        base.update(overrides)
        return _state(**base)

    def _enabled_cfg(self, **pivot_overrides):
        import dataclasses
        from app.core.config import PivotConfig
        base_pivot = PivotConfig(
            enabled=True, allowed_relations=frozenset({"same_otx_pulse"}),
            max_entities_per_attribute=10, max_depth=1, max_breadth=3, max_total=5,
            exclude_shared_infra=True,
        )
        return dataclasses.replace(
            _reasoning_cfg(),
            pivot=dataclasses.replace(base_pivot, **pivot_overrides),
        )

    def test_pivot_is_dispatched_and_audited_when_enabled(self, tmp_db_store, monkeypatch):
        monkeypatch.setattr("app.agents.orchestrator.get_config", lambda: self._enabled_cfg())

        result = make_orchestrator_node(tmp_db_store)(self._state_with_candidates())

        assert result["phase"] == OrchestratorPhase.to_executor.value
        subgoal = result["current_subgoal"]
        assert subgoal is not None
        assert subgoal["target"] == "9.9.9.9"
        assert subgoal["target_type"] == "ip"
        assert subgoal["scope"] == "strategic_pivot"
        assert subgoal["pivot_relation"] == "same_otx_pulse"
        assert subgoal["derived_from"] == "example.com"
        assert subgoal["pivot_depth"] == 1
        assert result["pivot_plan"] == []
        assert result["strategic_pivot_history"][0]["status"] == "dispatched"
        logs = tmp_db_store.get_logs(result["investigation_id"])
        assert any(l.action == "strategic_pivot_planned" for l in logs)
        assert any(l.action == "strategic_pivot_dispatched" for l in logs)

    def test_orchestrator_stops_before_dispatch_when_tool_budget_is_exhausted(
        self, monkeypatch, tmp_db_store
    ):
        cfg = dataclasses.replace(
            _reasoning_cfg(mode="rule"),
            execution_budget=ExecutionBudgetConfig(
                max_tool_calls_per_round=1,
                max_total_tool_calls=1,
            ),
        )
        monkeypatch.setattr("app.agents.orchestrator.get_config", lambda: cfg)
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            tool_calls_used=1,
            verdict="unknown",
        ))
        assert result["phase"] == OrchestratorPhase.terminal.value
        assert result["stop_reason"] == "source_exhausted"

    def test_pivot_plan_empty_and_not_computed_when_disabled(
        self, tmp_db_store, monkeypatch
    ):
        # Reviewer P1-2: enabled=False must set pivot_plan=[] WITHOUT running the filter
        # computation. The harness is "not invoked," not just "silent." Even if
        # pivot_candidates is non-empty (somehow injected), the plan must stay empty.
        monkeypatch.setattr(
            "app.agents.orchestrator.get_config",
            lambda: self._enabled_cfg(enabled=False),
        )
        result = make_orchestrator_node(tmp_db_store)(self._state_with_candidates())
        assert result["pivot_plan"] == []  # NOT just "no log" — must be []
        logs = tmp_db_store.get_logs(result["investigation_id"])
        assert not any(l.action == "strategic_pivot_planned" for l in logs)

    def test_pivot_never_dispatches_past_executor_budget(self, tmp_db_store, monkeypatch):
        monkeypatch.setattr("app.agents.orchestrator.get_config", lambda: self._enabled_cfg())

        result = make_orchestrator_node(tmp_db_store)(
            self._state_with_candidates(iteration=3)
        )
        assert result["stop_reason"] == "max_iterations"
        assert result["strategic_pivot_history"] == []
        assert not any(
            l.action == "strategic_pivot_dispatched"
            for l in tmp_db_store.get_logs(result["investigation_id"])
        )

    def test_no_surviving_candidates_no_log(self, tmp_db_store, monkeypatch):
        # group_size=2 in the fixture > max_entities_per_attribute=1 -> excluded by gate 1
        monkeypatch.setattr(
            "app.agents.orchestrator.get_config",
            lambda: self._enabled_cfg(max_entities_per_attribute=1),
        )

        result = make_orchestrator_node(tmp_db_store)(self._state_with_candidates())
        assert result["pivot_plan"] == []
        logs = tmp_db_store.get_logs(result["investigation_id"])
        assert not any(l.action == "strategic_pivot_planned" for l in logs)

    def test_history_dedup_blocks_cosmetic_target_variant(self, tmp_db_store, monkeypatch):
        monkeypatch.setattr("app.agents.orchestrator.get_config", lambda: self._enabled_cfg())
        result = make_orchestrator_node(tmp_db_store)(self._state_with_candidates(
            pivot_candidates=[
                {"relation": "same_otx_pulse", "candidate_value": "EXAMPLE.com.",
                 "candidate_type": "domain", "source": "otx", "group_size": 1,
                 "context": {}},
            ],
        ))
        assert result["phase"] == OrchestratorPhase.terminal.value
        assert result["strategic_pivot_history"] == []

    def test_duplicate_raw_candidate_does_not_hide_next_candidate(
        self, tmp_db_store, monkeypatch
    ):
        monkeypatch.setattr(
            "app.agents.orchestrator.get_config",
            lambda: self._enabled_cfg(max_total=3),
        )
        existing = {
            "target": "9.9.9.9", "target_type": "ip", "scope": "strategic_pivot",
            "pivot_relation": "same_otx_pulse", "pivot_source": "otx",
            "derived_from": "example.com", "pivot_depth": 1,
        }
        result = make_orchestrator_node(tmp_db_store)(self._state_with_candidates(
            pivot_plan=[existing],
            pivot_candidates=[
                {"relation": "same_otx_pulse", "candidate_value": "9.9.9.9",
                 "candidate_type": "ip", "source": "otx", "group_size": 1,
                 "context": {}},
                {"relation": "same_otx_pulse", "candidate_value": "8.8.8.8",
                 "candidate_type": "ip", "source": "otx", "group_size": 2,
                 "context": {}},
            ],
        ))
        assert result["current_subgoal"]["target"] == "9.9.9.9"
        assert [item["target"] for item in result["pivot_plan"]] == ["8.8.8.8"]


class TestOrchestratorT85:
    """L4 T8.5: uncertain-report field producer, patched in _finalize_terminal."""

    def _uncertain_state(self, **overrides) -> SupervisorState:
        s = _state(
            phase=OrchestratorPhase.after_reasoning.value,
            iteration=1,
            evidence_count=2,
            prev_evidence_count=0,   # -> no_further_leads gate (not no_new_evidence)
            next_actions=[],
            verdict="unknown",       # -> resolve_terminal_status: uncertain
            report=dict(_MINIMAL_REPORT_DICT),
        )
        s.update(overrides)  # type: ignore[typeddict-item]
        return s

    def test_no_evidence_gathered(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(self._uncertain_state(
            evidence_summaries=[],
        ))
        assert result["status"] == "uncertain"
        report = tmp_db_store.get_report(result["investigation_id"])
        assert report is not None
        assert report.uncertainty_reason == "no_evidence_gathered"
        assert report.successful_sources == []
        assert report.failed_sources == []

    def test_no_evidence_gathered_when_all_rows_errored(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(self._uncertain_state(
            evidence_summaries=[
                {"source": "dns", "error": "timeout", "source_verdict": "unknown",
                 "source_score": None},
            ],
        ))
        report = tmp_db_store.get_report(result["investigation_id"])
        assert report is not None
        assert report.uncertainty_reason == "no_evidence_gathered"
        assert report.failed_sources == ["dns"]

    def test_conflicting_evidence(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(self._uncertain_state(
            evidence_summaries=[
                {"source": "abuseipdb", "error": None,
                 "source_verdict": "malicious", "source_score": 0.6},
                {"source": "virustotal", "error": None,
                 "source_verdict": "benign", "source_score": 0.0},
            ],
        ))
        report = tmp_db_store.get_report(result["investigation_id"])
        assert report is not None
        assert report.uncertainty_reason == "conflicting_evidence"
        assert report.successful_sources == ["abuseipdb", "virustotal"]

    def test_inconclusive(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(self._uncertain_state(
            evidence_summaries=[
                {"source": "abuseipdb", "error": None,
                 "source_verdict": "unknown", "source_score": 0.0},
                {"source": "dns", "error": None,
                 "source_verdict": "unknown", "source_score": None},
            ],
        ))
        report = tmp_db_store.get_report(result["investigation_id"])
        assert report is not None
        assert report.uncertainty_reason == "inconclusive"
        assert report.successful_sources == ["abuseipdb", "dns"]

    def test_missing_capabilities_carries_through_from_state(self, tmp_db_store):
        # missing_capabilities is Executor-computed (needs registry); Orchestrator just
        # reads it verbatim out of state — never re-derives "what was planned" itself.
        result = make_orchestrator_node(tmp_db_store)(self._uncertain_state(
            evidence_summaries=[],
            missing_capabilities=["virustotal", "otx"],
        ))
        report = tmp_db_store.get_report(result["investigation_id"])
        assert report is not None
        assert report.missing_capabilities == ["virustotal", "otx"]

    def test_completed_report_does_not_get_uncertain_fields_filled(self, tmp_db_store):
        # "不应做": a completed (decisive) report must NOT have these forced — they stay
        # at ReportContent defaults.
        result = make_orchestrator_node(tmp_db_store)(self._uncertain_state(
            verdict="malicious",
            evidence_summaries=[
                {"source": "abuseipdb", "error": None,
                 "source_verdict": "malicious", "source_score": 0.8},
            ],
            report={**_MINIMAL_REPORT_DICT, "verdict": "malicious"},
        ))
        assert result["status"] == "completed"
        report = tmp_db_store.get_report(result["investigation_id"])
        assert report is not None
        assert report.uncertainty_reason is None
        assert report.successful_sources == ["abuseipdb"]
        assert report.failed_sources == []
        assert report.missing_capabilities == []


# ---------------------------------------------------------------------------
# Helpers shared by TestExecutor
# ---------------------------------------------------------------------------

INV_ID = "exec-inv-1"


def _domain_state() -> SupervisorState:
    s = make_initial_state("example.com", IndicatorType.domain, INV_ID, 3)
    s["current_subgoal"] = {"target": "example.com", "target_type": "domain", "scope": "enrich"}
    return s


def _ip_state() -> SupervisorState:
    s = make_initial_state("1.2.3.4", IndicatorType.ip, INV_ID, 3)
    s["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip", "scope": "enrich"}
    return s


def _url_state() -> SupervisorState:
    url = "https://sub.example.com/path?x=1"
    s = make_initial_state(url, IndicatorType.url, INV_ID, 3)
    s["current_subgoal"] = {"target": url, "target_type": "url", "scope": "enrich"}
    return s


class TestExecutor:

    def test_executor_enforces_round_and_total_tool_call_budget(
        self, monkeypatch, tmp_db_store, mock_registry, mock_fetchers
    ):
        cfg = dataclasses.replace(
            _reasoning_cfg(),
            execution_budget=ExecutionBudgetConfig(
                max_tool_calls_per_round=1,
                max_total_tool_calls=1,
            ),
        )
        monkeypatch.setattr("app.agents.executor.get_config", lambda: cfg)
        result = make_executor_node(tmp_db_store, mock_registry)(_domain_state())

        assert result["tool_calls_used"] == 1
        logs = tmp_db_store.get_logs(INV_ID)
        budget_skips = [
            json.loads(log.detail)
            for log in logs
            if log.action == "skipped"
            and json.loads(log.detail).get("skip_reason") == "budget_exhausted"
        ]
        assert budget_skips
        completed = next(log for log in logs if log.action == "execution_completed")
        assert json.loads(completed.detail)["tool_calls_remaining_total"] == 0

    def test_executor_rejects_exhausted_iteration_budget_before_tool_call(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        from app.agents.executor import ExecutionContractError

        state = _domain_state()
        state["iteration"] = state["max_iterations"]
        with pytest.raises(ExecutionContractError, match="budget is exhausted"):
            make_executor_node(tmp_db_store, mock_registry)(state)
        assert tmp_db_store.get_evidence(INV_ID) == []

    def test_executor_rejects_enrich_target_outside_subgoal_scope(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        from app.agents.executor import ExecutionContractError

        state = _domain_state()
        assert state["current_subgoal"] is not None
        state["current_subgoal"]["target"] = "other.example"
        with pytest.raises(ExecutionContractError, match="primary investigation"):
            make_executor_node(tmp_db_store, mock_registry)(state)

    def test_executor_persists_execution_contract_and_completion_manifest(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        make_executor_node(tmp_db_store, mock_registry)(_domain_state())
        logs = tmp_db_store.get_logs(INV_ID)
        contract = next(log for log in logs if log.action == "execution_contract")
        completed = next(log for log in logs if log.action == "execution_completed")

        contract_detail = json.loads(contract.detail)
        completed_detail = json.loads(completed.detail)
        assert contract_detail["subgoal"]["target"] == "example.com"
        assert contract_detail["budget"]["remaining_iterations"] == 3
        assert completed_detail["evidence_ids"]
        assert completed_detail["budget_remaining_after_round"] == 2

    def test_executor_self_selects_and_queries(self, tmp_db_store, mock_registry, mock_fetchers):
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())
        # Phase sets completion signal
        assert result["phase"] == OrchestratorPhase.after_executor.value
        # evidence_count increased (dns+whois for domain, dns+whois for pivot IP)
        assert result["evidence_count"] >= 2
        # No raw_data key in any summary
        for s in result["evidence_summaries"]:
            assert "raw_data" not in s
        # queried_sources must be list[list[str]] — no Source enum objects
        assert all(isinstance(row[0], str) for row in result["queried_sources"])

    def test_executor_performs_local_pivot(self, tmp_db_store, mock_registry, mock_fetchers):
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())
        # Pivot evidence: derived_from == "example.com"
        pivot_evidence = [
            e for e in tmp_db_store.get_evidence(INV_ID)
            if e.derived_from == "example.com"
        ]
        assert len(pivot_evidence) >= 1
        # executor_report reflects the pivot
        assert result["executor_report"]["local_pivot_performed"] is True

    def test_executor_sets_pivot_fields(self, tmp_db_store, mock_registry, mock_fetchers):
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())
        assert result["pivot_done"] is True
        assert result["pivot_ip"] == "1.2.3.4"
        assert result["executor_report"]["local_pivot_performed"] is True
        assert result["executor_report"]["pivot_target"] == "1.2.3.4"

    def test_executor_ip_target_no_local_pivot(self, tmp_db_store, mock_registry, mock_fetchers):
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_ip_state())
        assert result["pivot_done"] is False
        assert result["pivot_ip"] is None
        assert result["executor_report"]["local_pivot_performed"] is False

    def test_executor_url_pivots_to_host(self, tmp_db_store, mock_registry, mock_fetchers):
        # L4 Plan B / C-18: a url indicator enriches its HOST via local pivot — evidence on
        # the host carries derived_from == the URL, and a url→host local_pivot log is written.
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_url_state())
        assert result["executor_report"]["local_pivot_performed"] is True
        assert result["pivot_ip"] == "sub.example.com"   # the extracted host
        pivot_evidence = [
            e for e in tmp_db_store.get_evidence(INV_ID)
            if e.derived_from == "https://sub.example.com/path?x=1"
        ]
        assert len(pivot_evidence) >= 1
        logs = tmp_db_store.get_logs(INV_ID)
        pivot_logs = [l for l in logs if l.component == "executor" and l.action == "local_pivot"]
        assert pivot_logs and "url→domain sub.example.com" in pivot_logs[0].detail

    def test_executor_writes_start_and_local_pivot_logs(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        node = make_executor_node(tmp_db_store, mock_registry)
        node(_domain_state())
        logs = tmp_db_store.get_logs(INV_ID)
        assert any(l.component == "executor" and l.action == "start" for l in logs)
        assert any(l.component == "executor" and l.action == "local_pivot" for l in logs)

    def test_executor_skips_disabled_source(self, tmp_db_store, mock_fetchers):
        # Registry that returns an explicitly disabled source alongside enabled ones.
        class _DisabledRegistry:
            def plan_for(self, indicator_type: IndicatorType) -> SourcePlan:
                return SourcePlan(
                    indicator="", type=indicator_type,
                    sources=[Source.dns, Source.abuseipdb],  # abuseipdb not in fake FETCHERS
                )

            def config_for(self, source: Source) -> SourceConfig:
                if source == Source.abuseipdb:
                    return SourceConfig(
                        name="abuseipdb", tier=2,
                        supported_types=["ip", "domain"],
                        requires_key=False, enabled=False, timeout=5,
                    )
                return SourceConfig(
                    name=source.value, tier=1,
                    supported_types=["domain", "ip"],
                    requires_key=False, enabled=True, timeout=5,
                )

        node = make_executor_node(tmp_db_store, _DisabledRegistry())
        result = node(_domain_state())
        logs = tmp_db_store.get_logs(INV_ID)
        skipped = [l for l in logs if l.action == "skipped" and l.component == "abuseipdb"]
        assert len(skipped) >= 1
        # evidence_count only counts fetched rows, not skips
        assert result["executor_report"]["new_evidence_count"] < 4

    def test_executor_deduplication(self, tmp_db_store, mock_registry, mock_fetchers):
        # Pre-populate queried_sources so dns/example.com is already known.
        state = _domain_state()
        state["queried_sources"] = [["dns", "example.com"]]
        node = make_executor_node(tmp_db_store, mock_registry)
        node(state)
        logs = tmp_db_store.get_logs(INV_ID)
        # The duplicate dns+example.com must appear as skipped, not queried
        skipped = [
            l for l in logs
            if l.action == "skipped" and l.component == "dns"
        ]
        assert len(skipped) >= 1

    def test_skip_logs_carry_structured_skip_reason(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # Reviewer #4: skip logs must be machine-checkable (skip_reason), not free text.
        state = _domain_state()
        state["queried_sources"] = [["dns", "example.com"]]
        node = make_executor_node(tmp_db_store, mock_registry)
        node(state)
        logs = tmp_db_store.get_logs(INV_ID)
        dup = [l for l in logs if l.action == "skipped" and l.component == "dns"][0]
        assert json.loads(dup.detail)["skip_reason"] == "duplicate"

    def test_skip_log_disabled_has_structured_skip_reason(
        self, tmp_db_store, mock_fetchers
    ):
        class _DisabledRegistry:
            def plan_for(self, indicator_type: IndicatorType) -> SourcePlan:
                return SourcePlan(indicator="", type=indicator_type,
                                  sources=[Source.dns, Source.abuseipdb])

            def config_for(self, source: Source) -> SourceConfig:
                if source == Source.abuseipdb:
                    return SourceConfig(name="abuseipdb", tier=2,
                                         supported_types=["ip", "domain"],
                                         requires_key=False, enabled=False, timeout=5)
                return SourceConfig(name=source.value, tier=1,
                                    supported_types=["domain", "ip"],
                                    requires_key=False, enabled=True, timeout=5)

        node = make_executor_node(tmp_db_store, _DisabledRegistry())
        node(_domain_state())
        logs = tmp_db_store.get_logs(INV_ID)
        skipped = [l for l in logs if l.action == "skipped" and l.component == "abuseipdb"][0]
        assert json.loads(skipped.detail)["skip_reason"] == "disabled"

    def test_skip_log_no_key_has_structured_skip_reason(
        self, tmp_db_store, mock_fetchers, monkeypatch
    ):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        reg = _registry_with([
            _src("dns"),
            _src("virustotal", requires_key=True, api_key_env="VIRUSTOTAL_API_KEY"),
        ])
        node = make_executor_node(tmp_db_store, reg)
        node(_ip_state())
        logs = tmp_db_store.get_logs(INV_ID)
        skipped = [l for l in logs if l.action == "skipped" and l.component == "virustotal"][0]
        assert json.loads(skipped.detail)["skip_reason"] == "no_key"

    def test_strict_replay_uses_keyed_snapshot_without_live_key(
        self, tmp_db_store, mock_fetchers, monkeypatch
    ):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        reg = _registry_with([
            _src("dns"),
            _src("virustotal", requires_key=True, api_key_env="VIRUSTOTAL_API_KEY"),
        ])
        cached = Evidence(
            investigation_id="capture",
            source=Source.virustotal,
            normalized={
                "record_status": "records_found",
                "signal": {
                    "source_score": 0.0,
                    "source_verdict": "unknown",
                    "signal_time": None,
                    "categories": [],
                },
            },
        )
        tmp_db_store.save_cached_response(Source.virustotal, "1.2.3.4", cached, 3600)
        mock_fetchers[Source.virustotal] = object()
        node = make_executor_node(tmp_db_store, reg)
        with strict_replay():
            result = node(_ip_state())
        assert any(
            item["source"] == "virustotal"
            and item["normalized"]["_reliability"]["from_cache"] is True
            for item in result["evidence_summaries"]
        )
        assert not any(
            log.component == "virustotal"
            and log.action == "skipped"
            and json.loads(log.detail).get("skip_reason") == "no_key"
            for log in tmp_db_store.get_logs(INV_ID)
        )

    def test_skip_log_no_fetcher_has_structured_skip_reason(
        self, tmp_db_store, mock_fetchers
    ):
        # mock_fetchers only provides dns/whois — abuseipdb is enabled+no-key-required in the
        # registry but absent from FETCHERS, the "fetcher not implemented yet" case.
        reg = _registry_with([_src("dns"), _src("abuseipdb")])
        node = make_executor_node(tmp_db_store, reg)
        node(_ip_state())
        logs = tmp_db_store.get_logs(INV_ID)
        skipped = [l for l in logs if l.action == "skipped" and l.component == "abuseipdb"][0]
        assert json.loads(skipped.detail)["skip_reason"] == "no_fetcher"

    # ------------------------------------------------------------------
    # L4 T4a: narrow-scope subgoal (subgoal.sources)
    # ------------------------------------------------------------------

    def test_narrow_subgoal_queries_only_specified_sources(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # mock_registry's plan is [dns, whois]; subgoal narrows it to just "whois".
        state = _domain_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = ["whois"]
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(state)
        sources = {s["source"] for s in result["evidence_summaries"]}
        assert sources == {"whois"}

    def test_narrow_subgoal_dns_only_does_not_fan_out_to_local_pivot(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # Reviewer P1: narrowing to ["dns"] must mean EXACTLY dns(example.com) is queried —
        # DNS resolving an A record must NOT trigger Phase B's full ip-plan pivot fan-out
        # (which would silently add dns/whois on the pivoted IP, violating "only these").
        state = _domain_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = ["dns"]
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(state)
        assert [
            (s["source"], s["entity_value"]) for s in result["evidence_summaries"]
        ] == [("dns", "example.com")]
        assert result["executor_report"]["new_evidence_count"] == 1
        assert result["pivot_done"] is False

    def test_narrow_subgoal_missing_sources_key_runs_full_plan(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # No "sources" key at all -> unchanged L2a behavior: full plan runs (incl. pivot).
        state = _domain_state()
        sub = state["current_subgoal"]
        assert sub is not None
        assert "sources" not in sub
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(state)
        sources = {s["source"] for s in result["evidence_summaries"]}
        assert sources == {"dns", "whois"}

    def test_narrow_subgoal_explicit_empty_sources_is_zero_new_evidence_not_full_plan(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # `sources: []` (explicit empty) must NOT be read as falsy-and-therefore-full-plan.
        state = _domain_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = []
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(state)
        assert result["evidence_summaries"] == []
        assert result["executor_report"]["new_evidence_count"] == 0

    def test_narrow_subgoal_unplanned_source_is_skipped_and_logged(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # "shodan" is not in mock_registry's plan for this target type -> resolved but
        # rejected at the plan-membership check, not silently ignored.
        state = _domain_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = ["shodan"]
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(state)
        assert result["evidence_summaries"] == []
        logs = tmp_db_store.get_logs(INV_ID)
        skipped = [l for l in logs if l.action == "skipped" and l.component == "shodan"]
        assert skipped
        assert json.loads(skipped[0].detail)["skip_reason"] == "unplanned"

    def test_narrow_subgoal_unknown_source_name_is_skipped_and_logged(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # A string that isn't a valid Source enum value at all (not just out-of-plan).
        state = _domain_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = ["not_a_real_source"]
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(state)
        assert result["evidence_summaries"] == []
        logs = tmp_db_store.get_logs(INV_ID)
        skipped = [
            l for l in logs
            if l.action == "skipped" and l.component == "not_a_real_source"
        ]
        assert skipped
        assert json.loads(skipped[0].detail)["skip_reason"] == "unplanned"

    def test_narrow_subgoal_non_list_sources_raises(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # subgoal["sources"] is an internal Orchestrator->Executor contract (always a
        # list[str]); a wrong type here is a programming error and must fail loud, not
        # silently iterate characters (a bare string) or crash deep in a for-loop (None).
        state = _domain_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = "dns"  # str, not list[str]
        node = make_executor_node(tmp_db_store, mock_registry)
        with pytest.raises(TypeError, match="sources"):
            node(state)

    def test_executor_fetcher_exception_no_crash(
        self, tmp_db_store, mock_registry, monkeypatch
    ):
        # Replace dns fetcher with one that raises; node must not propagate the exception.
        class _BoomFetcher:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                raise RuntimeError("simulated network failure")

        import app.agents.executor as exe_mod
        fake = {Source.dns: _BoomFetcher(), Source.whois: mock_registry.plan_for}
        monkeypatch.setattr(exe_mod, "FETCHERS", {Source.dns: _BoomFetcher()})

        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())  # must not raise
        # The failed dns fetch produces an evidence row with error set
        evidence = tmp_db_store.get_evidence(INV_ID)
        dns_ev = [e for e in evidence if e.source == Source.dns]
        assert len(dns_ev) >= 1
        assert dns_ev[0].error is not None
        assert result["phase"] == OrchestratorPhase.after_executor.value
        # L4 T4b: Executor's own defensive backstop (the fetcher itself raised, bypassing
        # its own internal try/except) still classifies error_kind, surfaced in the
        # IN-MEMORY D3a summary. NOT on the DB-roundtripped Evidence — error_kind is
        # deliberately not persisted (D-e/T4b: a single in-memory pass is enough, no
        # DB column needed yet — see L4_任务拆解.md T4b), so re-fetching from the store
        # correctly comes back None; only result["evidence_summaries"] carries it.
        dns_summary = next(s for s in result["evidence_summaries"] if s["source"] == "dns")
        assert dns_summary["error_kind"] == "unknown"  # plain RuntimeError, no HTTP/timeout shape

    def test_evidence_count_all_error_round_does_not_increment(
        self, tmp_db_store, mock_registry, monkeypatch
    ):
        # L4 T2: an all-error round must leave evidence_count unchanged.
        class _BoomFetcher:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                raise RuntimeError("simulated network failure")

        import app.agents.executor as exe_mod
        monkeypatch.setattr(
            exe_mod, "FETCHERS",
            {Source.dns: _BoomFetcher(), Source.whois: _BoomFetcher()},
        )
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())
        assert result["evidence_count"] == 0
        assert result["prev_evidence_count"] == 0
        # The error rows are still persisted/logged, just not counted.
        evidence = tmp_db_store.get_evidence(INV_ID)
        assert len(evidence) == 2
        assert all(e.error is not None for e in evidence)

    def test_evidence_count_successful_empty_result_counts(
        self, tmp_db_store, mock_registry, monkeypatch
    ):
        # L4 T2: a successful-but-empty result (e.g. AbuseIPDB score 0) is a real answer
        # and DOES count, unlike an error row.
        class _EmptySuccessFetcher:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id,
                    source=Source.dns,
                    normalized={"a_records": [],
                                "signal": {"source_score": None, "source_verdict": "unknown",
                                           "signal_time": None, "categories": []}},
                )

        import app.agents.executor as exe_mod
        monkeypatch.setattr(exe_mod, "FETCHERS", {Source.dns: _EmptySuccessFetcher()})
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_ip_state())
        assert result["evidence_count"] == 1

    def test_evidence_count_mixed_round_counts_only_successes(
        self, tmp_db_store, mock_registry, monkeypatch
    ):
        # L4 T2: one error + one success in the same round -> count reflects only the success.
        class _BoomFetcher:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                raise RuntimeError("simulated network failure")

        class _OkFetcher:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id,
                    source=Source.whois,
                    normalized={"registrar": "x",
                                "signal": {"source_score": None, "source_verdict": "unknown",
                                           "signal_time": None, "categories": []}},
                )

        import app.agents.executor as exe_mod
        monkeypatch.setattr(
            exe_mod, "FETCHERS",
            {Source.dns: _BoomFetcher(), Source.whois: _OkFetcher()},
        )
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())
        assert result["evidence_count"] == 1

    def test_prev_evidence_count_snapshotted_before_increment(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # L4 T2/R1': prev_evidence_count must reflect the count BEFORE this round's additions.
        state = _domain_state()
        state["evidence_count"] = 5
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(state)
        assert result["prev_evidence_count"] == 5
        assert result["evidence_count"] == 5 + result["executor_report"]["new_evidence_count"]


# ---------------------------------------------------------------------------
# T2 tests: D3a summary shape, signal persistence, coverage scalars
# ---------------------------------------------------------------------------


def _src(
    name: str,
    *,
    enabled: bool = True,
    requires_key: bool = False,
    api_key_env: str | None = None,
) -> SourceConfig:
    return SourceConfig(
        name=name, tier=1, supported_types=["ip", "domain"],
        requires_key=requires_key, enabled=enabled, timeout=5,
        api_key_env=api_key_env,
    )


def _registry_with(configs: list[SourceConfig]):
    """Lightweight registry stub from an explicit list of SourceConfigs."""
    from app.models import SourcePlan

    class _R:
        def __init__(self) -> None:
            self._cfgs = {Source(c.name): c for c in configs}

        def plan_for(self, t: IndicatorType) -> SourcePlan:
            return SourcePlan(indicator="", type=t, sources=list(self._cfgs))

        def config_for(self, source: Source) -> SourceConfig:
            return self._cfgs[source]

        @property
        def source_names(self) -> list[str]:
            return [s.value for s in self._cfgs]

    return _R()


class TestExecutorT2:

    def test_executor_summary_is_d3a_shaped(self, tmp_db_store, mock_registry, mock_fetchers):
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())
        s = result["evidence_summaries"][0]
        for key in ("evidence_id", "source", "source_score", "source_verdict", "signal_time",
                    "categories", "entity_type", "entity_value", "entity_role"):
            assert key in s, f"D3a field {key!r} missing from summary"
        # context source: no maliciousness signal
        assert s["source_score"] is None
        assert s["signal_time"] is None
        assert s["entity_role"] in ("primary", "pivot")

    def test_executor_appends_structured_source_observed_log(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        node = make_executor_node(tmp_db_store, mock_registry)
        node(_ip_state())

        logs = tmp_db_store.get_logs(INV_ID)
        observed = [l for l in logs if l.action == "source_observed"]
        assert observed, "successful evidence should append a structured observation log"

        payload = json.loads(observed[0].detail)
        assert payload["kind"] == "source_observed"
        assert payload["source"] == observed[0].component
        assert payload["evidence_id"]
        assert payload["entity_value"] == "1.2.3.4"
        assert "summary" in payload
        assert any(l.action == "queried" for l in logs), "legacy queried log must remain"

    def test_executor_appends_structured_source_query_started_log(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        node = make_executor_node(tmp_db_store, mock_registry)
        node(_ip_state())

        logs = tmp_db_store.get_logs(INV_ID)
        started = [l for l in logs if l.action == "source_query_started"]
        assert started, "callable sources should log before fetcher execution"

        payload = json.loads(started[0].detail)
        assert payload["kind"] == "source_query_started"
        assert payload["source"] == started[0].component
        assert payload["target"] == "1.2.3.4"
        assert payload["entity_type"] == "ip"
        assert payload["entity_role"] == "primary"
        assert "summary" in payload
        assert [l.action for l in logs].index("source_query_started") < [
            l.action for l in logs
        ].index("queried")

    def test_d3a_signal_is_persisted_in_evidence_normalized(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # P1 fix: signal must survive in DB, not only in transient state.
        node = make_executor_node(tmp_db_store, mock_registry)
        node(_domain_state())
        ev = tmp_db_store.get_evidence(INV_ID)[0]
        sig = ev.normalized["signal"]
        for key in ("source_score", "source_verdict", "signal_time", "categories",
                    "entity_type", "entity_value", "entity_role"):
            assert key in sig, f"D3a signal key {key!r} not persisted in Evidence.normalized"

    def test_entity_role_primary_for_direct_target(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_ip_state())
        primary = [s for s in result["evidence_summaries"] if s.get("entity_role") == "primary"]
        assert len(primary) > 0

    def test_entity_role_pivot_for_pivoted_ip(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # domain → DNS resolves → IP queries are pivot
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())
        pivot = [s for s in result["evidence_summaries"] if s.get("entity_role") == "pivot"]
        assert len(pivot) > 0, "No pivot summaries produced after domain→IP local pivot"

    def test_executor_writes_coverage_scalars(
        self, tmp_db_store, mock_registry, mock_fetchers
    ):
        # dns + whois both enabled, no key required → eligible = 2, both succeed
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_domain_state())
        assert result["eligible_source_count"] >= 1
        assert 0.0 <= result["source_coverage"] <= 1.0
        assert result["successful_source_count"] <= result["eligible_source_count"]
        # dns/whois are context sources → successful_verdict_capable_count stays 0
        assert result["successful_verdict_capable_count"] == 0

    def test_coverage_excludes_key_gated_source_without_key(
        self, tmp_db_store, mock_fetchers, monkeypatch
    ):
        # virustotal requires a key; without one it is not callable → excluded from denominator.
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        reg = _registry_with([
            _src("dns"),
            _src("whois"),
            _src("virustotal", requires_key=True, api_key_env="VIRUSTOTAL_API_KEY"),
            # VIRUSTOTAL_API_KEY is NOT set → not callable
        ])
        node = make_executor_node(tmp_db_store, reg)
        result = node(_ip_state())
        assert result["eligible_source_count"] == 2          # dns + whois only
        assert "virustotal" not in {s["source"] for s in result["evidence_summaries"]}

    def test_available_source_names_is_plan_intersect_callable(
        self, tmp_db_store, mock_fetchers, monkeypatch
    ):
        # L4 T3: available_source_names must be EXACTLY plan_for(type) ∩ is_callable() —
        # not the full plan (would recommend a key-gated, unreachable source) and not some
        # broader "globally callable" set (would recommend a source outside this plan).
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        reg = _registry_with([
            _src("dns"),
            _src("whois"),
            _src("virustotal", requires_key=True, api_key_env="VIRUSTOTAL_API_KEY"),
            # VIRUSTOTAL_API_KEY is NOT set → in the plan, but not callable
        ])
        node = make_executor_node(tmp_db_store, reg)
        result = node(_ip_state())
        assert result["available_source_names"] == ["dns", "whois"]
        assert "virustotal" not in result["available_source_names"]
        # L4 T8.5: virustotal is in the plan but not callable -> missing_capabilities.
        assert result["missing_capabilities"] == ["virustotal"]

    def test_planned_source_with_no_fetcher_is_not_eligible(
        self, tmp_db_store, mock_fetchers
    ):
        # Reviewer P1: a source can be enabled + key-available (is_callable()=True) but
        # still have no fetcher wired into dispatch.py (e.g. built but not registered, or
        # genuinely missing). It must NOT leak into available_source_names (Reasoning
        # would recommend a dead end) and MUST show up in missing_capabilities (a real
        # system capability gap, not just a config gate).
        reg = _registry_with([
            _src("dns"),       # has a fetcher (mock_fetchers)
            _src("abuseipdb"), # enabled, no key required, but NOT in mock_fetchers
        ])
        node = make_executor_node(tmp_db_store, reg)
        result = node(_ip_state())
        assert result["available_source_names"] == ["dns"]
        assert "abuseipdb" not in result["available_source_names"]
        assert result["missing_capabilities"] == ["abuseipdb"]

    def test_pivot_candidates_empty_by_default(self, tmp_db_store, mock_registry, mock_fetchers):
        # L4 T10: cfg.pivot.enabled is False by default -> no extraction attempted at all,
        # regardless of which sources were queried.
        node = make_executor_node(tmp_db_store, mock_registry)
        result = node(_ip_state())
        assert result["pivot_candidates"] == []

    def test_executor_extracts_pivot_candidates_when_enabled(self, tmp_db_store, monkeypatch):
        import app.agents.executor as exe_mod
        import app.osint.otx as otx_mod
        from app.core.config import PivotConfig

        fixtures = Path(__file__).parent / "fixtures"
        otx_general = json.loads((fixtures / "otx_ip.json").read_text())
        pulse_detail = json.loads((fixtures / "otx_pulse_detail.json").read_text())

        class _FakeOTX:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id, source=Source.otx,
                    raw_data=otx_general,
                    normalized={"signal": {"source_score": 0.2, "source_verdict": "suspicious",
                                            "signal_time": None, "categories": []}},
                )

        monkeypatch.setattr(exe_mod, "FETCHERS", {Source.otx: _FakeOTX()})
        monkeypatch.setattr(otx_mod, "fetch_pulse_indicators", lambda pulse_id, **kw: pulse_detail)

        pivot_cfg = PivotConfig(
            enabled=True,
            allowed_relations=frozenset({"same_otx_pulse"}),
            max_entities_per_attribute=10,
            max_depth=1, max_breadth=3, max_total=5, exclude_shared_infra=True,
        )
        monkeypatch.setattr(
            exe_mod, "get_config",
            lambda: dataclasses.replace(_reasoning_cfg(), pivot=pivot_cfg),
        )

        reg = _registry_with([_src("otx")])
        node = make_executor_node(tmp_db_store, reg)
        result = node(_ip_state())

        assert result["pivot_candidates"]
        assert all(c["relation"] == "same_otx_pulse" for c in result["pivot_candidates"])
        assert all(c["source"] == "otx" for c in result["pivot_candidates"])

    def test_executor_pivot_extraction_respects_allowed_relations_whitelist(
        self, tmp_db_store, monkeypatch
    ):
        # virustotal is queryable but "passive_dns_recent" is NOT in allowed_relations ->
        # no extraction attempted (and no extra network call made).
        import app.agents.executor as exe_mod
        from app.core.config import PivotConfig

        class _FakeVT:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id, source=Source.virustotal,
                    raw_data={"data": {"attributes": {"last_analysis_stats": {}}}},
                    normalized={"signal": {"source_score": 0.0, "source_verdict": "unknown",
                                            "signal_time": None, "categories": []}},
                )

        monkeypatch.setattr(exe_mod, "FETCHERS", {Source.virustotal: _FakeVT()})

        pivot_cfg = PivotConfig(
            enabled=True, allowed_relations=frozenset(), max_entities_per_attribute=10,
            max_depth=1, max_breadth=3, max_total=5, exclude_shared_infra=True,
        )
        monkeypatch.setattr(
            exe_mod, "get_config",
            lambda: dataclasses.replace(_reasoning_cfg(), pivot=pivot_cfg),
        )

        reg = _registry_with([_src("virustotal")])
        node = make_executor_node(tmp_db_store, reg)
        result = node(_ip_state())
        assert result["pivot_candidates"] == []

    def test_executor_extracts_vt_passive_dns_candidates_when_enabled(
        self, tmp_db_store, monkeypatch
    ):
        # Reviewer P2: the VT positive-extraction path was never covered at the Executor
        # level (only OTX positive + VT whitelist-rejection) — exactly why the domain->IP
        # direction bug and the truncated group_size bug both slipped through.
        import app.agents.executor as exe_mod
        import app.osint.virustotal as vt_mod
        from app.core.config import PivotConfig

        fixtures = Path(__file__).parent / "fixtures"
        vt_resolutions = json.loads((fixtures / "vt_resolutions.json").read_text())

        class _FakeVT:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id, source=Source.virustotal,
                    raw_data={"data": {"attributes": {"last_analysis_stats": {}}}},
                    normalized={"signal": {"source_score": 0.0, "source_verdict": "unknown",
                                            "signal_time": None, "categories": []}},
                )

        monkeypatch.setattr(exe_mod, "FETCHERS", {Source.virustotal: _FakeVT()})
        monkeypatch.setattr(vt_mod, "fetch_resolutions", lambda indicator, **kw: vt_resolutions)

        pivot_cfg = PivotConfig(
            enabled=True,
            allowed_relations=frozenset({"passive_dns_recent"}),
            max_entities_per_attribute=10,
            max_depth=1, max_breadth=3, max_total=5, exclude_shared_infra=True,
        )
        monkeypatch.setattr(
            exe_mod, "get_config",
            lambda: dataclasses.replace(_reasoning_cfg(), pivot=pivot_cfg),
        )

        reg = _registry_with([_src("virustotal")])
        node = make_executor_node(tmp_db_store, reg)
        result = node(_ip_state())

        assert result["pivot_candidates"]
        assert all(c["relation"] == "passive_dns_recent" for c in result["pivot_candidates"])
        assert all(c["candidate_type"] == "domain" for c in result["pivot_candidates"])
        # Direction correctness (P1): IP origin -> candidates are the resolved domains,
        # never the origin IP itself.
        assert all(
            c["candidate_value"] != "1.2.3.4" for c in result["pivot_candidates"]
        )
        logs = tmp_db_store.get_logs(result["investigation_id"])
        extracted_logs = [l for l in logs if l.action == "pivot_candidates_extracted"]
        assert extracted_logs
        assert json.loads(extracted_logs[0].detail)["relation"] == "passive_dns_recent"

    def test_coverage_stays_le_one_when_key_gated_source_callable(
        self, tmp_db_store, mock_fetchers_vc, monkeypatch
    ):
        # 🔴 fix: key-gated source WITH a key must be in BOTH numerator AND denominator.
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
        reg = _registry_with([
            _src("dns"),
            _src("whois"),
            _src("abuseipdb", requires_key=True, api_key_env="ABUSEIPDB_API_KEY"),
        ])
        node = make_executor_node(tmp_db_store, reg)
        result = node(_ip_state())
        assert result["eligible_source_count"] == 3          # abuseipdb now counted
        assert 0.0 <= result["source_coverage"] <= 1.0       # invariant holds
        assert result["successful_verdict_capable_count"] >= 1  # abuseipdb is vc

    def test_executor_raises_on_verdict_capable_adapter_missing_score(
        self, tmp_db_store, monkeypatch
    ):
        # 🔴 fix: vc adapter returning success with null source_score is a loud error.
        from app.agents.executor import AdapterContractError

        class _NoSignalFetcher:
            def fetch(self, value: str, inv_id: str) -> Evidence:
                return Evidence(
                    investigation_id=inv_id,
                    source=Source.abuseipdb,
                    normalized={"signal": {}},   # TI half missing — source_score is None
                )

        monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
        monkeypatch.setattr(
            "app.agents.executor.FETCHERS",
            {Source.abuseipdb: _NoSignalFetcher()},
        )
        reg = _registry_with([
            _src("abuseipdb", requires_key=True, api_key_env="ABUSEIPDB_API_KEY"),
        ])
        with pytest.raises(AdapterContractError):
            make_executor_node(tmp_db_store, reg)(_ip_state())

    def test_executor_fills_ti_half_for_adapter_without_signal(
        self, tmp_db_store, mock_registry, monkeypatch
    ):
        # P1: real adapters (dns, whois) don't write signal; Executor must fill TI half defaults.
        class _NoSignalFetcher:
            def fetch(self, value: str, inv_id: str) -> Evidence:
                # Mimics real DnsFetcher: no "signal" key in normalized.
                return Evidence(
                    investigation_id=inv_id,
                    source=Source.dns,
                    normalized={"a_records": ["1.2.3.4"], "resolves": True},
                )

        monkeypatch.setattr(
            "app.agents.executor.FETCHERS",
            {Source.dns: _NoSignalFetcher(), Source.whois: _NoSignalFetcher()},
        )
        result = make_executor_node(tmp_db_store, mock_registry)(_ip_state())
        s = result["evidence_summaries"][0]
        # Executor must supply all TI half defaults even when adapter didn't write signal.
        assert "source_score" in s
        assert "source_verdict" in s
        assert s["source_verdict"] == "unknown"
        assert "signal_time" in s
        assert "categories" in s and s["categories"] == []

    def test_executor_raises_on_directional_contradiction_adverse_score_zero(
        self, tmp_db_store, monkeypatch
    ):
        # P2: vc adapter emitting source_verdict="malicious" + source_score=0.0 is a sign-flip.
        from app.agents.executor import AdapterContractError

        class _MaliciousButZero:
            def fetch(self, value: str, inv_id: str) -> Evidence:
                return Evidence(
                    investigation_id=inv_id,
                    source=Source.abuseipdb,
                    normalized={"signal": {
                        "source_score": 0.0,
                        "source_verdict": "malicious",
                        "signal_time": None,
                        "categories": [],
                    }},
                )

        monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
        monkeypatch.setattr(
            "app.agents.executor.FETCHERS",
            {Source.abuseipdb: _MaliciousButZero()},
        )
        reg = _registry_with([_src("abuseipdb", requires_key=True, api_key_env="ABUSEIPDB_API_KEY")])
        with pytest.raises(AdapterContractError, match="contradicts source_score"):
            make_executor_node(tmp_db_store, reg)(_ip_state())

    def test_executor_raises_when_benign_from_non_benign_capable_source(
        self, tmp_db_store, monkeypatch
    ):
        # P2: benign_capable is empty in L3; any source returning source_verdict="benign" is a violation.
        from app.agents.executor import AdapterContractError

        class _BenignFetcher:
            def fetch(self, value: str, inv_id: str) -> Evidence:
                return Evidence(
                    investigation_id=inv_id,
                    source=Source.abuseipdb,
                    normalized={"signal": {
                        "source_score": 0.0,
                        "source_verdict": "benign",
                        "signal_time": None,
                        "categories": [],
                    }},
                )

        monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
        monkeypatch.setattr(
            "app.agents.executor.FETCHERS",
            {Source.abuseipdb: _BenignFetcher()},
        )
        reg = _registry_with([_src("abuseipdb", requires_key=True, api_key_env="ABUSEIPDB_API_KEY")])
        with pytest.raises(AdapterContractError, match="benign_capable allowlist"):
            make_executor_node(tmp_db_store, reg)(_ip_state())


class TestExecutorT12:
    """L4 T12: pivot_scope marker stamped by Executor on evidence summaries.
    Scorer/sufficiency exclusion is tested in test_reasoning_tools.py (pure function).
    These Executor-level tests verify the marker actually reaches evidence_summaries."""

    def test_strategic_pivot_subgoal_stamps_pivot_scope_strategic(
        self, tmp_db_store, monkeypatch
    ):
        # When Orchestrator dispatches a strategic_pivot subgoal, every summary produced
        # in that round must have pivot_scope="strategic".
        class _FakeAbuseIPDB:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id, source=Source.abuseipdb,
                    raw_data={}, normalized=dict(signal=dict(
                        source_score=0.5, source_verdict="suspicious",
                        signal_time=None, categories=[],
                    )),
                )

        monkeypatch.setattr("app.agents.executor.FETCHERS",
                            {Source.abuseipdb: _FakeAbuseIPDB()})
        reg = _registry_with([_src("abuseipdb", requires_key=False)])
        node = make_executor_node(tmp_db_store, reg)

        state = make_initial_state("1.2.3.4", IndicatorType.ip, "t12-inv", 3)
        # Simulate a strategic_pivot subgoal (what T11's build_pivot_subgoal would create)
        state["current_subgoal"] = {
            "target": "9.9.9.9", "target_type": "ip",
            "scope": "strategic_pivot",
            "pivot_relation": "same_otx_pulse", "pivot_source": "otx",
            "derived_from": "1.2.3.4", "pivot_depth": 1,
        }
        state["phase"] = OrchestratorPhase.after_executor.value

        result = node(state)

        assert result["evidence_summaries"], "Expected at least one summary"
        for s in result["evidence_summaries"]:
            assert s["pivot_scope"] == "strategic", (
                f"strategic_pivot subgoal must stamp pivot_scope='strategic', got {s['pivot_scope']!r}"
            )
            assert s["derived_from"] == "1.2.3.4"
        persisted = tmp_db_store.get_evidence("t12-inv")
        assert persisted[0].derived_from == "1.2.3.4"

    def test_strategic_domain_does_not_fan_out_or_extract_recursive_leads(
        self, tmp_db_store, monkeypatch
    ):
        class _FakeDns:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id,
                    source=Source.dns,
                    raw_data={"recursive_candidate_bait": True},
                    normalized={
                        "a_records": ["8.8.8.8"],
                        "signal": {
                            "source_score": None, "source_verdict": "unknown",
                            "signal_time": None, "categories": [],
                        },
                    },
                )

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.dns: _FakeDns()})
        node = make_executor_node(tmp_db_store, _registry_with([_src("dns")]))
        state = make_initial_state("origin.example", IndicatorType.domain, "t13-depth", 4)
        state["available_source_names"] = ["whois"]
        state["current_subgoal"] = {
            "target": "lead.example", "target_type": "domain",
            "scope": "strategic_pivot", "pivot_relation": "same_otx_pulse",
            "pivot_source": "otx", "derived_from": "origin.example", "pivot_depth": 1,
        }

        result = node(state)

        assert result["pivot_candidates"] == []
        assert result["pivot_done"] is False
        assert result["available_source_names"] == ["whois"]
        assert not any(
            log.action == "local_pivot" for log in tmp_db_store.get_logs("t13-depth")
        )

    def test_enrich_subgoal_leaves_pivot_scope_none(self, tmp_db_store, monkeypatch):
        class _FakeAbuseIPDB:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id, source=Source.abuseipdb,
                    raw_data={}, normalized=dict(signal=dict(
                        source_score=0.5, source_verdict="suspicious",
                        signal_time=None, categories=[],
                    )),
                )

        monkeypatch.setattr("app.agents.executor.FETCHERS",
                            {Source.abuseipdb: _FakeAbuseIPDB()})
        reg = _registry_with([_src("abuseipdb", requires_key=False)])
        node = make_executor_node(tmp_db_store, reg)

        state = make_initial_state("1.2.3.4", IndicatorType.ip, "t12-enrich-inv", 3)
        state["current_subgoal"] = {
            "target": "1.2.3.4", "target_type": "ip",
            "scope": "enrich", "sources": ["abuseipdb"],
        }
        result = node(state)

        assert result["evidence_summaries"]
        for s in result["evidence_summaries"]:
            assert s.get("pivot_scope") is None, (
                f"ordinary enrich subgoal must leave pivot_scope=None, got {s.get('pivot_scope')!r}"
            )


class TestExecutorT4c:
    """L4 T4c: D-e three-tier retry (transient/permanent/rate_limit), keyed off T4b's
    error_kind. All scenarios drive a real registry + fake fetcher through two
    Executor rounds (state carried over) to prove cross-round ledger behavior."""

    def _registry_one_source(self, name: str = "abuseipdb"):
        return _registry_with([_src(name, requires_key=False)])

    def test_transient_failure_retried_once_then_exhausted(self, tmp_db_store, monkeypatch):
        calls = {"n": 0}

        class _AlwaysTimeout:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                calls["n"] += 1
                raise TimeoutError("simulated")

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.abuseipdb: _AlwaysTimeout()})
        reg = self._registry_one_source()
        node = make_executor_node(tmp_db_store, reg)

        state = _ip_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = ["abuseipdb"]
        state = node(state)
        assert calls["n"] == 1  # round 1: attempted

        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state = node(state)
        assert calls["n"] == 2  # round 2: retried (cap=2, still eligible)

        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state = node(state)
        assert calls["n"] == 2  # round 3: exhausted, NOT attempted again
        logs = tmp_db_store.get_logs(state["investigation_id"])
        assert any(
            l.action == "skipped" and json.loads(l.detail)["skip_reason"] == "retry_exhausted"
            for l in logs
        )

    def test_permanent_failure_never_retried(self, tmp_db_store, monkeypatch):
        calls = {"n": 0}

        class _AlwaysInvalidKey:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                calls["n"] += 1
                raise urllib.error.HTTPError("https://example.test", 401, "msg", {}, None)  # type: ignore[arg-type]

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.abuseipdb: _AlwaysInvalidKey()})
        reg = self._registry_one_source()
        node = make_executor_node(tmp_db_store, reg)

        state = _ip_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = ["abuseipdb"]
        state = node(state)
        assert calls["n"] == 1  # round 1: attempted, fails permanently

        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state = node(state)
        assert calls["n"] == 1  # round 2: NEVER retried — permanent, cap=1 in effect immediately

    def test_rate_limit_does_not_burn_in_call_retry_and_sets_pending_flag(
        self, tmp_db_store, monkeypatch
    ):
        calls = {"n": 0}

        class _AlwaysRateLimited:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                calls["n"] += 1
                raise urllib.error.HTTPError("https://example.test", 429, "msg", {}, None)  # type: ignore[arg-type]

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.abuseipdb: _AlwaysRateLimited()})
        reg = self._registry_one_source()
        node = make_executor_node(tmp_db_store, reg)

        state = _ip_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = ["abuseipdb"]
        state = node(state)
        assert calls["n"] == 1
        assert state["has_pending_retryable"] is True  # round 1: still eligible next round

        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state = node(state)
        assert calls["n"] == 2  # round 2: retried (429 has its own cap, separate from transient)
        assert state["has_pending_retryable"] is False  # rl_cap=2 reached -> no longer pending

        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state = node(state)
        assert calls["n"] == 2  # round 3: exhausted, NOT attempted again
        logs = tmp_db_store.get_logs(state["investigation_id"])
        assert any(
            l.action == "skipped" and json.loads(l.detail)["skip_reason"] == "rate_limit_exhausted"
            for l in logs
        )

    def test_success_clears_pending_retryable_and_joins_dedup_ledger(
        self, tmp_db_store, monkeypatch
    ):
        calls = {"n": 0}

        class _FailThenSucceed:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise urllib.error.HTTPError("https://example.test", 429, "msg", {}, None)  # type: ignore[arg-type]
                return Evidence(
                    investigation_id=investigation_id, source=Source.abuseipdb,
                    normalized={"signal": {"source_score": 0.0, "source_verdict": "unknown",
                                            "signal_time": None, "categories": []}},
                )

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.abuseipdb: _FailThenSucceed()})
        reg = self._registry_one_source()
        node = make_executor_node(tmp_db_store, reg)

        state = _ip_state()
        sub = state["current_subgoal"]
        assert sub is not None
        sub["sources"] = ["abuseipdb"]
        state = node(state)
        assert state["has_pending_retryable"] is True

        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state = node(state)
        assert calls["n"] == 2
        assert state["has_pending_retryable"] is False  # resolved — no longer pending
        assert ["abuseipdb", "1.2.3.4"] in state["queried_sources"]  # joined the success ledger

        # Round 3: now a plain duplicate (success dedup), not a retry-exhaustion skip.
        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state = node(state)
        assert calls["n"] == 2  # not called again
        logs = tmp_db_store.get_logs(state["investigation_id"])
        last_skip = [l for l in logs if l.action == "skipped"][-1]
        assert json.loads(last_skip.detail)["skip_reason"] == "duplicate"

    def test_retry_key_normalizes_case_and_trailing_dot(self, tmp_db_store, monkeypatch):
        # Reviewer #6: "Example.COM." and "example.com" must collide on the same retry/
        # dedup key — cosmetic differences must not fragment the ledger.
        calls = {"n": 0}

        class _AlwaysTimeout:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                calls["n"] += 1
                raise TimeoutError("simulated")

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.dns: _AlwaysTimeout()})
        reg = _registry_with([_src("dns", requires_key=False)])
        node = make_executor_node(tmp_db_store, reg)

        state = make_initial_state("Example.COM.", IndicatorType.domain, "norm-inv", 5)
        state["current_subgoal"] = {"target": "Example.COM.", "target_type": "domain",
                                     "scope": "enrich", "sources": ["dns"]}
        state = node(state)
        assert calls["n"] == 1

        # Same target, different casing/trailing dot -> must be recognized as the SAME
        # retry key (still capped at 2 total, not reset to a fresh budget).
        state["current_subgoal"] = {"target": "example.com", "target_type": "domain",
                                     "scope": "enrich", "sources": ["dns"]}
        state = node(state)
        assert calls["n"] == 2

        state["current_subgoal"] = {"target": "EXAMPLE.COM", "target_type": "domain",
                                     "scope": "enrich", "sources": ["dns"]}
        state = node(state)
        assert calls["n"] == 2  # exhausted under the SAME normalized key — not a fresh budget

    def test_normalize_target_value_lowercases_domain_but_preserves_url_path_case(self):
        # Reviewer P2: a plain domain/IP is fully case-insensitive (lowercase + strip
        # trailing dot). A URL is NOT — only scheme/host are case-insensitive per RFC
        # 3986; the path/query are case-SENSITIVE, so two URLs differing only in path
        # case are genuinely different resources and must NOT collide on one retry key.
        from app.agents.executor import _normalize_target_value

        assert _normalize_target_value("Example.COM.") == "example.com"
        assert _normalize_target_value("  EXAMPLE.com  ") == "example.com"
        assert (
            _normalize_target_value("HTTP://Example.COM/CaseSensitivePath")
            == "http://example.com/CaseSensitivePath"
        )
        # Two URLs differing only in path case must normalize to DIFFERENT keys.
        a = _normalize_target_value("http://example.com/Path")
        b = _normalize_target_value("http://example.com/path")
        assert a != b

    def test_persistent_rate_limit_ends_before_max_iterations(
        self, tmp_db_store, monkeypatch
    ):
        # L4 Plan A-2/T4c: a persistently-429'd source exhausts its rate-limit ledger after
        # rl_cap=2 rounds and lands in missing_capabilities. The rule planner then has no
        # callable source left to query and ends with no_further_leads, well before
        # max_iterations=10 — the retry ledger bounds the useless work. Pinned to rule mode.
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="rule"))

        class _AlwaysRateLimited:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                raise urllib.error.HTTPError("https://example.test", 429, "msg", {}, None)  # type: ignore[arg-type]

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.abuseipdb: _AlwaysRateLimited()})
        reg = self._registry_one_source()
        exec_node = make_executor_node(tmp_db_store, reg)
        orch_node = make_orchestrator_node(tmp_db_store)

        state = make_initial_state("1.2.3.4", IndicatorType.ip, "rl-budget-inv", max_iterations=10)
        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state["phase"] = OrchestratorPhase.after_executor.value

        # Round 1 + 2: Executor exhausts the rate-limit ledger (rl_cap=2).
        for _ in range(2):
            state = exec_node(state)
            state["iteration"] += 1
            state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                         "scope": "enrich", "sources": ["abuseipdb"]}
        assert state["has_pending_retryable"] is False  # exhausted after exactly rl_cap rounds
        assert "abuseipdb" in state["missing_capabilities"]

        # The rule planner (fresh assessment, gaps remain, but the only source is exhausted)
        # has nothing callable left -> end.
        state["phase"] = OrchestratorPhase.after_reasoning.value
        state["report_fresh"] = True
        state["gaps"] = ["abuseipdb data still missing"]
        state["verdict"] = "unknown"
        result = orch_node(state)

        assert result["iteration"] == 2          # stopped at round 2, not 10
        assert result["iteration"] < result["max_iterations"]
        assert result["stop_reason"] == "no_further_leads"

    def test_persistent_rate_limit_retries_then_stops_early(
        self, tmp_db_store, monkeypatch
    ):
        # L4 Plan A-2 (rule planner): a persistently-429'd source is re-attempted while its
        # retry budget lasts (pending_retry_sources keeps it in the subgoal), then — once the
        # rate-limit ledger is exhausted and it lands in missing_capabilities — the rule
        # planner has no callable source left to query and ends with no_further_leads, early,
        # not at max_iterations=10. Pinned to rule mode for determinism.
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="rule"))

        class _AlwaysRateLimited:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                raise urllib.error.HTTPError("https://example.test", 429, "msg", {}, None)  # type: ignore[arg-type]

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.abuseipdb: _AlwaysRateLimited()})
        reg = self._registry_one_source()
        exec_node = make_executor_node(tmp_db_store, reg)
        orch_node = make_orchestrator_node(tmp_db_store)

        state = make_initial_state("1.2.3.4", IndicatorType.ip, "rl-empty-na-inv", max_iterations=10)
        state["current_subgoal"] = {"target": "1.2.3.4", "target_type": "ip",
                                     "scope": "enrich", "sources": ["abuseipdb"]}
        state["phase"] = OrchestratorPhase.after_executor.value

        for _ in range(6):  # generous upper bound; must terminate well before this
            state = exec_node(state)
            state["iteration"] += 1
            state["phase"] = OrchestratorPhase.after_reasoning.value
            state["report_fresh"] = True           # simulate that reasoning already assessed
            state["gaps"] = ["abuseipdb data still missing"]
            state["verdict"] = "unknown"
            state = orch_node(state)
            if state["phase"] == OrchestratorPhase.terminal.value:
                break
            assert state["phase"] == OrchestratorPhase.to_executor.value
            sub = state["current_subgoal"]
            assert sub is not None
            # While retryable, abuseipdb is kept in the subgoal and actually re-attempted.
            assert sub["sources"] == ["abuseipdb"]
            state["phase"] = OrchestratorPhase.after_executor.value

        assert state["phase"] == OrchestratorPhase.terminal.value
        assert state["iteration"] == 2          # exhausted at rl_cap, not max_iterations=10
        assert state["stop_reason"] == "no_further_leads"
        assert "abuseipdb" in state["missing_capabilities"]


# ---------------------------------------------------------------------------
# Helpers shared by TestReasoning
# ---------------------------------------------------------------------------

R_INV_ID = "r-inv-1"

_DNS_OK_SUMMARY    = {"evidence_id": "e-dns",   "source": "dns",   "error": None,       "source_score": None, "source_verdict": "unknown", "signal_time": None, "categories": [], "entity_type": "domain", "entity_value": "example.com", "entity_role": "primary", "normalized": {"a_records": ["1.2.3.4"]}, "derived_from": None}
_WHOIS_OK_SUMMARY  = {"evidence_id": "e-whois", "source": "whois", "error": None,       "source_score": None, "source_verdict": "unknown", "signal_time": None, "categories": [], "entity_type": "domain", "entity_value": "example.com", "entity_role": "primary", "normalized": {"registrar": "ACME"},      "derived_from": None}
_DNS_ERR_SUMMARY   = {"evidence_id": "e-dns-e", "source": "dns",   "error": "timeout",  "source_score": None, "source_verdict": "unknown", "signal_time": None, "categories": [], "entity_type": "domain", "entity_value": "example.com", "entity_role": "primary", "normalized": {},                          "derived_from": None}
_WHOIS_ERR_SUMMARY = {"evidence_id": "e-who-e", "source": "whois", "error": "RDAP 500", "source_score": None, "source_verdict": "unknown", "signal_time": None, "categories": [], "entity_type": "domain", "entity_value": "example.com", "entity_role": "primary", "normalized": {},                          "derived_from": None}
_PIVOT_ERR_SUMMARY = {"evidence_id": "e-piv",   "source": "dns",   "error": "timeout",  "source_score": None, "source_verdict": "unknown", "signal_time": None, "categories": [], "entity_type": "ip",     "entity_value": "1.2.3.4",    "entity_role": "pivot",   "normalized": {},                          "derived_from": "example.com"}


def _r_state(**overrides) -> SupervisorState:
    s = make_initial_state("example.com", IndicatorType.domain, R_INV_ID, 3)
    s["available_source_names"] = ["dns", "whois"]  # L4 T3: default catalog for these fixtures
    s.update(overrides)  # type: ignore[typeddict-item]
    return s


def _two_successful() -> SupervisorState:
    return _r_state(
        evidence_count=2,
        evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_OK_SUMMARY],
        executor_report={"local_pivot_performed": False},
    )


def _dns_error() -> SupervisorState:
    return _r_state(
        evidence_count=1,
        evidence_summaries=[_DNS_ERR_SUMMARY],
        executor_report={"local_pivot_performed": False},
    )


class _RaisingMapping:
    """Mapping that explodes on any access — proves Reasoning never touches tools."""

    def __getitem__(self, key: object) -> object:
        raise AssertionError(f"Reasoning used a tool: __getitem__({key!r})")

    def __contains__(self, key: object) -> bool:
        raise AssertionError(f"Reasoning used a tool: __contains__({key!r})")


class TestReasoning:

    @pytest.fixture(autouse=True)
    def _pin_rule_mode(self, monkeypatch):
        # These exercise the deterministic _rule_assess path. Pin reasoning to rule
        # mode so they never reach the live LLM through the ambient config.yaml
        # (which is mode=llm). Tests that need the LLM path override this with their
        # own get_config patch, which wins because it is applied after this one.
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="rule"))

    def test_reasoning_no_gaps_when_two_successful(self, tmp_db_store):
        # L4 Plan A-2: Reasoning is analyst-only — it reports gaps, not a stop decision.
        result = make_reasoning_node(tmp_db_store)(_two_successful())
        assert result["gaps"] == []

    def test_reasoning_dns_error_blocks_pivot(self, tmp_db_store):
        result = make_reasoning_node(tmp_db_store)(_dns_error())
        assert "DNS failed — pivot blocked" in result["gaps"]

    def test_reasoning_zero_evidence(self, tmp_db_store):
        state = _r_state(evidence_count=0, evidence_summaries=[],
                         executor_report={"local_pivot_performed": False})
        result = make_reasoning_node(tmp_db_store)(state)
        assert result["gaps"] == ["no evidence gathered"]

    def test_reasoning_reads_executor_report(self, tmp_db_store):
        # local_pivot_performed=True, evidence_count>=2, but a pivot-IP summary has an error.
        # The "pivot IP enrichment failed" gap must be present — the analyst must NOT swallow
        # the pivot failure.
        state = _r_state(
            evidence_count=3,
            evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_OK_SUMMARY, _PIVOT_ERR_SUMMARY],
            executor_report={"local_pivot_performed": True},
        )
        result = make_reasoning_node(tmp_db_store)(state)
        assert "pivot IP enrichment failed" in result["gaps"]
        assert "DNS failed — pivot blocked" not in result["gaps"]   # primary DNS was ok

    def test_reasoning_writes_assess_log(self, tmp_db_store):
        make_reasoning_node(tmp_db_store)(_two_successful())
        logs = tmp_db_store.get_logs(R_INV_ID)
        assess_logs = [l for l in logs if l.component == "reasoning" and l.action == "assess"]
        assert len(assess_logs) == 1

    def test_reasoning_writes_assessment_metrics_log(self, tmp_db_store):
        # L4 T9: a side-channel log, fixed JSON schema, does not alter assess.detail.
        state = _two_successful()
        result = make_reasoning_node(tmp_db_store)(state)
        logs = tmp_db_store.get_logs(R_INV_ID)
        metrics_logs = [
            l for l in logs if l.component == "reasoning" and l.action == "assessment_metrics"
        ]
        assert len(metrics_logs) == 1
        detail = json.loads(metrics_logs[0].detail)
        assert {
            "iteration", "confidence", "verdict", "risk_score", "evidence_count"
        } <= set(detail)
        assert detail["iteration"] == state["iteration"]
        assert detail["confidence"] == result["confidence"]
        assert detail["verdict"] == result["verdict"]
        assert detail["risk_score"] == result["risk_score"]
        assert detail["evidence_count"] == state["evidence_count"]
        # assess.detail is untouched — still the free-text rationale, not JSON.
        assess_logs = [l for l in logs if l.component == "reasoning" and l.action == "assess"]
        assert assess_logs[0].detail == result["rationale"]

    def test_reasoning_appends_structured_grounded_claim_logs(self, tmp_db_store):
        make_reasoning_node(tmp_db_store)(_two_successful())

        logs = tmp_db_store.get_logs(R_INV_ID)
        claim_logs = [
            l for l in logs if l.component == "reasoning" and l.action == "claim_grounded"
        ]
        assert claim_logs, "report evidence claims should be visible in the log timeline"

        payload = json.loads(claim_logs[0].detail)
        assert payload["kind"] == "claim_grounded"
        assert payload["claim"]
        assert payload["evidence_refs"]

    def test_reasoning_sets_rationale(self, tmp_db_store):
        result = make_reasoning_node(tmp_db_store)(_two_successful())
        assert result["rationale"].startswith("sufficient")
        result2 = make_reasoning_node(tmp_db_store)(_dns_error())
        assert result2["rationale"].startswith("insufficient")

    def test_reasoning_produces_gaps_not_plans(self, tmp_db_store):
        # L4 Plan A-2: Reasoning is analyst-only — it reports gaps for the Orchestrator
        # planner to act on, and it no longer emits next_actions/recommended_next itself.
        result_err = make_reasoning_node(tmp_db_store)(_dns_error())
        assert "DNS failed — pivot blocked" in result_err["gaps"]
        assert "next_actions" not in result_err
        assert "recommended_next" not in result_err

        result_ok = make_reasoning_node(tmp_db_store)(_two_successful())
        assert result_ok["gaps"] == []

    def test_reasoning_whois_unavailable_gap(self, tmp_db_store):
        state = _r_state(
            evidence_count=1,
            evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_ERR_SUMMARY],
            executor_report={"local_pivot_performed": False},
        )
        result = make_reasoning_node(tmp_db_store)(state)
        assert "WHOIS unavailable" in result["gaps"]

    def test_reasoning_pivot_dns_error_does_not_trigger_primary_dns_gap(self, tmp_db_store):
        # Primary DNS succeeded; only the pivot-IP DNS enrichment failed.
        # Must produce "pivot IP enrichment failed" only — NOT "DNS failed — pivot blocked".
        state = _r_state(
            evidence_count=3,
            evidence_summaries=[
                _DNS_OK_SUMMARY,       # primary DNS ok (derived_from=None)
                _WHOIS_OK_SUMMARY,
                _PIVOT_ERR_SUMMARY,    # pivot DNS error (derived_from="example.com")
            ],
            executor_report={"local_pivot_performed": True},
        )
        result = make_reasoning_node(tmp_db_store)(state)
        assert "pivot IP enrichment failed" in result["gaps"]
        assert "DNS failed — pivot blocked" not in result["gaps"]

    def test_reasoning_sets_after_reasoning_phase(self, tmp_db_store):
        result = make_reasoning_node(tmp_db_store)(_two_successful())
        assert result["phase"] == OrchestratorPhase.after_reasoning.value

    def test_reasoning_source_calls_no_tools(self):
        import app.agents.reasoning as rz
        src = inspect.getsource(rz)
        assert "FETCHERS" not in src
        assert "plan_for" not in src
        assert ".fetch(" not in src
        assert "import" in src  # sanity: file was actually read

    def test_reasoning_behaviorally_uses_no_tools(self, monkeypatch, tmp_db_store):
        import app.agents.reasoning as rz

        def _boom(*a, **kw):
            raise AssertionError("Reasoning used a tool")

        monkeypatch.setattr(rz, "FETCHERS", _RaisingMapping(), raising=False)
        monkeypatch.setattr(tmp_db_store, "get_evidence", _boom)
        monkeypatch.setattr(tmp_db_store, "get_investigation", _boom)

        # Must complete without raising despite all tool paths exploding.
        make_reasoning_node(tmp_db_store)(_two_successful())

    # ------------------------------------------------------------------
    # LLM mode tests (T5)
    # ------------------------------------------------------------------

    def _fake_llm_result(self, data: dict):
        class R:
            def __init__(self, d: dict) -> None:
                self.data = d
                self.model = "fake-model"
                self.latency_ms = 10.0
                self.prompt_tokens = 5
                self.completion_tokens = 9
        return R(data)

    def test_reasoning_rule_mode_preserves_l2a_behavior(self, monkeypatch, tmp_db_store):
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="rule"))
        result = make_reasoning_node(tmp_db_store)(_two_successful())
        assert result["gaps"] == []
        assert result["rationale"].startswith("sufficient")

    def test_reasoning_llm_mode_sets_gaps_and_rationale(self, monkeypatch, tmp_db_store):
        # L4 Plan A-2: the analyst LLM returns exactly {gaps, rationale}.
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": ["WHOIS unavailable"],
                "rationale": "WHOIS failed; DNS exists.",
                "recommended_actions": ["Retry WHOIS to confirm ownership"],
                "evidence_refs": [],
            }),
        )
        state = _r_state(
            evidence_count=2,
            evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_ERR_SUMMARY],
            executor_report={"local_pivot_performed": False},
        )
        result = make_reasoning_node(tmp_db_store)(state)

        assert result["gaps"] == ["WHOIS unavailable"]
        assert result["rationale"] == "WHOIS failed; DNS exists."
        # Reasoning no longer plans or decides — those fields are gone from its output.
        assert "next_actions" not in result
        assert "decision" not in result

    def test_reasoning_llm_cannot_set_planning_fields_directly(self, monkeypatch, tmp_db_store):
        # L4 Plan A-2: the analyst output allowlist is {gaps, rationale}. Any planning or
        # scoring field (next_actions, decision, confidence, stop_signal) is rejected →
        # rule-mode fallback (which computes gaps deterministically).
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": [],
                "rationale": "looks sufficient",
                "next_actions": [],     # extra field → must be rejected
                "confidence": 0.99,     # extra field → must be rejected
            }),
        )
        result = make_reasoning_node(tmp_db_store)(_two_successful())

        # Falls back to rule: evidence_count=2, gaps=[].
        assert result["gaps"] == []
        # confidence is set deterministically; LLM's fake value (0.99) must not appear.
        assert isinstance(result["confidence"], float)
        assert result["confidence"] != 0.99
        fallback_logs = [
            l for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning" and l.action == "llm_fallback"
        ]
        assert fallback_logs

    def test_reasoning_llm_invalid_json_falls_back_to_rule(self, monkeypatch, tmp_db_store):
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        from app.core.llm import LLMOutputError
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: (_ for _ in ()).throw(
                LLMOutputError("LLM response must be a valid JSON object")
            ),
        )
        result = make_reasoning_node(tmp_db_store)(_dns_error())

        assert "DNS failed — pivot blocked" in result["gaps"]
        fallback_logs = [
            l for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning" and l.action == "llm_fallback"
        ]
        assert fallback_logs
        import json as _json
        assert "JSON" in _json.loads(fallback_logs[0].detail)["reason"]

    def test_reasoning_llm_transport_error_falls_back(self, monkeypatch, tmp_db_store):
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        from app.core.llm import LLMCallError
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: (_ for _ in ()).throw(
                LLMCallError("litellm.completion failed: timeout")
            ),
        )
        result = make_reasoning_node(tmp_db_store)(_dns_error())   # must not raise

        assert "DNS failed — pivot blocked" in result["gaps"]
        fallback_logs = [
            l for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning" and l.action == "llm_fallback"
        ]
        assert fallback_logs
        import json as _json
        assert "timeout" in _json.loads(fallback_logs[0].detail)["reason"]

    def test_reasoning_llm_missing_required_field_falls_back(self, monkeypatch, tmp_db_store):
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": [],   # missing required 'rationale'
            }),
        )
        result = make_reasoning_node(tmp_db_store)(_dns_error())

        assert "DNS failed — pivot blocked" in result["gaps"]
        assert any(
            l.action == "llm_fallback"
            for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning"
        )

    def test_reasoning_llm_wrong_field_type_falls_back(self, monkeypatch, tmp_db_store):
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": "none",   # string, not list
                "rationale": "bad type",
            }),
        )
        result = make_reasoning_node(tmp_db_store)(_dns_error())

        assert "DNS failed — pivot blocked" in result["gaps"]
        assert any(
            l.action == "llm_fallback"
            for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning"
        )

    def test_reasoning_llm_success_writes_metadata_log(self, monkeypatch, tmp_db_store):
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": [], "rationale": "sufficient evidence.",
                "recommended_actions": [],
                "evidence_refs": [],
            }),
        )
        make_reasoning_node(tmp_db_store)(_two_successful())

        meta_logs = [
            l for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning" and l.action == "llm_metadata"
        ]
        assert meta_logs
        import json as _json
        detail = _json.loads(meta_logs[0].detail)
        assert detail["model"] == "fake-model"
        assert "latency_ms" in detail
        context_logs = [
            log for log in tmp_db_store.get_logs(R_INV_ID)
            if log.component == "reasoning" and log.action == "llm_context"
        ]
        assert [json.loads(log.detail)["call"] for log in context_logs] == [
            "assess", "claims"
        ]

    def test_reasoning_llm_success_preserves_llm_rationale_when_no_gaps(
        self, monkeypatch, tmp_db_store
    ):
        llm_rationale = "DNS and WHOIS evidence are enough to stop investigating."
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": [], "rationale": llm_rationale,
                "recommended_actions": [],
                "evidence_refs": [],
            }),
        )
        result = make_reasoning_node(tmp_db_store)(_two_successful())

        assert result["gaps"] == []
        assert result["rationale"] == llm_rationale

        import json as _json
        assess_logs = [
            l for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning" and l.action == "assess"
        ]
        assert assess_logs
        assert assess_logs[-1].detail == llm_rationale

    def test_reasoning_llm_mode_reads_no_db_evidence(self, monkeypatch, tmp_db_store):
        # Behavioral guard in LLM mode: if Reasoning reads the DB, test explodes.
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": [], "rationale": "ok", "recommended_actions": [],
                "evidence_refs": [],
            }),
        )
        boom = lambda *a, **kw: (_ for _ in ()).throw(
            AssertionError("Reasoning read the DB in LLM mode")
        )
        monkeypatch.setattr(tmp_db_store, "get_evidence", boom)
        monkeypatch.setattr(tmp_db_store, "get_investigation", boom)

        make_reasoning_node(tmp_db_store)(_two_successful())   # must not raise


# ---------------------------------------------------------------------------
# _validate_reasoning_output unit tests (T8 boundary guard)
# ---------------------------------------------------------------------------

class TestValidateReasoningOutput:
    """L4 Plan A-2: _validate_reasoning_output is the analyst allowlist — it accepts exactly
    {gaps, rationale, recommended_actions} and returns that tuple. Planning/decision/scoring
    fields are rejected (they belong to the Orchestrator planner or deterministic scorer)."""

    def test_accepts_valid_output(self):
        gaps, rat, actions, refs = _validate_reasoning_output({
            "gaps": ["WHOIS unavailable"],
            "rationale": "DNS ok, WHOIS failed.",
            "recommended_actions": ["Monitor this host"],
            "evidence_refs": [],
        })
        assert gaps == ["WHOIS unavailable"]
        assert "WHOIS" in rat
        assert actions == ["Monitor this host"]
        assert refs == []

    def test_accepts_empty_lists(self):
        gaps, rat, actions, refs = _validate_reasoning_output({
            "gaps": [], "rationale": "all good", "recommended_actions": [],
            "evidence_refs": [],
        })
        assert gaps == []
        assert rat == "all good"
        assert actions == []
        assert refs == []

    def test_rejects_extra_next_actions(self):
        with pytest.raises(ValueError, match="unsupported fields"):
            _validate_reasoning_output({
                "gaps": [], "rationale": "x", "recommended_actions": [], "next_actions": [],
            })

    def test_rejects_extra_decision(self):
        with pytest.raises(ValueError, match="unsupported fields"):
            _validate_reasoning_output({
                "gaps": [], "rationale": "x", "recommended_actions": [], "decision": "stop",
            })

    def test_rejects_extra_confidence(self):
        with pytest.raises(ValueError, match="unsupported fields"):
            _validate_reasoning_output({
                "gaps": [], "rationale": "x", "recommended_actions": [], "confidence": 0.99,
            })

    def test_rejects_missing_recommended_actions(self):
        with pytest.raises(ValueError, match="recommended_actions"):
            _validate_reasoning_output({"gaps": [], "rationale": "x"})

    def test_rejects_recommended_actions_wrong_type(self):
        with pytest.raises(ValueError, match="recommended_actions"):
            _validate_reasoning_output({
                "gaps": [], "rationale": "x", "recommended_actions": "block it",
            })

    def test_rejects_missing_rationale(self):
        with pytest.raises(ValueError, match="rationale"):
            _validate_reasoning_output({"gaps": [], "recommended_actions": []})

    def test_rejects_gaps_as_string(self):
        with pytest.raises(ValueError, match="gaps"):
            _validate_reasoning_output({
                "gaps": "none", "rationale": "bad type", "recommended_actions": [],
            })

    def test_rejects_empty_rationale(self):
        with pytest.raises(ValueError, match="rationale"):
            _validate_reasoning_output({
                "gaps": [], "rationale": "  ", "recommended_actions": [],
            })


# ---------------------------------------------------------------------------
# T3 — Reasoning node: verdict + grounded report
# ---------------------------------------------------------------------------

# vc-source summaries used across T3 tests
_ABUSEIPDB_ZERO = {
    "evidence_id": "e-ab", "source": "abuseipdb", "error": None,
    "source_score": 0.0, "source_verdict": "unknown", "signal_time": None, "categories": [],
    "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
    "normalized": {}, "derived_from": None,
}
_VT_ZERO = {
    "evidence_id": "e-vt", "source": "virustotal", "error": None,
    "source_score": 0.0, "source_verdict": "unknown", "signal_time": None, "categories": [],
    "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
    "normalized": {}, "derived_from": None,
}
_ABUSEIPDB_STALE_MAL = {
    "evidence_id": "e-ab-m", "source": "abuseipdb", "error": None,
    "source_score": 0.5, "source_verdict": "malicious",
    "signal_time": "2020-01-01T00:00:00", "categories": ["hacking"],
    "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
    "normalized": {}, "derived_from": None,
}
_ABUSEIPDB_HARMLESS = {
    "evidence_id": "e-ab-h", "source": "abuseipdb", "error": None,
    "source_score": 0.0, "source_verdict": "harmless", "signal_time": None, "categories": [],
    "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
    "normalized": {}, "derived_from": None,
}
_VT_STALE_SUS = {
    "evidence_id": "e-vt-s", "source": "virustotal", "error": None,
    "source_score": 0.1, "source_verdict": "suspicious",
    "signal_time": "2020-01-01T00:00:00", "categories": [],
    "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
    "normalized": {}, "derived_from": None,
}


def _t3_state(**overrides) -> SupervisorState:
    s = make_initial_state("1.2.3.4", IndicatorType.ip, R_INV_ID, 3)
    s.update(overrides)  # type: ignore[typeddict-item]
    return s


class TestReasoningT3:

    def test_context_only_clean_case_is_unknown(self, tmp_db_store):
        # dns+whois only: context sources, reliability=0 → confidence=0 < floor → unknown.
        r = make_reasoning_node(tmp_db_store)(_two_successful())
        assert r["verdict"] == "unknown"
        assert isinstance(r["risk_score"], float)
        # claim floor is ALWAYS present (D7).
        report = r["report"]
        assert report is not None
        claims = report["evidence_claims"]
        assert claims
        assert all(c["evidence_refs"] for c in claims)

    def test_single_no_report_vc_source_stays_unknown(self, tmp_db_store):
        # ONE vc source returning "no reports" (score=0 → source_verdict=unknown):
        # successful_vc=1 < min_vc_sources=2 → benign_coverage=False → verdict=unknown.
        state = _t3_state(
            evidence_count=1,
            evidence_summaries=[_ABUSEIPDB_ZERO],
            executor_report={"local_pivot_performed": False},
            source_coverage=0.5,
            successful_verdict_capable_count=1,
        )
        r = make_reasoning_node(tmp_db_store)(state)
        assert r["verdict"] == "unknown"

    def test_benign_needs_corroborated_coverage(self, tmp_db_store):
        # Two vc sources, no adverse, coverage=1.0, vc_count=2 → benign gate met → benign.
        state = _t3_state(
            evidence_count=2,
            evidence_summaries=[_ABUSEIPDB_ZERO, _VT_ZERO],
            executor_report={"local_pivot_performed": False},
            source_coverage=1.0,
            successful_verdict_capable_count=2,
        )
        r = make_reasoning_node(tmp_db_store)(state)
        assert r["verdict"] == "benign"

    def test_benign_by_count_ignores_source_coverage(self, tmp_db_store):
        # L4 (2026-07-02): coverage term dropped. Two clean VC sources, no adverse, but
        # source_coverage=0.5 (<1.0) → still benign now (count-based gate, coverage ignored).
        state = _t3_state(
            evidence_count=2,
            evidence_summaries=[_ABUSEIPDB_ZERO, _VT_ZERO],
            executor_report={"local_pivot_performed": False},
            source_coverage=0.5,
            successful_verdict_capable_count=2,
        )
        r = make_reasoning_node(tmp_db_store)(state)
        assert r["verdict"] == "benign"

    def test_stale_malicious_vetoes_benign_coverage(self, tmp_db_store):
        # Stale malicious vc signal (recency≈0) → risk_score below T_SUS, BUT no_vc_adverse=False
        # → benign_support=False → verdict is unknown/suspicious but NOT benign.
        scoring_cfg = get_config().scoring
        state = _t3_state(
            evidence_count=2,
            evidence_summaries=[_ABUSEIPDB_STALE_MAL, _VT_ZERO],
            executor_report={"local_pivot_performed": False},
            source_coverage=1.0,
            successful_verdict_capable_count=2,
        )
        r = make_reasoning_node(tmp_db_store)(state)
        risk_score = r["risk_score"]
        assert isinstance(risk_score, float)
        assert risk_score < scoring_cfg.thresholds.suspicious         # stale signal → low score
        assert r["verdict"] != "benign"                              # adverse veto holds
        assert r["verdict"] in ("unknown", "suspicious")

    def test_adverse_vetoes_benign_signal_path_too(self, tmp_db_store):
        # A "harmless" signal from vc#1 (not in benign_capable → benign_signal=False in L3)
        # plus a stale suspicious from vc#2 → no_vc_adverse=False → verdict NOT benign.
        state = _t3_state(
            evidence_count=2,
            evidence_summaries=[_ABUSEIPDB_HARMLESS, _VT_STALE_SUS],
            executor_report={"local_pivot_performed": False},
            source_coverage=1.0,
            successful_verdict_capable_count=2,
        )
        r = make_reasoning_node(tmp_db_store)(state)
        assert r["verdict"] != "benign"

    def test_report_always_has_claim_floor(self, tmp_db_store):
        # Rule mode: floor claims must appear in report even with zero LLM activity.
        r = make_reasoning_node(tmp_db_store)(_two_successful())
        report = r["report"]
        assert report is not None
        claims = report["evidence_claims"]
        assert len(claims) >= 2                              # one per successful source
        assert all(c["evidence_refs"] for c in claims)      # all grounded

    def test_llm_cannot_set_verdict_via_claims_call(self, monkeypatch, tmp_db_store):
        # Claims LLM returns forbidden keys (verdict, confidence) → allowlist fails →
        # fallback to floor; verdict stays deterministic.
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: TestReasoningT3._fake_llm(
                {"verdict": "malicious", "confidence": 0.99,
                 "claims": [], "rationale": "bad output"}
            ),
        )
        r = make_reasoning_node(tmp_db_store)(_two_successful())
        # Verdict is deterministic regardless of what the LLM said.
        assert r["verdict"] in ("unknown", "benign", "suspicious", "malicious")
        assert r["verdict"] != "malicious"    # no vc signal → can't be malicious
        fallback_logs = [
            l for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning" and l.action == "llm_fallback"
        ]
        assert fallback_logs

    def test_llm_drops_ungrounded_claim_uses_floor(self, monkeypatch, tmp_db_store):
        # Claims LLM cites a ghost evidence_id → check_claims drops it →
        # grounding_fallback logged → floor is used (always present, D7).
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))

        call_n = {"n": 0}

        def _side_effect(msgs, config=None):
            call_n["n"] += 1
            if call_n["n"] == 1:
                # First call = assess call → valid analyst output
                return TestReasoningT3._fake_llm({
                    "gaps": [], "rationale": "ok", "recommended_actions": [],
                    "evidence_refs": [],
                })
            # Second call = claims call → valid shape but ghost evidence_id
            return TestReasoningT3._fake_llm({
                "claims": [{"text": "Claim with ghost ref", "evidence_refs": ["ghost-id-999"]}],
                "rationale": "Some analysis.",
            })

        monkeypatch.setattr("app.agents.reasoning.complete_json", _side_effect)

        r = make_reasoning_node(tmp_db_store)(_two_successful())
        grounding_logs = [
            l for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "reasoning" and l.action == "grounding_fallback"
        ]
        assert grounding_logs                               # ghost ref dropped → logged
        report = r["report"]
        assert report is not None
        claims = report["evidence_claims"]
        assert claims                                       # floor is always present
        # P1 fix: claims_rationale is discarded when all claims are ungrounded;
        # rationale must come from the assess call ("ok"), not from the ghost-ref claims call.
        assert r["rationale"] == "ok"
        assert r["rationale"] != "Some analysis."

    def test_empty_claims_list_does_not_overwrite_rationale(self, monkeypatch, tmp_db_store):
        # LLM returns claims=[] with a rationale → no claim survived → rationale must NOT
        # overwrite the assess rationale (the "≥1 claim" guard).
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))

        call_n = {"n": 0}

        def _side_effect(msgs, config=None):
            call_n["n"] += 1
            if call_n["n"] == 1:
                return TestReasoningT3._fake_llm({
                    "gaps": [], "rationale": "assess rationale", "recommended_actions": [],
                    "evidence_refs": [],
                })
            return TestReasoningT3._fake_llm({
                "claims": [],   # empty — no claims to ground
                "rationale": "claims rationale — must NOT appear",
            })

        monkeypatch.setattr("app.agents.reasoning.complete_json", _side_effect)

        r = make_reasoning_node(tmp_db_store)(_two_successful())
        assert r["rationale"] == "assess rationale"
        assert "must NOT appear" not in r["rationale"]

    def test_still_reads_no_db(self, tmp_db_store):
        # Behavioral boundary (L2a/L2b guard intact): Reasoning must not call get_evidence.
        boom = lambda *a, **kw: (_ for _ in ()).throw(
            AssertionError("Reasoning read the DB")
        )
        tmp_db_store.get_evidence = boom  # type: ignore[method-assign]
        make_reasoning_node(tmp_db_store)(_two_successful())  # must not raise

    @staticmethod
    def _fake_llm(data: dict):
        class R:
            def __init__(self, d: dict) -> None:
                self.data = d
                self.model = "fake"
                self.latency_ms = 1.0
                self.prompt_tokens = 1
                self.completion_tokens = 1
        return R(data)


# ---------------------------------------------------------------------------
# T4 — Orchestrator terminal: report persistence + failure-path wrapper
# ---------------------------------------------------------------------------

from app.agents.graph import run_supervisor_system
from app.models import InvestigationStatus
from app.agents.executor import AdapterContractError

# Minimal valid ReportContent dict for Orchestrator terminal tests.
_MINIMAL_REPORT_DICT: dict = {
    "verdict": "unknown",
    "confidence": 0.0,
    "risk_score": 0.0,
    "risk_level": "low",
    "risk_factors": [],
    "evidence_claims": [],
    "evidence_refs": [],
    "gaps": [],
    "recommended_actions": [],
    "rationale": "",
}

# Stable inv_id for system-level failure tests.
_SYS_INV_ID = "sys-inv-t4"


def _after_reasoning_state(*, report=_MINIMAL_REPORT_DICT, stop_signal: bool = True) -> SupervisorState:
    s = make_initial_state("example.com", IndicatorType.domain, R_INV_ID, 3)
    s["phase"] = OrchestratorPhase.after_reasoning.value
    s["iteration"] = 1
    s["stop_signal"] = stop_signal
    s["report"] = report  # type: ignore[typeddict-item]
    return s


class TestOrchestratorT4:

    @pytest.fixture(autouse=True)
    def _pin_rule_mode(self, monkeypatch):
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="rule"))

    def test_orchestrator_persists_report(self, tmp_db_store):
        make_orchestrator_node(tmp_db_store)(_after_reasoning_state())
        assert tmp_db_store.get_report(R_INV_ID) is not None

    def test_orchestrator_logs_report_finalized(self, tmp_db_store):
        make_orchestrator_node(tmp_db_store)(_after_reasoning_state())
        logs = tmp_db_store.get_logs(R_INV_ID)
        assert any(l.action == "report_finalized" for l in logs if l.component == "orchestrator")

    def test_orchestrator_report_finalized_before_stop_log(self, tmp_db_store):
        # report_finalized must appear before stop in the log stream.
        make_orchestrator_node(tmp_db_store)(_after_reasoning_state())
        logs = [l for l in tmp_db_store.get_logs(R_INV_ID) if l.component == "orchestrator"]
        actions = [l.action for l in sorted(logs, key=lambda l: l.step)]
        assert actions.index("report_finalized") < actions.index("stop")

    def test_orchestrator_no_report_when_state_report_is_none(self, tmp_db_store):
        s = _after_reasoning_state(report=None)   # type: ignore[arg-type]
        make_orchestrator_node(tmp_db_store)(s)
        assert tmp_db_store.get_report(R_INV_ID) is None

    def test_orchestrator_log_actions_are_investigation_level(self, tmp_db_store):
        make_orchestrator_node(tmp_db_store)(_after_reasoning_state())
        known = {"plan", "route_guard", "stop", "report_finalized",
                 "strategic_pivot_planned", "llm_context", "llm_metadata", "plan_fallback"}
        orch_actions = {
            l.action for l in tmp_db_store.get_logs(R_INV_ID)
            if l.component == "orchestrator"
        }
        assert orch_actions.issubset(known)


class TestAdapterContractFailurePath:
    """System-level failure matrix: AdapterContractError must finalize status=failed."""

    class _BadVcFetcher:
        def fetch(self, value: str, inv_id: str) -> "Evidence":
            return Evidence(
                investigation_id=inv_id,
                source=Source.abuseipdb,
                normalized={"signal": {}},   # source_score=None → contract violation
            )

    class _SimpleDns:
        def fetch(self, value: str, inv_id: str) -> "Evidence":
            return Evidence(
                investigation_id=inv_id,
                source=Source.dns,
                normalized={"a_records": [], "resolves": False},
            )

    def _patch_fetchers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "app.agents.executor.FETCHERS",
            {
                Source.dns: self._SimpleDns(),
                Source.abuseipdb: self._BadVcFetcher(),
            },
        )

    def _bad_vc_registry(self) -> SourceRegistry:
        return cast(SourceRegistry, _registry_with([
            _src("dns"),
            _src("abuseipdb"),   # vc source, no key required → always called
        ]))

    def test_adapter_contract_violation_marks_run_failed(
        self, tmp_db_store, monkeypatch
    ):
        self._patch_fetchers(monkeypatch)
        with pytest.raises(AdapterContractError):
            run_supervisor_system(
                "1.2.3.4",
                store=tmp_db_store,
                registry=self._bad_vc_registry(),
                investigation_id=_SYS_INV_ID,
            )
        inv = tmp_db_store.get_investigation(_SYS_INV_ID)
        assert inv is not None
        assert inv.status == InvestigationStatus.failed        # NOT left 'running'
        assert tmp_db_store.get_report(_SYS_INV_ID) is None   # no report on failed run

    def test_failed_run_logs_contract_violation(self, tmp_db_store, monkeypatch):
        self._patch_fetchers(monkeypatch)
        with pytest.raises(AdapterContractError):
            run_supervisor_system(
                "1.2.3.4",
                store=tmp_db_store,
                registry=self._bad_vc_registry(),
                investigation_id=_SYS_INV_ID,
            )
        logs = tmp_db_store.get_logs(_SYS_INV_ID)
        assert any(l.action == "adapter_contract_violation" for l in logs)

    def test_failed_run_logs_contract_violation_after_existing_steps(
        self, tmp_db_store, monkeypatch
    ):
        self._patch_fetchers(monkeypatch)
        with pytest.raises(AdapterContractError):
            run_supervisor_system(
                "1.2.3.4",
                store=tmp_db_store,
                registry=self._bad_vc_registry(),
                investigation_id=_SYS_INV_ID,
            )
        logs = tmp_db_store.get_logs(_SYS_INV_ID)
        violation = [l for l in logs if l.action == "adapter_contract_violation"][0]
        prior_steps = [l.step for l in logs if l.action != "adapter_contract_violation"]
        assert prior_steps
        assert violation.step > max(prior_steps)

    def test_contract_check_runs_before_add_evidence(self, tmp_db_store, monkeypatch):
        self._patch_fetchers(monkeypatch)
        with pytest.raises(AdapterContractError):
            run_supervisor_system(
                "1.2.3.4",
                store=tmp_db_store,
                registry=self._bad_vc_registry(),
                investigation_id=_SYS_INV_ID,
            )
        ev = tmp_db_store.get_evidence(_SYS_INV_ID)
        # The malformed abuseipdb row must never be persisted (check precedes store.add_evidence).
        assert all(e.source != Source.abuseipdb for e in ev)
