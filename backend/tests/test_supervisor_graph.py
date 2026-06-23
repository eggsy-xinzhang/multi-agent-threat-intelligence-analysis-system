from __future__ import annotations

import pytest

from app.agents.graph import run_supervisor_system
from app.models import InvestigationStatus
from app.service import run_fixed_pipeline


@pytest.mark.usefixtures("no_default_db")
class TestSupervisorGraph:

    def test_run_supervisor_system_domain(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=3)
        assert r.status == InvestigationStatus.completed
        assert r.iterations >= 1
        assert r.stop_reason is not None
        assert len(r.evidence) >= 1

    def test_graph_step_order_is_total_and_strict(self, tmp_db_store, mock_fetchers):
        # The shared _next_step counter gives one global monotonic order across all
        # components — no two log entries may share a step number.
        r = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=3)
        steps = [l.step for l in r.logs]
        assert len(steps) == len(set(steps))  # no duplicate steps — counter is global

    def test_graph_must_traverse_executor_then_reasoning(self, tmp_db_store, mock_fetchers):
        # Regression for the initial-edge bug: first hop MUST reach executor,
        # reasoning MUST run, orchestrator stop MUST come last —
        # proven via the single shared step counter.
        r = run_supervisor_system("example.com", store=tmp_db_store)
        step = {(l.component, l.action): l.step for l in r.logs}
        assert ("executor",     "start")  in step
        assert ("reasoning",    "assess") in step
        assert ("orchestrator", "stop")   in step
        assert step[("executor",  "start")]  < step[("reasoning",    "assess")]
        assert step[("reasoning", "assess")] < step[("orchestrator", "stop")]

    def test_graph_does_not_skip_executor_on_initial_hop(self, tmp_db_store, mock_fetchers):
        # The very first worker reached must be the executor, never reasoning.
        r = run_supervisor_system("example.com", store=tmp_db_store)
        worker_seq = [
            l.component
            for l in sorted(r.logs, key=lambda x: x.step)
            if l.component in ("executor", "reasoning")
        ]
        assert worker_seq[0] == "executor"

    def test_executor_owns_local_pivot(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        assert any(e.derived_from == "example.com" for e in r.evidence)
        assert any(l.component == "executor" and l.action == "local_pivot" for l in r.logs)
        assert not any(l.action == "pivot_plan" for l in r.logs)

    def test_orchestrator_is_investigation_level_only(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        orch_actions = {l.action for l in r.logs if l.component == "orchestrator"}
        assert orch_actions <= {"plan", "route", "stop", "strategic_pivot_considered"}

    def test_decision_trail_has_three_roles(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        assert {"orchestrator", "executor", "reasoning"} <= {l.component for l in r.logs}

    def test_ip_indicator_no_local_pivot(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("8.8.8.8", store=tmp_db_store)
        assert not any(l.action == "local_pivot" for l in r.logs)

    def test_stop_reason_is_l2a_valid(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        assert r.stop_reason in {"sufficient", "no_further_leads", "max_iterations"}

    def test_b1_non_regression(self, tmp_db_store, mock_fetchers):
        r = run_fixed_pipeline("example.com", store=tmp_db_store)
        assert r.iterations == 0 and r.stop_reason is None
