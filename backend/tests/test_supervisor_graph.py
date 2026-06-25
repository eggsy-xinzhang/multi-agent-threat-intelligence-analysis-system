from __future__ import annotations

import pytest

from app.agents.graph import run_supervisor_system
from app.core.config import AppConfig, LLMConfig, LoggingConfig, ReasoningConfig
from app.models import InvestigationStatus
from app.service import run_fixed_pipeline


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


@pytest.mark.usefixtures("no_default_db")
class TestSupervisorGraph:

    def test_run_supervisor_system_domain(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=3)
        assert r.status == InvestigationStatus.completed
        assert r.iterations >= 1
        assert r.stop_reason is not None
        assert len(r.evidence) >= 1
        assert r.report is not None
        assert r.verdict == r.report.verdict.value
        assert r.confidence == r.report.confidence
        assert r.risk_score == r.report.risk_score
        assert r.risk_level == r.report.risk_level.value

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
        assert orch_actions <= {"plan", "route", "stop", "strategic_pivot_considered", "report_finalized"}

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

    def test_system_graph_llm_reasoning_mode(self, monkeypatch, tmp_db_store, mock_fetchers):
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))

        def fake_complete_json(messages, config=None):
            class R:
                data = {
                    "gaps": [],
                    "recommended_next": [],
                    "rationale": "LLM says enough evidence.",
                }
                model = "fake-model"
                latency_ms = 5.0
                prompt_tokens = 10
                completion_tokens = 20

            return R()

        monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)

        r = run_supervisor_system("example.com", store=tmp_db_store)

        assert r.stop_reason == "sufficient"
        assert any(
            l.component == "reasoning" and l.action == "llm_metadata" for l in r.logs
        )
        assert any(
            "LLM says enough evidence" in l.detail
            for l in r.logs
            if l.action == "assess"
        )
