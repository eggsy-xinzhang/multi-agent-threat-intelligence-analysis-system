from __future__ import annotations

import dataclasses
import json
from typing import cast

import pytest

from app.agents.graph import run_supervisor_system
from app.core.config import AppConfig, LLMConfig, LoggingConfig, PivotConfig, ReasoningConfig
from app.models import Evidence, IndicatorType, InvestigationStatus, Source, SourcePlan
from app.observability.audit import evaluate_auditability
from app.osint.registry import SourceConfig, SourceRegistry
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
        # L4 T8: dns/whois are context sources -> verdict ends up "unknown" -> status
        # is correctly "uncertain" (T8's literal completion criterion: context-only ->
        # uncertain), not "completed" — a stopped investigation with no decisive verdict
        # must not be reported as having succeeded.
        r = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=3)
        assert r.status == InvestigationStatus.uncertain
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
        assert orch_actions <= {
            "plan", "route_guard", "stop", "report_finalized",
            "strategic_pivot_planned", "strategic_pivot_dispatched",
            "llm_context", "llm_result", "llm_metadata", "plan_fallback",
        }

    def test_decision_trail_has_three_roles(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        assert {"orchestrator", "executor", "reasoning"} <= {l.component for l in r.logs}

    def test_ip_indicator_no_local_pivot(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("8.8.8.8", store=tmp_db_store)
        assert not any(l.action == "local_pivot" for l in r.logs)

    def test_stop_reason_is_valid(self, tmp_db_store, mock_fetchers):
        # NOTE: this run uses the ambient config (reasoning.mode=llm, ie. hits the real
        # LLM) — its decision/next_actions content is not deterministic. Under Plan A the
        # LLM owns stop/continue, so the outcome may be llm_stop (LLM chose stop, or rule
        # fallback derived it), no_further_leads (continue with nothing to act on), or
        # max_iterations (safety cap). Any of these is valid.
        r = run_supervisor_system("example.com", store=tmp_db_store)
        assert r.stop_reason in {
            "llm_stop", "no_further_leads", "max_iterations",
        }

    def test_b1_non_regression(self, tmp_db_store, mock_fetchers):
        r = run_fixed_pipeline("example.com", store=tmp_db_store)
        assert r.iterations == 0 and r.stop_reason is None

    def test_system_graph_llm_reasoning_mode(self, monkeypatch, tmp_db_store, mock_fetchers):
        # L4 Plan A-2: the Reasoning analyst runs in LLM mode (stubbed); the Orchestrator
        # planner is pinned to rule mode so routing is deterministic (no gaps -> end).
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="rule"))

        def fake_complete_json(messages, config=None):
            class R:
                data = {"gaps": [], "rationale": "LLM says enough evidence.",
                        "recommended_actions": [], "evidence_refs": []}
                model = "fake-model"
                latency_ms = 5.0
                prompt_tokens = 10
                completion_tokens = 20

            return R()

        monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)

        r = run_supervisor_system("example.com", store=tmp_db_store)

        # Analyst returned no gaps -> the rule planner concludes with no_further_leads. This
        # test's purpose is the llm_metadata/assess-detail assertions: the Reasoning node
        # stayed in LLM mode (did not fall back to rule).
        assert r.stop_reason == "no_further_leads"
        assert any(
            l.component == "reasoning" and l.action == "llm_metadata" for l in r.logs
        )
        assert any(
            "LLM says enough evidence" in l.detail
            for l in r.logs
            if l.action == "assess"
        )

    def test_multi_round_loop_then_stop_via_planner(self, monkeypatch, tmp_db_store, mock_fetchers):
        # L4 Plan A-2 end-to-end: the ORCHESTRATOR LLM planner drives the ReAct loop. It
        # routes reasoning after each executor round, re-queries whois once (a duplicate,
        # zero new evidence), then ends. Verifies >=2 executor rounds, the planner's executor
        # route actually reaches Executor, and the final report reflects the LAST round only.
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="llm"))

        class _R:
            def __init__(self, data: dict) -> None:
                self.data = data
                self.latency_ms = 1.0
                self.prompt_tokens = 1
                self.completion_tokens = 1
                self.model = "fake-model"

        # Reasoning analyst (assess + claims calls), keyed by message shape.
        reason_calls = {"assess": 0}

        def fake_reason(messages, config=None):
            user = json.loads(messages[1]["content"])
            if "valid_evidence_ids" in user:      # claims call
                return _R({"claims": [], "rationale": "floor only"})
            reason_calls["assess"] += 1           # assess call
            note = f"round {reason_calls['assess']} analyst note"
            return _R({"gaps": ["still thin"], "rationale": note,
                       "recommended_actions": [], "evidence_refs": []})

        # Orchestrator planner: reasoning while report stale; on the first fresh report
        # re-query whois (loop), on the second fresh report end.
        plan_fresh = {"n": 0}

        def fake_plan(messages, config=None):
            user = json.loads(messages[1]["content"])
            if not user["report_fresh"]:
                return _R({"next": "reasoning", "subgoal": None,
                           "plan_reason": "assess", "evidence_refs": []})
            plan_fresh["n"] += 1
            if plan_fresh["n"] == 1:
                return _R({"next": "executor", "subgoal": {
                    "scope": "enrich", "target": "example.com",
                    "target_type": "domain", "sources": ["whois"],
                }, "plan_reason": "re-query whois", "evidence_refs": []})
            return _R({"next": "end", "subgoal": None, "plan_reason": "done",
                       "evidence_refs": []})

        monkeypatch.setattr("app.agents.reasoning.complete_json", fake_reason)
        monkeypatch.setattr("app.agents.orchestrator.complete_json", fake_plan)

        r = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=5)

        assert r.iterations >= 2
        assert r.stop_reason == "llm_stop"
        assert r.status == InvestigationStatus.uncertain   # dns/whois context-only

        # The planner's executor route reached Executor for a second whois attempt (a
        # duplicate -> skipped), proving the loop actually ran.
        plan_logs = [l for l in r.logs if l.component == "orchestrator" and l.action == "plan"]
        # The initial deterministic plan is structured too (audit-v2), so select the
        # later LLM plan by its stated reason rather than the shared executor route.
        exec_plan = [l for l in plan_logs if '"reason": "re-query whois"' in l.detail]
        assert exec_plan
        after = [l for l in sorted(r.logs, key=lambda x: x.step) if l.step > exec_plan[0].step]
        whois_after = [l for l in after if l.component == "whois"]
        assert whois_after and all(l.action == "skipped" for l in whois_after)

        # Only ONE report_finalized — the mid-loop reasoning round must not have saved one.
        finalized = [l for l in r.logs if l.action == "report_finalized"]
        assert len(finalized) == 1
        assert r.report is not None
        audit = evaluate_auditability(r)
        llm_check = next(check for check in audit.checks if check.name == "llm_context_chain")
        assert llm_check.passed is True
        context_log = next(log for log in r.logs if log.action == "llm_context")
        payload = json.loads(context_log.detail)
        payload["packed_context"]["context_manifest"]["included_evidence_bytes"] += 1
        context_log.detail = json.dumps(payload)
        tampered = evaluate_auditability(r)
        assert "llm_context_chain" in tampered.broken_links

    def test_strategic_pivot_executes_then_returns_to_reasoning(
        self, monkeypatch, tmp_db_store
    ):
        """T13 end-to-end: lead -> Orchestrator -> Executor -> Reasoning -> terminal."""
        pivot_cfg = PivotConfig(
            enabled=True,
            allowed_relations=frozenset({"same_otx_pulse"}),
            max_entities_per_attribute=10,
            max_depth=1,
            max_breadth=3,
            max_total=2,  # primary + exactly one strategic target
            exclude_shared_infra=True,
        )
        cfg = dataclasses.replace(_reasoning_cfg(mode="rule"), pivot=pivot_cfg)
        for module in (
            "app.agents.graph", "app.agents.executor",
            "app.agents.orchestrator", "app.agents.reasoning",
        ):
            monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)

        calls: list[str] = []

        class _FakeOtx:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                calls.append(indicator)
                return Evidence(
                    investigation_id=investigation_id,
                    source=Source.otx,
                    raw_data={"candidate_bait": True},
                    normalized={"signal": {
                        "source_score": 0.2, "source_verdict": "suspicious",
                        "signal_time": None, "categories": [],
                    }},
                )

        monkeypatch.setattr("app.agents.executor.FETCHERS", {Source.otx: _FakeOtx()})
        monkeypatch.setattr(
            "app.agents.executor._extract_pivot_candidates",
            lambda *args, **kwargs: ([{
                "relation": "same_otx_pulse", "candidate_value": "9.9.9.9",
                "candidate_type": "ip", "source": "otx", "group_size": 2,
                "context": {"pulse_id": "p1"},
            }], 0),
        )

        class _OtxRegistry:
            def plan_for(self, indicator_type: IndicatorType) -> SourcePlan:
                return SourcePlan(indicator="", type=indicator_type, sources=[Source.otx])

            def config_for(self, source: Source) -> SourceConfig:
                return SourceConfig(
                    name="otx", tier=1, supported_types=["ip"], requires_key=False,
                    enabled=True, timeout=5, api_key_env=None,
                )

            @property
            def source_names(self) -> list[str]:
                return ["otx"]

        result = run_supervisor_system(
            "1.2.3.4", store=tmp_db_store, max_iterations=3,
            registry=cast(SourceRegistry, _OtxRegistry()),
        )

        assert calls == ["1.2.3.4", "9.9.9.9"]
        assert result.iterations == 2
        assert any(l.action == "strategic_pivot_dispatched" for l in result.logs)
        assert len([l for l in result.logs if l.action == "assessment_metrics"]) == 2
        pivot_evidence = [e for e in result.evidence if e.derived_from == "1.2.3.4"]
        assert len(pivot_evidence) == 1
        assert pivot_evidence[0].normalized["signal"]["entity_value"] == "9.9.9.9"
        assert result.report is not None

    def test_two_vc_sources_agreeing_stops_on_first_round(
        self, monkeypatch, tmp_db_store
    ):
        # L4 Plan A: 2 distinct verdict-capable sources both resolve on round 1 (no gaps),
        # so rule-mode Reasoning's deterministic fallback decides "stop" (_rule_decision:
        # >=2 evidence, no gaps) -> the rule planner ends on round 1 (no_further_leads),
        # never reaching a second round (real graph, real Executor, rule-mode Reasoning +
        # Orchestrator). The verdict is decisive (malicious) -> status completed.
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="rule"))
        monkeypatch.setattr("app.agents.orchestrator.get_config",
                            lambda: _reasoning_cfg(mode="rule"))

        class _FakeAbuseIPDBMalicious:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id, source=Source.abuseipdb,
                    normalized={"signal": {"source_score": 0.8, "source_verdict": "malicious",
                                            "signal_time": None, "categories": ["hacking"]}},
                )

        class _FakeVirusTotalSuspicious:
            def fetch(self, indicator: str, investigation_id: str) -> Evidence:
                return Evidence(
                    investigation_id=investigation_id, source=Source.virustotal,
                    normalized={"signal": {"source_score": 0.6, "source_verdict": "suspicious",
                                            "signal_time": None, "categories": []}},
                )

        fake = {Source.abuseipdb: _FakeAbuseIPDBMalicious(),
                Source.virustotal: _FakeVirusTotalSuspicious()}
        monkeypatch.setattr("app.agents.executor.FETCHERS", fake)

        class _TwoVcRegistry:
            def plan_for(self, t: IndicatorType) -> SourcePlan:
                return SourcePlan(indicator="", type=t,
                                  sources=[Source.abuseipdb, Source.virustotal])

            def config_for(self, source: Source) -> SourceConfig:
                return SourceConfig(name=source.value, tier=1, supported_types=["ip"],
                                    requires_key=False, enabled=True, timeout=5)

            @property
            def source_names(self) -> list[str]:
                return ["abuseipdb", "virustotal"]

        r = run_supervisor_system(
            "1.2.3.4", store=tmp_db_store,
            registry=cast(SourceRegistry, _TwoVcRegistry()),
            max_iterations=3,
        )

        assert r.iterations == 1
        assert r.stop_reason == "no_further_leads"
        assert r.status == InvestigationStatus.completed
