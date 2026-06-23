from __future__ import annotations

import inspect

import pytest
from langgraph.graph import END

from app.agents.executor import make_executor_node
from app.agents.orchestrator import make_orchestrator_node, route_from_orchestrator
from app.agents.reasoning import make_reasoning_node
from app.agents.state import OrchestratorPhase, SupervisorState, make_initial_state
from app.models import Evidence, IndicatorType, Source
from app.osint.registry import SourceConfig, SourcePlan


def _base_state() -> SupervisorState:
    """Fresh initial state for 'example.com', max 3 iterations."""
    return make_initial_state("example.com", IndicatorType.domain, "i1", 3)


def _state(**overrides) -> SupervisorState:
    """Return a base state with the given fields overridden, preserving SupervisorState type."""
    state = _base_state()
    state.update(overrides)  # type: ignore[typeddict-item]
    return state


class TestOrchestrator:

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

    def test_orchestrator_stop_sufficient(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            stop_signal=True,
        ))
        assert result["stop_reason"] == "sufficient"
        assert result["phase"] == OrchestratorPhase.terminal.value
        assert route_from_orchestrator(result) == END

    def test_orchestrator_stop_no_further_leads(self, tmp_db_store):
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            stop_signal=False,
            iteration=1,   # below max_iterations=3
        ))
        assert result["stop_reason"] == "no_further_leads"
        assert result["phase"] == OrchestratorPhase.terminal.value
        assert route_from_orchestrator(result) == END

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
        allowed = {"plan", "route", "stop", "strategic_pivot_considered"}
        node = make_orchestrator_node(tmp_db_store)

        node(_base_state())
        node(_state(phase=OrchestratorPhase.after_executor.value))
        node(_state(phase=OrchestratorPhase.after_reasoning.value, stop_signal=False))

        logs = tmp_db_store.get_logs("i1")
        actions = {log.action for log in logs}
        assert actions.issubset(allowed), f"Unexpected actions: {actions - allowed}"
        assert "pivot_plan" not in actions
        for log in logs:
            assert log.component == "orchestrator"

    def test_orchestrator_stop_no_further_leads_with_recommended_next(self, tmp_db_store):
        # When recommended_next is non-empty and no stop_signal, the Orchestrator logs
        # strategic_pivot_considered (marking it as a recommendation) then stops with
        # no_further_leads — it never executes the pivot in L2a.
        result = make_orchestrator_node(tmp_db_store)(_state(
            phase=OrchestratorPhase.after_reasoning.value,
            stop_signal=False,
            iteration=1,
            recommended_next=["8.8.8.8"],
        ))
        assert result["stop_reason"] == "no_further_leads"
        logs = tmp_db_store.get_logs("i1")
        actions = [log.action for log in logs]
        assert "strategic_pivot_considered" in actions
        # strategic_pivot_considered must come BEFORE stop in the log sequence
        assert actions.index("strategic_pivot_considered") < actions.index("stop")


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


class TestExecutor:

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


# ---------------------------------------------------------------------------
# Helpers shared by TestReasoning
# ---------------------------------------------------------------------------

R_INV_ID = "r-inv-1"

_DNS_OK_SUMMARY    = {"source": "dns",   "error": None,       "normalized": {"a_records": ["1.2.3.4"]}, "derived_from": None}
_WHOIS_OK_SUMMARY  = {"source": "whois", "error": None,       "normalized": {"registrar": "ACME"},      "derived_from": None}
_DNS_ERR_SUMMARY   = {"source": "dns",   "error": "timeout",  "normalized": {},                          "derived_from": None}
_WHOIS_ERR_SUMMARY = {"source": "whois", "error": "RDAP 500", "normalized": {},                          "derived_from": None}
_PIVOT_ERR_SUMMARY = {"source": "dns",   "error": "timeout",  "normalized": {},                          "derived_from": "example.com"}


def _r_state(**overrides) -> SupervisorState:
    s = make_initial_state("example.com", IndicatorType.domain, R_INV_ID, 3)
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

    def test_reasoning_stop_signal_two_successful(self, tmp_db_store):
        result = make_reasoning_node(tmp_db_store)(_two_successful())
        assert result["stop_signal"] is True
        assert result["gaps"] == []

    def test_reasoning_dns_error_blocks_pivot(self, tmp_db_store):
        result = make_reasoning_node(tmp_db_store)(_dns_error())
        assert "DNS failed — pivot blocked" in result["gaps"]
        assert result["stop_signal"] is False

    def test_reasoning_zero_evidence(self, tmp_db_store):
        state = _r_state(evidence_count=0, evidence_summaries=[],
                         executor_report={"local_pivot_performed": False})
        result = make_reasoning_node(tmp_db_store)(state)
        assert result["gaps"] == ["no evidence gathered"]
        assert result["stop_signal"] is False

    def test_reasoning_reads_executor_report(self, tmp_db_store):
        # local_pivot_performed=True, evidence_count>=2, but a pivot-IP summary has an error.
        # The "pivot IP enrichment failed" gap must be present and stop_signal must be False
        # — sufficiency rule must NOT swallow the pivot failure.
        state = _r_state(
            evidence_count=3,
            evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_OK_SUMMARY, _PIVOT_ERR_SUMMARY],
            executor_report={"local_pivot_performed": True},
        )
        result = make_reasoning_node(tmp_db_store)(state)
        assert "pivot IP enrichment failed" in result["gaps"]
        assert "DNS failed — pivot blocked" not in result["gaps"]   # primary DNS was ok
        assert result["stop_signal"] is False

    def test_reasoning_writes_assess_log(self, tmp_db_store):
        make_reasoning_node(tmp_db_store)(_two_successful())
        logs = tmp_db_store.get_logs(R_INV_ID)
        assess_logs = [l for l in logs if l.component == "reasoning" and l.action == "assess"]
        assert len(assess_logs) == 1

    def test_reasoning_sets_rationale(self, tmp_db_store):
        result = make_reasoning_node(tmp_db_store)(_two_successful())
        assert result["rationale"].startswith("sufficient")
        result2 = make_reasoning_node(tmp_db_store)(_dns_error())
        assert result2["rationale"].startswith("insufficient")

    def test_reasoning_recommends_next_from_gaps(self, tmp_db_store):
        result_err = make_reasoning_node(tmp_db_store)(_dns_error())
        assert "retry_dns_or_use_alternative_resolution" in result_err["recommended_next"]

        result_ok = make_reasoning_node(tmp_db_store)(_two_successful())
        assert result_ok["recommended_next"] == []

    def test_reasoning_whois_unavailable_gap(self, tmp_db_store):
        state = _r_state(
            evidence_count=1,
            evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_ERR_SUMMARY],
            executor_report={"local_pivot_performed": False},
        )
        result = make_reasoning_node(tmp_db_store)(state)
        assert "WHOIS unavailable" in result["gaps"]
        assert "retry_whois" in result["recommended_next"]
        assert result["stop_signal"] is False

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
