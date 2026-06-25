from __future__ import annotations

import inspect

import pytest
from langgraph.graph import END

from app.agents.executor import make_executor_node
from app.agents.orchestrator import make_orchestrator_node, route_from_orchestrator
from app.agents.reasoning import _validate_reasoning_output, make_reasoning_node
from app.agents.state import OrchestratorPhase, SupervisorState, make_initial_state
from app.core.config import AppConfig, LLMConfig, LoggingConfig, ReasoningConfig, get_config
from app.models import Evidence, IndicatorType, Source
from app.osint.registry import SourceConfig, SourcePlan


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
        allowed = {"plan", "route", "stop", "strategic_pivot_considered", "report_finalized"}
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
        assert result["stop_signal"] is True
        assert result["gaps"] == []
        assert result["rationale"].startswith("sufficient")

    def test_reasoning_llm_mode_sets_gaps_and_rationale(self, monkeypatch, tmp_db_store):
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": ["WHOIS unavailable"],
                "recommended_next": ["retry_whois"],
                "rationale": "WHOIS failed; DNS exists.",
            }),
        )
        state = _r_state(
            evidence_count=2,
            evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_ERR_SUMMARY],
            executor_report={"local_pivot_performed": False},
        )
        result = make_reasoning_node(tmp_db_store)(state)

        assert result["gaps"] == ["WHOIS unavailable"]
        assert result["recommended_next"] == ["retry_whois"]
        assert result["rationale"] == "WHOIS failed; DNS exists."
        # gaps is non-empty → stop_signal must be False even though evidence_count==2
        assert result["stop_signal"] is False

    def test_reasoning_llm_cannot_set_stop_signal_directly(self, monkeypatch, tmp_db_store):
        # LLM output includes stop_signal and confidence (extra fields) →
        # validation fails → fallback to rule → rule computes stop_signal deterministically.
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": [],
                "recommended_next": [],
                "rationale": "looks sufficient",
                "stop_signal": False,   # extra field → must be rejected
                "confidence": 0.99,     # extra field → must be rejected
            }),
        )
        result = make_reasoning_node(tmp_db_store)(_two_successful())

        # Falls back to rule: evidence_count=2, gaps=[] → stop_signal=True
        assert result["stop_signal"] is True
        # T3: confidence is now set deterministically; LLM's fake value (0.99) must not appear.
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
                "gaps": [], "rationale": "missing recommended_next",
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
                "recommended_next": [],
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
                "gaps": [], "recommended_next": [], "rationale": "sufficient evidence.",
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

    def test_reasoning_llm_success_preserves_llm_rationale_when_no_gaps(
        self, monkeypatch, tmp_db_store
    ):
        llm_rationale = "DNS and WHOIS evidence are enough to stop investigating."
        monkeypatch.setattr("app.agents.reasoning.get_config",
                            lambda: _reasoning_cfg(mode="llm"))
        monkeypatch.setattr(
            "app.agents.reasoning.complete_json",
            lambda msgs, config=None: self._fake_llm_result({
                "gaps": [], "recommended_next": [], "rationale": llm_rationale,
            }),
        )
        result = make_reasoning_node(tmp_db_store)(_two_successful())

        assert result["stop_signal"] is True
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
                "gaps": [], "recommended_next": [], "rationale": "ok",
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

    def test_accepts_valid_output(self):
        gaps, rec, rat = _validate_reasoning_output({
            "gaps": ["WHOIS unavailable"],
            "recommended_next": ["retry_whois"],
            "rationale": "DNS ok, WHOIS failed.",
        })
        assert gaps == ["WHOIS unavailable"]
        assert rec == ["retry_whois"]
        assert "WHOIS" in rat

    def test_accepts_empty_lists(self):
        gaps, rec, rat = _validate_reasoning_output({
            "gaps": [], "recommended_next": [], "rationale": "all good",
        })
        assert gaps == []

    def test_rejects_extra_stop_signal(self):
        with pytest.raises(ValueError, match="unsupported fields"):
            _validate_reasoning_output({
                "gaps": [], "recommended_next": [], "rationale": "x",
                "stop_signal": True,
            })

    def test_rejects_extra_confidence(self):
        with pytest.raises(ValueError, match="unsupported fields"):
            _validate_reasoning_output({
                "gaps": [], "recommended_next": [], "rationale": "x",
                "confidence": 0.99,
            })

    def test_rejects_missing_recommended_next(self):
        with pytest.raises(ValueError, match="recommended_next"):
            _validate_reasoning_output({
                "gaps": [], "rationale": "missing recommended_next",
            })

    def test_rejects_gaps_as_string(self):
        with pytest.raises(ValueError, match="gaps"):
            _validate_reasoning_output({
                "gaps": "none", "recommended_next": [], "rationale": "bad type",
            })

    def test_rejects_empty_rationale(self):
        with pytest.raises(ValueError, match="rationale"):
            _validate_reasoning_output({
                "gaps": [], "recommended_next": [], "rationale": "  ",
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
        claims = r["report"]["evidence_claims"]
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
        assert r["risk_score"] < scoring_cfg.thresholds.suspicious   # stale signal → low score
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
        claims = r["report"]["evidence_claims"]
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
                # First call = assess call → valid
                return TestReasoningT3._fake_llm({
                    "gaps": [], "recommended_next": [], "rationale": "ok",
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
        claims = r["report"]["evidence_claims"]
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
                    "gaps": [], "recommended_next": [], "rationale": "assess rationale",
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
        known = {"plan", "route", "stop", "strategic_pivot_considered", "report_finalized"}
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

    def _bad_vc_registry(self):
        return _registry_with([
            _src("dns"),
            _src("abuseipdb"),   # vc source, no key required → always called
        ])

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
