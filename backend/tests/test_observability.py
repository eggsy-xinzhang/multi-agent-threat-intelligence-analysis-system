from __future__ import annotations

import dataclasses
import json
from contextlib import AbstractContextManager

import pytest
from app.agents.graph import run_supervisor_system
from app.core.config import ObservabilityConfig, ReasoningConfig, get_config
from app.observability.audit import evaluate_auditability
from app.observability.trulens import observe_langgraph


def _rule_config():
    return dataclasses.replace(
        get_config(),
        reasoning=ReasoningConfig(mode="rule"),
        observability=ObservabilityConfig(trulens_enabled=False),
    )


def test_completed_system_has_a_formally_complete_audit_chain(
    monkeypatch, tmp_db_store, mock_fetchers
) -> None:
    cfg = _rule_config()
    for module in (
        "app.agents.graph",
        "app.agents.executor",
        "app.agents.orchestrator",
        "app.agents.reasoning",
    ):
        monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)

    result = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=3)
    audit = evaluate_auditability(result)

    assert audit.complete is True
    assert audit.score == 1.0
    assert audit.broken_links == []
    assert {check.name for check in audit.checks} == {
        "investigation_identity",
        "trace_sequence",
        "decision_trace",
        "tool_to_evidence",
        "llm_context_chain",
        "runtime_observability",
        "risk_score_traceability",
        "report_claim_grounding",
        "terminal_output",
    }


def test_audit_detects_a_dangling_report_claim(
    monkeypatch, tmp_db_store, mock_fetchers
) -> None:
    cfg = _rule_config()
    for module in (
        "app.agents.graph",
        "app.agents.executor",
        "app.agents.orchestrator",
        "app.agents.reasoning",
    ):
        monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)

    result = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=3)
    assert result.report is not None
    claim = result.report.evidence_claims[0]
    result.report.evidence_claims[0] = claim.model_copy(
        update={"evidence_refs": ["missing-evidence"]}
    )

    audit = evaluate_auditability(result)

    assert audit.complete is False
    assert "report_claim_grounding" in audit.broken_links


def test_audit_replays_score_from_persisted_evidence(
    monkeypatch, tmp_db_store, mock_fetchers_vc
) -> None:
    cfg = _rule_config()
    for module in (
        "app.agents.graph",
        "app.agents.executor",
        "app.agents.orchestrator",
        "app.agents.reasoning",
    ):
        monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)

    result = run_supervisor_system("1.2.3.4", store=tmp_db_store, max_iterations=2)
    adverse = next(item for item in result.evidence if item.source.value == "abuseipdb")
    adverse.normalized["signal"]["source_score"] = 1.0

    audit = evaluate_auditability(result)

    assert audit.complete is False
    assert "risk_score_traceability" in audit.broken_links


def test_audit_detects_broken_tool_call_parent(
    monkeypatch, tmp_db_store, mock_fetchers
) -> None:
    cfg = _rule_config()
    for module in (
        "app.agents.graph",
        "app.agents.executor",
        "app.agents.orchestrator",
        "app.agents.reasoning",
    ):
        monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)

    result = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=2)
    outcome = next(log for log in result.logs if log.action == "queried")
    payload = json.loads(outcome.detail)
    payload["parent_event_id"] = "missing-event"
    outcome.detail = json.dumps(payload)

    audit = evaluate_auditability(result)

    assert audit.complete is False
    assert {"decision_trace", "tool_to_evidence"} <= set(audit.broken_links)


def test_terminal_audit_artifact_is_persisted_and_immutable(
    monkeypatch, tmp_db_store, mock_fetchers
) -> None:
    cfg = _rule_config()
    for module in (
        "app.agents.graph",
        "app.agents.executor",
        "app.agents.orchestrator",
        "app.agents.reasoning",
    ):
        monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)

    result = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=2)
    persisted = tmp_db_store.get_audit_report(result.id)

    assert persisted is not None
    assert persisted.schema_version == "audit-v2"
    with pytest.raises(ValueError, match="immutable"):
        tmp_db_store.save_audit_report(persisted.model_copy(update={"score": 0.0}))


def test_trulens_wrapper_is_a_side_channel(monkeypatch) -> None:
    events: list[str] = []

    class FakeRecorder(AbstractContextManager):
        def __init__(self, graph, **kwargs) -> None:
            events.append(f"init:{kwargs['app_name']}:{kwargs['app_version']}")

        def __enter__(self):
            events.append("enter")
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            events.append("exit")
            return False

    class FakeModule:
        TruGraph = FakeRecorder

    monkeypatch.setattr("app.observability.trulens.import_module", lambda _: FakeModule)
    graph = object()
    config = ObservabilityConfig(
        trulens_enabled=True,
        app_name="audit-test",
        app_version="v1",
    )

    with observe_langgraph(graph, config) as observed:
        assert observed is graph
        events.append("invoke")

    assert events == ["init:audit-test:v1", "enter", "invoke", "exit"]


def test_trulens_setup_failure_can_fail_open(monkeypatch) -> None:
    def fail_import(_: str):
        raise ImportError("missing")

    monkeypatch.setattr("app.observability.trulens.import_module", fail_import)
    graph = object()
    failures: list[str] = []
    config = ObservabilityConfig(trulens_enabled=True, failure_mode="fail_open")

    with observe_langgraph(graph, config, failures) as observed:
        assert observed is graph

    assert failures and "setup failed" in failures[0]


def test_fail_open_observer_error_is_persisted_in_audit(
    monkeypatch, tmp_db_store, mock_fetchers
) -> None:
    cfg = dataclasses.replace(
        _rule_config(),
        observability=ObservabilityConfig(
            trulens_enabled=True,
            failure_mode="fail_open",
        ),
    )
    for module in (
        "app.agents.graph",
        "app.agents.executor",
        "app.agents.orchestrator",
        "app.agents.reasoning",
    ):
        monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)

    def fail_import(_: str):
        raise ImportError("missing")

    monkeypatch.setattr("app.observability.trulens.import_module", fail_import)
    result = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=2)
    audit = tmp_db_store.get_audit_report(result.id)

    assert result.status.value in {"completed", "uncertain"}
    assert any(log.action == "observability_failed" for log in result.logs)
    assert audit is not None
    assert "runtime_observability" in audit.broken_links


def test_trulens_setup_failure_can_be_strict(monkeypatch) -> None:
    def fail_import(_: str):
        raise ImportError("missing")

    monkeypatch.setattr("app.observability.trulens.import_module", fail_import)
    config = ObservabilityConfig(trulens_enabled=True, failure_mode="strict")

    with pytest.raises(RuntimeError, match="TruLens setup failed"):
        with observe_langgraph(object(), config):
            pass
