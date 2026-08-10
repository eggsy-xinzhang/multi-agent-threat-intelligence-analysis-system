from __future__ import annotations

import dataclasses
import json

import pytest

from app.agents.graph import run_supervisor_system
from app.core.config import ReasoningConfig, get_config
from app.input.parser import parse_threat_input
from app.models import IndicatorType, InvestigationStatus, SourcePlan
from app.observability.audit import evaluate_auditability


class _EmptyRegistry:
    source_names: list[str] = []

    def plan_for(self, indicator_type: IndicatorType) -> SourcePlan:
        return SourcePlan(indicator="", type=indicator_type, sources=[])


@pytest.fixture
def rule_mode(monkeypatch: pytest.MonkeyPatch):
    cfg = dataclasses.replace(get_config(), reasoning=ReasoningConfig(mode="rule"))
    for module in (
        "app.agents.graph",
        "app.agents.executor",
        "app.agents.orchestrator",
        "app.agents.reasoning",
    ):
        monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)


def test_wazuh_shape_extracts_public_iocs_and_excludes_sensor_metadata():
    parsed = parse_threat_input({
        "agent": {"ip": "10.0.0.8", "name": "sensor.example"},
        "manager": {"name": "wazuh.manager"},
        "data": {
            "src_ip": "192.168.1.5",
            "dest_ip": "91.189.95.85",
            "http": {"hostname": "ppa.launchpad.net"},
        },
        "id": "alert-1",
    })
    assert parsed.type == IndicatorType.alert
    assert parsed.display_value == "alert:alert-1"
    assert [(ioc.type, ioc.value) for ioc in parsed.iocs] == [
        (IndicatorType.ip, "91.189.95.85"),
        (IndicatorType.domain, "ppa.launchpad.net"),
    ]
    assert parsed.iocs[0].roles == ["destination"]
    assert parsed.iocs[1].roles == ["host"]
    assert parsed.alert_context is not None
    assert {entity.value for entity in parsed.alert_context.internal_entities} == {
        "10.0.0.8", "192.168.1.5"
    }
    assert all(not entity.queryable for entity in parsed.alert_context.internal_entities)


def test_nested_generic_ioc_value_is_extracted_with_role():
    parsed = parse_threat_input({"ioc": {"value": "8.8.8.8"}})
    assert len(parsed.iocs) == 1
    assert parsed.iocs[0].value == "8.8.8.8"
    assert parsed.iocs[0].roles == ["indicator"]


def test_alert_is_redacted_before_persistence_and_context_counts_fields():
    parsed = parse_threat_input({
        "src_ip": "8.8.8.8",
        "authorization": "Bearer do-not-store",
        "nested": {"api_key": "secret-value", "token_count": 9},
    })
    assert parsed.raw_alert == {
        "src_ip": "8.8.8.8",
        "authorization": "[REDACTED]",
        "nested": {"api_key": "[REDACTED]", "token_count": 9},
    }
    assert parsed.alert_context is not None
    assert parsed.alert_context.redacted_fields == 2


def test_aminer_embedded_json_does_not_treat_dataset_or_sensor_id_as_ioc():
    raw = json.dumps({
        "event": {"dataset": "system.cpu"},
        "agent": {"ip": "10.2.3.4"},
        "destination": {"ip": "8.8.8.8"},
    })
    parsed = parse_threat_input({
        "LogData": {"RawLogData": [raw], "LogResources": ["/var/log/system.cpu.log"]},
        "AMiner": {"ID": "10.9.8.7"},
    })
    assert [(ioc.type, ioc.value) for ioc in parsed.iocs] == [
        (IndicatorType.ip, "8.8.8.8")
    ]


@pytest.mark.parametrize(
    ("alert", "expected_count"),
    [
        ({"agent": {"ip": "10.0.0.1"}, "rule": {"description": "local event"}}, 0),
        ({"data": {"dns": {"query": {"rrname": "evil.example.com"}}}}, 1),
        ({"src_ip": "8.8.8.8", "domain": "evil.example.com"}, 2),
        ({
            "url": "https://evil.example.com/a",
            "dst_ip": "8.8.8.8",
            "file_hash": "a" * 64,
        }, 3),
    ],
)
def test_alert_supports_zero_to_three_iocs(alert, expected_count):
    assert len(parse_threat_input(alert).iocs) == expected_count


def test_duplicate_ioc_merges_source_paths():
    parsed = parse_threat_input({"src_ip": "8.8.8.8", "dst_ip": "8.8.8.8"})
    assert len(parsed.iocs) == 1
    assert parsed.iocs[0].source_paths == ["$.src_ip", "$.dst_ip"]


def test_alert_extracts_global_ipv6_and_filters_private_ipv6():
    parsed = parse_threat_input({
        "src_ip": "fd00::1",
        "dst_ip": "2606:4700:4700::1111",
    })
    assert [(ioc.type, ioc.value) for ioc in parsed.iocs] == [
        (IndicatorType.ip, "2606:4700:4700::1111")
    ]


def test_raw_alert_file_names_are_not_misclassified_as_domains():
    parsed = parse_threat_input({
        "full_log": "GET /img.php /wp-config.php.dist /assets/site.css",
    })
    assert parsed.iocs == []


def test_zero_ioc_alert_finishes_uncertain_without_executor(
    tmp_db_store, rule_mode
):
    result = run_supervisor_system(
        {"agent": {"ip": "10.0.0.1"}, "message": "local-only event"},
        store=tmp_db_store,
        registry=_EmptyRegistry(),  # type: ignore[arg-type]
    )
    assert result.type == IndicatorType.alert
    assert result.status == InvestigationStatus.uncertain
    assert result.stop_reason == "no_actionable_ioc"
    assert result.extracted_iocs == []
    assert result.report is not None and result.report.verdict.value == "unknown"
    assert not any(log.component == "executor" for log in result.logs)
    audit = evaluate_auditability(result)
    assert audit.complete
    assert audit.profile == "no_actionable_ioc"
    assert {
        check.name for check in audit.checks if not check.applicable
    } == {
        "tool_to_evidence",
        "runtime_observability",
        "risk_score_traceability",
        "report_claim_grounding",
    }


def test_orchestrator_baseline_enriches_each_alert_ioc(
    tmp_db_store, rule_mode
):
    result = run_supervisor_system(
        {"src_ip": "8.8.8.8", "domain": "evil.example.com", "file_hash": "b" * 64},
        store=tmp_db_store,
        max_iterations=3,
        registry=_EmptyRegistry(),  # type: ignore[arg-type]
    )
    completed = [
        json.loads(log.detail)["target"]
        for log in result.logs
        if log.component == "executor" and log.action == "execution_completed"
    ]
    assert completed == ["8.8.8.8", "evil.example.com", "b" * 64]
    assert result.iterations == 3
    assert len(result.extracted_iocs) == 3


def test_alert_ioc_count_does_not_override_hard_iteration_budget(
    tmp_db_store, rule_mode
):
    result = run_supervisor_system(
        {"src_ip": "8.8.8.8", "domain": "evil.example.com", "file_hash": "b" * 64},
        store=tmp_db_store,
        max_iterations=1,
        registry=_EmptyRegistry(),  # type: ignore[arg-type]
    )
    completed = [
        json.loads(log.detail)["target"]
        for log in result.logs
        if log.component == "executor" and log.action == "execution_completed"
    ]
    assert completed == ["8.8.8.8"]
    assert result.iterations == 1
    assert result.status == InvestigationStatus.uncertain
    assert result.report is not None
    assert any("2 extracted IOC(s)" in gap for gap in result.report.gaps)
