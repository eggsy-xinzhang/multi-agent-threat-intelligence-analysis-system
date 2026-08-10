from __future__ import annotations

import json

import pytest

from app.agents.context import (
    ContextGroundingError,
    pack_claims_context,
    pack_orchestrator_context,
    pack_reasoning_context,
    persist_llm_context,
    persist_llm_result,
)
from app.agents.state import make_initial_state
from app.core.config import ContextPolicy
from app.input.parser import parse_threat_input
from app.models import IndicatorType, InvestigationStatus


def _state():
    state = make_initial_state("example.com", IndicatorType.domain, "ctx-inv", 3)
    state["iteration"] = 1
    state["available_source_names"] = ["whois", "dns", "dns"]
    state["evidence_summaries"] = [
        {
            "evidence_id": "ev-primary",
            "source": "dns",
            "source_score": None,
            "source_verdict": "unknown",
            "signal_time": None,
            "categories": [],
            "entity_type": "domain",
            "entity_value": "example.com",
            "entity_role": "primary",
            "normalized": {"resolves": True, "a_records": ["1.2.3.4"]},
            "derived_from": None,
            "error": None,
            "error_kind": None,
            "pivot_scope": None,
        },
        {
            "evidence_id": "ev-failed",
            "source": "whois",
            "source_score": None,
            "source_verdict": "unknown",
            "signal_time": None,
            "categories": [],
            "entity_type": "domain",
            "entity_value": "example.com",
            "entity_role": "primary",
            "normalized": {},
            "derived_from": None,
            "error": "timeout",
            "error_kind": "timeout",
            "pivot_scope": None,
        },
        {
            "evidence_id": "ev-strategic",
            "source": "virustotal",
            "source_score": 0.9,
            "source_verdict": "malicious",
            "signal_time": None,
            "categories": ["malware"],
            "entity_type": "ip",
            "entity_value": "9.9.9.9",
            "entity_role": "pivot",
            "normalized": {"malicious_engines": 10},
            "derived_from": "example.com",
            "error": None,
            "error_kind": None,
            "pivot_scope": "strategic",
        },
    ]
    return state


def test_orchestrator_context_is_compact_complete_and_budgeted() -> None:
    packed = pack_orchestrator_context(_state())

    assert packed.evidence_ids == ("ev-strategic", "ev-primary", "ev-failed")
    assert packed.payload["remaining_iterations"] == 2
    assert packed.payload["remaining_tool_calls"] == 256
    assert packed.payload["available_source_names"] == ["dns", "whois"]
    assert all("normalized" not in item for item in packed.payload["evidence_summaries"])


def test_reasoning_and_claim_contexts_enforce_primary_grounding_scope() -> None:
    state = _state()
    assess = pack_reasoning_context(state)
    claims = pack_claims_context(state)

    assert assess.evidence_ids == ("ev-primary", "ev-failed")
    assert assess.payload["evidence_summaries"][0]["normalized"]["resolves"] is True
    assert claims.evidence_ids == ("ev-primary",)
    assert claims.payload["valid_evidence_ids"] == ["ev-primary"]


def test_stale_cache_is_context_only_and_cannot_ground_claims() -> None:
    state = _state()
    stale = state["evidence_summaries"][0]
    stale["normalized"]["_reliability"] = {
        "availability": "degraded",
        "cache_stale": True,
    }

    plan = pack_orchestrator_context(state)
    assess = pack_reasoning_context(state)
    claims = pack_claims_context(state)

    assert "dns" not in plan.payload["successful_sources"]
    assert "dns" in plan.payload["failed_sources"]
    assert "ev-primary" in assess.evidence_ids
    assert "ev-primary" not in claims.evidence_ids


def test_alert_context_is_available_for_planning_but_raw_alert_is_never_packed() -> None:
    parsed = parse_threat_input({
        "rule": {"id": "1001", "description": "Suspicious outbound connection"},
        "src_ip": "10.0.0.5",
        "dst_ip": "8.8.8.8",
        "authorization": "Bearer secret",
    })
    state = make_initial_state(
        parsed.display_value,
        parsed.type,
        "ctx-alert",
        3,
        extracted_iocs=parsed.iocs,
        raw_alert=parsed.raw_alert,
        alert_context=parsed.alert_context,
    )

    plan = pack_orchestrator_context(state)
    assess = pack_reasoning_context(state)
    claims = pack_claims_context(state)

    assert plan.payload["alert_context"]["rule_id"] == "1001"
    assert assess.payload["alert_context"]["internal_entities"][0]["value"] == "10.0.0.5"
    assert "raw_alert" not in plan.payload
    assert "raw_alert" not in assess.payload
    assert "alert_context" not in claims.payload


def test_context_hash_is_stable_for_equivalent_mapping_order() -> None:
    first = _state()
    second = _state()
    normalized = second["evidence_summaries"][0]["normalized"]
    second["evidence_summaries"][0]["normalized"] = {
        "a_records": normalized["a_records"],
        "resolves": normalized["resolves"],
    }

    assert pack_reasoning_context(first).context_sha256 == pack_reasoning_context(
        second
    ).context_sha256


def test_context_limits_are_hard_and_omissions_are_manifested() -> None:
    state = _state()
    state["evidence_summaries"] *= 1
    limited = pack_orchestrator_context(
        state, ContextPolicy(max_evidence_items=2, max_evidence_bytes=100_000)
    )

    manifest = limited.payload["context_manifest"]
    assert len(limited.evidence_ids) == 2
    assert len(limited.omitted_evidence_ids) == 1
    assert manifest["included_evidence_ids"] == list(limited.evidence_ids)
    assert manifest["omitted_evidence_ids"] == list(limited.omitted_evidence_ids)
    assert manifest["truncated"] is True
    assert manifest["included_evidence_bytes"] <= manifest["max_evidence_bytes"]


def test_context_round_robin_keeps_multiple_root_iocs_visible() -> None:
    state = _state()
    state["evidence_summaries"] = [
        {
            **state["evidence_summaries"][0],
            "evidence_id": f"a-{index}",
            "entity_value": "a.example",
        }
        for index in range(3)
    ] + [
        {
            **state["evidence_summaries"][0],
            "evidence_id": "b-0",
            "entity_value": "b.example",
        }
    ]
    limited = pack_orchestrator_context(
        state, ContextPolicy(max_evidence_items=2, max_evidence_bytes=100_000)
    )
    values = {
        item["entity_value"] for item in limited.payload["evidence_summaries"]
    }
    assert values == {"a.example", "b.example"}


def test_untraceable_or_duplicate_evidence_is_rejected_before_llm() -> None:
    state = _state()
    state["evidence_summaries"][0]["evidence_id"] = ""
    with pytest.raises(ContextGroundingError, match="evidence_id"):
        pack_reasoning_context(state)

    state = _state()
    state["evidence_summaries"][1]["evidence_id"] = "ev-primary"
    with pytest.raises(ContextGroundingError, match="duplicate"):
        pack_orchestrator_context(state)


def test_persisted_context_is_exactly_the_context_sent_to_llm(tmp_db_store) -> None:
    state = _state()
    tmp_db_store.create_investigation(
        id=state["investigation_id"],
        indicator=state["indicator"],
        type=IndicatorType.domain,
        status=InvestigationStatus.running,
    )
    packed = pack_reasoning_context(state)
    messages = [
        {"role": "system", "content": "system"},
        {"role": "user", "content": packed.user_content()},
    ]

    persist_llm_context(tmp_db_store, state, "reasoning", packed, messages)
    persist_llm_result(
        tmp_db_store,
        state,
        "reasoning",
        packed,
        status="success",
        validated_output={"gaps": [], "rationale": "grounded"},
    )

    logs = tmp_db_store.get_logs(state["investigation_id"])
    log = logs[0]
    detail = json.loads(log.detail)
    assert log.action == "llm_context"
    assert detail["grounding_complete"] is True
    assert detail["evidence_ids"] == ["ev-primary", "ev-failed"]
    assert detail["packed_context"] == packed.payload
    assert len(detail["context_sha256"]) == 64
    assert len(detail["messages_sha256"]) == 64
    result_detail = json.loads(logs[1].detail)
    assert result_detail["call_id"] == detail["call_id"] == packed.call_id
    assert result_detail["context_sha256"] == detail["context_sha256"]
    assert len(result_detail["response_sha256"]) == 64


def test_context_persistence_rejects_message_tampering(tmp_db_store) -> None:
    state = _state()
    packed = pack_reasoning_context(state)
    messages = [
        {"role": "system", "content": "system"},
        {"role": "user", "content": json.dumps({"indicator": "tampered"})},
    ]

    with pytest.raises(ContextGroundingError, match="differs"):
        persist_llm_context(tmp_db_store, state, "reasoning", packed, messages)
