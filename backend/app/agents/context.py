from __future__ import annotations

import hashlib
import json
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Callable, Literal

from app.agents.state import SupervisorState, _next_step
from app.core.config import ContextPolicy, ExecutionBudgetConfig
from app.models import AgentLog
from app.reasoning.eligibility import is_decision_usable, reliability_metadata
from app.storage.repository import Store

ContextCall = Literal["plan", "assess", "claims"]

CONTEXT_SCHEMA_VERSION = "context-v5"
_CONTEXT_SCHEMA_VERSION = CONTEXT_SCHEMA_VERSION
_PROMPT_TEMPLATE_VERSIONS: dict[ContextCall, str] = {
    "plan": "plan-v5",
    "assess": "assess-v5",
    "claims": "claims-v4",
}
_SUMMARY_FIELDS = (
    "evidence_id",
    "source",
    "source_score",
    "source_verdict",
    "signal_time",
    "categories",
    "entity_type",
    "entity_value",
    "entity_role",
    "derived_from",
    "error",
    "error_kind",
    "pivot_scope",
)


class ContextGroundingError(ValueError):
    """An LLM context cannot be traced completely to the evidence summaries in state."""


@dataclass(frozen=True)
class PackedContext:
    call_id: str
    call: ContextCall
    prompt_template_version: str
    payload: dict[str, Any]
    evidence_ids: tuple[str, ...]
    omitted_evidence_ids: tuple[str, ...]
    context_sha256: str

    def user_content(self) -> str:
        """Canonical JSON sent as the user message."""
        return _canonical_json(self.payload)


def pack_orchestrator_context(
    state: SupervisorState,
    policy: ContextPolicy | None = None,
    execution_budget: ExecutionBudgetConfig | None = None,
) -> PackedContext:
    """Pack only the evidence facts and control state needed for routing.

    The Orchestrator receives compact source outcomes, not source-specific normalized
    documents. This keeps it in its planning boundary while retaining the evidence IDs,
    scores, errors, coverage, and pivot facts needed to judge sufficiency.
    """
    evidence, omitted, manifest = _pack_evidence(
        state["evidence_summaries"],
        include=lambda _: True,
        include_normalized=False,
        policy=policy or ContextPolicy(),
    )
    tool_budget = execution_budget or ExecutionBudgetConfig()
    payload = {
        "indicator": state["indicator"],
        "indicator_type": state["indicator_type"],
        "input_iocs": _json_safe(state["extracted_iocs"]),
        "alert_context": _json_safe(state.get("alert_context")),
        "enriched_ioc_keys": list(state["enriched_ioc_keys"]),
        "iteration": state["iteration"],
        "max_iterations": state["max_iterations"],
        "remaining_iterations": max(state["max_iterations"] - state["iteration"], 0),
        "tool_calls_used": state.get("tool_calls_used", 0),
        "max_total_tool_calls": tool_budget.max_total_tool_calls,
        "remaining_tool_calls": max(
            tool_budget.max_total_tool_calls - state.get("tool_calls_used", 0), 0
        ),
        "report_fresh": state["report_fresh"],
        "gaps": list(state["gaps"]),
        "latest_rationale": state["rationale"],
        "current_verdict": state["verdict"],
        "current_confidence": state["confidence"],
        "current_risk_score": state["risk_score"],
        "successful_sources": sorted({
            item["source"] for item in evidence if is_decision_usable(item)
        }),
        "failed_sources": sorted({
            item["source"] for item in evidence
            if item.get("error") or reliability_metadata(item).get("availability") == "degraded"
        }),
        "evidence_summaries": evidence,
        "context_manifest": manifest,
        "available_source_names": sorted(set(state.get("available_source_names", []))),
        "available_sources_by_ioc": _json_safe(state.get("available_sources_by_ioc", {})),
        "queried_sources": sorted(state.get("queried_sources", [])),
        "strategic_pivot_plan": _json_safe(state.get("pivot_plan", [])),
        "strategic_pivot_history": _json_safe(state.get("strategic_pivot_history", [])),
    }
    return _finish("plan", payload, evidence, omitted)


def pack_reasoning_context(
    state: SupervisorState, policy: ContextPolicy | None = None
) -> PackedContext:
    """Pack complete primary-scope evidence for the analyst call.

    Strategic-pivot rows describe a different indicator and are deliberately excluded from
    primary report prose, matching the deterministic scorer and claim-floor boundaries.
    Failed primary/local calls remain present because their absence is itself a report gap.
    """
    evidence, omitted, manifest = _pack_evidence(
        state["evidence_summaries"],
        include=lambda item: item.get("pivot_scope") != "strategic",
        include_normalized=True,
        policy=policy or ContextPolicy(),
    )
    payload = {
        "indicator": state["indicator"],
        "indicator_type": state["indicator_type"],
        "input_iocs": _json_safe(state["extracted_iocs"]),
        "alert_context": _json_safe(state.get("alert_context")),
        "evidence_summaries": evidence,
        "context_manifest": manifest,
        "executor_report": _json_safe(state["executor_report"]),
        "available_source_names": sorted(set(state.get("available_source_names", []))),
    }
    return _finish("assess", payload, evidence, omitted)


def pack_claims_context(
    state: SupervisorState, policy: ContextPolicy | None = None
) -> PackedContext:
    """Pack only successful primary-scope evidence that a report claim may cite."""
    evidence, omitted, manifest = _pack_evidence(
        state["evidence_summaries"],
        include=lambda item: is_decision_usable(item)
        and item.get("pivot_scope") != "strategic",
        include_normalized=True,
        policy=policy or ContextPolicy(),
    )
    evidence_ids = [item["evidence_id"] for item in evidence]
    payload = {
        "indicator": state["indicator"],
        "indicator_type": state["indicator_type"],
        "input_iocs": _json_safe(state["extracted_iocs"]),
        "valid_evidence_ids": evidence_ids,
        "evidence_summaries": evidence,
        "context_manifest": manifest,
    }
    return _finish("claims", payload, evidence, omitted)


def persist_llm_context(
    store: Store,
    state: SupervisorState,
    component: str,
    packed: PackedContext,
    messages: list[dict[str, str]],
) -> None:
    """Persist the exact evidence context immediately before an LLM call.

    The full packed user payload is retained in agent_logs. Evidence IDs link it back to
    persisted evidence rows, while hashes make later prompt/context drift detectable.
    """
    if not messages or messages[-1].get("role") != "user":
        raise ContextGroundingError("LLM messages must end with the packed user context")
    try:
        actual_payload = json.loads(messages[-1]["content"])
    except (KeyError, json.JSONDecodeError) as exc:
        raise ContextGroundingError("LLM user context must be valid JSON") from exc
    if actual_payload != packed.payload:
        raise ContextGroundingError("LLM user context differs from the validated packed context")

    detail = {
        "context_schema": _CONTEXT_SCHEMA_VERSION,
        "call_id": packed.call_id,
        "call": packed.call,
        "prompt_template_version": packed.prompt_template_version,
        "grounding_complete": True,
        "evidence_ids": list(packed.evidence_ids),
        "evidence_count": len(packed.evidence_ids),
        "omitted_evidence_ids": list(packed.omitted_evidence_ids),
        "context_sha256": packed.context_sha256,
        "messages_sha256": _sha256(messages),
        "packed_context": packed.payload,
    }
    store.add_log(AgentLog(
        investigation_id=state["investigation_id"],
        step=_next_step(state),
        component=component,
        action="llm_context",
        detail=json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str),
    ))


def persist_llm_result(
    store: Store,
    state: SupervisorState,
    component: str,
    packed: PackedContext,
    *,
    status: Literal["success", "transport_error", "validation_error"],
    validated_output: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    """Persist the terminal outcome for one previously logged LLM context."""
    if status == "success" and validated_output is None:
        raise ContextGroundingError("a successful LLM call requires validated_output")
    if status != "success" and not error:
        raise ContextGroundingError("a failed LLM call requires an error message")
    detail: dict[str, Any] = {
        "context_schema": _CONTEXT_SCHEMA_VERSION,
        "call_id": packed.call_id,
        "call": packed.call,
        "prompt_template_version": packed.prompt_template_version,
        "context_sha256": packed.context_sha256,
        "status": status,
    }
    if validated_output is not None:
        safe_output = _json_safe(validated_output)
        detail["validated_output"] = safe_output
        detail["response_sha256"] = _sha256(safe_output)
    if error:
        detail["error"] = error
    store.add_log(AgentLog(
        investigation_id=state["investigation_id"],
        step=_next_step(state),
        component=component,
        action="llm_result",
        detail=json.dumps(detail, ensure_ascii=False, sort_keys=True),
    ))


def _pack_evidence(
    summaries: list[dict[str, Any]],
    *,
    include: Callable[[dict[str, Any]], bool],
    include_normalized: bool,
    policy: ContextPolicy,
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    eligible: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, summary in enumerate(summaries):
        if not isinstance(summary, dict):
            raise ContextGroundingError(f"evidence summary at index {index} must be an object")
        if not include(summary):
            continue
        evidence_id = summary.get("evidence_id")
        if not isinstance(evidence_id, str) or not evidence_id.strip():
            raise ContextGroundingError(
                f"included evidence summary at index {index} has no traceable evidence_id"
            )
        if evidence_id in seen:
            raise ContextGroundingError(f"duplicate evidence_id in context: {evidence_id}")
        seen.add(evidence_id)
        source = summary.get("source")
        if not isinstance(source, str) or not source:
            raise ContextGroundingError(f"evidence {evidence_id} has no traceable source")

        item = {field: _json_safe(summary.get(field)) for field in _SUMMARY_FIELDS}
        item["reliability"] = _json_safe(reliability_metadata(summary))
        if include_normalized:
            normalized = summary.get("normalized", {})
            if not isinstance(normalized, dict):
                raise ContextGroundingError(
                    f"evidence {evidence_id} normalized content must be an object"
                )
            item["normalized"] = _json_safe(normalized)
        eligible.append(item)

    ordered = _fair_order(eligible)
    packed: list[dict[str, Any]] = []
    omitted: list[str] = []
    used_bytes = 0
    for item in ordered:
        item_bytes = len(_canonical_json(item).encode("utf-8"))
        candidate_bytes = used_bytes + item_bytes + (1 if packed else 0)
        if len(packed) >= policy.max_evidence_items or (
            candidate_bytes > policy.max_evidence_bytes
        ):
            omitted.append(item["evidence_id"])
            continue
        packed.append(item)
        used_bytes = candidate_bytes
    manifest = {
        "selection": "fair-round-robin-v1",
        "max_evidence_items": policy.max_evidence_items,
        "max_evidence_bytes": policy.max_evidence_bytes,
        "eligible_count": len(eligible),
        "included_count": len(packed),
        "omitted_count": len(omitted),
        "included_evidence_ids": [item["evidence_id"] for item in packed],
        "omitted_evidence_ids": omitted,
        "included_evidence_bytes": used_bytes,
        "truncated": bool(omitted),
    }
    return packed, omitted, manifest


def _fair_order(evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Round-robin evidence across root targets while prioritizing adverse outcomes."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in evidence:
        root = item.get("derived_from") or item.get("entity_value", "")
        groups[str(root)].append(item)
    queues: deque[tuple[str, deque[dict[str, Any]]]] = deque()
    for key in sorted(groups):
        ranked = sorted(
            groups[key],
            key=lambda item: (
                item.get("source_verdict") not in {"malicious", "suspicious"},
                bool(item.get("error")),
                str(item.get("source", "")),
                str(item["evidence_id"]),
            ),
        )
        queues.append((key, deque(ranked)))
    ordered: list[dict[str, Any]] = []
    while queues:
        key, queue = queues.popleft()
        ordered.append(queue.popleft())
        if queue:
            queues.append((key, queue))
    return ordered


def _finish(
    call: ContextCall,
    payload: dict[str, Any],
    evidence: list[dict[str, Any]],
    omitted: list[str],
) -> PackedContext:
    evidence_ids = tuple(item["evidence_id"] for item in evidence)
    payload_ids = tuple(
        item.get("evidence_id") for item in payload.get("evidence_summaries", [])
    )
    if payload_ids != evidence_ids:
        raise ContextGroundingError("packed evidence chain is incomplete or reordered")
    return PackedContext(
        call_id=str(uuid.uuid4()),
        call=call,
        prompt_template_version=_PROMPT_TEMPLATE_VERSIONS[call],
        payload=payload,
        evidence_ids=evidence_ids,
        omitted_evidence_ids=tuple(omitted),
        context_sha256=_sha256(payload),
    )


def _json_safe(value: Any) -> Any:
    """Return a detached JSON-compatible value with deterministic object-key ordering."""
    return json.loads(_canonical_json(value))


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def canonical_sha256(value: Any) -> str:
    """Public hash helper shared by deterministic audit verification."""
    return _sha256(value)
