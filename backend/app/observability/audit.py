from __future__ import annotations

import json
import math
from collections import Counter
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.agents.context import CONTEXT_SCHEMA_VERSION, canonical_sha256
from app.models import AgentLog, Claim, InvestigationResult, InvestigationStatus
from app.observability.manifest import (
    manifest_policy_hash_matches,
    scoring_config_from_manifest,
)
from app.reasoning import confidence as confidence_mod
from app.reasoning import correlation, scorer
from app.reasoning.eligibility import is_decision_usable

AUDIT_SCHEMA_VERSION = "audit-v2"


class AuditCheck(BaseModel):
    """One deterministic, reproducible audit-chain assertion."""

    name: str
    passed: bool
    applicable: bool = True
    detail: str
    evidence_refs: list[str] = Field(default_factory=list)
    log_refs: list[str] = Field(default_factory=list)


class AuditReport(BaseModel):
    """Formal input-to-output audit result for one investigation snapshot."""

    schema_version: str = AUDIT_SCHEMA_VERSION
    investigation_id: str
    profile: str
    complete: bool
    score: float
    checks: list[AuditCheck]
    broken_links: list[str] = Field(default_factory=list)
    semantic_grounding_status: str = "not_evaluated"


def evaluate_auditability(result: InvestigationResult) -> AuditReport:
    """Verify the persisted input -> trace -> evidence -> score/claim -> output chain.

    This evaluator is intentionally deterministic. TruLens may retain and analyse runtime
    spans, but it is not the authority for whether references and persisted trace links are
    valid; the checks below are computed solely from the investigation snapshot.
    """
    checks = [
        _identity_check(result),
        _sequence_check(result),
        _decision_trace_check(result),
        _tool_evidence_check(result),
        _llm_context_chain_check(result),
        _runtime_observability_check(result),
        _risk_score_check(result),
        _claim_grounding_check(result),
        _terminal_output_check(result),
    ]
    applicable = [check for check in checks if check.applicable]
    broken = [check.name for check in applicable if not check.passed]
    score = sum(check.passed for check in applicable) / len(applicable) if applicable else 0.0
    profile = (
        "no_actionable_ioc"
        if result.stop_reason == "no_actionable_ioc"
        else "failed"
        if result.status == InvestigationStatus.failed
        else "full_investigation"
    )
    return AuditReport(
        investigation_id=result.id,
        profile=profile,
        complete=not broken,
        score=score,
        checks=checks,
        broken_links=broken,
    )


def _identity_check(result: InvestigationResult) -> AuditCheck:
    evidence_ids = [item.id for item in result.evidence]
    log_ids = [item.id for item in result.logs]
    wrong_evidence = [item.id for item in result.evidence if item.investigation_id != result.id]
    wrong_logs = [item.id for item in result.logs if item.investigation_id != result.id]
    duplicate_evidence = _duplicates(evidence_ids)
    duplicate_logs = _duplicates(log_ids)
    issues = []
    if wrong_evidence:
        issues.append(f"{len(wrong_evidence)} evidence rows belong to another investigation")
    if wrong_logs:
        issues.append(f"{len(wrong_logs)} logs belong to another investigation")
    if duplicate_evidence:
        issues.append(f"duplicate evidence ids: {sorted(duplicate_evidence)}")
    if duplicate_logs:
        issues.append(f"duplicate log ids: {sorted(duplicate_logs)}")
    return AuditCheck(
        name="investigation_identity",
        passed=not issues,
        detail="All persisted rows are uniquely bound to the input investigation."
        if not issues else "; ".join(issues),
        evidence_refs=sorted(set(wrong_evidence) | duplicate_evidence),
        log_refs=sorted(set(wrong_logs) | duplicate_logs),
    )


def _sequence_check(result: InvestigationResult) -> AuditCheck:
    ordered = sorted(result.logs, key=lambda item: item.step)
    steps = [item.step for item in ordered]
    unique = len(steps) == len(set(steps))
    positive = all(step > 0 for step in steps)
    monotonic_time = all(
        left.timestamp <= right.timestamp for left, right in zip(ordered, ordered[1:])
    )
    passed = bool(ordered) and unique and positive and monotonic_time
    issues = []
    if not ordered:
        issues.append("trace is empty")
    if not unique:
        issues.append("trace step numbers are not unique")
    if not positive:
        issues.append("trace contains a non-positive step")
    if not monotonic_time:
        issues.append("timestamps move backwards in step order")
    return AuditCheck(
        name="trace_sequence",
        passed=passed,
        detail="Trace has one total, chronological step order."
        if passed else "; ".join(issues),
        log_refs=[item.id for item in ordered],
    )


def _decision_trace_check(result: InvestigationResult) -> AuditCheck:
    logs = sorted(result.logs, key=lambda item: item.step)
    if result.stop_reason == "no_actionable_ioc":
        required = {
            ("input", "iocs_extracted"),
            ("orchestrator", "plan"),
            ("orchestrator", "stop"),
        }
    else:
        required = {
            ("orchestrator", "plan"),
            ("executor", "execution_contract"),
            ("executor", "execution_completed"),
            ("reasoning", "assess"),
            ("reasoning", "assessment_metrics"),
            ("orchestrator", "stop"),
        }
    present = {(item.component, item.action) for item in logs}
    missing = sorted(f"{component}:{action}" for component, action in required - present)

    causal_actions = {
        "plan", "route_guard", "execution_contract", "execution_completed",
        "source_query_started", "queried", "failed", "source_observed",
        "claim_grounded", "assessment_metrics", "report_finalized", "stop",
    }
    seen_events: dict[str, AgentLog] = {}
    duplicate_events: list[str] = []
    broken_parents: list[str] = []
    malformed: list[str] = []
    payloads: list[tuple[AgentLog, dict[str, Any]]] = []
    for log in logs:
        if log.action not in causal_actions:
            continue
        payload = _json_object(log.detail)
        if payload.get("trace_schema") != "trace-v2":
            malformed.append(log.id)
            continue
        event_id = payload.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            malformed.append(log.id)
            continue
        if event_id in seen_events:
            duplicate_events.append(event_id)
        parent = payload.get("parent_event_id")
        if parent is not None and (not isinstance(parent, str) or parent not in seen_events):
            broken_parents.append(log.id)
        seen_events[event_id] = log
        payloads.append((log, payload))

    decisions = {
        payload.get("decision_id"): payload
        for log, payload in payloads
        if log.action in {"plan", "route_guard"}
        and _valid_plan_payload(payload)
    }
    bad_correlations: list[str] = []
    executions: dict[str, dict[str, Any]] = {}
    for log, payload in payloads:
        decision = decisions.get(payload.get("decision_id"))
        if log.action == "execution_contract":
            execution_id = payload.get("execution_id")
            if (
                not isinstance(execution_id, str)
                or decision is None
                or decision.get("route") != "executor"
            ):
                bad_correlations.append(log.id)
            else:
                executions[execution_id] = payload
        elif log.action == "execution_completed":
            contract = executions.get(str(payload.get("execution_id")))
            if contract is None or payload.get("decision_id") != contract.get("decision_id"):
                bad_correlations.append(log.id)
        elif log.action == "assessment_metrics":
            if decision is None or decision.get("route") != "reasoning":
                bad_correlations.append(log.id)

    passed = not (
        missing or malformed or duplicate_events or broken_parents or bad_correlations
    )
    issues = []
    if missing:
        issues.append(f"missing decision stages: {missing}")
    if malformed:
        issues.append(f"causal events are malformed: {sorted(malformed)}")
    if duplicate_events:
        issues.append(f"duplicate event ids: {sorted(set(duplicate_events))}")
    if broken_parents:
        issues.append(f"parent events are missing or not earlier: {sorted(broken_parents)}")
    if bad_correlations:
        issues.append(f"decision/execution/assessment links disagree: {sorted(bad_correlations)}")
    return AuditCheck(
        name="decision_trace",
        passed=passed,
        detail="Every causal event links to an earlier parent and the owning decision."
        if passed else "; ".join(issues),
        log_refs=[item.id for item in logs if item.component in {"orchestrator", "executor", "reasoning"}],
    )


def _tool_evidence_check(result: InvestigationResult) -> AuditCheck:
    if result.stop_reason == "no_actionable_ioc":
        return AuditCheck(
            name="tool_to_evidence",
            passed=True,
            applicable=False,
            detail="Not applicable: the alert contained no actionable IOC and no tool was called.",
        )
    started_by_call: dict[str, list[AgentLog]] = {}
    outcome_by_call: dict[str, list[AgentLog]] = {}
    observed_by_call: dict[str, list[AgentLog]] = {}
    completed_by_execution: dict[str, list[AgentLog]] = {}
    malformed: list[str] = []
    for log in result.logs:
        payload = _json_object(log.detail)
        tool_call_id = payload.get("tool_call_id")
        if log.action == "source_query_started":
            if isinstance(tool_call_id, str):
                started_by_call.setdefault(tool_call_id, []).append(log)
            else:
                malformed.append(log.id)
        if log.action in {"queried", "failed"} and payload.get("kind") == "source_query_outcome":
            if isinstance(tool_call_id, str):
                outcome_by_call.setdefault(tool_call_id, []).append(log)
            else:
                malformed.append(log.id)
        if log.action == "source_observed" and payload.get("kind") == "source_observed":
            if isinstance(tool_call_id, str):
                observed_by_call.setdefault(tool_call_id, []).append(log)
            else:
                malformed.append(log.id)
        if log.action == "execution_completed":
            execution_id = payload.get("execution_id")
            if isinstance(execution_id, str):
                completed_by_execution.setdefault(execution_id, []).append(log)
            else:
                malformed.append(log.id)

    cardinality: list[str] = []
    missing_observation: list[str] = []
    mismatched: list[str] = []
    evidence_calls: set[str] = set()
    evidence_by_execution: dict[str, list[tuple[str, str]]] = {}
    for evidence in result.evidence:
        raw_audit = evidence.normalized.get("_audit")
        audit: dict[str, Any] = raw_audit if isinstance(raw_audit, dict) else {}
        tool_call_id = audit.get("tool_call_id")
        if not isinstance(tool_call_id, str):
            mismatched.append(evidence.id)
            continue
        evidence_calls.add(tool_call_id)
        audit_execution_id = audit.get("execution_id")
        if isinstance(audit_execution_id, str):
            evidence_by_execution.setdefault(audit_execution_id, []).append(
                (tool_call_id, evidence.id)
            )
        else:
            mismatched.append(evidence.id)
        starts = started_by_call.get(tool_call_id, [])
        outcomes = outcome_by_call.get(tool_call_id, [])
        if len(starts) != 1 or len(outcomes) != 1:
            cardinality.append(tool_call_id)
            continue
        outcome = outcomes[0]
        payload = _json_object(outcome.detail)
        usable = is_decision_usable(
            {"error": evidence.error, "normalized": evidence.normalized}
        )
        expected_action = "queried" if usable else "failed"
        start_payload = _json_object(starts[0].detail)
        if any((
            outcome.action != expected_action,
            payload.get("evidence_id") != evidence.id,
            payload.get("source") != evidence.source.value,
            payload.get("source") != start_payload.get("source"),
            payload.get("target") != start_payload.get("target"),
            payload.get("execution_id") != audit.get("execution_id"),
            payload.get("decision_id") != audit.get("decision_id"),
            payload.get("parent_event_id") != start_payload.get("event_id"),
        )):
            mismatched.append(evidence.id)
        observations = observed_by_call.get(tool_call_id, [])
        if usable and len(observations) != 1:
            missing_observation.append(evidence.id)
        elif usable:
            observed_payload = _json_object(observations[0].detail)
            if any((
                observed_payload.get("evidence_id") != evidence.id,
                observed_payload.get("parent_event_id") != payload.get("event_id"),
                observed_payload.get("execution_id") != audit_execution_id,
                observed_payload.get("decision_id") != audit.get("decision_id"),
            )):
                mismatched.append(evidence.id)
        if not usable and observations:
            mismatched.append(evidence.id)

    for execution_id in set(evidence_by_execution) | set(completed_by_execution):
        completed = completed_by_execution.get(execution_id, [])
        if len(completed) != 1:
            cardinality.append(f"execution:{execution_id}")
            continue
        completion = _json_object(completed[0].detail)
        pairs = evidence_by_execution.get(execution_id, [])
        completed_calls = completion.get("tool_call_ids")
        completed_refs = completion.get("evidence_ids")
        if (
            not isinstance(completed_calls, list)
            or not all(isinstance(item, str) for item in completed_calls)
            or not isinstance(completed_refs, list)
            or not all(isinstance(item, str) for item in completed_refs)
            or sorted(completed_calls) != sorted(call for call, _ in pairs)
            or sorted(completed_refs) != sorted(ref for _, ref in pairs)
        ):
            mismatched.append(f"execution:{execution_id}")

    orphan_calls = sorted(
        (set(started_by_call) | set(outcome_by_call) | set(observed_by_call)) - evidence_calls
    )
    passed = not (
        malformed or cardinality or missing_observation or mismatched or orphan_calls
    )
    issues = []
    if cardinality:
        issues.append(f"tool calls do not have exactly one start and outcome: {sorted(cardinality)}")
    if missing_observation:
        issues.append(f"successful evidence without observation: {sorted(missing_observation)}")
    if mismatched:
        issues.append(f"tool outcome/evidence mismatch: {sorted(mismatched)}")
    if orphan_calls:
        issues.append(f"tool events with no evidence row: {orphan_calls}")
    if malformed:
        issues.append(f"malformed tool outcome logs: {sorted(malformed)}")
    return AuditCheck(
        name="tool_to_evidence",
        passed=passed,
        detail="Every tool call has one start, one outcome, one evidence row, and a matching observation."
        if passed else "; ".join(issues),
        evidence_refs=sorted({item.id for item in result.evidence}),
        log_refs=sorted({
            item.id
            for grouped in (
                started_by_call,
                outcome_by_call,
                observed_by_call,
                completed_by_execution,
            )
            for items in grouped.values()
            for item in items
        }),
    )


def _llm_context_chain_check(result: InvestigationResult) -> AuditCheck:
    """Verify bounded LLM inputs, terminal outputs, hashes, and grounding references."""
    contexts = [log for log in result.logs if log.action == "llm_context"]
    results = [log for log in result.logs if log.action == "llm_result"]
    if not contexts and not results:
        return AuditCheck(
            name="llm_context_chain",
            passed=True,
            detail="No LLM calls were made; rule-mode execution needs no LLM chain.",
        )

    issues: list[str] = []
    valid_evidence = {item.id for item in result.evidence}
    context_by_call: dict[str, tuple[AgentLog, dict[str, Any]]] = {}
    for log in contexts:
        payload = _json_object(log.detail)
        call_id = payload.get("call_id")
        packed = payload.get("packed_context")
        refs = payload.get("evidence_ids")
        omitted = payload.get("omitted_evidence_ids", [])
        if (
            payload.get("context_schema") != CONTEXT_SCHEMA_VERSION
            or not isinstance(call_id, str)
            or not isinstance(packed, dict)
            or not isinstance(packed.get("evidence_summaries"), list)
            or not isinstance(refs, list)
            or not all(isinstance(ref, str) for ref in refs)
            or not isinstance(omitted, list)
            or not all(isinstance(ref, str) for ref in omitted)
        ):
            issues.append(f"malformed LLM context log {log.id}")
            continue
        if call_id in context_by_call:
            issues.append(f"duplicate LLM context call_id {call_id}")
            continue
        context_by_call[call_id] = (log, payload)
        packed_refs = [
            item.get("evidence_id")
            for item in packed.get("evidence_summaries", [])
            if isinstance(item, dict)
        ]
        manifest = packed.get("context_manifest")
        if packed_refs != refs:
            issues.append(f"context {call_id} evidence list differs from packed payload")
        if not isinstance(manifest, dict) or (
            manifest.get("included_evidence_ids") != refs
            or manifest.get("omitted_evidence_ids") != omitted
            or manifest.get("included_count") != len(refs)
            or manifest.get("omitted_count") != len(omitted)
        ):
            issues.append(f"context {call_id} has an invalid truncation manifest")
        else:
            evidence_items = packed.get("evidence_summaries", [])
            actual_bytes = sum(
                len(json.dumps(
                    item,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                    default=str,
                ).encode("utf-8"))
                for item in evidence_items
            ) + max(len(evidence_items) - 1, 0)
            max_items = manifest.get("max_evidence_items")
            max_bytes = manifest.get("max_evidence_bytes")
            eligible_count = manifest.get("eligible_count")
            if (
                not isinstance(max_items, int)
                or not isinstance(max_bytes, int)
                or manifest.get("included_evidence_bytes") != actual_bytes
                or len(refs) > max_items
                or actual_bytes > max_bytes
                or eligible_count != len(refs) + len(omitted)
                or manifest.get("truncated") is not bool(omitted)
                or set(refs) & set(omitted)
            ):
                issues.append(f"context {call_id} violates its declared context budget")
        if payload.get("context_sha256") != canonical_sha256(packed):
            issues.append(f"context {call_id} hash mismatch")
        unknown = sorted((set(refs) | set(omitted)) - valid_evidence)
        if unknown:
            issues.append(f"context {call_id} references unknown evidence {unknown}")

    result_by_call: dict[str, list[tuple[AgentLog, dict[str, Any]]]] = {}
    for log in results:
        payload = _json_object(log.detail)
        call_id = payload.get("call_id")
        if not isinstance(call_id, str):
            issues.append(f"malformed LLM result log {log.id}")
            continue
        result_by_call.setdefault(call_id, []).append((log, payload))
    for call_id, (_, context_payload) in context_by_call.items():
        linked = result_by_call.get(call_id, [])
        if len(linked) != 1:
            issues.append(f"context {call_id} has {len(linked)} terminal result logs")
            continue
        _, output = linked[0]
        if output.get("context_sha256") != context_payload.get("context_sha256"):
            issues.append(f"result {call_id} links to a different context hash")
        status = output.get("status")
        if status == "success":
            validated = output.get("validated_output")
            if (
                not isinstance(validated, dict)
                or output.get("response_sha256") != canonical_sha256(validated)
            ):
                issues.append(f"successful result {call_id} has an invalid response hash")
        elif status not in {"transport_error", "validation_error"} or not isinstance(
            output.get("error"), str
        ):
            issues.append(f"result {call_id} has an invalid terminal status")
    orphan_results = sorted(set(result_by_call) - set(context_by_call))
    if orphan_results:
        issues.append(f"LLM results have no input context: {orphan_results}")

    for log in result.logs:
        if log.action not in {"plan", "route_guard", "analysis_grounded"}:
            continue
        payload = _json_object(log.detail)
        call_id = payload.get("call_id")
        refs = payload.get("evidence_refs", [])
        if call_id is None:
            continue
        context_entry = context_by_call.get(call_id)
        if context_entry is None or not isinstance(refs, list) or not all(
            isinstance(ref, str) for ref in refs
        ):
            issues.append(f"grounding event {log.id} has an invalid call link")
            continue
        allowed = set(context_entry[1].get("evidence_ids", []))
        if set(refs) - allowed:
            issues.append(f"grounding event {log.id} cites evidence outside its context")

    return AuditCheck(
        name="llm_context_chain",
        passed=not issues,
        detail=(
            "Every LLM call has a bounded, hashed input, one terminal result, and scoped evidence references."
            if not issues
            else "; ".join(issues)
        ),
        evidence_refs=sorted(valid_evidence),
        log_refs=[log.id for log in contexts + results],
    )


def _runtime_observability_check(result: InvestigationResult) -> AuditCheck:
    manifest_logs = [item for item in result.logs if item.action == "run_manifest"]
    if len(manifest_logs) != 1:
        return AuditCheck(
            name="runtime_observability",
            passed=False,
            detail="Runtime observability policy cannot be verified without one run manifest.",
            log_refs=[item.id for item in manifest_logs],
        )
    manifest = _json_object(manifest_logs[0].detail)
    policy = manifest.get("policy")
    observability = policy.get("observability") if isinstance(policy, dict) else None
    if not isinstance(observability, dict):
        return AuditCheck(
            name="runtime_observability",
            passed=False,
            detail="Run manifest has no observability policy snapshot.",
            log_refs=[manifest_logs[0].id],
        )
    if observability.get("trulens_enabled") is not True:
        return AuditCheck(
            name="runtime_observability",
            passed=True,
            applicable=False,
            detail="Not applicable: TruLens recording was disabled for this run.",
            log_refs=[manifest_logs[0].id],
        )
    failures = [item for item in result.logs if item.action == "observability_failed"]
    return AuditCheck(
        name="runtime_observability",
        passed=not failures,
        detail=(
            "TruLens was enabled and completed without a recorded observer failure."
            if not failures
            else "TruLens was enabled but one or more observer failures were recorded."
        ),
        log_refs=[manifest_logs[0].id] + [item.id for item in failures],
    )


def _risk_score_check(result: InvestigationResult) -> AuditCheck:
    if result.stop_reason == "no_actionable_ioc":
        return AuditCheck(
            name="risk_score_traceability",
            passed=True,
            applicable=False,
            detail="Not applicable: no actionable IOC was available for scoring.",
        )
    if result.status == InvestigationStatus.failed:
        return AuditCheck(
            name="risk_score_traceability",
            passed=True,
            applicable=False,
            detail="Not applicable: the failed run did not publish a score.",
        )
    if result.report is None:
        return AuditCheck(
            name="risk_score_traceability",
            passed=False,
            detail="No final report exists, so risk score derivation cannot be verified.",
        )
    manifest_logs = [item for item in result.logs if item.action == "run_manifest"]
    if len(manifest_logs) != 1:
        return AuditCheck(
            name="risk_score_traceability",
            passed=False,
            detail="Exactly one immutable run manifest is required to replay scoring.",
            log_refs=[item.id for item in manifest_logs],
        )
    manifest = _json_object(manifest_logs[0].detail)
    if not manifest_policy_hash_matches(manifest):
        return AuditCheck(
            name="risk_score_traceability",
            passed=False,
            detail="Run-manifest policy hash does not match its persisted snapshot.",
            log_refs=[manifest_logs[0].id],
        )
    metric_logs = [
        item for item in result.logs
        if item.component == "reasoning" and item.action == "assessment_metrics"
    ]
    final_metric = next((
        (item, _json_object(item.detail))
        for item in reversed(metric_logs)
        if _number_matches(_json_object(item.detail).get("risk_score"), result.report.risk_score)
    ), None)
    if final_metric is None:
        return AuditCheck(
            name="risk_score_traceability",
            passed=False,
            detail="No final assessment event matches the published risk score.",
            log_refs=[item.id for item in metric_logs],
        )
    metric_log, metric = final_metric
    try:
        config = scoring_config_from_manifest(manifest)
        scored_at = datetime.fromisoformat(str(metric["scored_at"]))
        summaries = [_summary_from_evidence(item) for item in result.evidence]
        agreement = correlation.compute_agreement(summaries, config)
        replayed_score, replayed_factors = scorer.compute_risk_score(
            summaries, agreement, config, now=scored_at
        )
        replayed_confidence = confidence_mod.compute_confidence(
            summaries, agreement, config
        )
    except (KeyError, TypeError, ValueError) as exc:
        return AuditCheck(
            name="risk_score_traceability",
            passed=False,
            detail=f"Scoring replay could not be executed: {exc}",
            log_refs=[manifest_logs[0].id, metric_log.id],
        )
    score_matches = math.isclose(replayed_score, result.report.risk_score, abs_tol=1e-9)
    confidence_matches = math.isclose(
        replayed_confidence, result.report.confidence, abs_tol=1e-9
    )
    factors_match = [item.model_dump(mode="json") for item in replayed_factors] == [
        item.model_dump(mode="json") for item in result.report.risk_factors
    ]
    passed = score_matches and confidence_matches and factors_match
    issues = []
    if not score_matches:
        issues.append(
            f"raw evidence replays to {replayed_score}, report stores {result.report.risk_score}"
        )
    if not confidence_matches:
        issues.append(
            f"raw evidence replays confidence {replayed_confidence}, report stores {result.report.confidence}"
        )
    if not factors_match:
        issues.append("replayed factor breakdown differs from the published factors")
    return AuditCheck(
        name="risk_score_traceability",
        passed=passed,
        detail="Risk score, confidence, and factors replay from raw evidence and the frozen policy."
        if passed else "; ".join(issues),
        evidence_refs=sorted(item.id for item in result.evidence),
        log_refs=[manifest_logs[0].id, metric_log.id],
    )


def _claim_grounding_check(result: InvestigationResult) -> AuditCheck:
    if result.stop_reason == "no_actionable_ioc":
        return AuditCheck(
            name="report_claim_grounding",
            passed=True,
            applicable=False,
            detail="Not applicable: a no-IOC report makes no evidence-backed claims.",
        )
    if result.status == InvestigationStatus.failed:
        return AuditCheck(
            name="report_claim_grounding",
            passed=True,
            applicable=False,
            detail="Not applicable: the failed run did not publish report claims.",
        )
    if result.report is None:
        return AuditCheck(
            name="report_claim_grounding",
            passed=False,
            detail="No final report exists, so report claim grounding cannot be verified.",
        )
    valid_ids = {
        item.id
        for item in result.evidence
        if is_decision_usable({"error": item.error, "normalized": item.normalized})
    }
    invalid: list[str] = []
    empty: list[str] = []
    for claim in result.report.evidence_claims:
        if not claim.evidence_refs:
            empty.append(claim.text)
        invalid.extend(ref for ref in claim.evidence_refs if ref not in valid_ids)

    claim_logs = [
        item for item in result.logs
        if item.component == "reasoning" and item.action == "claim_grounded"
    ]
    traced_claims = {_claim_key_from_log(item) for item in claim_logs}
    missing_logs = [
        claim.text for claim in result.report.evidence_claims
        if _claim_key(claim) not in traced_claims
    ]
    report_union = sorted({
        ref
        for claim in result.report.evidence_claims
        for ref in claim.evidence_refs
    } | {
        ref
        for factor in result.report.risk_factors
        for ref in factor.evidence_refs
    })
    union_matches = report_union == sorted(result.report.evidence_refs)
    passed = not invalid and not empty and not missing_logs and union_matches
    issues = []
    if invalid:
        issues.append(f"claims cite invalid evidence: {sorted(set(invalid))}")
    if empty:
        issues.append(f"claims have no evidence: {empty}")
    if missing_logs:
        issues.append(f"claims have no grounding trace event: {missing_logs}")
    if not union_matches:
        issues.append("report.evidence_refs is not the exact claim/factor reference union")
    return AuditCheck(
        name="report_claim_grounding",
        passed=passed,
        detail="Every report claim is non-empty, cites valid evidence, and has a grounding event."
        if passed else "; ".join(issues),
        evidence_refs=sorted({ref for claim in result.report.evidence_claims for ref in claim.evidence_refs}),
        log_refs=[item.id for item in claim_logs],
    )


def _terminal_output_check(result: InvestigationResult) -> AuditCheck:
    terminal = result.status in {
        InvestigationStatus.completed,
        InvestigationStatus.uncertain,
        InvestigationStatus.failed,
    }
    finalized = [item for item in result.logs if item.action == "report_finalized"]
    stopped = [item for item in result.logs if item.action == "stop"]
    if result.status == InvestigationStatus.failed:
        passed = terminal and result.report is None and not finalized
        detail = "Failed investigation is explicit and did not publish a report." if passed else (
            "Failed investigation published or finalized a report."
        )
    else:
        mirrors = result.report is not None and all((
            result.verdict == result.report.verdict.value,
            result.confidence == result.report.confidence,
            result.risk_score == result.report.risk_score,
            result.risk_level == result.report.risk_level.value,
        ))
        passed = terminal and mirrors and len(finalized) == 1 and len(stopped) == 1
        detail = "One final report matches the terminal investigation output." if passed else (
            "Terminal report/scalars/finalization events are missing or inconsistent."
        )
    return AuditCheck(
        name="terminal_output",
        passed=passed,
        detail=detail,
        log_refs=[item.id for item in finalized + stopped],
    )


def _json_object(detail: str) -> dict[str, Any]:
    try:
        value = json.loads(detail)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _valid_plan_detail(detail: str) -> bool:
    payload = _json_object(detail)
    return _valid_plan_payload(payload)


def _valid_plan_payload(payload: dict[str, Any]) -> bool:
    return payload.get("route") in {"executor", "reasoning", "end"} and isinstance(
        payload.get("reason"), str
    ) and bool(payload["reason"].strip())


def _summary_from_evidence(evidence: Any) -> dict[str, Any]:
    signal = evidence.normalized.get("signal")
    if not isinstance(signal, dict):
        signal = {}
    audit = evidence.normalized.get("_audit")
    if not isinstance(audit, dict):
        audit = {}
    return {
        "evidence_id": evidence.id,
        "source": evidence.source.value,
        "source_score": signal.get("source_score"),
        "source_verdict": signal.get("source_verdict", "unknown"),
        "signal_time": signal.get("signal_time"),
        "categories": signal.get("categories", []),
        "entity_type": signal.get("entity_type", audit.get("entity_type")),
        "entity_value": signal.get("entity_value", audit.get("target")),
        "entity_role": signal.get("entity_role", "pivot" if evidence.derived_from else "primary"),
        "normalized": evidence.normalized,
        "derived_from": evidence.derived_from,
        "error": evidence.error,
        "error_kind": evidence.error_kind,
        "pivot_scope": "strategic" if audit.get("pivot_scope") == "strategic" else None,
    }


def _number_matches(value: Any, expected: float) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isclose(
        float(value), expected, abs_tol=1e-9
    )


def _duplicates(values: list[str]) -> set[str]:
    return {value for value, count in Counter(values).items() if count > 1}


def _claim_key(claim: Claim) -> tuple[str, tuple[str, ...]]:
    return claim.text, tuple(claim.evidence_refs)


def _claim_key_from_log(log: AgentLog) -> tuple[str, tuple[str, ...]] | None:
    payload = _json_object(log.detail)
    claim = payload.get("claim")
    refs = payload.get("evidence_refs")
    if not isinstance(claim, str) or not isinstance(refs, list) or not all(
        isinstance(ref, str) for ref in refs
    ):
        return None
    return claim, tuple(refs)
