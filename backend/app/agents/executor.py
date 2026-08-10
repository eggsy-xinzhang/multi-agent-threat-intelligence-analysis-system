from __future__ import annotations

import json
import urllib.parse
import uuid
from typing import Any

from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.agents.log_events import source_observed_payload, source_query_started_payload
from app.core.config import PivotConfig, ScoringConfig, get_config
from app.models import AgentLog, Evidence, IndicatorType, Source
from app.osint import otx as otx_mod
from app.osint import virustotal as vt_mod
from app.osint.dispatch import FETCHERS
from app.osint.errors import classify_error
from app.osint.reliability import (
    execute_source_query,
    reliability_of,
    strict_replay_enabled,
)
from app.reasoning.eligibility import is_decision_usable, is_degraded_cache
from app.storage.repository import Store

# FETCHERS is imported at module level so tests can patch app.agents.executor.FETCHERS.

# L4 T4c / D-e — retry tiers. Starting defaults, L3.5-calibratable (D-d).
_TRANSIENT_RETRY_CAP = 2          # a transient/unknown failure may be attempted twice total
_RATE_LIMIT_CAP = 2               # a 429 may be retried across at most 2 rounds before giving up
# Permanent failures jump straight to a sentinel >= any cap, so a single failure already
# excludes the pair forever — no separate "permanent cap" constant needed (R7).
_PERMANENT_RETRY_SENTINEL = 1_000_000
_PERMANENT_ERROR_KINDS = frozenset({"invalid_api_key", "bad_request"})
_RATE_LIMIT_ERROR_KIND = "rate_limit"
# transient_network / timeout / unknown all share the transient tier (D-e: an unclassified
# error degrades to "retry once," never "give up immediately" — see T4c's degrade note).


class AdapterContractError(Exception):
    """A verdict-capable adapter returned success but violated the D3a signal contract.

    Raised BEFORE store.add_evidence so no malformed row is persisted.
    The Orchestrator entry point catches this and sets the run to status=failed (T4).
    """


class ExecutionContractError(ValueError):
    """Executor received a subgoal outside its deterministic scope or iteration budget."""


def make_executor_node(
    store: Store,
    registry,
    scoring_cfg: ScoringConfig | None = None,
):
    """Factory — binds Store + SourceRegistry and returns the Executor node callable.

    `scoring_cfg` is optional; defaults to `get_config().scoring` at call time so tests
    that don't need vc-source tracking need not pass it explicitly.
    """

    def executor_node(state: SupervisorState) -> SupervisorState:
        cfg = get_config()
        _scoring = scoring_cfg if scoring_cfg is not None else cfg.scoring
        pivot_cfg = cfg.pivot
        pivot_candidates: list[dict] = []
        round_budget = {
            "used": 0,
            "limit": cfg.execution_budget.max_tool_calls_per_round,
            "total_limit": cfg.execution_budget.max_total_tool_calls,
        }

        sub = state["current_subgoal"]
        assert sub is not None, "Executor called before Orchestrator set current_subgoal"
        _validate_execution_contract(state, sub)
        target: str = sub["target"]
        ttype: str = sub["target_type"]
        target_key = _ioc_key(ttype, target)
        inv_id = state["investigation_id"]
        # L4 T12: strategic-pivot evidence must not count toward primary indicator scoring.
        # This flag is True when Orchestrator dispatches a T13 strategic-pivot subgoal.
        # Passed to _fetch_or_skip so every summary carries the scoring-isolation marker.
        is_strategic_pivot = sub.get("scope") == "strategic_pivot"
        strategic_parent = sub.get("derived_from", state["indicator"])
        execution_id = str(uuid.uuid4())
        contract_event_id = str(uuid.uuid4())
        state["current_execution_id"] = execution_id

        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component="executor",
            action="start",
            detail=f"subgoal: enrich {target}",
        ))
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component="executor",
            action="execution_contract",
            detail=json.dumps({
                "kind": "execution_contract",
                "trace_schema": "trace-v2",
                "event_id": contract_event_id,
                "parent_event_id": state.get("last_causal_event_id"),
                "decision_id": state.get("current_decision_id"),
                "execution_id": execution_id,
                "subgoal": {
                    key: sub[key]
                    for key in (
                        "scope", "target", "target_type", "sources", "derived_from",
                        "pivot_relation", "pivot_source", "pivot_depth",
                    )
                    if key in sub
                },
                "budget": {
                    "iteration": state["iteration"],
                    "max_iterations": state["max_iterations"],
                    "remaining_iterations": state["max_iterations"] - state["iteration"],
                    "tool_calls_used": state.get("tool_calls_used", 0),
                    "max_tool_calls_per_round": round_budget["limit"],
                    "max_total_tool_calls": round_budget["total_limit"],
                    "remaining_total_tool_calls": max(
                        round_budget["total_limit"] - state.get("tool_calls_used", 0), 0
                    ),
                },
            }, ensure_ascii=False, sort_keys=True),
        ))
        state["last_causal_event_id"] = contract_event_id

        queried: set[tuple[Source, str]] = {
            (Source(k[0]), k[1]) for k in state["queried_sources"]
        }
        summaries: list[dict] = []
        sources_queried: list[str] = []
        new_count = 0

        # Phase A — enrich the primary target; Executor selects tools via registry.
        plan_a = registry.plan_for(IndicatorType(ttype))
        phase_a_sources = _resolve_subgoal_sources(sub, plan_a.sources, inv_id, store, state)
        for index, source in enumerate(phase_a_sources):
            before = len(summaries)
            new_count += _fetch_or_skip(
                source, target, strategic_parent if is_strategic_pivot else None,
                ttype, queried, store, registry, _scoring,
                inv_id, summaries, sources_queried, state,
                round_budget,
                pivot_cfg=pivot_cfg, pivot_candidates=pivot_candidates,
                is_strategic_pivot=is_strategic_pivot,
            )
            if len(summaries) > before and not is_decision_usable(summaries[-1]):
                _log_source_fallback(
                    store, inv_id, state, source, phase_a_sources[index + 1 :], target
                )

        # Phase B — local pivot, Executor's own decision:
        #   domain → first resolved IP;  url → its host (ip or domain).
        # L4 T4a design call: a narrow-scope subgoal ("sources" key present) means
        # Orchestrator wants THIS round bounded to exactly the named sources — pivot's
        # opportunistic fan-out (querying the WHOLE host plan on the pivot target) would
        # silently violate that bound and make the round's evidence count unpredictable.
        # So narrow rounds suppress local pivot entirely; pivot only fires when the full
        # plan is running (no "sources" key at all).
        local_pivot = False
        pivot_target: str | None = None
        plan_b_sources: list[Source] = []
        # A strategic pivot is already depth 1. Suppressing Phase B is the executable
        # max_depth/derived_budget guard: a derived domain cannot fan out domain->IP and
        # recursively turn one selective lead into a new investigation tree.
        if "sources" not in sub and not is_strategic_pivot:
            pivot_type: IndicatorType | None = None
            if ttype == IndicatorType.domain.value:
                ip = _first_a_record(summaries)
                if ip:
                    pivot_target, pivot_type = ip, IndicatorType.ip
            elif ttype == IndicatorType.url.value:
                # URL → host enrichment: the URL itself is only verdict-capable via URLHaus;
                # everything else (DNS/WHOIS/reputation) applies to the host, so pivot there.
                host = _url_host(target)
                if host:
                    pivot_target = host
                    pivot_type = IndicatorType.ip if _is_ip(host) else IndicatorType.domain
            if pivot_target is not None and pivot_type is not None:
                local_pivot = True
                store.add_log(AgentLog(
                    investigation_id=inv_id,
                    step=_next_step(state),
                    component="executor",
                    action="local_pivot",
                    detail=f"{ttype}→{pivot_type.value} {pivot_target} enrichment",
                ))
                plan_b = registry.plan_for(pivot_type)
                plan_b_sources = plan_b.sources
                for index, source in enumerate(plan_b_sources):
                    before = len(summaries)
                    new_count += _fetch_or_skip(
                        source, pivot_target, target, pivot_type.value, queried, store,
                        registry, _scoring, inv_id, summaries, sources_queried, state,
                        round_budget,
                        pivot_cfg=pivot_cfg, pivot_candidates=pivot_candidates,
                        is_strategic_pivot=False,  # local pivot never marks evidence strategic
                    )
                    if len(summaries) > before and not is_decision_usable(summaries[-1]):
                        _log_source_fallback(
                            store,
                            inv_id,
                            state,
                            source,
                            plan_b_sources[index + 1 :],
                            pivot_target,
                        )

        # Coverage scalars (D5/D8): denominator = callable sources across all plans used.
        vc_sources = _scoring.source_class.verdict_capable
        planned_set: set[str] = {s.value for s in plan_a.sources} | {
            s.value for s in plan_b_sources
        }
        # "Callable" must agree with what _fetch_or_skip actually checks: enabled + key
        # available (is_callable()) AND a fetcher is registered. A planned, enabled,
        # correctly-keyed source with no fetcher wired into dispatch.py is NOT eligible —
        # it would otherwise (a) leak into available_source_names and get recommended to
        # Reasoning only to dead-end as a no_fetcher skip, and (b) be silently absent from
        # missing_capabilities, under-reporting a real system capability gap.
        eligible_set: set[str] = set()
        for source in plan_a.sources:
            if registry.config_for(source).is_callable() and source in FETCHERS:
                eligible_set.add(source.value)
        for source in plan_b_sources:
            if registry.config_for(source).is_callable() and source in FETCHERS:
                eligible_set.add(source.value)

        successful_set = {s["source"] for s in summaries if is_decision_usable(s)}
        degraded_set = {s["source"] for s in summaries if is_degraded_cache(s)}
        # Intersect with eligible so a disabled-then-later-enabled race can't inflate M.
        successful_callable = successful_set & eligible_set
        successful_vc = successful_callable & vc_sources

        eligible_n = len(eligible_set)
        successful_m = len(successful_callable)
        successful_vc_v = len(successful_vc)
        coverage = successful_m / eligible_n if eligible_n else 0.0
        degraded_n = len(degraded_set & eligible_set)
        degraded_coverage = degraded_n / eligible_n if eligible_n else 0.0

        # L4 T3: source catalog for Reasoning's next_actions whitelist — plan_for(target_type)
        # UNION (pivot plan if performed) ∩ is_callable(). Reuses eligible_set verbatim: it is
        # already exactly this set (the D5/D8 coverage denominator), computed above.
        if not is_strategic_pivot:
            state["available_source_names"] = sorted(eligible_set)
            state["available_sources_by_ioc"][target_key] = sorted(eligible_set)
        # L4 T8.5: planned but not callable (disabled/no-key) — surfaced to analysts in
        # an uncertain report's missing_capabilities. "planned" is plan_a ∪ plan_b, the
        # single source of truth (R10); Orchestrator never re-derives this itself.
        # (Final value is written below, after the T4c retry-exhaustion union — see there.)
        # L4 T10 — raw, unfiltered strategic-pivot candidates (empty list when
        # cfg.pivot.enabled is False). T11's selectivity filter and
        # Orchestrator's pivot decision are NOT applied here.
        state["pivot_candidates"] = pivot_candidates
        state["pivot_done"] = local_pivot
        state["pivot_ip"] = pivot_target
        state["executor_report"] = {
            "sources_queried": sources_queried,
            "local_pivot_performed": local_pivot,
            "pivot_target": pivot_target,
            "new_evidence_count": new_count,
        }
        # Timing invariant (L4 R1'): Executor — and ONLY Executor — snapshots prev_evidence_count,
        # and does so BEFORE adding new_count. Orchestrator's no-new-evidence gate (T7) reads
        # this snapshot after Reasoning runs; it must never be written a second time elsewhere
        # or the comparison silently breaks if node order is ever changed.
        state["prev_evidence_count"] = state["evidence_count"]
        state["evidence_count"] += new_count
        state["evidence_summaries"] = state["evidence_summaries"] + summaries
        state["queried_sources"] = [[source.value, value] for source, value in queried]
        if sub.get("scope") == "enrich" and target_key not in state["enriched_ioc_keys"]:
            state["enriched_ioc_keys"].append(target_key)
        # L4 T12 (reviewer P1-2b): coverage scalars are PRIMARY-indicator metrics —
        # do NOT overwrite them when executing a strategic_pivot round. If we did, Reasoning
        # would read a PIVOT target's eligible/successful counts for benign_coverage,
        # silently comparing a different indicator's coverage against the primary's
        # thresholds. local pivot (is_strategic_pivot=False, Phase B) still updates them
        # because the domain→IP enrichment IS part of the primary investigation scope.
        if not is_strategic_pivot:
            state["eligible_source_count"] = eligible_n
            state["successful_source_count"] = successful_m
            state["successful_verdict_capable_count"] = successful_vc_v
            state["source_coverage"] = coverage
            state["degraded_source_count"] = degraded_n
            state["degraded_source_coverage"] = degraded_coverage
            state["target_coverage"][target_key] = {
                "eligible_source_count": eligible_n,
                "successful_source_count": successful_m,
                "successful_verdict_capable_count": successful_vc_v,
                "source_coverage": coverage,
                "degraded_source_count": degraded_n,
                "degraded_source_coverage": degraded_coverage,
            }
        # L4 T4c/T7 (R1'/N4 timing invariant): Executor writes these HERE, after both
        # fetch phases, both derived from the SAME rate_limit_rounds pass so they can
        # never diverge.
        primary_norm = _normalize_target_value(target)
        pending_rate_limit_keys = [
            k for k, count in state["rate_limit_rounds"].items()
            if count < _RATE_LIMIT_CAP and k.partition("|")[2] == primary_norm
        ]
        pending_transient_keys = [
            k for k, count in state["retry_counts"].items()
            if 0 < count < _TRANSIENT_RETRY_CAP
            and k.partition("|")[2] == primary_norm
        ]
        pending_keys = pending_rate_limit_keys + pending_transient_keys
        # Source-only retry routing targets the primary indicator. Never let a failed
        # strategic-target call leak into that ledger and get retried against the wrong
        # value. Strategic pivots are one bounded enrichment round; their failed pairs
        # remain in retry_counts/rate_limit_rounds for audit/dedup but are not rescheduled.
        if not is_strategic_pivot:
            state["has_pending_retryable"] = bool(pending_keys)
            # Keep the retry-worthy source in the next primary-target subgoal even when
            # the analyst has no new action suggestion.
            state["pending_retry_sources"] = sorted(
                {k.split("|", 1)[0] for k in pending_keys}
            )
        # Reviewer P1 (#2): a source whose retry budget is fully exhausted (permanent
        # sentinel, transient cap, OR rate-limit cap) is no longer just "disabled/no-key"
        # — it's a capability this investigation tried and could not actually use. Union
        # it into missing_capabilities alongside the existing enabled/key/fetcher check,
        # so an uncertain report doesn't silently omit "we tried X and it never worked."
        exhausted_sources = {
            k.split("|", 1)[0] for k, count in state["retry_counts"].items()
            if count >= _TRANSIENT_RETRY_CAP and k.partition("|")[2] == primary_norm
        } | {
            k.split("|", 1)[0] for k, count in state["rate_limit_rounds"].items()
            if count >= _RATE_LIMIT_CAP and k.partition("|")[2] == primary_norm
        }
        if not is_strategic_pivot:
            state["missing_capabilities"] = sorted(
                set(state["missing_capabilities"])
                | (planned_set - eligible_set)
                | exhausted_sources
            )
        completion_event_id = str(uuid.uuid4())
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component="executor",
            action="execution_completed",
            detail=json.dumps({
                "kind": "execution_completed",
                "trace_schema": "trace-v2",
                "event_id": completion_event_id,
                "parent_event_id": state.get("last_causal_event_id"),
                "decision_id": state.get("current_decision_id"),
                "execution_id": execution_id,
                "target": target,
                "target_type": ttype,
                "scope": sub.get("scope", "enrich"),
                "sources_queried": sources_queried,
                "evidence_ids": [item["evidence_id"] for item in summaries],
                "tool_call_ids": [item["tool_call_id"] for item in summaries],
                "new_evidence_count": new_count,
                "budget_remaining_after_round": (
                    state["max_iterations"] - state["iteration"] - 1
                ),
                "tool_calls_this_round": round_budget["used"],
                "tool_calls_used_total": state.get("tool_calls_used", 0),
                "tool_calls_remaining_total": max(
                    round_budget["total_limit"] - state.get("tool_calls_used", 0), 0
                ),
            }, ensure_ascii=False, sort_keys=True),
        ))
        state["last_execution_id"] = execution_id
        state["last_causal_event_id"] = completion_event_id
        state["phase"] = OrchestratorPhase.after_executor.value
        return state

    return executor_node


def _validate_execution_contract(state: SupervisorState, subgoal: dict[str, Any]) -> None:
    """Reject tool work not authorized by the current subgoal and global ACT budget."""
    if state["iteration"] >= state["max_iterations"]:
        raise ExecutionContractError("Executor iteration budget is exhausted")
    if state.get("tool_calls_used", 0) >= get_config().execution_budget.max_total_tool_calls:
        raise ExecutionContractError("Executor tool-call budget is exhausted")

    target = subgoal.get("target")
    target_type = subgoal.get("target_type")
    scope = subgoal.get("scope")
    if not isinstance(target, str) or not target:
        raise ExecutionContractError("subgoal.target must be a non-empty str")
    if not isinstance(target_type, str):
        raise ExecutionContractError("subgoal.target_type must be str")
    try:
        IndicatorType(target_type)
    except ValueError as exc:
        raise ExecutionContractError(f"unsupported subgoal.target_type: {target_type!r}") from exc
    if scope not in {"enrich", "strategic_pivot"}:
        raise ExecutionContractError("subgoal.scope must be enrich or strategic_pivot")

    sources = subgoal.get("sources")
    if "sources" in subgoal and (
        not isinstance(sources, list) or not all(isinstance(item, str) for item in sources)
    ):
        # Preserve the established internal-contract error type for callers/tests that
        # distinguish a malformed container from a semantically unauthorized subgoal.
        raise TypeError("subgoal.sources must be list[str]")

    if scope == "enrich":
        allowed = {
            _ioc_key(str(item["type"]), str(item["value"]))
            for item in state["extracted_iocs"]
        }
        if _ioc_key(target_type, target) not in allowed:
            raise ExecutionContractError(
                "enrich subgoal target must match a primary investigation IOC extracted "
                "from the input"
            )
        return

    primary_values = {str(item["value"]) for item in state["extracted_iocs"]}
    if subgoal.get("derived_from") not in primary_values:
        raise ExecutionContractError(
            "strategic_pivot subgoal must be linked to an input IOC"
        )
    if subgoal.get("pivot_depth") != 1:
        raise ExecutionContractError("strategic_pivot subgoal must have pivot_depth=1")
    if not isinstance(subgoal.get("pivot_relation"), str) or not isinstance(
        subgoal.get("pivot_source"), str
    ):
        raise ExecutionContractError(
            "strategic_pivot subgoal must include pivot_relation and pivot_source"
        )


def _check_adapter_contract(
    source_name: str,
    sig: dict,
    vc_sources: frozenset[str],
    benign_capable: frozenset[str],
    suspicious_threshold: float,
) -> None:
    """Validate D8 signal contract. Raises AdapterContractError on any violation."""
    verdict = sig.get("source_verdict", "unknown")
    score = sig.get("source_score")

    # (1) verdict-capable sources must provide a non-null source_score.
    if source_name in vc_sources and score is None:
        raise AdapterContractError(
            f"verdict-capable {source_name!r}: source_score is None (TI half not set)"
        )

    # (2) Directional contradiction: adverse verdict with score 0 is a sign-flip.
    if score is not None and verdict in ("malicious", "suspicious") and score == 0.0:
        raise AdapterContractError(
            f"{source_name!r}: source_verdict={verdict!r} contradicts source_score=0.0"
        )

    # (3) Directional contradiction: benign/harmless verdict with a high score.
    if score is not None and verdict in ("benign", "harmless") and score >= suspicious_threshold:
        raise AdapterContractError(
            f"{source_name!r}: source_verdict={verdict!r} contradicts source_score={score:.3f}"
            f" (>= suspicious threshold {suspicious_threshold})"
        )

    # (4) benign/harmless from a source not on the benign_capable allowlist.
    if verdict in ("benign", "harmless") and source_name not in benign_capable:
        raise AdapterContractError(
            f"{source_name!r}: source_verdict={verdict!r} but {source_name!r} is not in"
            " benign_capable allowlist"
        )


def _normalize_target_value(value: str) -> str:
    """L4 T4c (reviewer #6, hardened per reviewer P2): normalize a target value for
    dedup/retry KEYS only (never for the actual fetch call, which must use the original
    `value`).

    For a plain domain/IP, case and a trailing DNS root-zone dot are cosmetic — lowercase
    + strip the dot. For a URL (registry supports IndicatorType.url, e.g. urlhaus), this
    must NOT lowercase indiscriminately: scheme/host are case-insensitive per RFC 3986,
    but the path/query are NOT — two URLs differing only in path case are genuinely
    different resources, and blindly lowercasing the whole string would merge their
    retry/dedup budgets.
    """
    v = value.strip()
    if "://" in v:
        parsed = urllib.parse.urlsplit(v)
        return urllib.parse.urlunsplit(
            parsed._replace(scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower())
        )
    return v.rstrip(".").lower()


def _ioc_key(target_type: str, value: str) -> str:
    return f"{target_type}|{_normalize_target_value(value)}"


def _log_skip(
    store: Store, inv_id: str, state: SupervisorState, component: str,
    skip_reason: str, detail: str,
) -> None:
    """Structured skip log (L4 T4a / reviewer #4): `skip_reason` is a machine-checkable
    code (duplicate/disabled/no_key/unplanned/no_fetcher), not just free text — lets a
    format regression (illegal source slipping through) be told apart from "genuinely
    nothing left to query" in the trace, the same observability goal as next_action_dropped.
    """
    store.add_log(AgentLog(
        investigation_id=inv_id,
        step=_next_step(state),
        component=component,
        action="skipped",
        detail=json.dumps({"skip_reason": skip_reason, "detail": detail}, ensure_ascii=False),
    ))


def _log_source_fallback(
    store: Store,
    inv_id: str,
    state: SupervisorState,
    failed_source: Source,
    remaining_sources: list[Source],
    target: str,
) -> None:
    """Record that one source failed without aborting the remaining source plan."""
    if not remaining_sources:
        return
    store.add_log(AgentLog(
        investigation_id=inv_id,
        step=_next_step(state),
        component="executor",
        action="source_fallback",
        detail=json.dumps({
            "failed_source": failed_source.value,
            "target": target,
            "continuing_with": [source.value for source in remaining_sources],
        }, ensure_ascii=False),
    ))


def _resolve_subgoal_sources(
    subgoal: dict[str, Any],
    plan_sources: list[Source],
    inv_id: str,
    store: Store,
    state: SupervisorState,
) -> list[Source]:
    """L4 T4a — narrow-scope subgoal resolution for Phase A.

    `"sources" not in subgoal` (key ABSENT) -> run the full plan, unchanged L2a behavior.
    `subgoal["sources"] == []` (explicit empty list) -> nothing to query this round (zero
    new evidence), NOT the full plan. This MUST be a key-presence check, not a truthiness
    check: `[]` is falsy, so `if subgoal.get("sources"): ... else: full plan` would silently
    re-run the whole plan on an explicit empty list and break gap-fill's "no further leads"
    semantics (T5 relies on a narrowed-to-empty round producing zero new evidence).

    Source-name resolution and the "is this source even in this target type's plan" check
    both happen HERE (Executor owns registry/plan; Orchestrator never resolves source names).
    """
    if "sources" not in subgoal:
        return plan_sources

    requested = subgoal["sources"]
    if not isinstance(requested, list):
        # Fail loud: a string ("dns") would otherwise iterate as characters 'd','n','s'
        # and silently resolve to nothing, and None would TypeError on the for-loop below.
        # This key is only ever set by Orchestrator (internal contract), so a wrong type
        # here is a programming error, not user input — surface it immediately.
        raise TypeError(
            f"subgoal['sources'] must be a list[str], got {type(requested).__name__}"
        )
    plan_set = set(plan_sources)
    resolved: list[Source] = []
    for name in requested:
        try:
            source = Source(name)
        except ValueError:
            _log_skip(store, inv_id, state, str(name), "unplanned",
                      f"{name!r} is not a known source name")
            continue
        if source not in plan_set:
            _log_skip(store, inv_id, state, source.value, "unplanned",
                      f"{source.value!r} is not in the plan for this target type")
            continue
        resolved.append(source)
    return resolved


def _extract_pivot_candidates(
    source: Source,
    value: str,
    raw_data: dict,
    pivot_cfg: PivotConfig,
    max_requests: int,
    timeout_seconds: int,
) -> tuple[list[dict], int]:
    """L4 T10 — dispatch to the source-specific pivot extractor, gated by
    `allowed_relations`. Source-specific by necessity (each API's relationship data has a
    different shape); there is no config-driven way to avoid this branching, but the
    whitelist still controls WHETHER each branch ever fires.
    """
    if source == Source.otx and "same_otx_pulse" in pivot_cfg.allowed_relations:
        pulse_count = sum(
            1 for pulse in ((raw_data.get("pulse_info") or {}).get("pulses", []) or [])
            if pulse.get("id")
        )
        attempts = min(pulse_count, max_requests)
        return otx_mod.extract_pulse_pivot_candidates(
            raw_data, value, max_candidates_per_pulse=pivot_cfg.max_entities_per_attribute,
            max_pulses=attempts, fetch_timeout=timeout_seconds,
        ), attempts
    if source == Source.virustotal and "passive_dns_recent" in pivot_cfg.allowed_relations:
        if max_requests <= 0:
            return [], 0
        return vt_mod.extract_passive_dns_pivot_candidates(
            value, limit=pivot_cfg.max_entities_per_attribute, timeout=timeout_seconds,
        ), 1
    return [], 0


def _fetch_or_skip(
    source: Source,
    value: str,
    derived_from: str | None,
    entity_type: str,
    queried: set[tuple[Source, str]],
    store: Store,
    registry,
    scoring_cfg: ScoringConfig,
    inv_id: str,
    summaries: list[dict],
    sources_queried: list[str],
    state: SupervisorState,
    round_budget: dict[str, int],
    *,
    pivot_cfg: PivotConfig,
    pivot_candidates: list[dict],
    is_strategic_pivot: bool = False,
) -> int:
    """Fetch from one source or write a skipped log.

    Returns 1 iff evidence was written AND the fetch succeeded (error is None); 0 if skipped
    or if the fetch errored (L4 T2 — error rows still persist to DB/summary/log as before,
    they just don't count as "new evidence" for the no-new-evidence gate).

    L4 T4c: `queried` (the SUCCESS dedup ledger) is only updated on a SUCCESSFUL fetch —
    reviewer #8 — a transient failure must remain retryable next round, which the old
    "add to queried before fetching" timing silently prevented. Retry eligibility for a
    failed pair is tracked separately in state["retry_counts"] / state["rate_limit_rounds"]
    (R7), keyed by a normalized "{source}|{value}" string (reviewer #6) shared with the
    `queried` dedup key's value normalization.
    """
    norm_value = _normalize_target_value(value)
    key = (source, norm_value)
    retry_key = f"{source.value}|{norm_value}"

    if key in queried:
        _log_skip(store, inv_id, state, source.value, "duplicate",
                   f"{source.value} already queried for {value!r}")
        return 0

    cfg = registry.config_for(source)

    if not cfg.enabled:
        _log_skip(store, inv_id, state, source.value, "disabled", "source disabled")
        return 0

    if cfg.requires_key and not cfg.key_available() and not strict_replay_enabled():
        _log_skip(store, inv_id, state, source.value, "no_key",
                   "requires API key (not configured)")
        return 0

    if source not in FETCHERS:
        _log_skip(store, inv_id, state, source.value, "no_fetcher", "no fetcher registered")
        return 0

    # L4 T4c — exhaustion checks (R7): a key already at its retry cap, or whose 429 streak
    # already hit rl_cap, is not re-attempted. Two independent ledgers, checked separately —
    # see _PERMANENT_RETRY_SENTINEL for why one numeric cap covers both transient and
    # permanent without a second dict.
    if state["retry_counts"].get(retry_key, 0) >= _TRANSIENT_RETRY_CAP:
        _log_skip(store, inv_id, state, source.value, "retry_exhausted",
                   f"{source.value} for {value!r} exhausted its retry budget")
        return 0
    if state["rate_limit_rounds"].get(retry_key, 0) >= _RATE_LIMIT_CAP:
        _log_skip(store, inv_id, state, source.value, "rate_limit_exhausted",
                   f"{source.value} for {value!r} exhausted its rate-limit retry budget")
        return 0

    if (
        round_budget["used"] >= round_budget["limit"]
        or state.get("tool_calls_used", 0) >= round_budget["total_limit"]
    ):
        _log_skip(
            store, inv_id, state, source.value, "budget_exhausted",
            "source query skipped because the deterministic tool-call budget is exhausted",
        )
        return 0

    round_budget["used"] += 1
    state["tool_calls_used"] = state.get("tool_calls_used", 0) + 1

    tool_call_id = str(uuid.uuid4())
    query_event_id = str(uuid.uuid4())
    execution_id = state["current_execution_id"]
    if execution_id is None:
        raise RuntimeError("source query started without an active execution_id")
    store.add_log(AgentLog(
        investigation_id=inv_id,
        step=_next_step(state),
        component=source.value,
        action="source_query_started",
        detail=json.dumps(
            source_query_started_payload(
                source,
                value,
                entity_type,
                derived_from,
                event_id=query_event_id,
                parent_event_id=state.get("last_causal_event_id"),
                tool_call_id=tool_call_id,
                execution_id=execution_id,
                decision_id=state.get("current_decision_id"),
            ),
            ensure_ascii=False,
            default=str,
        ),
    ))
    state["last_causal_event_id"] = query_event_id
    attempt_number = (
        state["retry_counts"].get(retry_key, 0)
        + state["rate_limit_rounds"].get(retry_key, 0)
        + 1
    )
    try:
        ev = execute_source_query(
            FETCHERS[source], source, value, inv_id, cfg, store,
            attempt_number=attempt_number,
            cache_target=norm_value,
        )
    except Exception as exc:
        # Cache/storage bugs must not erase the source failure from the audit trail.
        ev = Evidence(
            investigation_id=inv_id, source=source, error=str(exc),
            error_kind=classify_error(exc),
            normalized={
                "_reliability": {
                    "status": "tool_unavailable",
                    "availability": "unavailable",
                    "target": value,
                    "from_cache": False,
                    "cache_stale": False,
                    "attempts": attempt_number,
                    "timeout_seconds": cfg.timeout,
                    "error_kind": classify_error(exc),
                    "detail": str(exc),
                }
            },
        )

    reliability = reliability_of(ev)
    degraded_cache = reliability.get("availability") == "degraded" or bool(
        reliability.get("cache_stale")
    )
    if reliability.get("from_cache"):
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component=source.value,
            action="cache_fallback" if reliability.get("cache_stale") else "cache_hit",
            detail=json.dumps(reliability, ensure_ascii=False, default=str),
        ))

    live_error_kind = ev.error_kind or (
        str(reliability.get("error_kind"))
        if reliability.get("error_kind") is not None
        else None
    )
    if ev.error is None and not degraded_cache:
        queried.add(key)
        # Tidy a now-resolved 429 streak so a stale entry can't keep falsely reporting
        # has_pending_retryable=True after the pair has actually succeeded.
        state["rate_limit_rounds"].pop(retry_key, None)
    elif live_error_kind == _RATE_LIMIT_ERROR_KIND:
        # D-e: 429 never burns the in-call retry budget (retrying immediately only makes
        # it worse) — tracked in its OWN ledger, capped across rounds instead (T7 reads
        # has_pending_retryable, computed from this ledger at the end of executor_node).
        state["rate_limit_rounds"][retry_key] = state["rate_limit_rounds"].get(retry_key, 0) + 1
    elif live_error_kind in _PERMANENT_ERROR_KINDS:
        # Jump straight to the sentinel: a permanent failure gets exactly one attempt,
        # ever — no second dict needed to express "cap=1" alongside transient's "cap=2".
        state["retry_counts"][retry_key] = _PERMANENT_RETRY_SENTINEL
    else:
        # transient_network / timeout / unknown — D-e's degrade note: an unclassified
        # error is treated as transient (retry once), never silently given up on.
        state["retry_counts"][retry_key] = state["retry_counts"].get(retry_key, 0) + 1

    # Augment signal into normalized BEFORE persist (D3a / D8).
    if ev.error is None:
        sig = ev.normalized.setdefault("signal", {})
        # TI half defaults — context adapters (dns, whois) omit these; vc adapters must
        # have set them already (checked below). setdefault never overwrites existing values.
        sig.setdefault("source_score", None)
        sig.setdefault("source_verdict", "unknown")
        sig.setdefault("signal_time", None)
        sig.setdefault("categories", [])
        # Entity half — always Executor-set.
        sig["entity_type"] = entity_type
        sig["entity_value"] = value
        sig["entity_role"] = "pivot" if derived_from else "primary"

        _check_adapter_contract(
            source.value,
            sig,
            scoring_cfg.source_class.verdict_capable,
            scoring_cfg.source_class.benign_capable,
            scoring_cfg.thresholds.suspicious,
        )

        # L4 T10 — strategic pivot candidate extraction. No-op (empty list, zero extra
        # network calls) when pivot_cfg.enabled is False.
        # Reviewer P2: "no double-fetch" is only true for OTX's pulse MEMBERSHIP info
        # (ev.raw_data already has pulse ids/names) — fetching each pulse's full
        # indicator list is itself one ADDITIONAL call per pulse. VT's passive DNS is
        # ALWAYS a fully separate call (ev.raw_data is the reputation endpoint response,
        # which carries no resolutions data at all) — every virustotal fetch, when pivot
        # is enabled, triggers one extra live API call. Logged below so this extra
        # request volume (rate-limit relevant — VT free tier is 4/min) is visible in
        # trace, not just inferred from code.
        if (
            pivot_cfg.enabled
            and not is_strategic_pivot
            and not degraded_cache
            and ev.raw_data is not None
        ):
            remaining_aux = min(
                round_budget["limit"] - round_budget["used"],
                round_budget["total_limit"] - state.get("tool_calls_used", 0),
            )
            if remaining_aux <= 0:
                _log_skip(
                    store, inv_id, state, source.value, "budget_exhausted",
                    "pivot lookup skipped because the deterministic tool-call budget is exhausted",
                )
                remaining_aux = 0
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component=source.value,
                action="pivot_lookup_started",
                detail=json.dumps({
                    "source": source.value,
                    "target": value,
                }, ensure_ascii=False),
            ))
            extracted, auxiliary_calls = _extract_pivot_candidates(
                source, value, ev.raw_data, pivot_cfg, remaining_aux, cfg.timeout
            )
            round_budget["used"] += auxiliary_calls
            state["tool_calls_used"] = state.get("tool_calls_used", 0) + auxiliary_calls
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component=source.value,
                action="pivot_lookup_completed",
                detail=json.dumps({
                    "source": source.value,
                    "target": value,
                    "candidate_count": len(extracted),
                    "tool_calls": auxiliary_calls,
                }, ensure_ascii=False),
            ))
            if extracted:
                store.add_log(AgentLog(
                    investigation_id=inv_id,
                    step=_next_step(state),
                    component=source.value,
                    action="pivot_candidates_extracted",
                    detail=json.dumps(
                        {"relation": extracted[0]["relation"], "count": len(extracted)},
                        ensure_ascii=False,
                    ),
                ))
            pivot_candidates.extend(extracted)

    ev.derived_from = derived_from
    ev.normalized["_audit"] = {
        "trace_schema": "trace-v2",
        "tool_call_id": tool_call_id,
        "execution_id": execution_id,
        "decision_id": state.get("current_decision_id"),
        "target": value,
        "entity_type": entity_type,
        "derived_from": derived_from,
        "pivot_scope": (
            "strategic" if is_strategic_pivot else "local" if derived_from else "primary"
        ),
    }
    store.add_evidence(ev)

    action = "failed" if ev.error or degraded_cache else "queried"
    outcome_event_id = str(uuid.uuid4())
    outcome_payload = {
        "kind": "source_query_outcome",
        "trace_schema": "trace-v2",
        "event_id": outcome_event_id,
        "parent_event_id": query_event_id,
        "tool_call_id": tool_call_id,
        "execution_id": execution_id,
        "decision_id": state.get("current_decision_id"),
        "evidence_id": ev.id,
        "source": source.value,
        "target": value,
        "status": action,
        "error": ev.error,
        "error_kind": ev.error_kind,
        "derived_from": derived_from,
    }
    store.add_log(AgentLog(
        investigation_id=inv_id,
        step=_next_step(state),
        component=source.value,
        action=action,
        detail=json.dumps(outcome_payload, ensure_ascii=False, default=str),
    ))
    state["last_causal_event_id"] = outcome_event_id
    if ev.error is None and not degraded_cache:
        observed_event_id = str(uuid.uuid4())
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component=source.value,
            action="source_observed",
            detail=json.dumps(
                source_observed_payload(
                    ev,
                    event_id=observed_event_id,
                    parent_event_id=outcome_event_id,
                ),
                ensure_ascii=False,
                default=str,
            ),
        ))
        state["last_causal_event_id"] = observed_event_id

    # D3a-shaped summary — signal fields from merged normalized["signal"].
    sig = ev.normalized.get("signal", {})
    summaries.append({
        "evidence_id": ev.id,
        "tool_call_id": tool_call_id,
        "source": source.value,
        "source_score": sig.get("source_score"),
        "source_verdict": sig.get("source_verdict", "unknown"),
        "signal_time": sig.get("signal_time"),
        "categories": sig.get("categories", []),
        "entity_type": sig.get("entity_type", entity_type),
        "entity_value": sig.get("entity_value", value),
        "entity_role": sig.get("entity_role", "pivot" if derived_from else "primary"),
        "normalized": ev.normalized,
        "derived_from": derived_from,
        "error": ev.error,
        # L4 T4b: structured classification of `error`, for D-e/T4c's retry-tier split.
        # Always None when error is None.
        "error_kind": ev.error_kind,
        # L4 T12: orthogonal to entity_role. "strategic" when this round was dispatched
        # as a strategic_pivot subgoal — evidence must not count toward the PRIMARY
        # indicator's risk_score or early_stop threshold (see eligibility.counts_toward_vc).
        # None for ordinary/local enrichment; "strategic" for T13-derived evidence.
        "pivot_scope": "strategic" if is_strategic_pivot else None,
    })
    sources_queried.append(source.value)
    # L4 T2: only successful fetches count as "new evidence" (a successful-but-empty result,
    # e.g. AbuseIPDB score 0, is a real answer and DOES count; an error row does not). The
    # no-new-evidence gate (T7) reads this sum, so an all-error round must read as zero.
    return 0 if ev.error or degraded_cache else 1


def _first_a_record(summaries: list[dict]) -> str | None:
    """Return the first resolved IP from DNS summaries gathered in this run."""
    for s in summaries:
        if s.get("source") == "dns" and s.get("error") is None:
            a_records = s.get("normalized", {}).get("a_records")
            if isinstance(a_records, list) and a_records:
                return str(a_records[0])
    return None


def _url_host(url: str) -> str | None:
    """Extract the host (domain or IP literal) from a URL for local pivot; None if absent."""
    try:
        return urllib.parse.urlsplit(url).hostname
    except ValueError:
        return None


def _is_ip(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
