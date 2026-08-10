import json
import uuid

from langgraph.graph import END

from app.agents.context import (
    PackedContext,
    pack_orchestrator_context,
    persist_llm_context,
    persist_llm_result,
)
from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.core.config import get_config
from app.core.llm import LLMCallError, LLMOutputError, complete_json
from app.models import (
    AgentLog,
    ExtractedIOC,
    IndicatorType,
    InvestigationStatus,
    RiskLevel,
    ReportContent,
    StopReason,
    Verdict,
)
from app.reasoning.pivot_filter import (
    build_pivot_subgoal,
    filter_pivot_candidates,
    pivot_target_key,
)
from app.reasoning.uncertainty import classify_uncertainty_reason
from app.osint.reliability import evidence_limitations, summarize_source_statuses
from app.reasoning.eligibility import is_decision_usable, is_degraded_cache
from app.observability.manifest import build_run_manifest
from app.storage.repository import Store

# L4 T8 — the only verdicts that count as a decisive answer ("unknown" is handled
# separately as the non-decisive case, alongside None).
_DECISIVE_VERDICTS = frozenset({Verdict.malicious.value, Verdict.suspicious.value, Verdict.benign.value})

# L4 Plan A-2 — the only legal routes the Orchestrator LLM planner may emit.
_ROUTE_VALUES = frozenset({"executor", "reasoning", "end"})
_PLAN_ALLOWED = {"next", "subgoal", "plan_reason", "evidence_refs"}


def _ioc_key(target_type: str, value: str) -> str:
    return pivot_target_key(target_type, value)


def _next_unenriched_ioc(state: SupervisorState) -> dict | None:
    if state["indicator_type"] != IndicatorType.alert.value:
        return None
    enriched = set(state["enriched_ioc_keys"])
    for item in state["extracted_iocs"]:
        if _ioc_key(str(item["type"]), str(item["value"])) not in enriched:
            return item
    return None


def make_orchestrator_node(store: Store):
    """Factory — binds a Store and returns the Orchestrator node callable.

    L4 Plan A-2: the Orchestrator is the ReAct controller — after each worker returns it
    uses an LLM to plan the next step and route to executor / reasoning / END. Deterministic
    guards wrap the LLM: the max_iterations safety cap, a schema-validated routing output
    with rule-mode fallback, and two interlocking guards (END only when the assessment is
    fresh; reasoning only when it is stale). No SourceRegistry, no source enumeration —
    proposed targets and source names are whitelisted against the extracted IOC allowlist
    and state["available_sources_by_ioc"].
    """

    def orchestrator_node(state: SupervisorState) -> SupervisorState:
        phase = state["phase"]
        inv_id = state["investigation_id"]
        cfg = get_config()
        state["plan_call_id"] = None
        state["plan_evidence_refs"] = []

        # ---- initial: deterministic first step (no LLM — first move is always "enrich") ----
        if phase == OrchestratorPhase.initial.value:
            store.create_investigation(
                id=inv_id,
                indicator=state["indicator"],
                type=IndicatorType(state["indicator_type"]),
                status=InvestigationStatus.running,
                extracted_iocs=[ExtractedIOC.model_validate(item) for item in state["extracted_iocs"]],
                raw_alert=state["raw_alert"],
            )
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="input",
                action="iocs_extracted",
                detail=json.dumps({
                    "input_type": state["indicator_type"],
                    "ioc_count": len(state["extracted_iocs"]),
                    "iocs": state["extracted_iocs"],
                    "alert_context": state.get("alert_context"),
                }, ensure_ascii=False, sort_keys=True),
            ))
            manifest = build_run_manifest(
                cfg,
                investigation_id=inv_id,
                max_iterations=state["max_iterations"],
            )
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="observability",
                action="run_manifest",
                detail=json.dumps(manifest, ensure_ascii=False, sort_keys=True),
            ))
            if not state["extracted_iocs"]:
                state["report"] = ReportContent(
                    verdict=Verdict.unknown,
                    confidence=0.0,
                    risk_score=0.0,
                    risk_level=RiskLevel.low,
                    gaps=["No supported public IOC was found in the alert"],
                    recommended_actions=[
                        "Review the alert locally because no public IOC can be enriched"
                    ],
                    rationale=(
                        "The alert was parsed successfully, but deterministic extraction "
                        "found no public IP, domain, URL, or file hash suitable for OSINT."
                    ),
                ).model_dump(mode="json")
                _log_plan(
                    store, state, "plan", "end",
                    "alert contains no actionable public IOC", None,
                )
                _finalize_terminal(
                    store, state, StopReason.no_actionable_ioc.value,
                    InvestigationStatus.uncertain,
                )
                return state

            first = state["extracted_iocs"][0]
            state["current_subgoal"] = {
                "target": first["value"],
                "target_type": first["type"],
                "scope": "enrich",
            }
            state["report_fresh"] = False
            _log_plan(
                store,
                state,
                "plan",
                "executor",
                "initial baseline enrichment of the first validated input IOC",
                state["current_subgoal"],
            )
            state["phase"] = OrchestratorPhase.to_executor.value
            return state

        # ---- a worker just returned: update bookkeeping, then plan the next step ----
        if phase == OrchestratorPhase.after_executor.value:
            # `iteration` counts ACT rounds (Executor calls) — the budget the max_iterations
            # cap bounds. Incremented here, once per Executor return. New evidence means the
            # last assessment (if any) is now stale.
            state["iteration"] += 1
            state["report_fresh"] = False
        elif phase == OrchestratorPhase.after_reasoning.value:
            # Reasoning just assessed the current evidence — the report now reflects it.
            state["report_fresh"] = True

        # ---- deterministic guards: iteration and tool-call caps always win over the LLM ----
        iteration_exhausted = state["iteration"] >= state["max_iterations"]
        tool_budget_exhausted = (
            state.get("tool_calls_used", 0)
            >= cfg.execution_budget.max_total_tool_calls
        )
        if iteration_exhausted or tool_budget_exhausted:
            # `max_iterations` caps Executor ACT rounds, not the zero-tool Reasoning pass.
            # If the final ACT just returned, assess that evidence once before persisting;
            # otherwise the saved report would be stale (especially after a pivot round).
            if not state["report_fresh"]:
                _log_plan(
                    store, state, "route_guard", "reasoning",
                    "guard: executor budget exhausted; assess final evidence before ending",
                    None,
                )
                state["route"] = "reasoning"
                state["plan_reason"] = (
                    "guard: executor budget exhausted; assess final evidence before ending"
                )
                state["phase"] = OrchestratorPhase.to_reasoning.value
                return state
            pending_ioc = _next_unenriched_ioc(state)
            terminal_status = (
                InvestigationStatus.uncertain
                if pending_ioc is not None
                else resolve_terminal_status(state["verdict"])
            )
            stop_reason = (
                StopReason.max_iterations.value
                if iteration_exhausted
                else StopReason.source_exhausted.value
            )
            _finalize_terminal(store, state, stop_reason, terminal_status)
            return state

        # Candidate filtering is deterministic harness logic owned by Orchestrator.
        # It runs only after Reasoning has assessed the evidence that surfaced the lead.
        if phase == OrchestratorPhase.after_reasoning.value:
            _refresh_strategic_pivot_plan(state, store, cfg)

        # Alert completeness guard: every extracted IOC receives one full baseline round
        # before strategic pivots or narrow gap-filling may consume the remaining budget.
        pending_ioc = _next_unenriched_ioc(state)
        if phase == OrchestratorPhase.after_reasoning.value and pending_ioc is not None:
            subgoal = {
                "target": pending_ioc["value"],
                "target_type": pending_ioc["type"],
                "scope": "enrich",
            }
            reason = "baseline enrichment of the next IOC extracted from the alert"
            state["current_subgoal"] = subgoal
            state["route"] = "executor"
            state["plan_reason"] = reason
            _log_plan(store, state, "plan", "executor", reason, subgoal)
            state["phase"] = OrchestratorPhase.to_executor.value
            return state

        # ---- LLM planning (schema-validated, rule-mode fallback) ----
        route, subgoal, plan_reason, used_fallback = _plan_next(state, store, cfg)

        # ---- interlocking guards: END<->reasoning depending on assessment freshness ----
        # These keep the loop safe and the saved report consistent:
        #  - END is only valid once Reasoning has assessed the CURRENT evidence (report_fresh),
        #    otherwise the persisted report would lag the latest evidence -> force one more
        #    reasoning pass first.
        #  - reasoning is only useful when the assessment is stale; asking to re-reason the
        #    same evidence would loop, so a fresh-report reasoning request concludes instead.
        guard_fired = False
        if route == "end" and not state["report_fresh"]:
            route, subgoal, plan_reason, used_fallback = (
                "reasoning", None, "guard: assess current evidence before ending", used_fallback
            )
            guard_fired = True
        elif route == "reasoning" and state["report_fresh"]:
            route, subgoal, plan_reason, used_fallback = (
                "end", None, "guard: current evidence already assessed; concluding", False
            )
            guard_fired = True

        # A guard override is a mechanism detail, logged once as `route_guard` (debug tier);
        # a genuine LLM/rule decision is logged as `plan` (primary tier). Never both — that
        # was a duplicate row for the same step.
        action = "route_guard" if guard_fired else "plan"

        # ---- apply the route ----
        if route == "end":
            # LLM-chosen end -> llm_stop; deterministic no-leads fallback -> no_further_leads.
            stop_reason = (
                StopReason.no_further_leads.value if used_fallback else StopReason.llm_stop.value
            )
            _log_plan(store, state, action, route, plan_reason, None)
            _finalize_terminal(
                store, state, stop_reason, resolve_terminal_status(state["verdict"])
            )
        elif route == "reasoning":
            _log_plan(store, state, action, route, plan_reason, None)
            state["phase"] = OrchestratorPhase.to_reasoning.value
        else:  # executor
            assert subgoal is not None  # _plan_next guarantees a subgoal for the executor route
            if subgoal.get("scope") == "strategic_pivot":
                _consume_strategic_pivot(state, store, subgoal)
            state["current_subgoal"] = subgoal
            _log_plan(store, state, action, route, plan_reason, subgoal)
            state["phase"] = OrchestratorPhase.to_executor.value

        state["route"] = route
        state["plan_reason"] = plan_reason

        return state

    return orchestrator_node


# ---------------------------------------------------------------------------
# Planning: LLM call + schema validation + deterministic fallback
# ---------------------------------------------------------------------------

def _plan_next(
    state: SupervisorState, store: Store, cfg
) -> tuple[str, dict | None, str, bool]:
    """Decide the next route via the LLM planner, with a deterministic fallback.

    Returns (route, subgoal, plan_reason, used_fallback). `subgoal` is non-None only for the
    "executor" route. `used_fallback` is True when the deterministic rule planner produced
    the route (rule mode, or an LLM call/validation failure) — the caller maps a fallback
    "end" to no_further_leads rather than llm_stop.
    """
    if cfg.reasoning.mode != "llm":
        state["plan_call_id"] = None
        state["plan_evidence_refs"] = []
        route, subgoal, reason = _rule_plan(state)
        return route, subgoal, reason, True
    packed: PackedContext | None = None
    try:
        packed = pack_orchestrator_context(
            state, cfg.context_policy, cfg.execution_budget
        )
        messages = _plan_messages(state, packed)
        persist_llm_context(store, state, "orchestrator", packed, messages)
        resp = complete_json(messages, config=cfg)
        route, subgoal, plan_reason, evidence_refs = _validate_plan(
            resp.data, state, set(packed.evidence_ids)
        )
        persist_llm_result(
            store, state, "orchestrator", packed,
            status="success", validated_output=resp.data,
        )
        state["plan_call_id"] = packed.call_id
        state["plan_evidence_refs"] = evidence_refs
        if cfg.logging.log_llm_metadata:
            store.add_log(AgentLog(
                investigation_id=state["investigation_id"],
                step=_next_step(state),
                component="orchestrator",
                action="llm_metadata",
                detail=json.dumps({
                    "call_id": packed.call_id, "call": "plan", "model": resp.model,
                    "latency_ms": resp.latency_ms,
                    "prompt_tokens": resp.prompt_tokens, "completion_tokens": resp.completion_tokens,
                }, ensure_ascii=False),
            ))
        return route, subgoal, plan_reason, False
    except (LLMCallError, LLMOutputError, ValueError) as exc:
        if packed is not None:
            persist_llm_result(
                store, state, "orchestrator", packed,
                status="transport_error" if isinstance(exc, LLMCallError) else "validation_error",
                error=str(exc),
            )
        state["plan_call_id"] = None
        state["plan_evidence_refs"] = []
        store.add_log(AgentLog(
            investigation_id=state["investigation_id"],
            step=_next_step(state),
            component="orchestrator",
            action="plan_fallback",
            detail=json.dumps({"reason": str(exc)}, ensure_ascii=False),
        ))
        route, subgoal, reason = _rule_plan(state)
        return route, subgoal, reason, True


def _validate_plan(
    data: dict, state: SupervisorState, valid_evidence_ids: set[str] | None = None
) -> tuple[str, dict | None, str, list[str]]:
    """Strict allowlist validation of the planner's routing output (L4 Plan A-2).

    Accepts exactly {next, subgoal, plan_reason, evidence_refs}.
    `plan_reason` a non-empty string. For the executor route, `subgoal.sources` must be a
    list of source names, filtered to those in state["available_sources_by_ioc"] for the
    selected input IOC — hallucinated source
    names are dropped, and a route naming ONLY unavailable sources raises ValueError so the
    caller falls back to rule planning. Any violation raises ValueError -> rule-mode fallback.
    """
    extra = set(data) - _PLAN_ALLOWED
    if extra:
        raise ValueError(f"LLM plan output contains unsupported fields: {sorted(extra)}")
    route = data.get("next")
    plan_reason = data.get("plan_reason")
    evidence_refs = data.get("evidence_refs")
    if route not in _ROUTE_VALUES:
        raise ValueError(f"LLM plan 'next' must be one of {sorted(_ROUTE_VALUES)}")
    if not isinstance(plan_reason, str) or not plan_reason.strip():
        raise ValueError("LLM plan 'plan_reason' must be a non-empty string")
    if not isinstance(evidence_refs, list) or not all(
        isinstance(ref, str) for ref in evidence_refs
    ):
        raise ValueError("LLM plan 'evidence_refs' must be list[str]")
    invalid = sorted(set(evidence_refs) - (valid_evidence_ids or set()))
    if invalid:
        raise ValueError(f"LLM plan cites evidence outside its context: {invalid}")
    evidence_refs = list(dict.fromkeys(evidence_refs))

    if route != "executor":
        return route, None, plan_reason, evidence_refs

    subgoal_raw = data.get("subgoal")
    if not isinstance(subgoal_raw, dict):
        raise ValueError("LLM plan 'subgoal' must be an object for the executor route")

    scope = subgoal_raw.get("scope", "enrich")
    if scope == "strategic_pivot":
        extra_subgoal = set(subgoal_raw) - {"scope", "target", "target_type"}
        if extra_subgoal:
            raise ValueError(
                f"LLM strategic-pivot subgoal contains unsupported fields: "
                f"{sorted(extra_subgoal)}"
            )
        target = subgoal_raw.get("target")
        target_type = subgoal_raw.get("target_type")
        if not isinstance(target, str) or not isinstance(target_type, str):
            raise ValueError("LLM strategic-pivot target and target_type must be str")
        requested_key = pivot_target_key(target_type, target)
        for pending in state.get("pivot_plan", []):
            if pivot_target_key(pending["target_type"], pending["target"]) == requested_key:
                # Return the canonical harness-built subgoal. The LLM may choose among
                # eligible leads but cannot author relation, lineage, depth, or sources.
                return "executor", dict(pending), plan_reason, evidence_refs
        raise ValueError("LLM plan selected a strategic pivot that is not pending")

    if scope != "enrich":
        raise ValueError("LLM plan subgoal 'scope' must be enrich or strategic_pivot")
    extra_subgoal = set(subgoal_raw) - {"scope", "target", "target_type", "sources"}
    if extra_subgoal:
        raise ValueError(
            f"LLM enrich subgoal contains unsupported fields: {sorted(extra_subgoal)}"
        )
    current = state.get("current_subgoal") or {}
    target = subgoal_raw.get("target", current.get("target", state["indicator"]))
    target_type = subgoal_raw.get(
        "target_type", current.get("target_type", state["indicator_type"])
    )
    if not isinstance(target, str) or not isinstance(target_type, str):
        raise ValueError("LLM enrich target and target_type must be str")
    allowed_targets = {
        _ioc_key(str(item["type"]), str(item["value"]))
        for item in state["extracted_iocs"]
    }
    target_key = _ioc_key(target_type, target)
    if target_key not in allowed_targets:
        raise ValueError("LLM enrich target is not an IOC extracted from the input")

    sources = subgoal_raw.get("sources")
    if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
        raise ValueError("LLM plan subgoal 'sources' must be list[str]")
    by_ioc = state.get("available_sources_by_ioc", {})
    available = set(
        by_ioc.get(target_key, state.get("available_source_names", []))
    )
    legal = sorted({s for s in sources if s in available})
    if not legal:
        raise ValueError("LLM plan executor route named no available source")
    subgoal = {
        "target": target,
        "target_type": target_type,
        "scope": "enrich",
        "sources": legal,
    }
    return "executor", subgoal, plan_reason, evidence_refs


def _rule_plan(state: SupervisorState) -> tuple[str, dict | None, str]:
    """Deterministic fallback planner — keeps the graph running without a working LLM.

    Mirrors the pre-ReAct control flow well enough to always terminate:
      - assessment stale (new evidence not yet interpreted) -> reasoning;
      - assessment fresh + open gaps + unqueried/pending sources -> executor on those;
      - otherwise -> end.
    """
    if not state["report_fresh"]:
        return "reasoning", None, "rule: interpret newly gathered evidence"
    if state.get("pivot_plan"):
        subgoal = dict(state["pivot_plan"][0])
        return (
            "executor",
            subgoal,
            f"rule: investigate strategic lead {subgoal['target']!r}",
        )
    queried = {
        (pair[0], pivot_target_key("url" if "://" in pair[1] else "domain", pair[1]).split("|", 1)[1])
        for pair in state.get("queried_sources", [])
    }
    # missing_capabilities includes sources whose retry budget is exhausted (a persistently
    # rate-limited / permanently-failing source) — exclude them so the fallback planner does
    # not keep re-queuing a source that can no longer produce evidence.
    missing = set(state.get("missing_capabilities", []))
    if state["gaps"]:
        current = state.get("current_subgoal") or {}
        current_key = _ioc_key(
            str(current.get("target_type", "")), str(current.get("target", ""))
        )
        for item in state["extracted_iocs"]:
            target = str(item["value"])
            target_type = str(item["type"])
            target_key = _ioc_key(target_type, target)
            normalized = target_key.split("|", 1)[1]
            available = state.get("available_sources_by_ioc", {}).get(
                target_key,
                state.get("available_source_names", [])
                if state["indicator_type"] != IndicatorType.alert.value else [],
            )
            retry_sources = (
                set(state.get("pending_retry_sources", []))
                if target_key == current_key
                or state["indicator_type"] != IndicatorType.alert.value
                else set()
            )
            sources = sorted(
                ({source for source in available if (source, normalized) not in queried}
                 | retry_sources) - missing
            )
            if sources:
                subgoal = {
                    "target": target,
                    "target_type": target_type,
                    "scope": "enrich",
                    "sources": sources,
                }
                return "executor", subgoal, f"rule: gaps remain, query {sources} for {target}"
    return "end", None, "rule: no open gaps or no unqueried sources left"


def _plan_messages(
    state: SupervisorState,
    packed: PackedContext | None = None,
) -> list[dict[str, str]]:
    """Build the Orchestrator planner prompt (L4 Plan A-2, ReAct controller)."""
    context = packed or pack_orchestrator_context(state)
    return [
        {
            "role": "system",
            "content": (
                "You are the ORCHESTRATOR of a threat-intelligence investigation into one "
                "IOC or a complete alert containing one or more IOCs. You run a ReAct loop: "
                "two workers serve you — `executor` gathers "
                "OSINT evidence from sources, `reasoning` interprets the evidence gathered so "
                "far. After each worker returns you decide the NEXT step. You do not analyze "
                "evidence yourself and you do not assign a verdict — you only plan and route.\n\n"
                "CHOOSE ONE ROUTE\n"
                '- "executor": gather MORE evidence. Either provide an `enrich` subgoal naming '
                "not-yet-queried sources for exactly one allowlisted `input_iocs` target, "
                "or choose exactly one "
                "candidate from `strategic_pivot_plan` with a `strategic_pivot` subgoal.\n"
                '- "reasoning": have the analyst interpret evidence that has NOT been assessed '
                "yet. Only valid when `report_fresh` is false.\n"
                '- "end": conclude the investigation.\n\n'
                "JUDGE SUFFICIENCY FIRST (this is your main job — reason about it explicitly)\n"
                "Before routing, weigh whether the evidence is ENOUGH to conclude, and say so "
                "in plan_reason. Consider together:\n"
                "- `current_confidence` (0..1, deterministic) and `current_risk_score`: how "
                "strong and well-corroborated the current assessment is. Low confidence means "
                "few or weak/uncorroborated sources — not yet enough to conclude.\n"
                "- source agreement/coverage: do multiple `successful_sources` point the same "
                "way, or is it one weak signal? Are important sources in `failed_sources` "
                "(e.g. a timeout worth retrying) or still un-queried in "
                "`available_sources_by_ioc`?\n"
                "- open `gaps`: would querying a listed source plausibly close one?\n"
                "Then decide: if confidence is low OR a concrete available/failed source could "
                "still move it, route \"executor\" and name that source. If multiple sources "
                "already agree and confidence is high — or every useful source has been tried "
                "and more gathering would not change the assessment — route \"end\". Do NOT "
                "just restate the confidence number; explain WHY it is or isn't sufficient.\n\n"
                "GUIDANCE\n"
                "- `alert_context` contains deterministic event metadata and non-queryable "
                "internal entities. Use it only to understand IOC roles and prioritize "
                "allowlisted `input_iocs`; never route an internal entity to Executor and "
                "never treat alert metadata as OSINT evidence.\n"
                "- Only choose targets in `input_iocs` and sources listed for that target in "
                "`available_sources_by_ioc` — never invent either. If none "
                "would help, do not choose executor.\n"
                "- A strategic pivot is a new investigation lead found in current evidence. "
                "Choose one only when its relation could materially close an open gap. Copy "
                "its target and target_type exactly; never invent a pivot target. The harness "
                "will choose its sources and enforce depth, dedup, and budget limits.\n"
                "- `report_fresh`: if TRUE the current evidence is already assessed — choose "
                'ONLY "executor" (gather more) or "end" (conclude), NEVER "reasoning". If '
                'FALSE, new evidence is not yet interpreted — route "reasoning" first so you '
                "have a fresh confidence to judge.\n"
                "- Be decisive: do not loop gathering the same thing. `iteration` / "
                "`max_iterations` show your remaining budget.\n\n"
                "OUTPUT\n"
                "Return a single JSON object and nothing else, with exactly these keys:\n"
                '  "next":        str        — exactly "executor", "reasoning", or "end"\n'
                '  "subgoal":     object|null — for IOC enrichment: '
                '{"scope": str, "target": str, "target_type": str, "sources": list[str]}; '
                'for a strategic lead: '
                '{"scope": str, "target": str, "target_type": str}; use null for '
                "reasoning/end and [] (never null) when a list is empty\n"
                '  "plan_reason": str        — non-empty; why you chose this route\n'
                '  "evidence_refs": list[str] — IDs from evidence_summaries supporting '
                'this decision; [] when no evidence exists\n'
                "Do NOT include any other key.\n\n"
                'Example (insufficient -> gather): {"next": "executor", '
                '"subgoal": {"scope": "enrich", "target": "8.8.8.8", '
                '"target_type": "ip", "sources": ["virustotal"]}, '
                '"plan_reason": "Only AbuseIPDB responded and at a low score, so confidence '
                'is 0.35 — one weak, uncorroborated signal is not enough to conclude. '
                'VirusTotal is available and could confirm or clear the reputation.", '
                '"evidence_refs": ["<abuseipdb_id>"]}\n'
                'Example (sufficient -> conclude): {"next": "end", "subgoal": null, '
                '"plan_reason": "VirusTotal, URLHaus and AbuseIPDB all flag the indicator and '
                'confidence is 0.8; three independent sources agree, so more lookups would '
                'not change the assessment.", "evidence_refs": ["<vt_id>", '
                '"<urlhaus_id>", "<abuseipdb_id>"]}\n'
                'Example (follow a lead): {"next": "executor", "subgoal": '
                '{"scope": "strategic_pivot", "target": "9.9.9.9", '
                '"target_type": "ip"}, "plan_reason": "The selective same-pulse relation '
                'is a concrete lead that may reveal campaign infrastructure.", '
                '"evidence_refs": ["<lead_evidence_id>"]}'
            ),
        },
        {
            "role": "user",
            "content": context.user_content(),
        },
    ]


def _log_plan(
    store: Store, state: SupervisorState, action: str, route: str,
    plan_reason: str, subgoal: dict | None,
) -> None:
    """Structured planner-decision log (audit): route + reason + bounded subgoal."""
    decision_id = str(uuid.uuid4())
    payload: dict = {
        "kind": "decision",
        "trace_schema": "trace-v2",
        "event_id": decision_id,
        "parent_event_id": state.get("last_causal_event_id"),
        "decision_id": decision_id,
        "route": route,
        "reason": plan_reason,
        "call_id": state.get("plan_call_id"),
        "evidence_refs": list(state.get("plan_evidence_refs", [])),
    }
    if subgoal is not None:
        payload["subgoal"] = {
            key: subgoal[key]
            for key in ("scope", "target", "target_type", "sources")
            if key in subgoal
        }
    store.add_log(AgentLog(
        investigation_id=state["investigation_id"],
        step=_next_step(state),
        component="orchestrator",
        action=action,
        detail=json.dumps(payload, ensure_ascii=False),
    ))
    state["current_decision_id"] = decision_id
    state["last_causal_event_id"] = decision_id


def _refresh_strategic_pivot_plan(state: SupervisorState, store: Store, cfg) -> None:
    """Filter/merge new leads into the bounded pending strategic-pivot queue.

    `pivot_plan` is a queue, not a one-round scratch value: executing one lead must not
    erase the remaining candidates. `strategic_pivot_history` is the dispatch ledger and
    participates in both deduplication and max_total accounting. Every input IOC is counted
    as a primary object. max_depth=0 disables dispatch; any positive configured
    value is conservatively capped to the implemented depth-1 contract.
    """
    if not cfg.pivot.enabled:
        state["pivot_plan"] = []
        return
    if cfg.pivot.max_depth < 1:
        state["pivot_plan"] = []
        return

    primary_keys = {
        pivot_target_key(str(item["type"]), str(item["value"]))
        for item in state["extracted_iocs"]
    }
    history_keys = {
        pivot_target_key(item["target_type"], item["target"])
        for item in state.get("strategic_pivot_history", [])
    }

    # Preserve prior pending work, but re-apply the global cap and remove anything that
    # has since been dispatched. This is robust to a config max_total reduction mid-run.
    pending: list[dict] = []
    pending_keys: set[str] = set()
    capacity = max(cfg.pivot.max_total - len(primary_keys) - len(history_keys), 0)
    for item in state.get("pivot_plan", []):
        key = pivot_target_key(item["target_type"], item["target"])
        if key in primary_keys or key in history_keys or key in pending_keys:
            continue
        if len(pending) >= capacity:
            break
        pending.append(item)
        pending_keys.add(key)

    occupied = len(primary_keys) + len(history_keys) + len(pending)
    unseen_candidates = [
        candidate for candidate in state.get("pivot_candidates", [])
        if pivot_target_key(
            candidate["candidate_type"], candidate["candidate_value"]
        ) not in (primary_keys | history_keys | pending_keys)
    ]
    raw_survivors = filter_pivot_candidates(
        unseen_candidates,
        cfg.pivot,
        already_pivoted_count=occupied,
    )
    added: list[dict] = []
    for candidate in raw_survivors:
        key = pivot_target_key(candidate["candidate_type"], candidate["candidate_value"])
        if key in primary_keys or key in history_keys or key in pending_keys:
            continue
        subgoal = build_pivot_subgoal(candidate)
        active_subgoal = state.get("current_subgoal") or {}
        subgoal["derived_from"] = active_subgoal.get(
            "target", state["extracted_iocs"][0]["value"]
        )
        subgoal["pivot_depth"] = 1
        pending.append(subgoal)
        pending_keys.add(key)
        added.append(subgoal)

    state["pivot_plan"] = pending
    if added:
        store.add_log(AgentLog(
            investigation_id=state["investigation_id"],
            step=_next_step(state),
            component="orchestrator",
            action="strategic_pivot_planned",
            detail=json.dumps(
                {
                    "targets": [s["target"] for s in added],
                    "relations": [s["pivot_relation"] for s in added],
                    "pending_count": len(pending),
                },
                ensure_ascii=False,
            ),
        ))


def _consume_strategic_pivot(
    state: SupervisorState, store: Store, subgoal: dict
) -> None:
    """Atomically dequeue and audit one harness-approved strategic pivot."""
    selected_key = pivot_target_key(subgoal["target_type"], subgoal["target"])
    pending = state.get("pivot_plan", [])
    if not any(
        pivot_target_key(item["target_type"], item["target"]) == selected_key
        for item in pending
    ):
        raise ValueError("strategic pivot dispatch attempted for a non-pending target")

    state["pivot_plan"] = [
        item for item in pending
        if pivot_target_key(item["target_type"], item["target"]) != selected_key
    ]
    history_item = dict(subgoal)
    history_item["status"] = "dispatched"
    state["strategic_pivot_history"].append(history_item)
    store.add_log(AgentLog(
        investigation_id=state["investigation_id"],
        step=_next_step(state),
        component="orchestrator",
        action="strategic_pivot_dispatched",
        detail=json.dumps(
            {
                "target": subgoal["target"],
                "target_type": subgoal["target_type"],
                "relation": subgoal["pivot_relation"],
                "source": subgoal["pivot_source"],
                "pivot_depth": subgoal["pivot_depth"],
                "remaining": len(state["pivot_plan"]),
            },
            ensure_ascii=False,
        ),
    ))


def resolve_terminal_status(verdict: str | None) -> InvestigationStatus:
    """L4 T8 — terminal status for any NON-sufficiency stop (max_iterations /
    no_further_leads / no_new_evidence). Deterministic; never reads confidence, never LLM.
    The `sufficient` path is NOT routed through this — it has its own verdict-None
    handling (T6, an invariant-violation degrade) and otherwise always reports completed.

    verdict in (None, "unknown") -> uncertain: either Reasoning never computed a verdict
    at all (None — an upstream failure path) or it explicitly computed "unknown"
    (confidence below floor, or only context sources ever responded). Both mean "stopped
    without a decisive answer" and must not be reported as completed — doing so would
    silently launder genuine uncertainty into "the investigation succeeded" (D5: absence
    of malice is not benign, and here it isn't even a confident absence).

    Anything else (malicious/suspicious/benign) -> completed: a decisive verdict was
    reached even though the STOP REASON was a budget/exhaustion gate, not sufficiency.

    Raises ValueError on anything outside the known Verdict values — currently `verdict`
    is always controlled (only ever Reasoning's `Verdict.value` or None), so this can't
    fire today, but if that ever changes, silently mapping a garbage string to "completed"
    would launder an upstream bug into a falsely-successful investigation. Fail loud
    instead.
    """
    if verdict in (None, "unknown"):
        return InvestigationStatus.uncertain
    if verdict not in _DECISIVE_VERDICTS:
        raise ValueError(f"resolve_terminal_status: unrecognized verdict {verdict!r}")
    return InvestigationStatus.completed


def _finalize_terminal(
    store: Store, state: SupervisorState, stop_reason: str, status: InvestigationStatus
) -> None:
    """L4 T5 — single terminal exit point (R5 / reviewer #9).

    ALL terminal side effects (report save, agent_result update, stop log) happen HERE and
    ONLY here. T6/T7/T8 each add a new way to reach a stop_reason; none of them should
    separately wire up save_report/update_agent_result — a stop branch that forgets to call
    this leaves the investigation visibly stuck at `running` (loud), which is far safer than
    a continuing round accidentally calling this and overwriting the final report with a
    mid-loop snapshot (silent). The loop-back branch above never calls this.
    """
    inv_id = state["investigation_id"]
    iteration = state["iteration"]

    if state.get("report") is not None:
        report = ReportContent.model_validate(state["report"])
        summaries = state["evidence_summaries"]
        source_statuses = summarize_source_statuses(summaries)
        target_coverage = state.get("target_coverage", {})
        coverage_rows = list(target_coverage.values())
        live_coverage = (
            sum(float(row.get("source_coverage", 0.0)) for row in coverage_rows)
            / len(coverage_rows)
            if coverage_rows else 0.0
        )
        degraded_coverage = (
            sum(float(row.get("degraded_source_coverage", 0.0)) for row in coverage_rows)
            / len(coverage_rows)
            if coverage_rows else 0.0
        )
        report_updates: dict[str, object] = {
            "source_statuses": source_statuses,
            "evidence_limitations": evidence_limitations(
                source_statuses, state["missing_capabilities"]
            ),
            "successful_sources": sorted({
                s["source"] for s in summaries if is_decision_usable(s)
            }),
            "failed_sources": sorted({
                s["source"] for s in summaries if s.get("error")
            }),
            "degraded_sources": sorted({
                s["source"] for s in summaries if is_degraded_cache(s)
            }),
            "live_source_coverage": live_coverage,
            "degraded_source_coverage": degraded_coverage,
            "target_source_coverage": target_coverage,
            "missing_capabilities": state["missing_capabilities"],
        }
        pending_iocs = []
        if state["indicator_type"] == IndicatorType.alert.value:
            enriched = set(state["enriched_ioc_keys"])
            pending_iocs = [
                item for item in state["extracted_iocs"]
                if _ioc_key(str(item["type"]), str(item["value"])) not in enriched
            ]
        if pending_iocs:
            gap = (
                f"{len(pending_iocs)} extracted IOC(s) were not enriched before "
                "the Executor budget was exhausted"
            )
            gaps = list(report.gaps)
            if gap not in gaps:
                gaps.append(gap)
            report_updates["gaps"] = gaps
        if status == InvestigationStatus.uncertain:
            # L4 T8.5: patch the four uncertain-report fields HERE, the single producer
            # owner (R10/#13) — Reasoning never sets these, completed reports never need
            # them (left at ReportContent defaults). All deterministic, no LLM.
            report_updates.update({
                "uncertainty_reason": classify_uncertainty_reason(summaries, get_config().scoring),
            })
        report = report.model_copy(update=report_updates)
        store.save_report(inv_id, report)
        report_event_id = str(uuid.uuid4())
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component="orchestrator",
            action="report_finalized",
            detail=json.dumps({
                "kind": "report_finalized",
                "trace_schema": "trace-v2",
                "event_id": report_event_id,
                "parent_event_id": state.get("last_causal_event_id"),
                "decision_id": state.get("current_decision_id"),
                "verdict": report.verdict.value,
                "evidence_refs": report.evidence_refs,
            }, ensure_ascii=False, sort_keys=True),
        ))
        state["last_causal_event_id"] = report_event_id

    store.update_agent_result(inv_id, iteration, stop_reason, status)
    stop_event_id = str(uuid.uuid4())
    store.add_log(AgentLog(
        investigation_id=inv_id,
        step=_next_step(state),
        component="orchestrator",
        action="stop",
        detail=json.dumps({
            "kind": "stop",
            "trace_schema": "trace-v2",
            "event_id": stop_event_id,
            "parent_event_id": state.get("last_causal_event_id"),
            "decision_id": state.get("current_decision_id"),
            "stop_reason": stop_reason,
            "iteration": iteration,
            "status": status.value,
        }, ensure_ascii=False, sort_keys=True),
    ))
    state["last_causal_event_id"] = stop_event_id
    state["stop_reason"] = stop_reason
    state["status"] = status.value
    state["phase"] = OrchestratorPhase.terminal.value


def route_from_orchestrator(state: SupervisorState) -> str:
    """Conditional edge — pure function of the routing-intent phase."""
    phase = state["phase"]
    if phase == OrchestratorPhase.to_executor.value:
        return "executor"
    if phase == OrchestratorPhase.to_reasoning.value:
        return "reasoning"
    if phase == OrchestratorPhase.terminal.value:
        return END
    raise ValueError(f"route_from_orchestrator: non-routing phase {phase!r}")
