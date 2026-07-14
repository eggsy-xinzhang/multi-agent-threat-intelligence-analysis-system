import json

from langgraph.graph import END

from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.core.config import get_config
from app.core.llm import LLMCallError, LLMOutputError, complete_json
from app.models import (
    AgentLog,
    IndicatorType,
    InvestigationStatus,
    ReportContent,
    StopReason,
    Verdict,
)
from app.reasoning.pivot_filter import build_pivot_subgoal, filter_pivot_candidates
from app.reasoning.uncertainty import classify_uncertainty_reason
from app.storage.repository import Store

# L4 T8 — the only verdicts that count as a decisive answer ("unknown" is handled
# separately as the non-decisive case, alongside None).
_DECISIVE_VERDICTS = frozenset({Verdict.malicious.value, Verdict.suspicious.value, Verdict.benign.value})

# L4 Plan A-2 — the only legal routes the Orchestrator LLM planner may emit.
_ROUTE_VALUES = frozenset({"executor", "reasoning", "end"})
_PLAN_ALLOWED = {"next", "subgoal", "plan_reason"}


def make_orchestrator_node(store: Store):
    """Factory — binds a Store and returns the Orchestrator node callable.

    L4 Plan A-2: the Orchestrator is the ReAct controller — after each worker returns it
    uses an LLM to plan the next step and route to executor / reasoning / END. Deterministic
    guards wrap the LLM: the max_iterations safety cap, a schema-validated routing output
    with rule-mode fallback, and two interlocking guards (END only when the assessment is
    fresh; reasoning only when it is stale). No SourceRegistry, no source enumeration —
    proposed source names are whitelisted against state["available_source_names"].
    """

    def orchestrator_node(state: SupervisorState) -> SupervisorState:
        phase = state["phase"]
        inv_id = state["investigation_id"]
        cfg = get_config()

        # ---- initial: deterministic first step (no LLM — first move is always "enrich") ----
        if phase == OrchestratorPhase.initial.value:
            store.create_investigation(
                id=inv_id,
                indicator=state["indicator"],
                type=IndicatorType(state["indicator_type"]),
                status=InvestigationStatus.running,
            )
            state["current_subgoal"] = {
                "target": state["indicator"],
                "target_type": state["indicator_type"],
                "scope": "enrich",
            }
            state["report_fresh"] = False
            store.add_log(AgentLog(
                investigation_id=inv_id,
                step=_next_step(state),
                component="orchestrator",
                action="plan",
                detail=f"subgoal: enrich {state['indicator']} ({state['indicator_type']})",
            ))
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
            _plan_strategic_pivot(state, store, cfg)

        # ---- deterministic guard: hard safety cap always wins over the LLM ----
        if state["iteration"] >= state["max_iterations"]:
            _finalize_terminal(
                store, state, StopReason.max_iterations.value,
                resolve_terminal_status(state["verdict"]),
            )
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
            state["current_subgoal"] = subgoal
            _log_plan(store, state, action, route, plan_reason, subgoal.get("sources"))
            state["phase"] = OrchestratorPhase.to_executor.value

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
        route, subgoal, reason = _rule_plan(state)
        return route, subgoal, reason, True
    try:
        resp = complete_json(_plan_messages(state), config=cfg)
        route, subgoal, plan_reason = _validate_plan(resp.data, state)
        if cfg.logging.log_llm_metadata:
            store.add_log(AgentLog(
                investigation_id=state["investigation_id"],
                step=_next_step(state),
                component="orchestrator",
                action="llm_metadata",
                detail=json.dumps({
                    "call": "plan", "model": resp.model, "latency_ms": resp.latency_ms,
                    "prompt_tokens": resp.prompt_tokens, "completion_tokens": resp.completion_tokens,
                }, ensure_ascii=False),
            ))
        return route, subgoal, plan_reason, False
    except (LLMCallError, LLMOutputError, ValueError) as exc:
        store.add_log(AgentLog(
            investigation_id=state["investigation_id"],
            step=_next_step(state),
            component="orchestrator",
            action="plan_fallback",
            detail=json.dumps({"reason": str(exc)}, ensure_ascii=False),
        ))
        route, subgoal, reason = _rule_plan(state)
        return route, subgoal, reason, True


def _validate_plan(data: dict, state: SupervisorState) -> tuple[str, dict | None, str]:
    """Strict allowlist validation of the planner's routing output (L4 Plan A-2).

    Accepts exactly {next, subgoal, plan_reason}. `next` must be executor/reasoning/end;
    `plan_reason` a non-empty string. For the executor route, `subgoal.sources` must be a
    list of source names, filtered to those in state["available_source_names"] (the same
    whitelist discipline the old Reasoning next_actions path used) — hallucinated source
    names are dropped, and a route naming ONLY unavailable sources raises ValueError so the
    caller falls back to rule planning. Any violation raises ValueError -> rule-mode fallback.
    """
    extra = set(data) - _PLAN_ALLOWED
    if extra:
        raise ValueError(f"LLM plan output contains unsupported fields: {sorted(extra)}")
    route = data.get("next")
    plan_reason = data.get("plan_reason")
    if route not in _ROUTE_VALUES:
        raise ValueError(f"LLM plan 'next' must be one of {sorted(_ROUTE_VALUES)}")
    if not isinstance(plan_reason, str) or not plan_reason.strip():
        raise ValueError("LLM plan 'plan_reason' must be a non-empty string")

    if route != "executor":
        return route, None, plan_reason

    subgoal_raw = data.get("subgoal")
    if not isinstance(subgoal_raw, dict):
        raise ValueError("LLM plan 'subgoal' must be an object for the executor route")
    sources = subgoal_raw.get("sources")
    if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
        raise ValueError("LLM plan subgoal 'sources' must be list[str]")
    available = set(state.get("available_source_names", []))
    legal = sorted({s for s in sources if s in available})
    if not legal:
        raise ValueError("LLM plan executor route named no available source")
    subgoal = {
        "target": state["indicator"],
        "target_type": state["indicator_type"],
        "scope": "enrich",
        "sources": legal,
    }
    return "executor", subgoal, plan_reason


def _rule_plan(state: SupervisorState) -> tuple[str, dict | None, str]:
    """Deterministic fallback planner — keeps the graph running without a working LLM.

    Mirrors the pre-ReAct control flow well enough to always terminate:
      - assessment stale (new evidence not yet interpreted) -> reasoning;
      - assessment fresh + open gaps + unqueried/pending sources -> executor on those;
      - otherwise -> end.
    """
    if not state["report_fresh"]:
        return "reasoning", None, "rule: interpret newly gathered evidence"
    available = state.get("available_source_names", [])
    queried = {pair[0] for pair in state.get("queried_sources", [])}
    # missing_capabilities includes sources whose retry budget is exhausted (a persistently
    # rate-limited / permanently-failing source) — exclude them so the fallback planner does
    # not keep re-queuing a source that can no longer produce evidence.
    missing = set(state.get("missing_capabilities", []))
    sources = sorted(
        ({s for s in available if s not in queried}
         | set(state.get("pending_retry_sources", []))) - missing
    )
    if state["gaps"] and sources:
        subgoal = {
            "target": state["indicator"],
            "target_type": state["indicator_type"],
            "scope": "enrich",
            "sources": sources,
        }
        return "executor", subgoal, f"rule: gaps remain, query {sources}"
    return "end", None, "rule: no open gaps or no unqueried sources left"


def _plan_messages(state: SupervisorState) -> list[dict[str, str]]:
    """Build the Orchestrator planner prompt (L4 Plan A-2, ReAct controller)."""
    return [
        {
            "role": "system",
            "content": (
                "You are the ORCHESTRATOR of a threat-intelligence investigation into ONE "
                "indicator. You run a ReAct loop: two workers serve you — `executor` gathers "
                "OSINT evidence from sources, `reasoning` interprets the evidence gathered so "
                "far. After each worker returns you decide the NEXT step. You do not analyze "
                "evidence yourself and you do not assign a verdict — you only plan and route.\n\n"
                "CHOOSE ONE ROUTE\n"
                '- "executor": gather MORE evidence. Provide a subgoal naming which sources to '
                "query. Choose this when a concrete, not-yet-queried (or retryable) source "
                "could still change the picture (use `gaps` and `available_source_names`).\n"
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
                "(e.g. a timeout worth retrying) or still un-queried in `available_source_names`?\n"
                "- open `gaps`: would querying a listed source plausibly close one?\n"
                "Then decide: if confidence is low OR a concrete available/failed source could "
                "still move it, route \"executor\" and name that source. If multiple sources "
                "already agree and confidence is high — or every useful source has been tried "
                "and more gathering would not change the assessment — route \"end\". Do NOT "
                "just restate the confidence number; explain WHY it is or isn't sufficient.\n\n"
                "GUIDANCE\n"
                "- Only name sources in `available_source_names` — never invent one. If none "
                "would help, do not choose executor.\n"
                "- `report_fresh`: if TRUE the current evidence is already assessed — choose "
                'ONLY "executor" (gather more) or "end" (conclude), NEVER "reasoning". If '
                'FALSE, new evidence is not yet interpreted — route "reasoning" first so you '
                "have a fresh confidence to judge.\n"
                "- Be decisive: do not loop gathering the same thing. `iteration` / "
                "`max_iterations` show your remaining budget.\n\n"
                "OUTPUT\n"
                "Return a single JSON object and nothing else, with exactly these keys:\n"
                '  "next":        str        — exactly "executor", "reasoning", or "end"\n'
                '  "subgoal":     object|null — for "executor" ONLY: {"sources": list[str]} '
                "naming sources from available_source_names; use null for reasoning/end\n"
                '  "plan_reason": str        — non-empty; why you chose this route\n'
                "Do NOT include any other key.\n\n"
                'Example (insufficient -> gather): {"next": "executor", '
                '"subgoal": {"sources": ["virustotal"]}, '
                '"plan_reason": "Only AbuseIPDB responded and at a low score, so confidence '
                'is 0.35 — one weak, uncorroborated signal is not enough to conclude. '
                'VirusTotal is available and could confirm or clear the reputation."}\n'
                'Example (sufficient -> conclude): {"next": "end", "subgoal": null, '
                '"plan_reason": "VirusTotal, URLHaus and AbuseIPDB all flag the indicator and '
                'confidence is 0.8; three independent sources agree, so more lookups would '
                'not change the assessment."}'
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "indicator": state["indicator"],
                    "indicator_type": state["indicator_type"],
                    "iteration": state["iteration"],
                    "max_iterations": state["max_iterations"],
                    "report_fresh": state["report_fresh"],
                    "gaps": state["gaps"],
                    "latest_rationale": state["rationale"],
                    # Current DETERMINISTIC assessment so far (null until reasoning has run
                    # once). The planner weighs these to judge sufficiency — it does NOT
                    # author them (verdict/confidence stay deterministic, Plan A-2 scope).
                    "current_verdict": state["verdict"],
                    "current_confidence": state["confidence"],
                    "current_risk_score": state["risk_score"],
                    "successful_sources": sorted(
                        {s["source"] for s in state["evidence_summaries"] if not s.get("error")}
                    ),
                    "failed_sources": sorted(
                        {s["source"] for s in state["evidence_summaries"] if s.get("error")}
                    ),
                    "evidence_summaries": state["evidence_summaries"],
                    "available_source_names": state.get("available_source_names", []),
                    "queried_sources": state.get("queried_sources", []),
                },
                ensure_ascii=False,
            ),
        },
    ]


def _log_plan(
    store: Store, state: SupervisorState, action: str, route: str,
    plan_reason: str, sources: list[str] | None,
) -> None:
    """Structured planner-decision log (audit): route + reason (+ sources for executor)."""
    payload: dict = {"route": route, "reason": plan_reason}
    if sources is not None:
        payload["sources"] = sources
    store.add_log(AgentLog(
        investigation_id=state["investigation_id"],
        step=_next_step(state),
        component="orchestrator",
        action=action,
        detail=json.dumps(payload, ensure_ascii=False),
    ))


def _plan_strategic_pivot(state: SupervisorState, store: Store, cfg) -> None:
    """L4 T11 — pure planning side-effect (strategic pivot), gated on cfg.pivot.enabled.

    Populates state["pivot_plan"] and an observability log; does NOT affect routing.
    Execution is intentionally not wired (see PivotConfig docstring / T12/T13). When pivot
    is disabled (v0 default) pivot_plan stays [] — harness not invoked. already_pivoted_count=1
    accounts for the primary indicator (max_total counts all objects incl. the primary).
    """
    if not cfg.pivot.enabled:
        state["pivot_plan"] = []
        return
    raw_survivors = filter_pivot_candidates(
        state["pivot_candidates"], cfg.pivot, already_pivoted_count=1
    )
    pivot_plan = [build_pivot_subgoal(c) for c in raw_survivors]
    state["pivot_plan"] = pivot_plan
    if pivot_plan:
        store.add_log(AgentLog(
            investigation_id=state["investigation_id"],
            step=_next_step(state),
            component="orchestrator",
            action="strategic_pivot_planned",
            detail=(
                f"would pivot to {[s['target'] for s in pivot_plan]} "
                f"via {[s['pivot_relation'] for s in pivot_plan]}; "
                f"not executed (T13: dispatch strategic pivot, not yet scheduled)"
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
        if status == InvestigationStatus.uncertain:
            # L4 T8.5: patch the four uncertain-report fields HERE, the single producer
            # owner (R10/#13) — Reasoning never sets these, completed reports never need
            # them (left at ReportContent defaults). All deterministic, no LLM.
            summaries = state["evidence_summaries"]
            report = report.model_copy(update={
                "uncertainty_reason": classify_uncertainty_reason(summaries, get_config().scoring),
                "successful_sources": sorted({
                    s["source"] for s in summaries if not s.get("error")
                }),
                "failed_sources": sorted({
                    s["source"] for s in summaries if s.get("error")
                }),
                "missing_capabilities": state["missing_capabilities"],
            })
        store.save_report(inv_id, report)
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component="orchestrator",
            action="report_finalized",
            detail=f"verdict={report.verdict.value}",
        ))

    store.update_agent_result(inv_id, iteration, stop_reason, status)
    store.add_log(AgentLog(
        investigation_id=inv_id,
        step=_next_step(state),
        component="orchestrator",
        action="stop",
        detail=f"stop_reason={stop_reason} at iteration={iteration}",
    ))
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
