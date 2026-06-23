from __future__ import annotations

from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.models import AgentLog, Evidence, IndicatorType, Source
from app.osint.dispatch import FETCHERS
from app.storage.repository import Store

# FETCHERS is imported at module level so tests can patch app.agents.executor.FETCHERS.


def make_executor_node(store: Store, registry):
    """Factory — binds Store + SourceRegistry and returns the Executor node callable."""

    def executor_node(state: SupervisorState) -> SupervisorState:
        sub = state["current_subgoal"]
        assert sub is not None, "Executor called before Orchestrator set current_subgoal"
        target: str = sub["target"]
        ttype: str = sub["target_type"]
        inv_id = state["investigation_id"]

        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component="executor",
            action="start",
            detail=f"subgoal: enrich {target}",
        ))

        queried: set[tuple[Source, str]] = {
            (Source(k[0]), k[1]) for k in state["queried_sources"]
        }
        summaries: list[dict] = []
        sources_queried: list[str] = []
        new_count = 0

        # Phase A — enrich the primary target; Executor selects tools via registry.
        for source in registry.plan_for(IndicatorType(ttype)).sources:
            new_count += _fetch_or_skip(
                source, target, None, queried, store, registry,
                inv_id, summaries, sources_queried, state,
            )

        # Phase B — local pivot (domain → first resolved IP), Executor's own decision.
        local_pivot = False
        pivot_target: str | None = None
        if ttype == IndicatorType.domain.value:
            ip = _first_a_record(summaries)
            if ip:
                local_pivot = True
                pivot_target = ip
                store.add_log(AgentLog(
                    investigation_id=inv_id,
                    step=_next_step(state),
                    component="executor",
                    action="local_pivot",
                    detail=f"domain→IP {ip} enrichment",
                ))
                for source in registry.plan_for(IndicatorType.ip).sources:
                    new_count += _fetch_or_skip(
                        source, ip, target, queried, store, registry,
                        inv_id, summaries, sources_queried, state,
                    )

        state["pivot_done"] = local_pivot
        state["pivot_ip"] = pivot_target
        state["executor_report"] = {
            "sources_queried": sources_queried,
            "local_pivot_performed": local_pivot,
            "pivot_target": pivot_target,
            "new_evidence_count": new_count,
        }
        state["prev_evidence_count"] = state["evidence_count"]
        state["evidence_count"] += new_count
        state["evidence_summaries"] = state["evidence_summaries"] + summaries
        state["queried_sources"] = [[source.value, value] for source, value in queried]
        state["phase"] = OrchestratorPhase.after_executor.value
        return state

    return executor_node


def _fetch_or_skip(
    source: Source,
    value: str,
    derived_from: str | None,
    queried: set[tuple[Source, str]],
    store: Store,
    registry,
    inv_id: str,
    summaries: list[dict],
    sources_queried: list[str],
    state: SupervisorState,
) -> int:
    """Fetch from one source or write a skipped log. Returns 1 if evidence was written, 0 if skipped."""
    key = (source, value)

    if key in queried:
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component=source.value,
            action="skipped",
            detail=f"duplicate: {source.value} already queried for {value!r}",
        ))
        return 0

    cfg = registry.config_for(source)

    if not cfg.enabled:
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component=source.value,
            action="skipped",
            detail="source disabled",
        ))
        return 0

    if cfg.requires_key:
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component=source.value,
            action="skipped",
            detail="requires API key (not configured)",
        ))
        return 0

    if source not in FETCHERS:
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=_next_step(state),
            component=source.value,
            action="skipped",
            detail="no fetcher registered",
        ))
        return 0

    queried.add(key)
    try:
        ev = FETCHERS[source].fetch(value, inv_id)
    except Exception as exc:
        ev = Evidence(investigation_id=inv_id, source=source, error=str(exc))

    ev.derived_from = derived_from
    store.add_evidence(ev)

    action = "failed" if ev.error else "queried"
    store.add_log(AgentLog(
        investigation_id=inv_id,
        step=_next_step(state),
        component=source.value,
        action=action,
        detail=f"{source.value} {'error' if ev.error else 'ok'}: {value!r}",
    ))
    summaries.append({
        "source": source.value,
        "error": ev.error,
        "normalized": ev.normalized,
        "derived_from": derived_from,
    })
    sources_queried.append(source.value)
    return 1


def _first_a_record(summaries: list[dict]) -> str | None:
    """Return the first resolved IP from DNS summaries gathered in this run."""
    for s in summaries:
        if s.get("source") == "dns" and s.get("error") is None:
            a_records = s.get("normalized", {}).get("a_records")
            if isinstance(a_records, list) and a_records:
                return str(a_records[0])
    return None
