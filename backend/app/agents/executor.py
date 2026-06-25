from __future__ import annotations

from app.agents.state import OrchestratorPhase, SupervisorState, _next_step
from app.core.config import ScoringConfig, get_config
from app.models import AgentLog, Evidence, IndicatorType, Source
from app.osint.dispatch import FETCHERS
from app.storage.repository import Store

# FETCHERS is imported at module level so tests can patch app.agents.executor.FETCHERS.


class AdapterContractError(Exception):
    """A verdict-capable adapter returned success but violated the D3a signal contract.

    Raised BEFORE store.add_evidence so no malformed row is persisted.
    The Orchestrator entry point catches this and sets the run to status=failed (T4).
    """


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
        _scoring = scoring_cfg if scoring_cfg is not None else get_config().scoring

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
        plan_a = registry.plan_for(IndicatorType(ttype))
        for source in plan_a.sources:
            new_count += _fetch_or_skip(
                source, target, None, ttype, queried, store, registry, _scoring,
                inv_id, summaries, sources_queried, state,
            )

        # Phase B — local pivot (domain → first resolved IP), Executor's own decision.
        local_pivot = False
        pivot_target: str | None = None
        plan_b_sources: list[Source] = []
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
                plan_b = registry.plan_for(IndicatorType.ip)
                plan_b_sources = plan_b.sources
                for source in plan_b_sources:
                    new_count += _fetch_or_skip(
                        source, ip, target, "ip", queried, store, registry, _scoring,
                        inv_id, summaries, sources_queried, state,
                    )

        # Coverage scalars (D5/D8): denominator = callable sources across all plans used.
        vc_sources = _scoring.source_class.verdict_capable
        eligible_set: set[str] = set()
        for source in plan_a.sources:
            if registry.config_for(source).is_callable():
                eligible_set.add(source.value)
        for source in plan_b_sources:
            if registry.config_for(source).is_callable():
                eligible_set.add(source.value)

        successful_set = {s["source"] for s in summaries if not s.get("error")}
        # Intersect with eligible so a disabled-then-later-enabled race can't inflate M.
        successful_callable = successful_set & eligible_set
        successful_vc = successful_callable & vc_sources

        eligible_n = len(eligible_set)
        successful_m = len(successful_callable)
        successful_vc_v = len(successful_vc)
        coverage = successful_m / eligible_n if eligible_n else 0.0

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
        state["eligible_source_count"] = eligible_n
        state["successful_source_count"] = successful_m
        state["successful_verdict_capable_count"] = successful_vc_v
        state["source_coverage"] = coverage
        state["phase"] = OrchestratorPhase.after_executor.value
        return state

    return executor_node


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

    if cfg.requires_key and not cfg.key_available():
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

    # D3a-shaped summary — signal fields from merged normalized["signal"].
    sig = ev.normalized.get("signal", {})
    summaries.append({
        "evidence_id": ev.id,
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
