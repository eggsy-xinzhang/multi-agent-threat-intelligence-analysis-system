from __future__ import annotations

import json
import uuid

from langgraph.graph import END, StateGraph

from app.agents.executor import AdapterContractError, make_executor_node
from app.agents.orchestrator import make_orchestrator_node, route_from_orchestrator
from app.agents.reasoning import make_reasoning_node
from app.agents.state import SupervisorState, make_initial_state
from app.core.config import get_config, validate_source_class_against_registry
from app.input import parse_threat_input
from app.models import AgentLog, InvestigationResult, InvestigationStatus
from app.observability.trulens import observe_langgraph
from app.observability.audit import evaluate_auditability
from app.osint.registry import SourceRegistry
from app.service import DEFAULT_DB_URL as SERVICE_DEFAULT_DB_URL
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore, Store

# Module-level re-export so tests can patch app.agents.graph.DEFAULT_DB_URL via no_default_db.
DEFAULT_DB_URL = SERVICE_DEFAULT_DB_URL


def build_supervisor_graph(store: Store, registry: SourceRegistry | None = None):
    """Compile and return the LangGraph supervisor graph."""
    r = registry or SourceRegistry()
    # P2/D3a: all registry sources (enabled or disabled) must be classified.
    # Disabled sources can be re-enabled via config without code changes, so classifying
    # them at registration time prevents a silent scoring gap on re-enable.
    validate_source_class_against_registry(get_config().scoring, r.source_names)
    g: StateGraph = StateGraph(SupervisorState)
    g.add_node("orchestrator", make_orchestrator_node(store))
    g.add_node("executor",     make_executor_node(store, r))
    g.add_node("reasoning",    make_reasoning_node(store))
    g.set_entry_point("orchestrator")
    g.add_conditional_edges("orchestrator", route_from_orchestrator)
    g.add_edge("executor",  "orchestrator")
    g.add_edge("reasoning", "orchestrator")
    return g.compile()


def run_supervisor_system(
    threat_input: str | dict,
    store: Store | None = None,
    max_iterations: int = 3,
    registry: SourceRegistry | None = None,
    investigation_id: str | None = None,
) -> InvestigationResult:
    """Run a full supervisor-loop investigation and return the persisted result.

    Failure-path guarantee (T4/P2): any unhandled node exception (e.g. AdapterContractError)
    sets status=failed, logs the reason, and re-raises — the investigation is never left in
    'running' and no report is written for a failed run.
    """
    owned_session = None
    active_store: Store

    if store is None:
        engine = build_engine(DEFAULT_DB_URL)
        owned_session = make_session_factory(engine)()
        active_store = SqliteStore(owned_session)
    else:
        active_store = store

    try:
        parsed = parse_threat_input(threat_input)
        inv_id = investigation_id or str(uuid.uuid4())
        graph = build_supervisor_graph(active_store, registry)
        initial = make_initial_state(
            parsed.display_value,
            parsed.type,
            inv_id,
            max_iterations,
            extracted_iocs=parsed.iocs,
            raw_alert=parsed.raw_alert,
            alert_context=parsed.alert_context,
        )
        observability_errors: list[str] = []
        try:
            with observe_langgraph(
                graph, get_config().observability, observability_errors
            ) as observed_graph:
                observed_graph.invoke(initial)
        except Exception as exc:
            # Finalize the investigation as failed so it is never stuck in 'running'.
            failed_result = active_store.get_investigation(inv_id)
            if failed_result is not None:
                active_store.update_status(inv_id, InvestigationStatus.failed)
                next_step = max(
                    (log.step for log in active_store.get_logs(inv_id)), default=0
                ) + 1
                active_store.add_log(AgentLog(
                    investigation_id=inv_id,
                    step=next_step,
                    component="supervisor",
                    action=(
                        "adapter_contract_violation"
                        if isinstance(exc, AdapterContractError)
                        else "investigation_failed"
                    ),
                    detail=json.dumps({
                        "error_type": type(exc).__name__,
                        "detail": str(exc),
                    }, ensure_ascii=False),
                ))
                failed_result = active_store.get_investigation(inv_id)
            if failed_result is not None:
                active_store.save_audit_report(evaluate_auditability(failed_result))
            raise
        for error in observability_errors:
            next_step = max(
                (log.step for log in active_store.get_logs(inv_id)), default=0
            ) + 1
            active_store.add_log(AgentLog(
                investigation_id=inv_id,
                step=next_step,
                component="observability",
                action="observability_failed",
                detail=json.dumps({"detail": error}, ensure_ascii=False),
            ))
        result = active_store.get_investigation(inv_id)
        if result is None:
            raise RuntimeError(f"Investigation {inv_id} not found after run")
        active_store.save_audit_report(evaluate_auditability(result))
        return result
    finally:
        if owned_session is not None:
            owned_session.close()
