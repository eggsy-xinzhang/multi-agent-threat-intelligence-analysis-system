from __future__ import annotations

import ipaddress
import re

from app.models import (
    AgentLog,
    IndicatorType,
    InvestigationResult,
    InvestigationState,
    InvestigationStatus,
)
from app.osint.dns import DnsFetcher
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore, Store

DEFAULT_DB_URL = "sqlite:///./osint.db"

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def investigate(indicator_str: str, store: Store | None = None) -> InvestigationResult:
    """Minimal investigation pipeline: detect → fetch DNS → persist → return result.

    This is the L0 orchestration seam. L2a replaces this with the LangGraph supervisor.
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
        indicator_type = detect_and_validate(indicator_str)
        state = InvestigationState(indicator=indicator_str, type=indicator_type)

        active_store.create_investigation(
            id=state.id,
            indicator=indicator_str,
            type=indicator_type,
            status=InvestigationStatus.running,
        )

        evidence = DnsFetcher().fetch(indicator_str, state.id)
        active_store.add_evidence(evidence)

        log = AgentLog(
            investigation_id=state.id,
            step=1,
            component="dns",
            action="queried",
            detail=f"DNS query for {indicator_str}",
        )
        active_store.add_log(log)

        active_store.update_status(state.id, InvestigationStatus.completed)

        result = active_store.get_investigation(state.id)
        if result is None:
            raise RuntimeError(f"Investigation {state.id} not found after creation")
        return result
    finally:
        if owned_session is not None:
            owned_session.close()


def detect_and_validate(indicator_str: str) -> IndicatorType:
    """Return the indicator type, or raise ValueError if unrecognised."""
    value = indicator_str.strip()
    if not value:
        raise ValueError("Indicator must not be empty")
    try:
        ipaddress.ip_address(value)
        return IndicatorType.ip
    except ValueError:
        pass
    if _DOMAIN_RE.match(value):
        return IndicatorType.domain
    raise ValueError(f"Unrecognised indicator type: {value!r}")
