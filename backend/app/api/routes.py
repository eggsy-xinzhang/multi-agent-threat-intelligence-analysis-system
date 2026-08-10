from __future__ import annotations

from collections.abc import Generator
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, model_validator
from sqlalchemy import Engine

from app.agents.graph import run_supervisor_system
from app.models import InvestigationResult, ReportContent
from app.observability.audit import AuditReport, evaluate_auditability
from app.service import DEFAULT_DB_URL
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore

_engine: Engine | None = None


def _get_engine() -> Engine:
    global _engine
    if _engine is None:
        _engine = build_engine(DEFAULT_DB_URL)
    return _engine


def get_store() -> Generator[SqliteStore, None, None]:
    session = make_session_factory(_get_engine())()
    try:
        yield SqliteStore(session)
    finally:
        session.close()


StoreDep = Annotated[SqliteStore, Depends(get_store)]


class InvestigateRequest(BaseModel):
    indicator: str | None = None
    alert: dict[str, Any] | None = None

    @model_validator(mode="after")
    def exactly_one_input(self) -> "InvestigateRequest":
        if (self.indicator is None) == (self.alert is None):
            raise ValueError("Provide exactly one of 'indicator' or 'alert'")
        return self


router = APIRouter()


@router.post("/investigations", response_model=InvestigationResult, status_code=201)
def create_investigation(body: InvestigateRequest, store: StoreDep) -> InvestigationResult:
    try:
        threat_input: str | dict[str, Any]
        threat_input = body.indicator if body.indicator is not None else (body.alert or {})
        return run_supervisor_system(threat_input, store=store)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/investigations/{investigation_id}", response_model=InvestigationResult)
def get_investigation_by_id(
    investigation_id: str, store: StoreDep
) -> InvestigationResult:
    result = store.get_investigation(investigation_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return result


@router.get("/investigations/{investigation_id}/report", response_model=ReportContent)
def get_report(investigation_id: str, store: StoreDep) -> ReportContent:
    report = store.get_report(investigation_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@router.get("/investigations/{investigation_id}/audit", response_model=AuditReport)
def get_audit_report(investigation_id: str, store: StoreDep) -> AuditReport:
    persisted = store.get_audit_report(investigation_id)
    if persisted is not None:
        return persisted
    result = store.get_investigation(investigation_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return evaluate_auditability(result)
