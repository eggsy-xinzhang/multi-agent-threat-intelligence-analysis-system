from __future__ import annotations

from collections.abc import Generator
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import Engine

from app.agents.graph import run_supervisor_system
from app.models import InvestigationResult, ReportContent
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
    indicator: str


router = APIRouter()


@router.post("/investigations", response_model=InvestigationResult, status_code=201)
def create_investigation(body: InvestigateRequest, store: StoreDep) -> InvestigationResult:
    try:
        return run_supervisor_system(body.indicator, store=store)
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
