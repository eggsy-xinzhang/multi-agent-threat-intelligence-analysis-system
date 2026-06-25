from __future__ import annotations

from sqlalchemy import select

from app.models import (
    Claim,
    IndicatorType,
    InvestigationStatus,
    ReportContent,
    RiskLevel,
    Verdict,
)
from app.storage.repository import SqliteStore
from app.storage.schema import ClaimRow, ReportRow


def _count_report_rows(store: SqliteStore, inv_id: str) -> int:
    return len(
        store._s.scalars(select(ReportRow).where(ReportRow.investigation_id == inv_id)).all()
    )


def _claim_rows(store: SqliteStore, inv_id: str) -> list[ClaimRow]:
    return list(
        store._s.scalars(select(ClaimRow).where(ClaimRow.investigation_id == inv_id)).all()
    )


def _report(verdict: Verdict = Verdict.benign, risk_score: float = 0.2) -> ReportContent:
    return ReportContent(
        verdict=verdict, confidence=0.5, risk_score=risk_score, risk_level=RiskLevel.low,
        risk_factors=[], evidence_claims=[Claim(text="DNS ok", evidence_refs=["ev-1"])],
        evidence_refs=["ev-1"], gaps=[], recommended_actions=[], rationale="benign")


def test_save_and_get_report_roundtrip(tmp_db_store):
    tmp_db_store.create_investigation("i1", "example.com", IndicatorType.domain,
                                      InvestigationStatus.running)
    tmp_db_store.save_report("i1", _report(risk_score=0.2))
    got = tmp_db_store.get_report("i1")
    assert got is not None and got.verdict == Verdict.benign
    assert got.evidence_claims[0].evidence_refs == ["ev-1"]
    inv = tmp_db_store.get_investigation("i1")
    assert inv is not None
    assert inv.verdict == "benign" and inv.risk_score == 0.2     # scalars mirrored
    assert inv.risk_level == "low" and inv.report is not None


def test_get_report_absent_is_none(tmp_db_store):
    tmp_db_store.create_investigation("i0", "example.com", IndicatorType.domain,
                                      InvestigationStatus.running)
    assert tmp_db_store.get_report("i0") is None


def test_save_report_is_idempotent(tmp_db_store):
    # D9 reviewer fix: re-saving must NOT accumulate rows.
    tmp_db_store.create_investigation("i1", "example.com", IndicatorType.domain,
                                      InvestigationStatus.running)
    report = _report()
    tmp_db_store.save_report("i1", report)
    tmp_db_store.save_report("i1", report)                 # second call — upsert, not insert
    assert _count_report_rows(tmp_db_store, "i1") == 1     # exactly one ReportRow
    assert len(_claim_rows(tmp_db_store, "i1")) == 1       # claims replaced, not duplicated
    assert tmp_db_store.get_report("i1") is not None       # still readable, deterministic


def test_save_report_replaces_claims_on_reupsert(tmp_db_store):
    tmp_db_store.create_investigation("i2", "example.com", IndicatorType.domain,
                                      InvestigationStatus.running)
    tmp_db_store.save_report("i2", _report())
    updated = ReportContent(
        verdict=Verdict.suspicious, confidence=0.6, risk_score=0.5, risk_level=RiskLevel.medium,
        risk_factors=[],
        evidence_claims=[Claim(text="a", evidence_refs=["ev-1"]),
                         Claim(text="b", evidence_refs=["ev-2"])],
        evidence_refs=["ev-1", "ev-2"], gaps=[], recommended_actions=[], rationale="x")
    tmp_db_store.save_report("i2", updated)
    assert len(_claim_rows(tmp_db_store, "i2")) == 2       # new claim set
    inv = tmp_db_store.get_investigation("i2")
    assert inv is not None and inv.verdict == "suspicious" and inv.risk_score == 0.5
