from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Protocol

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import (
    AgentLog,
    Claim,
    Evidence,
    IndicatorType,
    InvestigationResult,
    InvestigationStatus,
    ReportContent,
    Source,
    Verdict,
)
from app.storage.schema import (
    AgentLogRow,
    ClaimRow,
    EvidenceRow,
    InvestigationRow,
    ReportRow,
)


class Store(Protocol):
    def create_investigation(
        self, id: str, indicator: str, type: IndicatorType, status: InvestigationStatus
    ) -> None: ...

    def update_status(self, id: str, status: InvestigationStatus) -> None: ...

    def add_evidence(self, evidence: Evidence) -> None: ...

    def add_log(self, log: AgentLog) -> None: ...

    def update_agent_result(
        self, id: str, iterations: int, stop_reason: str | None, status: InvestigationStatus
    ) -> None: ...

    def get_investigation(self, id: str) -> InvestigationResult | None: ...

    def get_evidence(self, investigation_id: str) -> list[Evidence]: ...

    def get_logs(self, investigation_id: str) -> list[AgentLog]: ...

    def save_report(self, investigation_id: str, report: ReportContent) -> None: ...

    def get_report(self, investigation_id: str) -> ReportContent | None: ...


class SqliteStore:
    def __init__(self, session: Session) -> None:
        self._s = session

    def create_investigation(
        self, id: str, indicator: str, type: IndicatorType, status: InvestigationStatus
    ) -> None:
        self._s.add(
            InvestigationRow(
                id=id,
                indicator=indicator,
                type=type.value,
                status=status.value,
                created_at=datetime.now(timezone.utc).replace(tzinfo=None),
            )
        )
        self._s.commit()

    def update_status(self, id: str, status: InvestigationStatus) -> None:
        row = self._s.get(InvestigationRow, id)
        if row is not None:
            row.status = status.value
            self._s.commit()

    def update_agent_result(
        self, id: str, iterations: int, stop_reason: str | None, status: InvestigationStatus
    ) -> None:
        row = self._s.get(InvestigationRow, id)
        if row is not None:
            row.iterations = iterations
            row.stop_reason = stop_reason
            row.status = status.value
            self._s.commit()

    def add_evidence(self, evidence: Evidence) -> None:
        self._s.add(
            EvidenceRow(
                id=evidence.id,
                investigation_id=evidence.investigation_id,
                source=evidence.source.value,
                raw_data=evidence.raw_data,
                normalized=evidence.normalized,
                verdict=evidence.verdict.value,
                error=evidence.error,
                derived_from=evidence.derived_from,
                fetched_at=evidence.fetched_at.replace(tzinfo=None),
            )
        )
        self._s.commit()

    def add_log(self, log: AgentLog) -> None:
        self._s.add(
            AgentLogRow(
                id=log.id,
                investigation_id=log.investigation_id,
                step=log.step,
                component=log.component,
                action=log.action,
                detail=log.detail,
                timestamp=log.timestamp.replace(tzinfo=None),
            )
        )
        self._s.commit()

    def get_investigation(self, id: str) -> InvestigationResult | None:
        row = self._s.get(InvestigationRow, id)
        if row is None:
            return None
        return InvestigationResult(
            id=row.id,
            indicator=row.indicator,
            type=IndicatorType(row.type),
            status=InvestigationStatus(row.status),
            evidence=self.get_evidence(id),
            logs=self.get_logs(id),
            iterations=row.iterations,
            stop_reason=row.stop_reason,
            verdict=row.verdict,
            confidence=row.confidence,
            risk_score=row.risk_score,
            risk_level=row.risk_level,
            report=self.get_report(id),
        )

    def get_evidence(self, investigation_id: str) -> list[Evidence]:
        stmt = select(EvidenceRow).where(EvidenceRow.investigation_id == investigation_id)
        return [
            Evidence(
                id=r.id,
                investigation_id=r.investigation_id,
                source=Source(r.source),
                raw_data=r.raw_data or {},
                normalized=r.normalized or {},
                verdict=Verdict(r.verdict),
                error=r.error,
                derived_from=r.derived_from,
                fetched_at=r.fetched_at,
            )
            for r in self._s.scalars(stmt)
        ]

    def get_logs(self, investigation_id: str) -> list[AgentLog]:
        stmt = select(AgentLogRow).where(AgentLogRow.investigation_id == investigation_id)
        return [
            AgentLog(
                id=r.id,
                investigation_id=r.investigation_id,
                step=r.step,
                component=r.component,
                action=r.action,
                detail=r.detail,
                timestamp=r.timestamp,
            )
            for r in self._s.scalars(stmt)
        ]

    def save_report(self, investigation_id: str, report: ReportContent) -> None:
        """Idempotent upsert in one commit (D9): (1) upsert the single ReportRow.content,
        (2) delete-then-reinsert this investigation's ClaimRows, (3) mirror the four scalars
        onto InvestigationRow. Calling twice yields exactly one ReportRow and one claim set."""
        content = report.model_dump(mode="json")

        report_row = self._s.scalars(
            select(ReportRow).where(ReportRow.investigation_id == investigation_id)
        ).first()
        if report_row is None:
            self._s.add(
                ReportRow(
                    id=str(uuid.uuid4()),
                    investigation_id=investigation_id,
                    created_at=datetime.now(timezone.utc).replace(tzinfo=None),
                    content=content,
                )
            )
        else:
            report_row.content = content

        self._s.execute(delete(ClaimRow).where(ClaimRow.investigation_id == investigation_id))
        for claim in report.evidence_claims:
            self._s.add(
                ClaimRow(
                    id=str(uuid.uuid4()),
                    investigation_id=investigation_id,
                    text=claim.text,
                    evidence_refs=list(claim.evidence_refs),
                )
            )

        inv = self._s.get(InvestigationRow, investigation_id)
        if inv is not None:
            inv.verdict = report.verdict.value
            inv.confidence = report.confidence
            inv.risk_score = report.risk_score
            inv.risk_level = report.risk_level.value

        self._s.commit()

    def get_report(self, investigation_id: str) -> ReportContent | None:
        row = self._s.scalars(
            select(ReportRow).where(ReportRow.investigation_id == investigation_id)
        ).first()
        if row is None or row.content is None:
            return None
        return ReportContent.model_validate(row.content)
