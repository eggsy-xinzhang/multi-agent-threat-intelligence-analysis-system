from __future__ import annotations

import uuid
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any
from typing import Protocol

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.input.parser import build_alert_context
from app.models import (
    AgentLog,
    Claim,
    Evidence,
    ExtractedIOC,
    IndicatorType,
    InvestigationResult,
    InvestigationStatus,
    ReportContent,
    Source,
    Verdict,
)
from app.storage.schema import (
    AuditReportRow,
    AgentLogRow,
    ClaimRow,
    EvidenceRow,
    InvestigationInputRow,
    InvestigationRow,
    ReportRow,
    SourceCacheRow,
)

if TYPE_CHECKING:
    from app.observability.audit import AuditReport


@dataclass(frozen=True)
class CachedSourceResponse:
    source: Source
    target: str
    raw_data: dict[str, Any]
    normalized: dict[str, Any]
    verdict: Verdict
    fetched_at: datetime
    expires_at: datetime
    request_version: str = "v1"


class Store(Protocol):
    def create_investigation(
        self, id: str, indicator: str, type: IndicatorType, status: InvestigationStatus,
        extracted_iocs: list[ExtractedIOC] | None = None,
        raw_alert: dict[str, Any] | None = None,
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

    def save_audit_report(self, report: "AuditReport") -> None: ...

    def get_audit_report(self, investigation_id: str) -> "AuditReport | None": ...

    def get_cached_response(
        self, source: Source, target: str, request_version: str = "v1"
    ) -> CachedSourceResponse | None: ...

    def save_cached_response(
        self, source: Source, target: str, evidence: Evidence, ttl_seconds: int,
        request_version: str = "v1",
    ) -> None: ...

    def list_cached_responses(self) -> list[CachedSourceResponse]: ...

    def put_cached_response(self, response: CachedSourceResponse) -> None: ...

    def clear_cached_responses(self) -> None: ...


class SqliteStore:
    def __init__(self, session: Session) -> None:
        self._s = session

    def create_investigation(
        self, id: str, indicator: str, type: IndicatorType, status: InvestigationStatus,
        extracted_iocs: list[ExtractedIOC] | None = None,
        raw_alert: dict[str, Any] | None = None,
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
        self._s.add(
            InvestigationInputRow(
                investigation_id=id,
                raw_alert=raw_alert,
                extracted_iocs=[
                    item.model_dump(mode="json") for item in (extracted_iocs or [])
                ],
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
        input_row = self._s.get(InvestigationInputRow, id)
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
            extracted_iocs=(
                [ExtractedIOC.model_validate(item) for item in input_row.extracted_iocs or []]
                if input_row is not None else []
            ),
            raw_alert=input_row.raw_alert if input_row is not None else None,
            alert_context=(
                build_alert_context(input_row.raw_alert)
                if input_row is not None and input_row.raw_alert is not None
                else None
            ),
        )

    def get_evidence(self, investigation_id: str) -> list[Evidence]:
        stmt = (
            select(EvidenceRow)
            .where(EvidenceRow.investigation_id == investigation_id)
            .order_by(EvidenceRow.fetched_at, EvidenceRow.id)
        )
        evidence: list[Evidence] = []
        for r in self._s.scalars(stmt):
            normalized = r.normalized or {}
            reliability = normalized.get("_reliability", {})
            reliability = reliability if isinstance(reliability, dict) else {}
            evidence.append(Evidence(
                id=r.id,
                investigation_id=r.investigation_id,
                source=Source(r.source),
                raw_data=r.raw_data or {},
                normalized=normalized,
                verdict=Verdict(r.verdict),
                error=r.error,
                error_kind=(
                    str(reliability["error_kind"])
                    if reliability.get("error_kind") is not None
                    else None
                ),
                derived_from=r.derived_from,
                fetched_at=r.fetched_at,
            ))
        return evidence

    def get_logs(self, investigation_id: str) -> list[AgentLog]:
        stmt = (
            select(AgentLogRow)
            .where(AgentLogRow.investigation_id == investigation_id)
            .order_by(AgentLogRow.step, AgentLogRow.timestamp, AgentLogRow.id)
        )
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

    def save_audit_report(self, report: "AuditReport") -> None:
        """Persist once; a later attempt may confirm but never replace the artifact."""

        content = report.model_dump(mode="json")
        canonical = json.dumps(
            content, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        content_hash = hashlib.sha256(canonical).hexdigest()
        row = self._s.scalars(
            select(AuditReportRow).where(
                AuditReportRow.investigation_id == report.investigation_id
            )
        ).first()
        if row is not None:
            if row.content_hash != content_hash:
                raise ValueError(
                    f"audit report for {report.investigation_id} is immutable"
                )
            return
        self._s.add(AuditReportRow(
            id=str(uuid.uuid4()),
            investigation_id=report.investigation_id,
            created_at=datetime.now(timezone.utc).replace(tzinfo=None),
            schema_version=report.schema_version,
            content_hash=content_hash,
            content=content,
        ))
        self._s.commit()

    def get_audit_report(self, investigation_id: str) -> "AuditReport | None":
        from app.observability.audit import AuditReport

        row = self._s.scalars(
            select(AuditReportRow).where(
                AuditReportRow.investigation_id == investigation_id
            )
        ).first()
        return AuditReport.model_validate(row.content) if row is not None else None

    def get_cached_response(
        self, source: Source, target: str, request_version: str = "v1"
    ) -> CachedSourceResponse | None:
        row = self._s.get(SourceCacheRow, _cache_key(source, target, request_version))
        if row is None:
            return None
        return CachedSourceResponse(
            source=Source(row.source),
            target=row.target,
            raw_data=row.raw_data or {},
            normalized=row.normalized or {},
            verdict=Verdict(row.verdict),
            fetched_at=row.fetched_at,
            expires_at=row.expires_at,
            request_version=request_version,
        )

    def save_cached_response(
        self, source: Source, target: str, evidence: Evidence, ttl_seconds: int,
        request_version: str = "v1",
    ) -> None:
        """Idempotently cache a successful response; errors are never cacheable."""
        if evidence.error is not None:
            return
        key = _cache_key(source, target, request_version)
        fetched_at = evidence.fetched_at.replace(tzinfo=None)
        expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(
            seconds=max(0, ttl_seconds)
        )
        row = self._s.get(SourceCacheRow, key)
        values = dict(
            source=source.value,
            target=target,
            raw_data=evidence.raw_data,
            normalized=evidence.normalized,
            verdict=evidence.verdict.value,
            fetched_at=fetched_at,
            expires_at=expires_at,
        )
        if row is None:
            self._s.add(SourceCacheRow(cache_key=key, **values))
        else:
            for name, value in values.items():
                setattr(row, name, value)
        self._s.commit()

    def list_cached_responses(self) -> list[CachedSourceResponse]:
        """Return a stable cache snapshot without applying expiry policy."""
        rows = self._s.scalars(
            select(SourceCacheRow).order_by(SourceCacheRow.cache_key)
        )
        return [
            CachedSourceResponse(
                source=Source(row.source),
                target=row.target,
                raw_data=row.raw_data or {},
                normalized=row.normalized or {},
                verdict=Verdict(row.verdict),
                fetched_at=row.fetched_at,
                expires_at=row.expires_at,
                request_version=_request_version_from_key(row.cache_key),
            )
            for row in rows
        ]

    def put_cached_response(self, response: CachedSourceResponse) -> None:
        """Import an exact cache entry for deterministic evaluation replay."""
        key = _cache_key(
            response.source, response.target, response.request_version
        )
        row = self._s.get(SourceCacheRow, key)
        values = {
            "source": response.source.value,
            "target": response.target,
            "raw_data": response.raw_data,
            "normalized": response.normalized,
            "verdict": response.verdict.value,
            "fetched_at": response.fetched_at.replace(tzinfo=None),
            "expires_at": response.expires_at.replace(tzinfo=None),
        }
        if row is None:
            self._s.add(SourceCacheRow(cache_key=key, **values))
        else:
            for name, value in values.items():
                setattr(row, name, value)
        self._s.commit()

    def clear_cached_responses(self) -> None:
        """Remove mutable cache state before importing one sealed replay snapshot."""
        self._s.execute(delete(SourceCacheRow))
        self._s.commit()


def _cache_key(source: Source, target: str, request_version: str = "v1") -> str:
    return f"v2:{source.value}|{request_version}|{target}"


def _request_version_from_key(cache_key: str) -> str:
    if not cache_key.startswith("v2:"):
        return "legacy-v0"
    parts = cache_key.split("|", 2)
    return parts[1] if len(parts) == 3 else "legacy-v0"
