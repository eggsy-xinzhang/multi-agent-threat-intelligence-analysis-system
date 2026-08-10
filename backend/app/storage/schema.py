from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import JSON


class Base(DeclarativeBase):
    pass


class InvestigationRow(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    indicator: Mapped[str] = mapped_column(Text)
    type: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime)
    iterations: Mapped[int] = mapped_column(Integer, default=0)
    stop_reason: Mapped[str | None] = mapped_column(String, nullable=True)
    # L3 terminal scalars (D9) — nullable; B0/B1 leave them NULL.
    verdict: Mapped[str | None] = mapped_column(String, nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String, nullable=True)


class InvestigationInputRow(Base):
    """Auditable raw alert plus the deterministic IOC extraction result."""

    __tablename__ = "investigation_inputs"

    investigation_id: Mapped[str] = mapped_column(
        String, ForeignKey("investigations.id"), primary_key=True
    )
    raw_alert: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    extracted_iocs: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)


class EvidenceRow(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    investigation_id: Mapped[str] = mapped_column(String, ForeignKey("investigations.id"))
    source: Mapped[str] = mapped_column(String)
    raw_data: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    normalized: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    verdict: Mapped[str] = mapped_column(String)
    error: Mapped[str | None] = mapped_column(Text)
    derived_from: Mapped[str | None] = mapped_column(String, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime)


class AgentLogRow(Base):
    __tablename__ = "agent_logs"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    investigation_id: Mapped[str] = mapped_column(String, ForeignKey("investigations.id"))
    step: Mapped[int] = mapped_column(Integer)
    component: Mapped[str] = mapped_column(String)
    action: Mapped[str] = mapped_column(String)
    detail: Mapped[str] = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(DateTime)


class ClaimRow(Base):
    __tablename__ = "claims"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    investigation_id: Mapped[str] = mapped_column(String, ForeignKey("investigations.id"))
    text: Mapped[str] = mapped_column(Text)
    # L3: read-side denormalized projection of ReportContent.evidence_claims (D9), not source of truth.
    evidence_refs: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)


class ReportRow(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    # UNIQUE: one report per investigation; save_report upserts on this (D9).
    investigation_id: Mapped[str] = mapped_column(
        String, ForeignKey("investigations.id"), unique=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime)
    # Full serialized ReportContent JSON — the authoritative source of truth (D9).
    content: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class AuditReportRow(Base):
    """Append-once formal audit result for the terminal investigation snapshot."""

    __tablename__ = "audit_reports"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    investigation_id: Mapped[str] = mapped_column(
        String, ForeignKey("investigations.id"), unique=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime)
    schema_version: Mapped[str] = mapped_column(String)
    content_hash: Mapped[str] = mapped_column(String)
    content: Mapped[dict[str, Any]] = mapped_column(JSON)


class SourceCacheRow(Base):
    """Cross-investigation cache for successful source responses.

    This is deliberately separate from ``evidence``: evidence remains an immutable audit
    record for one investigation, while this table is replaceable harness state.
    """

    __tablename__ = "source_cache"

    cache_key: Mapped[str] = mapped_column(String, primary_key=True)
    source: Mapped[str] = mapped_column(String, index=True)
    target: Mapped[str] = mapped_column(Text)
    raw_data: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    normalized: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    verdict: Mapped[str] = mapped_column(String)
    fetched_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
