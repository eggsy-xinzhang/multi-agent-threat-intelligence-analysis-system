from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class IndicatorType(str, Enum):
    ip = "ip"
    domain = "domain"
    url = "url"
    hash = "hash"
    alert = "alert"


class Source(str, Enum):
    dns = "dns"
    whois = "whois"
    abuseipdb = "abuseipdb"
    urlhaus = "urlhaus"
    virustotal = "virustotal"
    otx = "otx"
    shodan = "shodan"


class Verdict(str, Enum):
    malicious = "malicious"
    suspicious = "suspicious"
    benign = "benign"
    unknown = "unknown"


class InvestigationStatus(str, Enum):
    running = "running"
    completed = "completed"
    failed = "failed"
    uncertain = "uncertain"


class StopReason(str, Enum):
    sufficient        = "sufficient"         # Reasoning judged evidence enough
    no_further_leads  = "no_further_leads"   # not sufficient, no strategic lead to pursue (L2a terminal)
    max_iterations    = "max_iterations"     # safety guard
    no_new_evidence   = "no_new_evidence"    # RESERVED for L4
    source_exhausted  = "source_exhausted"   # RESERVED for L4
    error             = "error"              # RESERVED for L4 (unrecoverable failure)


class SourceStatus(str, Enum):
    """Per-source outcome recorded on agent_logs.action by the fixed pipeline."""

    queried = "queried"
    failed = "failed"
    skipped = "skipped"


# ---------------------------------------------------------------------------
# Core models
# ---------------------------------------------------------------------------


class Evidence(BaseModel):
    id: str = Field(default_factory=_uuid)
    investigation_id: str
    source: Source
    raw_data: dict[str, Any] = Field(default_factory=dict)
    normalized: dict[str, Any] = Field(default_factory=dict)
    verdict: Verdict = Verdict.unknown
    error: str | None = None
    # Pivot trace: the original indicator this evidence was derived from
    # (e.g. domain -> resolved IP). None for evidence on the primary indicator.
    derived_from: str | None = None
    fetched_at: datetime = Field(default_factory=_now)


class AgentLog(BaseModel):
    id: str = Field(default_factory=_uuid)
    investigation_id: str
    step: int
    component: str
    action: str
    detail: str
    timestamp: datetime = Field(default_factory=_now)


class InvestigationState(BaseModel):
    """Mutable working state passed through the investigation pipeline."""

    id: str = Field(default_factory=_uuid)
    indicator: str
    type: IndicatorType
    status: InvestigationStatus = InvestigationStatus.running
    evidence: list[Evidence] = Field(default_factory=list)
    logs: list[AgentLog] = Field(default_factory=list)


class ReasoningResult(BaseModel):
    gaps: list[str] = Field(default_factory=list)
    recommended_next: list[str] = Field(default_factory=list)
    stop_signal: bool = False
    rationale: str = ""


class InvestigationResult(BaseModel):
    """Completed investigation snapshot returned to the caller."""

    id: str
    indicator: str
    type: IndicatorType
    status: InvestigationStatus
    evidence: list[Evidence]
    logs: list[AgentLog]
    iterations: int = 0
    stop_reason: str | None = None


class SourcePlan(BaseModel):
    """Ordered set of sources to query for an indicator, produced by SourceRegistry."""

    indicator: str
    type: IndicatorType
    sources: list[Source] = Field(default_factory=list)
