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


class SourceSignalVerdict(str, Enum):
    """Per-source signal verdict (D3a). Distinct from the system-level `Verdict`: a single
    source may report `harmless` (e.g. a VT "harmless" vote), which the final `Verdict` lacks.
    Keeping the two types separate stops a raw source vote masquerading as the system verdict."""

    malicious = "malicious"
    suspicious = "suspicious"
    benign = "benign"
    harmless = "harmless"
    unknown = "unknown"


class RiskLevel(str, Enum):
    """Presentation severity band over `risk_score` (D5). Derived independently of `Verdict`."""

    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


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


class FactorScore(BaseModel):
    """One rubric factor's traceable contribution to `risk_score` (D3/D6)."""

    name: str                              # rubric factor name (D3)
    value: float                           # [0,1] factor input
    weight: float                          # RENORMALIZED active weight actually used (not raw seed, D3)
    contribution: float                    # value * weight (or negative for conflict_penalty)
    evidence_refs: list[str] = Field(default_factory=list)  # evidence ids this factor derived from


class Claim(BaseModel):
    """A human-readable claim grounded in >=1 existing evidence id (D7)."""

    text: str
    evidence_refs: list[str]               # >=1 existing evidence id (grounding-enforced, D7)


class ReportContent(BaseModel):
    """The authoritative L3 report (D6). Persisted as JSON in ReportRow.content."""

    verdict: Verdict                       # D5 — deterministic from risk_score + confidence
    confidence: float                      # D4 — deterministic formula
    risk_score: float                      # D3 — deterministic rubric sum
    risk_level: RiskLevel                  # D5 — thresholds over risk_score
    risk_factors: list[FactorScore] = Field(default_factory=list)  # D3 — full rubric breakdown
    evidence_claims: list[Claim] = Field(default_factory=list)     # rule floor; LLM may enrich (grounded)
    evidence_refs: list[str] = Field(default_factory=list)         # union of all referenced evidence ids
    gaps: list[str] = Field(default_factory=list)                  # Reasoning (rule or llm)
    recommended_actions: list[str] = Field(default_factory=list)   # L3: direct alias of recommended_next
    rationale: str = ""                    # narrative — rule string or validated LLM text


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
    # L3 terminal facts — scalar mirrors of the report (D9). None for B0/B1 and pre-report runs.
    verdict: str | None = None
    confidence: float | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    report: ReportContent | None = None


class SourcePlan(BaseModel):
    """Ordered set of sources to query for an indicator, produced by SourceRegistry."""

    indicator: str
    type: IndicatorType
    sources: list[Source] = Field(default_factory=list)
