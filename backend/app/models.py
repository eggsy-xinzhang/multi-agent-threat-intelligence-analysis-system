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
    llm_stop          = "llm_stop"           # L4 Plan A: the LLM (Reasoning) judged the investigation done
    sufficient        = "sufficient"         # Reasoning judged evidence enough (pre-Plan-A deterministic gate; retired from routing)
    no_further_leads  = "no_further_leads"   # LLM wanted to continue but named no source to query and nothing pending
    max_iterations    = "max_iterations"     # hard safety cap — the ONE non-LLM stop condition (Plan A)
    no_new_evidence   = "no_new_evidence"    # RESERVED for L4
    source_exhausted  = "source_exhausted"   # RESERVED for L4
    error             = "error"              # RESERVED for L4 (unrecoverable failure)
    no_actionable_ioc = "no_actionable_ioc"  # alert parsed successfully but yielded no public IOC


class SourceStatus(str, Enum):
    """Per-source outcome recorded on agent_logs.action by the fixed pipeline."""

    queried = "queried"
    failed = "failed"
    skipped = "skipped"


class SourceQueryOutcome(str, Enum):
    """Deterministic result of one external source lookup.

    ``no_records`` means the source answered successfully and had no matching record;
    ``tool_unavailable`` means no trustworthy answer was obtained.  Keeping these states
    separate prevents an outage from being reported as negative OSINT evidence.
    """

    records_found = "records_found"
    no_records = "no_records"
    tool_unavailable = "tool_unavailable"


# ---------------------------------------------------------------------------
# Core models
# ---------------------------------------------------------------------------


class ExtractedIOC(BaseModel):
    """One normalized IOC deterministically extracted from an input alert."""

    value: str
    type: IndicatorType
    source_paths: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)
    queryable: bool = True


class AlertEntity(BaseModel):
    """Non-queryable alert entity retained as analyst context."""

    value: str
    type: str
    source_paths: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)
    queryable: bool = False


class AlertContext(BaseModel):
    """Bounded deterministic alert summary safe to expose to agent prompts."""

    timestamp: str | None = None
    rule_id: str | None = None
    rule_name: str | None = None
    severity: str | None = None
    event_type: str | None = None
    internal_entities: list[AlertEntity] = Field(default_factory=list)
    redacted_fields: int = 0


class ThreatInput(BaseModel):
    """Normalized input envelope consumed by the supervisor graph."""

    display_value: str
    type: IndicatorType
    iocs: list[ExtractedIOC] = Field(default_factory=list)
    raw_alert: dict[str, Any] | None = None
    alert_context: AlertContext | None = None


class Evidence(BaseModel):
    id: str = Field(default_factory=_uuid)
    investigation_id: str
    source: Source
    raw_data: dict[str, Any] = Field(default_factory=dict)
    normalized: dict[str, Any] = Field(default_factory=dict)
    verdict: Verdict = Verdict.unknown
    error: str | None = None
    # L4 T4b — structured classification of `error`, for D-e's three-layer retry scheme
    # (T4c). One of "timeout"|"rate_limit"|"invalid_api_key"|"bad_request"|
    # "transient_network"|"unknown"; always None when error is None. Not persisted beyond
    # this in-memory Evidence/summary — D-e's retry counters live in SupervisorState, and
    # the report is assembled in a single in-memory pass (no post-hoc DB consumer yet
    # needs this in a queryable column — see L4_任务拆解.md T4b).
    error_kind: str | None = None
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


class SourceReliabilityStatus(BaseModel):
    """Auditable source outcome copied into the final report."""

    evidence_id: str
    source: str
    target: str
    status: SourceQueryOutcome
    availability: str                     # available | degraded | unavailable
    from_cache: bool = False
    cache_stale: bool = False
    attempts: int = 0
    error_kind: str | None = None
    detail: str | None = None
    latency_ms: float | None = None
    request_version: str = "v1"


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
    # L4 uncertain-status fields (D-a) — populated only when status=uncertain; deterministic, not LLM.
    uncertainty_reason: str | None = None                          # no_evidence_gathered / conflicting_evidence / inconclusive
    successful_sources: list[str] = Field(default_factory=list)    # live/fresh-cache answers
    failed_sources: list[str] = Field(default_factory=list)        # evidence with error is not None (called but broke)
    degraded_sources: list[str] = Field(default_factory=list)      # stale cache after live failure
    live_source_coverage: float = 0.0
    degraded_source_coverage: float = 0.0
    target_source_coverage: dict[str, dict[str, Any]] = Field(default_factory=dict)
    missing_capabilities: list[str] = Field(default_factory=list)  # planned but never called (disabled/no-key/offline)
    # External-source reliability is deterministic harness output, never LLM-authored.
    source_statuses: list[SourceReliabilityStatus] = Field(default_factory=list)
    evidence_limitations: list[str] = Field(default_factory=list)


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
    extracted_iocs: list[ExtractedIOC] = Field(default_factory=list)
    raw_alert: dict[str, Any] | None = None
    alert_context: AlertContext | None = None


class SourcePlan(BaseModel):
    """Ordered set of sources to query for an indicator, produced by SourceRegistry."""

    indicator: str
    type: IndicatorType
    sources: list[Source] = Field(default_factory=list)
