"""Core domain models (all layers).

Fields are added as layers are implemented — see docs/Step6 for full spec.
Currently covers L0 (Indicator) through L0b (InvestigationState / ReportContent).
"""

from datetime import datetime
from enum import Enum
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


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
    whois = "whois"
    dns = "dns"
    abuseipdb = "abuseipdb"
    urlhaus = "urlhaus"
    virustotal = "virustotal"
    otx = "otx"
    shodan = "shodan"
    threatfeeds = "threatfeeds"


class SourceTier(str, Enum):
    tier1 = "tier1"
    tier2 = "tier2"
    feeds = "feeds"


class Verdict(str, Enum):
    malicious = "malicious"
    suspicious = "suspicious"
    benign = "benign"
    unknown = "unknown"


class RiskLevel(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class InvestigationStatus(str, Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    uncertain = "uncertain"
    failed = "failed"


class StopReason(str, Enum):
    confidence_met = "confidence_met"
    max_iterations = "max_iterations"
    budget_exhausted = "budget_exhausted"
    sources_exhausted = "sources_exhausted"
    no_new_evidence = "no_new_evidence"


class TLP(str, Enum):
    white = "white"
    green = "green"
    amber = "amber"
    red = "red"


class ClaimVerdict(str, Enum):
    supported = "supported"
    overstated = "overstated"
    unsupported = "unsupported"


# ---------------------------------------------------------------------------
# Layer ① — Input
# ---------------------------------------------------------------------------

class Indicator(BaseModel):
    """Threat input after detection / validation / normalization."""
    value: str
    type: IndicatorType | None = None
    normalized_value: str = ""
    is_valid: bool = False
    validation_error: str | None = None


# ---------------------------------------------------------------------------
# Layer ② — Agentic (planning)
# ---------------------------------------------------------------------------

class SourcePlan(BaseModel):
    """Planner output: which sources to query this iteration."""
    indicator: Indicator
    selected_sources: list[Source]
    iteration: int
    rationale: str | None = None  # populated by LLM in L2+


# ---------------------------------------------------------------------------
# Layer ③ — OSINT (evidence)
# ---------------------------------------------------------------------------

class Evidence(BaseModel):
    """Single source query result (raw + normalised + verdict)."""
    id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID = Field(default_factory=uuid4)
    source: Source
    indicator_value: str
    raw_data: dict
    normalized: dict
    verdict: Verdict
    confidence: float
    summary: str | None = None
    fetched_at: datetime = Field(default_factory=datetime.utcnow)
    error: str | None = None  # set on fetch failure; triggers graceful skip


# ---------------------------------------------------------------------------
# Layer ⑤ — Reasoning
# ---------------------------------------------------------------------------

class CorrelationResult(BaseModel):
    agreements: list[str] = []
    conflicts: list[str] = []
    corroboration: dict[str, int] = {}  # Verdict.value → independent source count


class FactorScore(BaseModel):
    factor: str
    value: float        # normalised 0–1
    weight: float       # from scoring.yaml (TBD)
    contribution: float # value * weight
    evidence_ids: list[UUID] = []


class RiskAssessment(BaseModel):
    score: float        # 0–100
    level: RiskLevel
    breakdown: list[FactorScore] = []
    confidence: float   # 0–1; distinct from risk score
    confidence_basis: dict = {}


# ---------------------------------------------------------------------------
# Layer ⑦ — Reporting
# ---------------------------------------------------------------------------

class Claim(BaseModel):
    """A single conclusion with evidence provenance."""
    id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    text: str
    evidence_ids: list[UUID]
    critic_verdict: ClaimVerdict | None = None  # future: Critic agent


class TimelineEvent(BaseModel):
    timestamp: datetime
    description: str
    source: Source | None = None


class ReportContent(BaseModel):
    """Synthesizer output; consumed by Exporter."""
    threat_summary: str
    risk: RiskAssessment
    evidence_chain: list[Claim] = []
    timeline: list[TimelineEvent] = []
    attribution: dict = {}
    recommendations: list[str] = []
    tlp: TLP = TLP.amber
    mitre_ttps: list[str] = []


# ---------------------------------------------------------------------------
# Layer ② — Agentic (state / memory)
# ---------------------------------------------------------------------------

class BudgetState(BaseModel):
    max_iterations: int
    iterations_used: int = 0
    max_api_calls: int
    api_calls_used: int = 0
    max_tokens: int
    tokens_used: int = 0


class InvestigationState(BaseModel):
    """LangGraph working memory for one investigation run.

    Note: `report` is not in the Step6 spec but is added so the orchestrator
    graph can carry ReportContent through to the caller and persist it to DB.
    """
    investigation_id: UUID = Field(default_factory=uuid4)
    indicator: Indicator
    plan: SourcePlan | None = None
    queried_sources: list[Source] = []
    evidence: list[Evidence] = []
    correlation: CorrelationResult | None = None
    risk: RiskAssessment | None = None
    hypotheses: list[str] = []
    iteration: int = 0
    budget: BudgetState
    status: InvestigationStatus = InvestigationStatus.pending
    stop_reason: StopReason | None = None
    report: ReportContent | None = None  # carried through graph; stored to DB


# ---------------------------------------------------------------------------
# Layer ⑥ — Observability
# ---------------------------------------------------------------------------

class AgentLog(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    step: int
    component: str
    action: str
    detail: str
    rationale: str | None = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)
