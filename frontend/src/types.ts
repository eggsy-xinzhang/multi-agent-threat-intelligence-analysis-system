export type JsonPrimitive = string | number | boolean | null

export type JsonValue = JsonPrimitive | JsonObject | JsonValue[]

export interface JsonObject {
  [key: string]: JsonValue | undefined
}

export type IndicatorType = 'ip' | 'domain' | 'url' | 'hash' | 'alert'

export type Source =
  | 'dns'
  | 'whois'
  | 'abuseipdb'
  | 'urlhaus'
  | 'virustotal'
  | 'otx'
  | 'shodan'

export type Verdict = 'malicious' | 'suspicious' | 'benign' | 'unknown'

export type SourceSignalVerdict =
  | 'malicious'
  | 'suspicious'
  | 'benign'
  | 'harmless'
  | 'unknown'

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'

export type InvestigationStatus = 'running' | 'completed' | 'failed' | 'uncertain'

export type StopReason =
  | 'sufficient'
  | 'no_further_leads'
  | 'max_iterations'
  | 'no_new_evidence'
  | 'source_exhausted'
  | 'error'

export type SourceStatus = 'queried' | 'failed' | 'skipped'

export type SkipReason = 'duplicate' | 'disabled' | 'no_key' | 'unplanned' | 'no_fetcher'

export type SourceStatusForUi =
  | 'idle'
  | 'querying'
  | 'done'
  | 'flagged'
  | 'failed'
  | 'skipped'
  | 'disabled'
  | 'missing_key'
  | 'not_implemented'
  | 'unknown'

export type EntityRole = 'primary' | 'pivot' | string

export interface SourceSignal extends JsonObject {
  source_score: number | null
  source_verdict: SourceSignalVerdict
  signal_time: string | null
  categories: string[]
  entity_type?: IndicatorType | string
  entity_value?: string
  entity_role?: EntityRole
}

export interface EvidenceNormalized extends JsonObject {
  signal?: SourceSignal
}

export interface Evidence {
  id: string
  investigation_id: string
  source: Source
  raw_data: JsonObject
  normalized: EvidenceNormalized
  verdict: Verdict
  error: string | null
  derived_from: string | null
  fetched_at: string
}

export interface AgentLog {
  id: string
  investigation_id: string
  step: number
  component: string
  action: string
  detail: string
  timestamp: string
}

export interface FactorScore {
  name: string
  value: number
  weight: number
  contribution: number
  evidence_refs: string[]
}

export interface Claim {
  text: string
  evidence_refs: string[]
}

export type UncertaintyReason =
  | 'no_evidence_gathered'
  | 'conflicting_evidence'
  | 'inconclusive'
  | string

export interface ReportContent {
  verdict: Verdict
  confidence: number
  risk_score: number
  risk_level: RiskLevel
  risk_factors: FactorScore[]
  evidence_claims: Claim[]
  evidence_refs: string[]
  gaps: string[]
  recommended_actions: string[]
  rationale: string
  uncertainty_reason: UncertaintyReason | null
  successful_sources: string[]
  failed_sources: string[]
  missing_capabilities: string[]
}

export interface InvestigationResult {
  id: string
  indicator: string
  type: IndicatorType
  status: InvestigationStatus
  evidence: Evidence[]
  logs: AgentLog[]
  iterations: number
  stop_reason: StopReason | string | null
  verdict: Verdict | string | null
  confidence: number | null
  risk_score: number | null
  risk_level: RiskLevel | string | null
  report: ReportContent | null
}

export interface InvestigateRequest {
  indicator: string
}

export interface HealthResponse {
  status: string
}

export interface FastApiValidationErrorItem {
  loc: Array<string | number>
  msg: string
  type: string
}

export interface HttpValidationError {
  detail?: FastApiValidationErrorItem[]
}

export interface ApiErrorBody {
  detail?: string | FastApiValidationErrorItem[]
}

export type Report = ReportContent

export interface EvidenceItem extends Evidence {
  evidenceId: string
  rawData: JsonObject
  derivedFrom: string | null
  fetchedAt: string
  sourceSignal: SourceSignal | null
  sourceSignalVerdict: SourceSignalVerdict | null
}

export interface AgentLogEntry extends AgentLog {
  parsedDetail: JsonObject | null
  skipReason: SkipReason | null
}

export interface SourceGroup {
  source: Source
  status: SourceStatusForUi
  evidence: EvidenceItem[]
  logs: AgentLogEntry[]
  skipReason: SkipReason | null
  label: string
}

export interface Investigation {
  investigationId: string
  indicator: string
  indicatorType: IndicatorType
  status: InvestigationStatus
  systemVerdict: Verdict | string | null
  confidence: number | null
  riskScore: number | null
  riskLevel: RiskLevel | string | null
  iterations: number
  stopReason: StopReason | string | null
  report: Report | null
  evidenceItems: EvidenceItem[]
  agentLogs: AgentLogEntry[]
  sourceGroups: SourceGroup[]
}
