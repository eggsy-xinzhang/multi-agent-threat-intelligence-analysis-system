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
  | 'llm_stop'
  | 'sufficient'
  | 'no_further_leads'
  | 'max_iterations'
  | 'no_new_evidence'
  | 'source_exhausted'
  | 'error'
  | 'no_actionable_ioc'

export type SourceStatus = 'queried' | 'failed' | 'skipped'

export type SkipReason =
  | 'duplicate'
  | 'disabled'
  | 'no_key'
  | 'unplanned'
  | 'no_fetcher'
  | 'retry_exhausted'
  | 'rate_limit_exhausted'
  | 'budget_exhausted'

export type SourceStatusForUi =
  | 'idle'
  | 'querying'
  | 'done'
  | 'no_records'
  | 'cached'
  | 'degraded'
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
  record_status?: 'records_found' | 'no_records'
  _reliability?: SourceReliabilityMeta
}

export interface SourceReliabilityMeta extends JsonObject {
  status: 'records_found' | 'no_records' | 'tool_unavailable'
  availability: 'available' | 'degraded' | 'unavailable'
  target: string
  from_cache: boolean
  cache_stale: boolean
  attempts: number
  timeout_seconds: number
  error_kind: string | null
  detail: string | null
  cache_fetched_at?: string | null
  latency_ms?: number | null
  request_version?: string
}

export interface Evidence {
  id: string
  investigation_id: string
  source: Source
  raw_data: JsonObject
  normalized: EvidenceNormalized
  verdict: Verdict
  error: string | null
  error_kind?: string | null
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
  degraded_sources: string[]
  live_source_coverage: number
  degraded_source_coverage: number
  target_source_coverage: Record<string, JsonObject>
  missing_capabilities: string[]
  source_statuses: SourceReliabilityStatus[]
  evidence_limitations: string[]
}

export interface SourceReliabilityStatus {
  evidence_id: string
  source: string
  target: string
  status: 'records_found' | 'no_records' | 'tool_unavailable'
  availability: 'available' | 'degraded' | 'unavailable'
  from_cache: boolean
  cache_stale: boolean
  attempts: number
  error_kind: string | null
  detail: string | null
  latency_ms: number | null
  request_version: string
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
  extracted_iocs?: ExtractedIOC[]
  raw_alert?: JsonObject | null
  alert_context?: AlertContext | null
}

export interface AuditCheck {
  name: string
  passed: boolean
  applicable: boolean
  detail: string
  evidence_refs: string[]
  log_refs: string[]
}

export interface AuditReport {
  schema_version: string
  investigation_id: string
  profile: 'full_investigation' | 'no_actionable_ioc' | 'failed' | string
  complete: boolean
  score: number
  checks: AuditCheck[]
  broken_links: string[]
  semantic_grounding_status: 'not_evaluated' | string
}

export interface ExtractedIOC {
  value: string
  type: IndicatorType
  source_paths: string[]
  roles: string[]
  queryable: boolean
}

export interface AlertEntity {
  value: string
  type: string
  source_paths: string[]
  roles: string[]
  queryable: false
}

export interface AlertContext {
  timestamp: string | null
  rule_id: string | null
  rule_name: string | null
  severity: string | null
  event_type: string | null
  internal_entities: AlertEntity[]
  redacted_fields: number
}

export type InvestigateRequest =
  | { indicator: string; alert?: never }
  | { indicator?: never; alert: JsonObject }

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
  reliability: SourceReliabilityMeta | null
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
  extractedIocs: ExtractedIOC[]
  rawAlert: JsonObject | null
  alertContext: AlertContext | null
}
