import type {
  AgentLog,
  AgentLogEntry,
  Evidence,
  EvidenceItem,
  Investigation,
  InvestigationResult,
  JsonObject,
  Report,
  Source,
  SourceGroup,
  SourceSignal,
  SourceSignalVerdict,
  SourceReliabilityMeta,
  SourceStatusForUi,
  SkipReason,
} from '../types'

const SOURCE_LABELS: Record<Source, string> = {
  dns: 'DNS',
  whois: 'WHOIS',
  abuseipdb: 'AbuseIPDB',
  urlhaus: 'URLhaus',
  virustotal: 'VirusTotal',
  otx: 'AlienVault OTX',
  shodan: 'Shodan',
}

const SOURCE_ORDER: Source[] = [
  'whois',
  'dns',
  'virustotal',
  'abuseipdb',
  'otx',
  'urlhaus',
  'shodan',
]

const ADVERSE_SOURCE_VERDICTS: SourceSignalVerdict[] = ['malicious', 'suspicious']

export function adaptInvestigationResult(result: InvestigationResult): Investigation {
  const report = result.report
  const evidenceItems = result.evidence.map(adaptEvidence)
  const agentLogs = result.logs.map(adaptAgentLog)

  return {
    investigationId: result.id,
    indicator: result.indicator,
    indicatorType: result.type,
    status: result.status,
    systemVerdict: coalesceScalar(result.verdict, report?.verdict ?? null),
    confidence: coalesceScalar(result.confidence, report?.confidence ?? null),
    riskScore: coalesceScalar(result.risk_score, report?.risk_score ?? null),
    riskLevel: coalesceScalar(result.risk_level, report?.risk_level ?? null),
    iterations: result.iterations,
    stopReason: result.stop_reason,
    report: report as Report | null,
    evidenceItems,
    agentLogs,
    sourceGroups: buildSourceGroups(evidenceItems, agentLogs),
    extractedIocs: result.extracted_iocs ?? [],
    rawAlert: result.raw_alert ?? null,
    alertContext: result.alert_context ?? null,
  }
}

export function adaptEvidence(evidence: Evidence): EvidenceItem {
  const sourceSignal = readSourceSignal(evidence.normalized)
  const reliability = readSourceReliability(evidence.normalized)

  return {
    ...evidence,
    evidenceId: evidence.id,
    rawData: evidence.raw_data,
    derivedFrom: evidence.derived_from,
    fetchedAt: evidence.fetched_at,
    sourceSignal,
    sourceSignalVerdict: sourceSignal?.source_verdict ?? null,
    reliability,
  }
}

export function adaptAgentLog(log: AgentLog): AgentLogEntry {
  const parsedDetail = parseLogDetail(log.detail)

  return {
    ...log,
    parsedDetail,
    skipReason: log.action === 'skipped' ? readSkipReason(parsedDetail) : null,
  }
}

export function parseLogDetail(detail: string): JsonObject | null {
  try {
    const parsed = JSON.parse(detail) as unknown
    return isJsonObject(parsed) ? parsed : null
  } catch {
    return null
  }
}

function buildSourceGroups(
  evidenceItems: EvidenceItem[],
  agentLogs: AgentLogEntry[],
): SourceGroup[] {
  const seenSources = new Set<Source>()

  for (const evidence of evidenceItems) {
    seenSources.add(evidence.source)
  }

  for (const log of agentLogs) {
    if (isSource(log.component)) {
      seenSources.add(log.component)
    }
  }

  return SOURCE_ORDER.filter(source => seenSources.has(source)).map(source => {
    const evidence = evidenceItems.filter(item => item.source === source)
    const logs = agentLogs.filter(log => log.component === source)
    const skipReason = findSkipReason(logs)

    return {
      source,
      status: deriveSourceStatus(evidence, logs, skipReason),
      evidence,
      logs,
      skipReason,
      label: SOURCE_LABELS[source],
    }
  })
}

function deriveSourceStatus(
  evidence: EvidenceItem[],
  logs: AgentLogEntry[],
  skipReason: SkipReason | null,
): SourceStatusForUi {
  if (skipReason === 'no_fetcher') {
    return 'not_implemented'
  }

  if (skipReason === 'no_key') {
    return 'missing_key'
  }

  if (skipReason === 'disabled') {
    return 'disabled'
  }

  if (skipReason) {
    return 'skipped'
  }

  if (evidence.some(item => item.reliability?.availability === 'degraded')) {
    return 'degraded'
  }

  if (evidence.some(item => item.error) || logs.some(log => log.action === 'failed')) {
    return 'failed'
  }

  if (
    evidence.length > 0 &&
    evidence.every(item => item.reliability?.status === 'no_records')
  ) {
    return 'no_records'
  }

  if (
    evidence.some(item =>
      item.sourceSignalVerdict
        ? ADVERSE_SOURCE_VERDICTS.includes(item.sourceSignalVerdict)
        : false,
    )
  ) {
    return 'flagged'
  }

  if (evidence.some(item => item.reliability?.from_cache)) {
    return 'cached'
  }

  if (
    evidence.some(item => !item.error) ||
    logs.some(log => log.action === 'queried')
  ) {
    return 'done'
  }

  return 'unknown'
}

function readSourceReliability(normalized: JsonObject): SourceReliabilityMeta | null {
  const value = normalized._reliability
  if (
    !isJsonObject(value) ||
    !isReliabilityStatus(value.status) ||
    !isAvailability(value.availability) ||
    typeof value.target !== 'string' ||
    typeof value.from_cache !== 'boolean' ||
    typeof value.cache_stale !== 'boolean' ||
    typeof value.attempts !== 'number' ||
    typeof value.timeout_seconds !== 'number'
  ) {
    return null
  }

  return {
    ...value,
    status: value.status,
    availability: value.availability,
    target: value.target,
    from_cache: value.from_cache,
    cache_stale: value.cache_stale,
    attempts: value.attempts,
    timeout_seconds: value.timeout_seconds,
    error_kind: typeof value.error_kind === 'string' ? value.error_kind : null,
    detail: typeof value.detail === 'string' ? value.detail : null,
    cache_fetched_at:
      typeof value.cache_fetched_at === 'string' ? value.cache_fetched_at : null,
    latency_ms: typeof value.latency_ms === 'number' ? value.latency_ms : null,
    request_version:
      typeof value.request_version === 'string' ? value.request_version : 'v1',
  }
}

function readSourceSignal(normalized: JsonObject): SourceSignal | null {
  const signal = normalized.signal

  if (!isJsonObject(signal) || !isSourceSignalVerdict(signal.source_verdict)) {
    return null
  }

  return {
    ...signal,
    source_score:
      typeof signal.source_score === 'number' || signal.source_score === null
        ? signal.source_score
        : null,
    source_verdict: signal.source_verdict,
    signal_time: typeof signal.signal_time === 'string' ? signal.signal_time : null,
    categories: Array.isArray(signal.categories)
      ? signal.categories.filter((item): item is string => typeof item === 'string')
      : [],
  }
}

function readSkipReason(parsedDetail: JsonObject | null): SkipReason | null {
  if (!parsedDetail || !isSkipReason(parsedDetail.skip_reason)) {
    return null
  }

  return parsedDetail.skip_reason
}

function findSkipReason(logs: AgentLogEntry[]): SkipReason | null {
  return logs.find(log => log.skipReason)?.skipReason ?? null
}

function coalesceScalar<T>(primary: T | null, fallback: T | null): T | null {
  return primary ?? fallback
}

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isSource(value: string): value is Source {
  return value in SOURCE_LABELS
}

function isSourceSignalVerdict(value: unknown): value is SourceSignalVerdict {
  return (
    value === 'malicious' ||
    value === 'suspicious' ||
    value === 'benign' ||
    value === 'harmless' ||
    value === 'unknown'
  )
}

function isReliabilityStatus(
  value: unknown,
): value is SourceReliabilityMeta['status'] {
  return value === 'records_found' || value === 'no_records' || value === 'tool_unavailable'
}

function isAvailability(
  value: unknown,
): value is SourceReliabilityMeta['availability'] {
  return value === 'available' || value === 'degraded' || value === 'unavailable'
}

function isSkipReason(value: unknown): value is SkipReason {
  return (
    value === 'duplicate' ||
    value === 'disabled' ||
    value === 'no_key' ||
    value === 'unplanned' ||
    value === 'no_fetcher' ||
    value === 'retry_exhausted' ||
    value === 'rate_limit_exhausted' ||
    value === 'budget_exhausted'
  )
}
