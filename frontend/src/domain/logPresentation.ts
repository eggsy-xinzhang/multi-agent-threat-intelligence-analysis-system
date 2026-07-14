import type {
  AgentLogEntry,
  SourceGroup,
  SourceStatusForUi,
  SkipReason,
} from '../types'

const SOURCE_STATUS_LABELS: Record<SourceStatusForUi, string> = {
  idle: '待命',
  querying: '查询中',
  done: '完成',
  flagged: '命中',
  failed: '失败',
  skipped: '跳过',
  disabled: '已禁用',
  missing_key: '缺密钥',
  not_implemented: '未实现',
  unknown: '未知',
}

const SKIP_REASON_LABELS: Record<SkipReason, string> = {
  duplicate: '重复计划',
  disabled: '已禁用',
  no_key: '缺少密钥',
  unplanned: '未在计划中',
  no_fetcher: '未实现',
}

const LOG_ACTION_LABELS: Record<string, string> = {
  queried: '查询完成',
  failed: '查询失败',
  skipped: '已跳过',
  error: '错误',
  plan: '规划决策',
  start: '已开始',
  started: '已开始',
  planned: '已计划',
  source_query_started: '查询中',
  source_observed: '证据观察',
  claim_grounded: '证据链',
  assess: '分析结论',
  assessment_metrics: '评估指标',
  llm_metadata: 'LLM 调用',
  route_guard: '护栏',
  report_finalized: '报告生成',
  stop: '调查结束',
  local_pivot: '本地下钻',
  strategic_pivot_planned: '战略下钻',
  plan_fallback: '规划兜底',
  llm_fallback: 'LLM 回退',
  grounding_fallback: '接地回退',
  next_action_dropped: '丢弃来源',
}

// Fixed display labels for agent components / OSINT sources. Rendered instead of the raw
// English identifier so browser auto-translate cannot mangle them (orchestrator -> 编曲家 …).
const COMPONENT_LABELS: Record<string, string> = {
  orchestrator: '协调器',
  executor: '执行器',
  reasoning: '推理',
  supervisor: '系统',
  dns: 'DNS',
  whois: 'WHOIS',
  abuseipdb: 'AbuseIPDB',
  virustotal: 'VirusTotal',
  otx: 'OTX',
  urlhaus: 'URLhaus',
  shodan: 'Shodan',
}

// Log rows shown by default vs only under the "详情" toggle (telemetry / redundant lifecycle).
const DEBUG_ACTIONS = new Set<string>([
  'llm_metadata',
  'assessment_metrics',
  'source_query_started',
  'queried',
  'started',
  'route_guard',
  'claim_grounded',
  'plan_fallback',
  'llm_fallback',
  'grounding_fallback',
  'next_action_dropped',
])

const ROUTE_LABELS: Record<string, string> = {
  executor: '继续取证',
  reasoning: '分析证据',
  end: '结束调查',
}

export function componentLabel(component: string): string {
  return COMPONENT_LABELS[component] ?? component
}

export function logTier(action: string): 'primary' | 'debug' {
  return DEBUG_ACTIONS.has(action) ? 'debug' : 'primary'
}

export function sourceStatusLabel(status: SourceStatusForUi): string {
  return SOURCE_STATUS_LABELS[status]
}

export function skipReasonLabel(reason: SkipReason): string {
  return SKIP_REASON_LABELS[reason]
}

export function logActionLabel(action: string): string {
  return LOG_ACTION_LABELS[action] ?? '未知'
}

export function formatLogDetail(log: AgentLogEntry): string {
  if (log.skipReason) {
    const detail = log.parsedDetail?.detail
    const label = skipReasonLabel(log.skipReason)

    return typeof detail === 'string' && detail
      ? `${label}：${detail}`
      : label
  }

  if (log.parsedDetail?.kind === 'source_observed') {
    return formatSourceObservedDetail(log.parsedDetail)
  }

  if (log.parsedDetail?.kind === 'source_query_started') {
    return formatSourceQueryStartedDetail(log.parsedDetail)
  }

  if (log.parsedDetail?.kind === 'claim_grounded') {
    return formatClaimGroundedDetail(log.parsedDetail)
  }

  if (log.action === 'plan' || log.action === 'route_guard') {
    return formatPlanDetail(log)
  }

  return log.detail
}

function formatPlanDetail(log: AgentLogEntry): string {
  const route = log.parsedDetail?.route
  const reason = log.parsedDetail?.reason
  if (typeof route !== 'string' || typeof reason !== 'string') {
    return log.detail
  }
  const label = ROUTE_LABELS[route] ?? route
  return `${label} — ${reason}`
}

export function summarizeSourceGroup(group: SourceGroup): string {
  if (group.skipReason) {
    return skipReasonLabel(group.skipReason)
  }

  const signal = group.evidence.find(item => item.sourceSignalVerdict)?.sourceSignalVerdict
  if (signal) {
    return `source verdict: ${signal}`
  }

  if (group.evidence[0]?.error) {
    return group.evidence[0].error
  }

  return `${group.logs.length} logs · ${group.evidence.length} evidence`
}

function formatSourceObservedDetail(detail: Record<string, unknown>): string {
  const title = typeof detail.title === 'string' && detail.title ? detail.title : '证据观察'
  const summary = typeof detail.summary === 'string' && detail.summary ? detail.summary : null

  return summary ? `${title}：${summary}` : title
}

function formatSourceQueryStartedDetail(detail: Record<string, unknown>): string {
  const summary = typeof detail.summary === 'string' && detail.summary ? detail.summary : null
  const title = typeof detail.title === 'string' && detail.title ? detail.title : '查询中'

  return summary ?? title
}

function formatClaimGroundedDetail(detail: Record<string, unknown>): string {
  const claim = typeof detail.claim === 'string' && detail.claim ? detail.claim : null

  return claim ? `证据链：${claim}` : '证据链'
}
