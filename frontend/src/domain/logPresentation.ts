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
  no_records: '未发现记录',
  cached: '缓存命中',
  degraded: '缓存降级',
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
  retry_exhausted: '重试预算耗尽',
  rate_limit_exhausted: '限流重试耗尽',
  budget_exhausted: '工具预算耗尽',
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
  llm_context: '上下文接地',
  llm_result: 'LLM 结果',
  analysis_grounded: '分析引用',
  llm_metadata: 'LLM 调用',
  execution_contract: '执行契约',
  execution_completed: '执行完成',
  route_guard: '护栏',
  report_finalized: '报告生成',
  stop: '调查结束',
  local_pivot: '本地下钻',
  strategic_pivot_planned: '战略下钻',
  strategic_pivot_dispatched: '下钻已派发',
  pivot_lookup_started: '下钻查询中',
  pivot_lookup_completed: '下钻查询完成',
  pivot_candidates_extracted: '下钻候选',
  plan_fallback: '规划兜底',
  llm_fallback: 'LLM 回退',
  grounding_fallback: '接地回退',
  next_action_dropped: '丢弃来源',
  cache_hit: '缓存命中',
  cache_fallback: '缓存降级',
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
  'llm_context',
  'llm_result',
  'analysis_grounded',
  'execution_contract',
  'execution_completed',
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
  'pivot_lookup_started',
  'pivot_lookup_completed',
  'pivot_candidates_extracted',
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

  if (log.parsedDetail?.kind === 'source_query_outcome') {
    return formatSourceQueryOutcomeDetail(log.parsedDetail)
  }

  if (log.parsedDetail?.kind === 'claim_grounded') {
    return formatClaimGroundedDetail(log.parsedDetail)
  }

  if (log.action === 'plan' || log.action === 'route_guard') {
    return formatPlanDetail(log)
  }

  if (log.action === 'llm_context') {
    return formatLlmContextDetail(log)
  }

  if (log.action === 'llm_result') {
    return formatLlmResultDetail(log)
  }

  if (log.action === 'execution_contract') {
    return formatExecutionContractDetail(log)
  }

  if (log.action === 'execution_completed') {
    return formatExecutionCompletedDetail(log)
  }

  return log.detail
}

function formatLlmContextDetail(log: AgentLogEntry): string {
  const call = log.parsedDetail?.call
  const evidenceCount = log.parsedDetail?.evidence_count
  const omitted = log.parsedDetail?.omitted_evidence_ids
  const hash = log.parsedDetail?.context_sha256
  if (typeof call !== 'string' || typeof evidenceCount !== 'number') {
    return log.detail
  }
  const shortHash = typeof hash === 'string' ? ` · ${hash.slice(0, 12)}` : ''
  const omittedCount = Array.isArray(omitted) ? omitted.length : 0
  const truncation = omittedCount > 0 ? ` · 截断 ${omittedCount} 条` : ''
  return `${call} · ${evidenceCount} 条可追踪证据${truncation}${shortHash}`
}

function formatLlmResultDetail(log: AgentLogEntry): string {
  const call = log.parsedDetail?.call
  const status = log.parsedDetail?.status
  if (typeof call !== 'string' || typeof status !== 'string') {
    return log.detail
  }
  return `${call} · ${status}`
}

function formatExecutionContractDetail(log: AgentLogEntry): string {
  const subgoal = log.parsedDetail?.subgoal
  const budget = log.parsedDetail?.budget
  if (!isRecord(subgoal) || !isRecord(budget)) {
    return log.detail
  }
  const target = typeof subgoal.target === 'string' ? subgoal.target : '未知目标'
  const remaining = typeof budget.remaining_iterations === 'number'
    ? budget.remaining_iterations
    : null
  const toolRemaining = typeof budget.remaining_total_tool_calls === 'number'
    ? ` · 工具调用剩余 ${budget.remaining_total_tool_calls}`
    : ''
  return remaining === null
    ? `授权目标：${target}`
    : `授权目标：${target} · 剩余 ${remaining} 轮${toolRemaining}`
}

function formatExecutionCompletedDetail(log: AgentLogEntry): string {
  const sources = log.parsedDetail?.sources_queried
  const evidenceIds = log.parsedDetail?.evidence_ids
  if (!Array.isArray(sources) || !Array.isArray(evidenceIds)) {
    return log.detail
  }
  return `${sources.length} 次来源查询 · ${evidenceIds.length} 条证据已记录`
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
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

  const reliability = group.evidence.find(item => item.reliability)?.reliability
  if (reliability?.availability === 'degraded') {
    return `实时工具不可用；使用陈旧缓存${reliability.error_kind ? ` (${reliability.error_kind})` : ''}`
  }
  if (reliability?.status === 'no_records') {
    return reliability.from_cache ? '缓存结果：未发现记录' : '查询成功：未发现记录'
  }
  if (reliability?.from_cache) {
    return '使用有效缓存结果'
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

function formatSourceQueryOutcomeDetail(detail: Record<string, unknown>): string {
  const source = typeof detail.source === 'string' ? componentLabel(detail.source) : '来源'
  const target = typeof detail.target === 'string' ? detail.target : '未知目标'
  const error = typeof detail.error === 'string' && detail.error ? `：${detail.error}` : ''
  return `${source} · ${target}${error}`
}

function formatClaimGroundedDetail(detail: Record<string, unknown>): string {
  const claim = typeof detail.claim === 'string' && detail.claim ? detail.claim : null

  return claim ? `证据链：${claim}` : '证据链'
}
