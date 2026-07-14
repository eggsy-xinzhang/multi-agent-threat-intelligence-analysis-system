import { useMemo, useState } from 'react'
import './App.css'
import { createInvestigation } from './api/investigations'
import { adaptInvestigationResult } from './adapters/investigation'
import { buildEvidenceChainRows } from './domain/evidenceChain'
import { describeIndicatorInput } from './domain/indicator'
import { describeInvestigationState } from './domain/investigationState'
import { buildRiskFactorEvidenceRows } from './domain/riskBreakdown'
import {
  componentLabel,
  formatLogDetail,
  logActionLabel,
  logTier,
  sourceStatusLabel,
  summarizeSourceGroup,
} from './domain/logPresentation'
import {
  groundedClaimsForSource,
  jsonPreview,
} from './domain/sourceInspector'
import type {
  AgentLogEntry,
  Claim,
  EvidenceItem,
  FactorScore,
  Investigation,
  Source,
  SourceGroup,
} from './types'

type AppTab = 'investigate' | 'agent-lab'

export default function App() {
  const [activeTab, setActiveTab] = useState<AppTab>('investigate')
  const [indicator, setIndicator] = useState('')
  const [loading, setLoading] = useState(false)
  const [investigation, setInvestigation] = useState<Investigation | null>(null)
  const [selectedSourceId, setSelectedSourceId] = useState<Source | null>(null)
  const [error, setError] = useState<string | null>(null)

  const inputState = useMemo(() => describeIndicatorInput(indicator), [indicator])
  const selectedSource = useMemo(
    () =>
      investigation?.sourceGroups.find(group => group.source === selectedSourceId)
      ?? investigation?.sourceGroups[0]
      ?? null,
    [investigation, selectedSourceId],
  )

  async function handleRun() {
    if (!inputState.canSubmit || loading) return

    setLoading(true)
    setError(null)
    setInvestigation(null)

    try {
      const result = await createInvestigation(inputState.value)
      const adapted = adaptInvestigationResult(result)
      setInvestigation(adapted)
      setSelectedSourceId(adapted.sourceGroups[0]?.source ?? null)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  function handleReset() {
    setIndicator('')
    setInvestigation(null)
    setSelectedSourceId(null)
    setError(null)
  }

  return (
    <main className="app-shell">
      <Topbar activeTab={activeTab} onTabChange={setActiveTab} investigation={investigation} />

      <section className="ioc-input-band" aria-label="IOC investigation controls">
        <div className="ioc-field">
          <label htmlFor="indicator-input">威胁指标</label>
          <input
            id="indicator-input"
            value={indicator}
            onChange={event => setIndicator(event.target.value)}
            onKeyDown={event => {
              if (event.key === 'Enter') void handleRun()
            }}
            placeholder="输入 IP 地址、域名、文件哈希值或 URL..."
            disabled={loading}
          />
          <p className={`input-hint ${inputState.tone}`}>{inputState.message}</p>
        </div>
        <div className="run-controls">
          <button
            className="primary-action"
            type="button"
            onClick={() => void handleRun()}
            disabled={loading || !inputState.canSubmit}
          >
            <span aria-hidden="true">▷</span>
            {loading ? '运行中' : '运行调查'}
          </button>
          <button className="ghost-action" type="button" onClick={handleReset} disabled={loading}>
            重置
          </button>
        </div>
      </section>

      <section className="workspace-grid">
        <AgentLogPanel logs={investigation?.agentLogs ?? []} loading={loading} error={error} />

        {activeTab === 'investigate' ? (
          <InvestigationWorkspace investigation={investigation} loading={loading} error={error} />
        ) : (
          <AgentLab
            investigation={investigation}
            selectedSource={selectedSource}
            selectedSourceId={selectedSourceId}
            onSelectSource={setSelectedSourceId}
          />
        )}
      </section>
    </main>
  )
}

function Topbar({
  activeTab,
  onTabChange,
  investigation,
}: {
  activeTab: AppTab
  onTabChange: (tab: AppTab) => void
  investigation: Investigation | null
}) {
  const sourceCount = investigation?.sourceGroups.length ?? 0

  return (
    <header className="topbar">
      <div className="brand-mark">
        <span className="brand-dot" aria-hidden="true" />
        <span>开源情报代理</span>
      </div>
      <nav className="nav-tabs" aria-label="Primary">
        <button
          className={activeTab === 'investigate' ? 'nav-tab active' : 'nav-tab'}
          type="button"
          onClick={() => onTabChange('investigate')}
        >
          调查
        </button>
        <button
          className={activeTab === 'agent-lab' ? 'nav-tab active' : 'nav-tab'}
          type="button"
          onClick={() => onTabChange('agent-lab')}
        >
          特工实验室
        </button>
      </nav>
      <div className="topbar-meta">
        <span>{sourceCount > 0 ? `${sourceCount} 个后端返回来源` : '等待后端返回来源'}</span>
        <span className="online-pill">在线法学硕士</span>
      </div>
    </header>
  )
}

function AgentLogPanel({
  logs,
  loading,
  error,
}: {
  logs: AgentLogEntry[]
  loading: boolean
  error: string | null
}) {
  const [showDebug, setShowDebug] = useState(false)
  const visibleLogs = showDebug ? logs : logs.filter(log => logTier(log.action) === 'primary')
  const hiddenCount = logs.length - visibleLogs.length

  return (
    <aside className="agent-log-panel" aria-label="Agent log">
      <div className="panel-heading">
        <span>代理日志</span>
        <div className="log-heading-right">
          <span>{loading ? 'streaming' : `${visibleLogs.length} 步`}</span>
          {hiddenCount > 0 && !loading && (
            <button
              type="button"
              className="log-toggle"
              onClick={() => setShowDebug(value => !value)}
            >
              {showDebug ? '隐藏详情' : `详情 (+${hiddenCount})`}
            </button>
          )}
        </div>
      </div>
      <div className="log-list">
        {error && <StateLine tone="danger" title="请求失败" body={error} />}
        {loading && <StateLine tone="info" title="正在请求后端" body="等待调查结果返回。" />}
        {!loading && !error && logs.length === 0 && (
          <StateLine tone="muted" title="暂无日志" body="提交 IOC 后显示后端 agent log。" />
        )}
        {visibleLogs.map(log => (
          <LogRow key={log.id} log={log} />
        ))}
      </div>
    </aside>
  )
}

function LogRow({ log }: { log: AgentLogEntry }) {
  const detail = formatLogDetail(log)

  return (
    <article className={`log-row ${log.action} tier-${logTier(log.action)}`}>
      <div className="log-main">
        <span className="log-action">{logActionLabel(log.action)}</span>
        {/* translate=no: component names are technical identifiers — keep the browser's
            auto-translate from mangling them (orchestrator -> 编曲家 …). */}
        <strong translate="no">{componentLabel(log.component)}</strong>
      </div>
      <time>{formatLogTime(log.timestamp)}</time>
      <p translate="no">{detail}</p>
    </article>
  )
}

function InvestigationWorkspace({
  investigation,
  loading,
  error,
}: {
  investigation: Investigation | null
  loading: boolean
  error: string | null
}) {
  return (
    <section className="report-workspace" aria-label="Investigation workspace">
      <SourceStrip sourceGroups={investigation?.sourceGroups ?? []} loading={loading} />
      <div className="report-scroll">
        <StatusBanner investigation={investigation} loading={loading} error={error} />
        <RiskSummary investigation={investigation} loading={loading} error={error} />
        <ReportPanel investigation={investigation} />
      </div>
    </section>
  )
}

function StatusBanner({
  investigation,
  loading,
  error,
}: {
  investigation: Investigation | null
  loading: boolean
  error: string | null
}) {
  const state = describeInvestigationState({ loading, error, investigation })

  return (
    <section className={`status-banner ${state.kind}`}>
      <span>{state.kind}</span>
      <strong>{state.title}</strong>
      <p>{state.body}</p>
    </section>
  )
}

function SourceStrip({
  sourceGroups,
  loading,
}: {
  sourceGroups: SourceGroup[]
  loading: boolean
}) {
  return (
    <div className="source-strip" aria-label="Source summary">
      {sourceGroups.length === 0 ? (
        <div className="source-strip-empty">
          {loading ? '等待来源返回...' : '运行调查后显示 source strip'}
        </div>
      ) : (
        sourceGroups.map(group => <SourceTile key={group.source} group={group} />)
      )}
    </div>
  )
}

function SourceTile({ group }: { group: SourceGroup }) {
  return (
    <article className={`source-tile ${group.status}`}>
      <div>
        <span>{group.label}</span>
        <strong>{sourceStatusLabel(group.status)}</strong>
      </div>
      <p>{summarizeSourceGroup(group)}</p>
    </article>
  )
}

function RiskSummary({
  investigation,
  loading,
  error,
}: {
  investigation: Investigation | null
  loading: boolean
  error: string | null
}) {
  if (loading) {
    return <StatePanel title="正在运行调查" body="后端返回前保持当前页面结构稳定。" tone="info" />
  }

  if (error) {
    return <StatePanel title="调查未完成" body={error} tone="danger" />
  }

  if (!investigation) {
    return (
      <StatePanel
        title="等待 IOC"
        body="输入 IP 或域名并运行调查；页面不会使用模板中的假情报字段。"
        tone="muted"
      />
    )
  }

  return (
    <section className="risk-header">
      <div>
        <span className="eyebrow">调查对象</span>
        <h1>{investigation.indicator}</h1>
        <p>
          {indicatorTypeLabel(investigation.indicatorType)} · {investigationStatusLabel(investigation.status)}
        </p>
      </div>
      <div className="risk-metrics">
        <Metric label="verdict" value={investigation.systemVerdict ?? 'unknown'} />
        <Metric label="confidence" value={formatPercent(investigation.confidence)} />
        <Metric label="risk" value={investigation.riskLevel ?? 'unknown'} />
      </div>
    </section>
  )
}

function indicatorTypeLabel(type: string): string {
  const labels: Record<string, string> = {
    ip: 'IP 地址',
    domain: '域名',
    url: 'URL',
    hash: '文件哈希',
    alert: '告警',
  }

  return labels[type] ?? type
}

function investigationStatusLabel(status: string): string {
  const labels: Record<string, string> = {
    running: '运行中',
    completed: '已完成',
    failed: '失败',
    uncertain: '不确定',
  }

  return labels[status] ?? status
}

function ReportPanel({ investigation }: { investigation: Investigation | null }) {
  const report = investigation?.report

  return (
    <section className="report-panel">
      <div className="section-title">
        <span>调查报告</span>
        <span>{report ? '后端生成' : '暂无报告'}</span>
      </div>
      {!report ? (
        <div className="empty-report">报告字段为空时展示该状态，不补写模板假结论。</div>
      ) : (
        <div className="report-grid">
          <ConfidenceBar value={report.confidence} />
          <InfoBlock className="rationale-card" title="Rationale" body={report.rationale || '无'} />
          <EvidenceChain claims={report.evidence_claims} evidenceItems={investigation?.evidenceItems ?? []} />
          <RiskBreakdown factors={report.risk_factors} evidenceItems={investigation?.evidenceItems ?? []} />
          <InfoList
            className="recommendations-list"
            title="Recommended Actions"
            items={report.recommended_actions}
          />
          <InfoList className="gaps-list" title="Gaps" items={report.gaps} />
        </div>
      )}
    </section>
  )
}

function AgentLab({
  investigation,
  selectedSource,
  selectedSourceId,
  onSelectSource,
}: {
  investigation: Investigation | null
  selectedSource: SourceGroup | null
  selectedSourceId: Source | null
  onSelectSource: (source: Source) => void
}) {
  const groundedClaims = groundedClaimsForSource(selectedSource, investigation?.report ?? null)

  return (
    <section className="agent-lab" aria-label="Agent lab">
      <aside className="source-sidebar">
        <div className="panel-heading">
          <span>源代理</span>
          <span>{investigation?.sourceGroups.length ?? 0}</span>
        </div>
        {(investigation?.sourceGroups ?? []).length === 0 ? (
          <div className="empty-inline">运行调查后查看来源。</div>
        ) : (
          investigation?.sourceGroups.map(group => (
            <button
              className={
                group.source === selectedSourceId
                  ? `source-sidebar-row ${group.status} active`
                  : `source-sidebar-row ${group.status}`
              }
              key={group.source}
              type="button"
              onClick={() => onSelectSource(group.source)}
            >
              <span>{group.label}</span>
              <strong>{sourceStatusLabel(group.status)}</strong>
            </button>
          ))
        )}
      </aside>
      <section className="source-detail source-inspector">
        <div className="section-title">
          <span>{selectedSource?.label ?? 'Source Inspector'}</span>
          <span>{selectedSource ? sourceStatusLabel(selectedSource.status) : 'idle'}</span>
        </div>
        {!selectedSource ? (
          <div className="empty-inline">No source selected.</div>
        ) : (
          <div className="inspector-grid">
            <JsonPanel
              className="raw-data-viewer"
              title="Raw Data"
              value={selectedSource.evidence.map(item => ({
                id: item.evidenceId,
                raw_data: item.rawData,
              }))}
            />
            <JsonPanel
              className="normalized-data-viewer"
              title="Normalized Data"
              value={selectedSource.evidence.map(item => ({
                id: item.evidenceId,
                normalized: item.normalized,
                sourceSignalVerdict: item.sourceSignalVerdict,
                error: item.error,
              }))}
            />
            <SourceLogs logs={selectedSource.logs} />
            <GroundedClaims claims={groundedClaims} />
          </div>
        )}
      </section>
      <aside className="agent-chat">
        <div className="section-title">
          <span>询问这位代理人</span>
          <span>mock-only</span>
        </div>
        <div className="empty-inline">聊天入口保持禁用，直到后端提供 confirmed contract。</div>
        <div className="chat-input-row">
          <input value="" disabled readOnly placeholder="询问下一步消息来源......" />
          <button type="button" disabled>发送</button>
        </div>
      </aside>
    </section>
  )
}

function JsonPanel({
  className,
  title,
  value,
}: {
  className: string
  title: string
  value: unknown
}) {
  return (
    <article className={`inspector-card ${className}`}>
      <span>{title}</span>
      <pre>{jsonPreview(value)}</pre>
    </article>
  )
}

function SourceLogs({ logs }: { logs: AgentLogEntry[] }) {
  return (
    <article className="inspector-card source-logs">
      <span>Source Logs</span>
      {logs.length === 0 ? (
        <p>无</p>
      ) : (
        logs.map(log => (
          <div className={`source-log-row ${log.action}`} key={log.id}>
            <strong>{logActionLabel(log.action)}</strong>
            <small>{formatLogTime(log.timestamp)}</small>
            <p translate="no">{formatLogDetail(log)}</p>
          </div>
        ))
      )}
    </article>
  )
}

function GroundedClaims({ claims }: { claims: Claim[] }) {
  return (
    <article className="inspector-card grounded-claims">
      <span>Grounded Claims</span>
      {claims.length === 0 ? (
        <p>无</p>
      ) : (
        <ol>
          {claims.map(claim => (
            <li key={`${claim.text}-${claim.evidence_refs.join(',')}`}>
              <p>{claim.text}</p>
              <ClaimEvidenceRefs refs={claim.evidence_refs} />
            </li>
          ))}
        </ol>
      )}
    </article>
  )
}

function StateLine({
  tone,
  title,
  body,
}: {
  tone: 'muted' | 'info' | 'danger'
  title: string
  body: string
}) {
  return (
    <article className={`state-line ${tone}`}>
      <strong>{title}</strong>
      <p>{body}</p>
    </article>
  )
}

function StatePanel({
  title,
  body,
  tone,
}: {
  title: string
  body: string
  tone: 'muted' | 'info' | 'danger'
}) {
  return (
    <section className={`state-panel ${tone}`}>
      <span>{tone}</span>
      <h1>{title}</h1>
      <p>{body}</p>
    </section>
  )
}

function Metric({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="metric">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  )
}

function ConfidenceBar({ value }: { value: number }) {
  const percent = clampPercent(value)

  return (
    <article className="info-block confidence-bar">
      <div>
        <span>Confidence</span>
        <strong>{formatPercent(value)}</strong>
      </div>
      <div className="confidence-track" aria-label={`confidence ${formatPercent(value)}`}>
        <span style={{ width: `${percent}%` }} />
      </div>
    </article>
  )
}

function InfoBlock({
  title,
  body,
  className = '',
}: {
  title: string
  body: string
  className?: string
}) {
  return (
    <article className={`info-block ${className}`}>
      <span>{title}</span>
      <p>{body}</p>
    </article>
  )
}

function InfoList({
  title,
  items,
  className = '',
}: {
  title: string
  items: string[]
  className?: string
}) {
  return (
    <article className={`info-block ${className}`}>
      <span>{title}</span>
      {items.length === 0 ? (
        <p>无</p>
      ) : (
        <ol>
          {items.map(item => (
            <li key={item}>{item}</li>
          ))}
        </ol>
      )}
    </article>
  )
}

function EvidenceChain({
  claims,
  evidenceItems,
}: {
  claims: Claim[]
  evidenceItems: EvidenceItem[]
}) {
  const rows = buildEvidenceChainRows(claims, evidenceItems)

  return (
    <article className="info-block evidence-chain">
      <span>Evidence Chain</span>
      {rows.length === 0 ? (
        <p>无</p>
      ) : (
        <ol className="claim-list">
          {rows.map(row => (
            <li className="claim-row" key={row.key}>
              <span className="source-chip">{row.sourceLabel}</span>
              <p>{row.text}</p>
              <span className={`verdict-badge ${row.tone}`}>{row.verdictLabel}</span>
            </li>
          ))}
        </ol>
      )}
    </article>
  )
}

function RiskBreakdown({
  factors,
  evidenceItems,
}: {
  factors: FactorScore[]
  evidenceItems: EvidenceItem[]
}) {
  return (
    <article className="info-block risk-breakdown">
      <span>Risk Breakdown</span>
      {factors.length === 0 ? (
        <p>无</p>
      ) : (
        <div className="factor-list">
          {factors.map(factor => (
            <div className="factor-row" key={factor.name}>
              <div>
                <strong>{factor.name}</strong>
                <p>
                  value {formatNumber(factor.value)} · weight {formatNumber(factor.weight)} ·
                  contribution {formatNumber(factor.contribution)}
                </p>
                <RiskFactorEvidence factor={factor} evidenceItems={evidenceItems} />
              </div>
              <div className="factor-meter">
                <span style={{ width: `${clampPercent(factor.contribution)}%` }} />
              </div>
            </div>
          ))}
        </div>
      )}
    </article>
  )
}

function RiskFactorEvidence({
  factor,
  evidenceItems,
}: {
  factor: FactorScore
  evidenceItems: EvidenceItem[]
}) {
  const rows = buildRiskFactorEvidenceRows(factor, evidenceItems)

  if (rows.length === 0) {
    return <small className="factor-empty">没有证据参考</small>
  }

  return (
    <div className="factor-evidence-list">
      {rows.map(row => (
        <div className="factor-evidence-row" key={row.key}>
          <span className="source-chip">{row.sourceLabel}</span>
          <span className={`verdict-badge ${row.tone}`}>{row.statusLabel}</span>
          <span>{row.detail}</span>
        </div>
      ))}
    </div>
  )
}

function ClaimEvidenceRefs({ refs }: { refs: string[] }) {
  if (refs.length === 0) {
    return <small>no evidence refs</small>
  }

  return (
    <div className="evidence-refs">
      {refs.map(ref => (
        <code key={ref}>{ref}</code>
      ))}
    </div>
  )
}

function formatPercent(value: number | null): string {
  if (value == null) return 'unknown'
  return `${Math.round(value * 100)}%`
}

function clampPercent(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value * 100)))
}

function formatNumber(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(2)
}

function formatLogTime(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}
