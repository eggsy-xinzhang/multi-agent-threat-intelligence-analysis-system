import type { EvidenceItem, FactorScore, JsonValue, Source, SourceSignalVerdict } from '../types'

export interface RiskFactorEvidenceRow {
  key: string
  sourceLabel: string
  statusLabel: string
  detail: string
  tone: SourceSignalVerdict | 'neutral'
}

const SOURCE_LABELS: Record<Source, string> = {
  dns: 'DNS',
  whois: 'WHOIS',
  abuseipdb: 'AbuseIPDB',
  urlhaus: 'URLhaus',
  virustotal: 'VirusTotal',
  otx: 'AlienVault OTX',
  shodan: 'Shodan',
}

const VERDICT_LABELS: Record<SourceSignalVerdict, string> = {
  malicious: '恶意',
  suspicious: '可疑',
  benign: '良性',
  harmless: '无害',
  unknown: '未知',
}

const ADVERSE_VERDICTS = new Set<SourceSignalVerdict>(['malicious', 'suspicious'])

type EvidenceForRisk = Pick<
  EvidenceItem,
  'evidenceId' | 'source' | 'sourceSignal' | 'sourceSignalVerdict' | 'normalized'
>

export function buildRiskFactorEvidenceRows(
  factor: FactorScore,
  evidenceItems: EvidenceForRisk[],
): RiskFactorEvidenceRow[] {
  return factor.evidence_refs.map(ref => {
    const evidence = evidenceItems.find(item => item.evidenceId === ref)
    if (!evidence) {
      return {
        key: `${factor.name}-${ref}`,
        sourceLabel: '未匹配证据',
        statusLabel: '缺失',
        detail: `后端引用 ${ref}，但当前响应里没有这条 evidence`,
        tone: 'neutral',
      }
    }

    const verdict = evidence.sourceSignalVerdict ?? 'unknown'

    return {
      key: `${factor.name}-${ref}`,
      sourceLabel: SOURCE_LABELS[evidence.source] ?? evidence.source,
      statusLabel: factorStatusLabel(factor, evidence),
      detail: evidenceDetail(evidence, verdict),
      tone: verdict,
    }
  })
}

function factorStatusLabel(factor: FactorScore, evidence: EvidenceForRisk): string {
  const score = evidence.sourceSignal?.source_score ?? 0
  const verdict = evidence.sourceSignalVerdict ?? 'unknown'

  if (factor.name === 'malicious_signal') {
    return score > 0 ? '计入贡献' : '未计入'
  }

  if (factor.name === 'recency') {
    return ADVERSE_VERDICTS.has(verdict) && evidence.sourceSignal?.signal_time
      ? '计入近期性'
      : '未计入'
  }

  if (factor.name === 'conflict_penalty') {
    return factor.value > 0 || factor.contribution < 0 ? '触发冲突' : '未触发冲突'
  }

  if (factor.name === 'infrastructure_context') {
    return '未启用'
  }

  return '证据参考'
}

function evidenceDetail(evidence: EvidenceForRisk, verdict: SourceSignalVerdict): string {
  const score = evidence.sourceSignal?.source_score
  const parts = [
    VERDICT_LABELS[verdict],
    `score ${formatNumber(score ?? 0)}`,
    sourceSpecificDetail(evidence),
  ].filter(Boolean)

  return parts.join(' · ')
}

function sourceSpecificDetail(evidence: EvidenceForRisk): string {
  if (evidence.source === 'virustotal') {
    const malicious = readNumber(evidence.normalized.malicious_engines)
    const total = readNumber(evidence.normalized.total_engines)
    if (malicious !== null && total !== null) {
      return `${malicious}/${total} 引擎标记`
    }
  }

  if (evidence.source === 'abuseipdb') {
    const reports = readNumber(evidence.normalized.total_reports)
    const usageType = readString(evidence.normalized.usage_type)
    const detail = reports !== null ? `${reports} 条举报` : ''
    return [detail, usageType].filter(Boolean).join('，')
  }

  if (evidence.source === 'urlhaus') {
    const urls = readNumber(evidence.normalized.url_count)
    const online = readNumber(evidence.normalized.online_count)
    if (urls !== null && online !== null) {
      return `${urls} 条 URLhaus 记录，${online} 条在线`
    }
  }

  if (evidence.source === 'otx') {
    const pulses = readNumber(evidence.normalized.pulse_count)
    if (pulses !== null) {
      return `${pulses} 个 OTX pulse`
    }
  }

  const categories = evidence.sourceSignal?.categories ?? []
  if (categories.length > 0) {
    return categories.slice(0, 3).join('，')
  }

  return ''
}

function readNumber(value: JsonValue | undefined): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function readString(value: JsonValue | undefined): string | null {
  return typeof value === 'string' && value.trim() ? value : null
}

function formatNumber(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(2)
}
