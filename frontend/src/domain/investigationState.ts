import type { Investigation } from '../types'

export type InvestigationUiStateKind =
  | 'loading'
  | 'empty'
  | 'error'
  | 'failed'
  | 'uncertain'
  | 'partial'
  | 'success'

export interface InvestigationUiState {
  kind: InvestigationUiStateKind
  title: string
  body: string
}

export function describeInvestigationState({
  loading,
  error,
  investigation,
}: {
  loading: boolean
  error: string | null
  investigation: Investigation | null
}): InvestigationUiState {
  if (loading) {
    return {
      kind: 'loading',
      title: '正在运行调查',
      body: '后端同步返回前保持页面稳定，不模拟虚假的 source fact。',
    }
  }

  if (error) {
    return {
      kind: 'error',
      title: '请求失败',
      body: error,
    }
  }

  if (!investigation) {
    return {
      kind: 'empty',
      title: '等待 IOC',
      body: '输入 IP 或域名并运行调查；页面不会使用模板中的假情报字段。',
    }
  }

  if (investigation.status === 'failed') {
    return {
      kind: 'failed',
      title: '调查失败',
      body: investigation.agentLogs.length > 0
        ? '后端返回 failed；日志已保留用于定位失败原因。'
        : '后端返回 failed，但没有日志记录。',
    }
  }

  if (investigation.status === 'uncertain') {
    return {
      kind: 'uncertain',
      title: '调查不确定',
      body: summarizeUncertainty(investigation),
    }
  }

  if (
    !investigation.report ||
    investigation.evidenceItems.length === 0 ||
    investigation.agentLogs.length === 0
  ) {
    return {
      kind: 'partial',
      title: '部分数据',
      body: summarizePartialData(investigation),
    }
  }

  return {
    kind: 'success',
    title: '调查完成',
    body: '后端返回 report、evidence 和 logs，可继续查看报告与 Source Inspector。',
  }
}

function summarizeUncertainty(investigation: Investigation): string {
  const report = investigation.report
  const parts = [
    report?.uncertainty_reason ? `reason: ${report.uncertainty_reason}` : null,
    report?.gaps.length ? `gaps: ${report.gaps.join('; ')}` : null,
    report?.failed_sources.length ? `failed sources: ${report.failed_sources.join(', ')}` : null,
    report?.missing_capabilities.length
      ? `missing capabilities: ${report.missing_capabilities.join(', ')}`
      : null,
  ].filter((part): part is string => Boolean(part))

  return parts.length > 0 ? parts.join(' · ') : '后端返回 uncertain，但没有提供额外不确定性字段。'
}

function summarizePartialData(investigation: Investigation): string {
  const missing = [
    !investigation.report ? 'report=null' : null,
    investigation.evidenceItems.length === 0 ? 'evidence=[]' : null,
    investigation.agentLogs.length === 0 ? 'logs=[]' : null,
  ].filter((item): item is string => Boolean(item))

  return `${missing.join('、')}；页面保留可用区域并显示空态。`
}
