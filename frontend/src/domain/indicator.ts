export type IndicatorInputKind =
  | 'empty'
  | 'ip_or_domain'
  | 'url'
  | 'hash'
  | 'alert'
  | 'backend_validated'

export type IndicatorInputTone = 'muted' | 'confirmed' | 'warning' | 'info'

export interface IndicatorInputState {
  value: string
  kind: IndicatorInputKind
  tone: IndicatorInputTone
  canSubmit: boolean
  message: string
}

const HASH_PATTERN = /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/
const IPV4_PATTERN =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
const DOMAIN_PATTERN =
  /^(?=.{1,253}$)(?!-)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$/
const IPV6_CANDIDATE_PATTERN = /^[a-fA-F0-9:]+$/

export function normalizeIndicatorInput(value: string): string {
  return value.trim()
}

export function describeIndicatorInput(value: string): IndicatorInputState {
  const normalized = normalizeIndicatorInput(value)

  if (!normalized) {
    return {
      value: normalized,
      kind: 'empty',
      tone: 'muted',
      canSubmit: false,
      message: '请输入 IP 或域名；空输入不会发送到后端。',
    }
  }

  if (isConfirmedIpOrDomain(normalized)) {
    return {
      value: normalized,
      kind: 'ip_or_domain',
      tone: 'confirmed',
      canSubmit: true,
      message: 'IP 或域名已在当前后端 contract 中支持。',
    }
  }

  if (isUrlLike(normalized)) {
    return {
      value: normalized,
      kind: 'url',
      tone: 'confirmed',
      canSubmit: true,
      message: 'URL 已在当前后端 contract 中支持（URLHaus 精确匹配 + 主机下钻）。',
    }
  }

  if (HASH_PATTERN.test(normalized)) {
    return {
      value: normalized,
      kind: 'hash',
      tone: 'confirmed',
      canSubmit: true,
      message: 'Hash 格式已支持；若当前 source registry 无对应来源，结果会明确标为不确定。',
    }
  }

  if (normalized.toLowerCase().startsWith('alert:')) {
    return unconfirmedState(normalized, 'alert', 'Alert 当前未 confirmed，将由后端校验并返回结果。')
  }

  return {
    value: normalized,
    kind: 'backend_validated',
    tone: 'info',
    canSubmit: true,
    message: '格式提示不阻拦提交；若后端不支持，会展示 422 详情。',
  }
}

function isConfirmedIpOrDomain(value: string): boolean {
  return IPV4_PATTERN.test(value) || isIpv6Candidate(value) || DOMAIN_PATTERN.test(value)
}

function isIpv6Candidate(value: string): boolean {
  return value.includes(':') && IPV6_CANDIDATE_PATTERN.test(value)
}

function isUrlLike(value: string): boolean {
  return /^https?:\/\//i.test(value) || /^[a-z][a-z0-9+.-]*:\/\//i.test(value)
}

function unconfirmedState(
  value: string,
  kind: 'url' | 'hash' | 'alert',
  message: string,
): IndicatorInputState {
  return {
    value,
    kind,
    tone: 'warning',
    canSubmit: true,
    message,
  }
}
