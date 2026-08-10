import type { JsonObject } from '../types'

export interface AlertInputState {
  alert: JsonObject | null
  canSubmit: boolean
  tone: 'muted' | 'confirmed' | 'warning'
  message: string
}

export function describeAlertInput(value: string): AlertInputState {
  const normalized = value.trim()
  if (!normalized) {
    return {
      alert: null,
      canSubmit: false,
      tone: 'muted',
      message: '请粘贴一个完整的 JSON alert；alert 可以包含 0 个或多个 IOC。',
    }
  }
  try {
    const parsed = JSON.parse(normalized) as unknown
    if (!isObject(parsed)) {
      return {
        alert: null,
        canSubmit: false,
        tone: 'warning',
        message: 'Alert 顶层必须是 JSON object。',
      }
    }
    return {
      alert: parsed,
      canSubmit: true,
      tone: 'confirmed',
      message: 'JSON alert 格式有效；后端将确定性提取、归一化并去重 IOC。',
    }
  } catch {
    return {
      alert: null,
      canSubmit: false,
      tone: 'warning',
      message: 'JSON 格式无效，请检查引号、逗号和括号。',
    }
  }
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}
