import type {
  ApiErrorBody,
  AuditReport,
  FastApiValidationErrorItem,
  HealthResponse,
  InvestigationResult,
  InvestigateRequest,
  JsonObject,
  ReportContent,
} from '../types'

const API_V1 = '/api/v1'
const INVESTIGATIONS_ENDPOINT = `${API_V1}/investigations`

export class ApiClientError extends Error {
  status: number
  body: unknown

  constructor(message: string, status: number, body: unknown) {
    super(message)
    this.name = 'ApiClientError'
    this.status = status
    this.body = body
  }
}

export function normalizeApiErrorMessage(body: unknown, status: number): string {
  const fallback = `Request failed with status ${status}`

  if (typeof body === 'string') {
    return body || fallback
  }

  if (!isRecord(body)) {
    return fallback
  }

  const detail = (body as ApiErrorBody).detail

  if (typeof detail === 'string') {
    return detail || fallback
  }

  if (Array.isArray(detail)) {
    const messages = detail
      .map(formatValidationErrorItem)
      .filter((message): message is string => Boolean(message))

    return messages.length > 0 ? messages.join('; ') : fallback
  }

  return fallback
}

export async function createInvestigation(
  input: string | JsonObject,
): Promise<InvestigationResult> {
  const body: InvestigateRequest =
    typeof input === 'string' ? { indicator: input } : { alert: input }

  return requestJson<InvestigationResult>(INVESTIGATIONS_ENDPOINT, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  })
}

export async function getInvestigation(id: string): Promise<InvestigationResult> {
  return requestJson<InvestigationResult>(
    `${INVESTIGATIONS_ENDPOINT}/${encodeURIComponent(id)}`,
  )
}

export async function getReport(id: string): Promise<ReportContent> {
  return requestJson<ReportContent>(
    `${INVESTIGATIONS_ENDPOINT}/${encodeURIComponent(id)}/report`,
  )
}

export async function getAuditReport(id: string): Promise<AuditReport> {
  return requestJson<AuditReport>(
    `${INVESTIGATIONS_ENDPOINT}/${encodeURIComponent(id)}/audit`,
  )
}

export async function getHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/health')
}

async function requestJson<T>(
  input: RequestInfo | URL,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers)
  headers.set('Accept', headers.get('Accept') ?? 'application/json')

  const response = await fetch(input, {
    ...init,
    headers,
  })
  const body = await readResponseBody(response)

  if (!response.ok) {
    throw new ApiClientError(
      normalizeApiErrorMessage(body, response.status),
      response.status,
      body,
    )
  }

  return body as T
}

async function readResponseBody(response: Response): Promise<unknown> {
  const text = await response.text()

  if (!text) {
    return null
  }

  try {
    return JSON.parse(text) as unknown
  } catch {
    return text
  }
}

function formatValidationErrorItem(
  item: FastApiValidationErrorItem | unknown,
): string | null {
  if (!isRecord(item) || typeof item.msg !== 'string') {
    return null
  }

  const loc = Array.isArray(item.loc)
    ? item.loc.filter(isStringOrNumber).join('.')
    : ''

  return loc ? `${loc}: ${item.msg}` : item.msg
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isStringOrNumber(value: unknown): value is string | number {
  return typeof value === 'string' || typeof value === 'number'
}
