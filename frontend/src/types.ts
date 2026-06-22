export interface EvidenceNormalized {
  a_records: string[]
  ptr: string | null
  resolves: boolean
}

export interface Evidence {
  id: string
  investigation_id: string
  source: string
  raw_data: Record<string, unknown>
  normalized: EvidenceNormalized
  verdict: string
  error: string | null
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

export interface InvestigationResult {
  id: string
  indicator: string
  type: string
  status: string
  evidence: Evidence[]
  logs: AgentLog[]
}
