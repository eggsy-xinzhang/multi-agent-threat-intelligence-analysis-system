import {
  ApiClientError,
  createInvestigation,
  getHealth,
  getInvestigation,
  getReport,
  normalizeApiErrorMessage,
} from './investigations'
import type {
  HealthResponse,
  InvestigationResult,
  JsonObject,
  ReportContent,
} from '../types'

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <
  T,
>() => T extends B ? 1 : 2
  ? true
  : false

type Assert<T extends true> = T

type ApiClientContractAssertions = [
  Assert<Equal<Parameters<typeof createInvestigation>, [string | JsonObject]>>,
  Assert<Equal<ReturnType<typeof createInvestigation>, Promise<InvestigationResult>>>,
  Assert<Equal<Parameters<typeof getInvestigation>, [string]>>,
  Assert<Equal<ReturnType<typeof getInvestigation>, Promise<InvestigationResult>>>,
  Assert<Equal<Parameters<typeof getReport>, [string]>>,
  Assert<Equal<ReturnType<typeof getReport>, Promise<ReportContent>>>,
  Assert<Equal<Parameters<typeof getHealth>, []>>,
  Assert<Equal<ReturnType<typeof getHealth>, Promise<HealthResponse>>>,
  Assert<Equal<Parameters<typeof normalizeApiErrorMessage>, [unknown, number]>>,
  Assert<Equal<ReturnType<typeof normalizeApiErrorMessage>, string>>,
  Assert<ApiClientError extends Error ? true : false>,
]

export const apiClientContract = {
  createInvestigation,
  getHealth,
  getInvestigation,
  getReport,
  normalizeApiErrorMessage,
} satisfies {
  createInvestigation: (input: string | JsonObject) => Promise<InvestigationResult>
  getHealth: () => Promise<HealthResponse>
  getInvestigation: (id: string) => Promise<InvestigationResult>
  getReport: (id: string) => Promise<ReportContent>
  normalizeApiErrorMessage: (body: unknown, status: number) => string
}

void (null as unknown as ApiClientContractAssertions)
