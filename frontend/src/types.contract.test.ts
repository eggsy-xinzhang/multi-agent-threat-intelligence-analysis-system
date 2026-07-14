import type {
  AgentLogEntry,
  Investigation,
  InvestigationResult,
  JsonObject,
  ReportContent,
  Source,
  SourceGroup,
  SourceSignalVerdict,
  SourceStatusForUi,
  SkipReason,
  Verdict,
} from './types'

type Equal<A, B> = (
  (<T>() => T extends A ? 1 : 2) extends
  (<T>() => T extends B ? 1 : 2) ? true : false
)

type Assert<T extends true> = T

export type TypeContractAssertions = [
  Assert<Equal<Verdict, 'malicious' | 'suspicious' | 'benign' | 'unknown'>>,
  Assert<
    Equal<
      SourceSignalVerdict,
      'malicious' | 'suspicious' | 'benign' | 'harmless' | 'unknown'
    >
  >,
  Assert<
    InvestigationResult extends {
      iterations: number
      stop_reason: string | null
      verdict: string | null
      confidence: number | null
      risk_score: number | null
      risk_level: string | null
      report: ReportContent | null
    } ? true : false
  >,
  Assert<
    AgentLogEntry extends {
      parsedDetail: JsonObject | null
      skipReason: SkipReason | null
    } ? true : false
  >,
  Assert<
    SourceGroup extends {
      source: Source
      status: SourceStatusForUi
    } ? true : false
  >,
  Assert<Investigation extends { sourceGroups: SourceGroup[] } ? true : false>,
]
