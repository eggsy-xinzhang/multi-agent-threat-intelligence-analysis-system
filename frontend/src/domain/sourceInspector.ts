import type { Claim, Report, SourceGroup } from '../types'

export function groundedClaimsForSource(
  sourceGroup: Pick<SourceGroup, 'evidence'> | null,
  report: Pick<Report, 'evidence_claims'> | null,
): Claim[] {
  if (!sourceGroup || !report) {
    return []
  }

  const evidenceIds = new Set(sourceGroup.evidence.map(item => item.evidenceId))

  return report.evidence_claims.filter(claim =>
    claim.evidence_refs.some(ref => evidenceIds.has(ref)),
  )
}

export function jsonPreview(value: unknown): string {
  return JSON.stringify(value ?? {}, null, 2)
}
