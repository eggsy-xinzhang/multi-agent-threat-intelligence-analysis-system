import type { Claim, EvidenceItem, SourceSignalVerdict } from '../types'

export interface EvidenceChainRow {
  key: string
  text: string
  sourceLabel: string
  verdictLabel: string
  tone: SourceSignalVerdict
}

const SOURCE_LABELS: Record<string, string> = {
  dns: 'DNS',
  whois: 'WHOIS',
  abuseipdb: 'AbuseIPDB',
  urlhaus: 'URLhaus',
  virustotal: 'VirusTotal',
  otx: 'OTX',
  shodan: 'Shodan',
}

const VERDICT_LABELS: Record<SourceSignalVerdict, string> = {
  malicious: '恶意',
  suspicious: '可疑',
  benign: '良性',
  harmless: '无害',
  unknown: '未知',
}

export function buildEvidenceChainRows(
  claims: Claim[],
  evidenceItems: Array<Pick<EvidenceItem, 'evidenceId' | 'source' | 'sourceSignalVerdict'>>,
): EvidenceChainRow[] {
  return claims.map(claim => {
    const evidence = evidenceItems.find(item =>
      claim.evidence_refs.includes(item.evidenceId),
    )
    const verdict = evidence?.sourceSignalVerdict ?? 'unknown'

    return {
      key: `${claim.text}-${claim.evidence_refs.join(',')}`,
      text: claim.text,
      sourceLabel: evidence ? SOURCE_LABELS[evidence.source] ?? evidence.source : '未匹配证据',
      verdictLabel: VERDICT_LABELS[verdict],
      tone: verdict,
    }
  })
}
