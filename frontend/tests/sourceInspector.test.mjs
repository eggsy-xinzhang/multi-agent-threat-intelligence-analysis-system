import test from 'node:test'
import assert from 'node:assert/strict'

import {
  groundedClaimsForSource,
  jsonPreview,
} from '../src/domain/sourceInspector.ts'

const sourceGroup = {
  source: 'virustotal',
  status: 'flagged',
  evidence: [
    {
      evidenceId: 'ev-vt-1',
      rawData: { data: { attributes: { stats: { malicious: 3 } } } },
      normalized: { signal: { source_verdict: 'malicious' } },
    },
  ],
  logs: [],
  skipReason: null,
  label: 'VirusTotal',
}

const report = {
  evidence_claims: [
    { text: 'VT found malicious detections.', evidence_refs: ['ev-vt-1'] },
    { text: 'WHOIS identifies hosting provider.', evidence_refs: ['ev-whois-1'] },
  ],
}

test('groundedClaimsForSource returns claims backed by selected source evidence ids', () => {
  const claims = groundedClaimsForSource(sourceGroup, report)

  assert.equal(claims.length, 1)
  assert.equal(claims[0]?.text, 'VT found malicious detections.')
})

test('groundedClaimsForSource returns empty array when report or source is absent', () => {
  assert.deepEqual(groundedClaimsForSource(null, report), [])
  assert.deepEqual(groundedClaimsForSource(sourceGroup, null), [])
})

test('jsonPreview renders large JSON as stable pretty text', () => {
  const preview = jsonPreview(sourceGroup.evidence[0]?.rawData)

  assert.match(preview, /"malicious": 3/)
  assert.doesNotThrow(() => JSON.parse(preview))
})
