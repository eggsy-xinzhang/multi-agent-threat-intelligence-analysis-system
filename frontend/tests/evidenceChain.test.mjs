import test from 'node:test'
import assert from 'node:assert/strict'

import {
  buildEvidenceChainRows,
} from '../src/domain/evidenceChain.ts'

const evidenceItems = [
  {
    evidenceId: 'ev-vt-1',
    source: 'virustotal',
    sourceSignalVerdict: 'malicious',
  },
  {
    evidenceId: 'ev-whois-1',
    source: 'whois',
    sourceSignalVerdict: 'unknown',
  },
]

test('buildEvidenceChainRows resolves source labels and verdicts without exposing ids', () => {
  const rows = buildEvidenceChainRows(
    [
      {
        text: '93 个检测引擎中 62 个标记该指标。',
        evidence_refs: ['ev-vt-1'],
      },
      {
        text: 'WHOIS 显示该地址归属 Example ISP。',
        evidence_refs: ['ev-whois-1'],
      },
    ],
    evidenceItems,
  )

  assert.equal(rows.length, 2)
  assert.equal(rows[0]?.sourceLabel, 'VirusTotal')
  assert.equal(rows[0]?.verdictLabel, '恶意')
  assert.equal(rows[0]?.tone, 'malicious')
  assert.equal(rows[0]?.text, '93 个检测引擎中 62 个标记该指标。')
  assert.doesNotMatch(rows.map(row => row.text).join(' '), /ev-vt-1/)
  assert.equal(rows[1]?.sourceLabel, 'WHOIS')
  assert.equal(rows[1]?.verdictLabel, '未知')
})

test('buildEvidenceChainRows handles missing evidence refs as unmatched claims', () => {
  const rows = buildEvidenceChainRows(
    [{ text: '无法匹配证据的 claim。', evidence_refs: ['ghost'] }],
    evidenceItems,
  )

  assert.equal(rows[0]?.sourceLabel, '未匹配证据')
  assert.equal(rows[0]?.verdictLabel, '未知')
  assert.equal(rows[0]?.tone, 'unknown')
})
