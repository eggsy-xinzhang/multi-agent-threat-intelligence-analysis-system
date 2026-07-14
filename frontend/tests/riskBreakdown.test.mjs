import test from 'node:test'
import assert from 'node:assert/strict'

import {
  buildRiskFactorEvidenceRows,
} from '../src/domain/riskBreakdown.ts'

const evidenceItems = [
  {
    evidenceId: 'ev-abuse',
    source: 'abuseipdb',
    sourceSignal: {
      source_score: 0.04,
      source_verdict: 'suspicious',
      signal_time: '2026-07-08T12:41:20+00:00',
      categories: ['ddos_attack', 'exploited_host'],
    },
    sourceSignalVerdict: 'suspicious',
    normalized: {
      total_reports: 1,
      usage_type: 'Fixed Line ISP',
    },
  },
  {
    evidenceId: 'ev-vt',
    source: 'virustotal',
    sourceSignal: {
      source_score: 0,
      source_verdict: 'unknown',
      signal_time: '2023-10-05T09:46:51+00:00',
      categories: [],
    },
    sourceSignalVerdict: 'unknown',
    normalized: {
      malicious_engines: 0,
      suspicious_engines: 0,
      total_engines: 91,
    },
  },
  {
    evidenceId: 'ev-urlhaus',
    source: 'urlhaus',
    sourceSignal: {
      source_score: 0,
      source_verdict: 'unknown',
      signal_time: null,
      categories: [],
    },
    sourceSignalVerdict: 'unknown',
    normalized: {
      url_count: 0,
      online_count: 0,
    },
  },
  {
    evidenceId: 'ev-otx',
    source: 'otx',
    sourceSignal: {
      source_score: 0,
      source_verdict: 'unknown',
      signal_time: null,
      categories: [],
    },
    sourceSignalVerdict: 'unknown',
    normalized: {
      pulse_count: 0,
    },
  },
]

test('buildRiskFactorEvidenceRows replaces evidence ids with source-derived details', () => {
  const rows = buildRiskFactorEvidenceRows(
    {
      name: 'malicious_signal',
      value: 0.032,
      weight: 0.7857,
      contribution: 0.025,
      evidence_refs: ['ev-abuse', 'ev-vt', 'ev-urlhaus', 'ev-otx'],
    },
    evidenceItems,
  )

  assert.equal(rows.length, 4)
  assert.equal(rows[0]?.sourceLabel, 'AbuseIPDB')
  assert.equal(rows[0]?.statusLabel, '计入贡献')
  assert.match(rows[0]?.detail ?? '', /可疑/)
  assert.match(rows[0]?.detail ?? '', /score 0.04/)
  assert.match(rows[0]?.detail ?? '', /1 条举报/)
  assert.equal(rows[1]?.sourceLabel, 'VirusTotal')
  assert.equal(rows[1]?.statusLabel, '未计入')
  assert.match(rows[1]?.detail ?? '', /0\/91 引擎标记/)
  assert.equal(rows[2]?.detail, '未知 · score 0 · 0 条 URLhaus 记录，0 条在线')
  assert.equal(rows[3]?.detail, '未知 · score 0 · 0 个 OTX pulse')
  assert.doesNotMatch(rows.map(row => row.detail).join(' '), /ev-/)
})

test('buildRiskFactorEvidenceRows explains zero conflict penalty without implying conflict evidence', () => {
  const rows = buildRiskFactorEvidenceRows(
    {
      name: 'conflict_penalty',
      value: 0,
      weight: 0.1,
      contribution: -0,
      evidence_refs: ['ev-abuse', 'ev-vt'],
    },
    evidenceItems,
  )

  assert.equal(rows[0]?.statusLabel, '未触发冲突')
  assert.equal(rows[1]?.statusLabel, '未触发冲突')
})

test('buildRiskFactorEvidenceRows keeps an explicit missing marker for ghost refs', () => {
  const rows = buildRiskFactorEvidenceRows(
    {
      name: 'recency',
      value: 1,
      weight: 0.2143,
      contribution: 0.2143,
      evidence_refs: ['ghost-ref'],
    },
    evidenceItems,
  )

  assert.equal(rows[0]?.sourceLabel, '未匹配证据')
  assert.equal(rows[0]?.detail, '后端引用 ghost-ref，但当前响应里没有这条 evidence')
})
