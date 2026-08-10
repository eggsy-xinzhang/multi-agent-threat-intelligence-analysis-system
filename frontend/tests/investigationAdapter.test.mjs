import test from 'node:test'
import assert from 'node:assert/strict'

import {
  adaptInvestigationResult,
  parseLogDetail,
} from '../src/adapters/investigation.ts'

const baseResult = {
  id: 'inv-1',
  indicator: '185.220.101.47',
  type: 'ip',
  status: 'completed',
  evidence: [],
  logs: [],
  iterations: 1,
  stop_reason: null,
  verdict: null,
  confidence: null,
  risk_score: null,
  risk_level: null,
  report: null,
}

function evidence(overrides = {}) {
  return {
    id: 'ev-1',
    investigation_id: 'inv-1',
    source: 'virustotal',
    raw_data: {},
    normalized: {
      signal: {
        source_score: 0.9,
        source_verdict: 'malicious',
        signal_time: null,
        categories: ['c2'],
      },
    },
    verdict: 'unknown',
    error: null,
    derived_from: null,
    fetched_at: '2026-01-01T00:00:00Z',
    ...overrides,
  }
}

function log(overrides = {}) {
  return {
    id: 'log-1',
    investigation_id: 'inv-1',
    step: 1,
    component: 'virustotal',
    action: 'queried',
    detail: 'ok',
    timestamp: '2026-01-01T00:00:01Z',
    ...overrides,
  }
}

test('adapter uses sourceSignalVerdict for source status and preserves evidence verdict as schema detail', () => {
  const investigation = adaptInvestigationResult({
    ...baseResult,
    evidence: [
      evidence({
        verdict: 'unknown',
        normalized: {
          signal: {
            source_score: 0.7,
            source_verdict: 'malicious',
            signal_time: null,
            categories: ['malware'],
          },
        },
      }),
      evidence({
        id: 'ev-2',
        source: 'urlhaus',
        normalized: {
          signal: {
            source_score: 0,
            source_verdict: 'harmless',
            signal_time: null,
            categories: [],
          },
        },
      }),
    ],
    logs: [log(), log({ id: 'log-2', component: 'urlhaus', action: 'queried' })],
  })

  const vtEvidence = investigation.evidenceItems.find(item => item.source === 'virustotal')
  const urlhausGroup = investigation.sourceGroups.find(group => group.source === 'urlhaus')
  const vtGroup = investigation.sourceGroups.find(group => group.source === 'virustotal')

  assert.equal(vtEvidence?.verdict, 'unknown')
  assert.equal(vtEvidence?.sourceSignalVerdict, 'malicious')
  assert.equal(vtGroup?.status, 'flagged')
  assert.equal(urlhausGroup?.status, 'done')
  assert.equal(urlhausGroup?.evidence[0]?.sourceSignalVerdict, 'harmless')
})

test('adapter parses skipped JSON detail and derives source status from skip_reason', () => {
  const investigation = adaptInvestigationResult({
    ...baseResult,
    logs: [
      log({
        component: 'shodan',
        action: 'skipped',
        detail: JSON.stringify({
          skip_reason: 'no_fetcher',
          detail: 'no fetcher registered',
        }),
      }),
    ],
  })

  assert.deepEqual(investigation.agentLogs[0]?.parsedDetail, {
    skip_reason: 'no_fetcher',
    detail: 'no fetcher registered',
  })
  assert.equal(investigation.agentLogs[0]?.skipReason, 'no_fetcher')
  assert.equal(
    investigation.sourceGroups.find(group => group.source === 'shodan')?.status,
    'not_implemented',
  )
})

test('adapter keeps malformed log detail readable and handles null report/scalars', () => {
  const investigation = adaptInvestigationResult({
    ...baseResult,
    evidence: [evidence({ source: 'dns', error: 'timeout', normalized: {} })],
    logs: [
      log({
        component: 'dns',
        action: 'failed',
        detail: '{"not valid"',
      }),
    ],
  })

  assert.equal(investigation.report, null)
  assert.equal(investigation.systemVerdict, null)
  assert.equal(investigation.agentLogs[0]?.parsedDetail, null)
  assert.equal(investigation.agentLogs[0]?.skipReason, null)
  assert.equal(investigation.sourceGroups.find(group => group.source === 'dns')?.status, 'failed')
})

test('adapter distinguishes no records, cache hits, and stale-cache degradation', () => {
  const reliability = (status, availability, fromCache, stale = false) => ({
    status,
    availability,
    target: 'example.com',
    from_cache: fromCache,
    cache_stale: stale,
    attempts: fromCache && !stale ? 0 : 1,
    timeout_seconds: 5,
    error_kind: stale ? 'timeout' : null,
    detail: stale ? 'live timeout' : null,
  })
  const investigation = adaptInvestigationResult({
    ...baseResult,
    evidence: [
      evidence({
        id: 'ev-dns',
        source: 'dns',
        normalized: {
          record_status: 'no_records',
          _reliability: reliability('no_records', 'available', false),
        },
      }),
      evidence({
        id: 'ev-whois',
        source: 'whois',
        normalized: {
          record_status: 'records_found',
          _reliability: reliability('records_found', 'available', true),
        },
      }),
      evidence({
        id: 'ev-otx',
        source: 'otx',
        normalized: {
          record_status: 'records_found',
          _reliability: reliability('records_found', 'degraded', true, true),
        },
      }),
    ],
    logs: [
      log({ id: 'l-dns', component: 'dns' }),
      log({ id: 'l-whois', component: 'whois' }),
      log({ id: 'l-otx', component: 'otx' }),
    ],
  })

  assert.equal(investigation.sourceGroups.find(group => group.source === 'dns')?.status, 'no_records')
  assert.equal(investigation.sourceGroups.find(group => group.source === 'whois')?.status, 'cached')
  assert.equal(investigation.sourceGroups.find(group => group.source === 'otx')?.status, 'degraded')
})

test('adapter falls back to report scalar fields when top-level scalar mirrors are null', () => {
  const investigation = adaptInvestigationResult({
    ...baseResult,
    verdict: null,
    confidence: null,
    risk_score: null,
    risk_level: null,
    report: {
      verdict: 'suspicious',
      confidence: 0.72,
      risk_score: 58,
      risk_level: 'medium',
      risk_factors: [],
      evidence_claims: [],
      evidence_refs: [],
      gaps: [],
      recommended_actions: [],
      rationale: 'mixed signals',
      uncertainty_reason: null,
      successful_sources: [],
      failed_sources: [],
      missing_capabilities: [],
    },
  })

  assert.equal(investigation.systemVerdict, 'suspicious')
  assert.equal(investigation.confidence, 0.72)
  assert.equal(investigation.riskScore, 58)
  assert.equal(investigation.riskLevel, 'medium')
})

test('adapter preserves report detail fields for report view rendering', () => {
  const investigation = adaptInvestigationResult({
    ...baseResult,
    report: {
      verdict: 'malicious',
      confidence: 0.91,
      risk_score: 86,
      risk_level: 'high',
      risk_factors: [
        {
          name: 'source consensus',
          value: 0.8,
          weight: 0.5,
          contribution: 0.4,
          evidence_refs: ['ev-1'],
        },
      ],
      evidence_claims: [
        {
          text: 'VirusTotal reports malicious detections.',
          evidence_refs: ['ev-1'],
        },
      ],
      evidence_refs: ['ev-1'],
      gaps: ['No passive DNS history available.'],
      recommended_actions: ['Check SIEM for recent communication.'],
      rationale: 'Multiple source signals are adverse.',
      uncertainty_reason: null,
      successful_sources: ['virustotal'],
      failed_sources: [],
      missing_capabilities: [],
    },
  })

  assert.equal(investigation.report?.evidence_claims[0]?.text, 'VirusTotal reports malicious detections.')
  assert.equal(investigation.report?.risk_factors[0]?.name, 'source consensus')
  assert.deepEqual(investigation.report?.recommended_actions, ['Check SIEM for recent communication.'])
  assert.deepEqual(investigation.report?.gaps, ['No passive DNS history available.'])
})

test('parseLogDetail returns structured JSON only when detail is a JSON object', () => {
  assert.deepEqual(parseLogDetail('{"skip_reason":"disabled","detail":"off"}'), {
    skip_reason: 'disabled',
    detail: 'off',
  })
  assert.equal(parseLogDetail('[1,2,3]'), null)
  assert.equal(parseLogDetail('plain text'), null)
})
