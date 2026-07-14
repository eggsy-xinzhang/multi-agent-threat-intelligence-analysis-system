import test from 'node:test'
import assert from 'node:assert/strict'

import { describeInvestigationState } from '../src/domain/investigationState.ts'

function investigation(overrides = {}) {
  return {
    investigationId: 'inv-1',
    indicator: 'example.com',
    indicatorType: 'domain',
    status: 'completed',
    systemVerdict: 'unknown',
    confidence: null,
    riskScore: null,
    riskLevel: null,
    iterations: 1,
    stopReason: null,
    report: null,
    evidenceItems: [],
    agentLogs: [],
    sourceGroups: [],
    ...overrides,
  }
}

test('describes loading empty and api error states', () => {
  assert.equal(describeInvestigationState({ loading: true, error: null, investigation: null }).kind, 'loading')
  assert.equal(describeInvestigationState({ loading: false, error: null, investigation: null }).kind, 'empty')
  assert.equal(describeInvestigationState({ loading: false, error: '422 bad', investigation: null }).kind, 'error')
})

test('describes failed uncertain and partial data states', () => {
  assert.equal(
    describeInvestigationState({
      loading: false,
      error: null,
      investigation: investigation({ status: 'failed', agentLogs: [{ id: 'log-1' }] }),
    }).kind,
    'failed',
  )

  const uncertain = describeInvestigationState({
    loading: false,
    error: null,
    investigation: investigation({
      status: 'uncertain',
      report: {
        uncertainty_reason: 'inconclusive',
        gaps: ['No passive DNS.'],
        missing_capabilities: ['shodan'],
        failed_sources: ['otx'],
      },
    }),
  })
  assert.equal(uncertain.kind, 'uncertain')
  assert.match(uncertain.body, /inconclusive/)
  assert.match(uncertain.body, /No passive DNS/)

  assert.equal(
    describeInvestigationState({
      loading: false,
      error: null,
      investigation: investigation({ report: null, evidenceItems: [], agentLogs: [] }),
    }).kind,
    'partial',
  )
})

test('describes completed success when report evidence and logs are present', () => {
  assert.equal(
    describeInvestigationState({
      loading: false,
      error: null,
      investigation: investigation({
        report: { rationale: 'done' },
        evidenceItems: [{ id: 'ev-1' }],
        agentLogs: [{ id: 'log-1' }],
      }),
    }).kind,
    'success',
  )
})
