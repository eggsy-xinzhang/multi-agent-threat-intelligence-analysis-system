import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8')

test('report view includes all Task 6 sections', () => {
  const requiredMarkers = [
    'confidence-bar',
    'rationale-card',
    'evidence-chain',
    'risk-breakdown',
    'recommendations-list',
    'gaps-list',
    'audit-summary',
  ]

  for (const marker of requiredMarkers) {
    assert.match(appSource, new RegExp(marker), `missing ${marker}`)
  }
})

test('formal audit view exposes applicability and semantic-review status', () => {
  for (const field of ['report.checks', 'check.applicable', 'report.semantic_grounding_status']) {
    assert.match(appSource, new RegExp(field.replace('.', '\\.')), `missing ${field}`)
  }
})

test('report view is grounded in backend report fields', () => {
  const requiredFields = [
    'report.rationale',
    'report.evidence_claims',
    'report.risk_factors',
    'report.recommended_actions',
    'report.gaps',
  ]

  for (const field of requiredFields) {
    assert.match(appSource, new RegExp(field.replace('.', '\\.')), `missing ${field}`)
  }
})
