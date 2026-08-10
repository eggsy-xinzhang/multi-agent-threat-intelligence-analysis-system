import test from 'node:test'
import assert from 'node:assert/strict'

import {
  describeIndicatorInput,
  normalizeIndicatorInput,
} from '../src/domain/indicator.ts'

test('normalizes input by trimming only', () => {
  assert.equal(normalizeIndicatorInput('  2001:db8::1  '), '2001:db8::1')
})

test('allows IPv4 IPv6 and domain indicators without blocking legal IPv6', () => {
  for (const value of ['8.8.8.8', '2001:db8::1', 'example.com']) {
    const state = describeIndicatorInput(value)
    assert.equal(state.canSubmit, true)
    assert.equal(state.kind, 'ip_or_domain')
    assert.equal(state.tone, 'confirmed')
  }
})

test('marks URL and hash inputs as confirmed', () => {
  const samples = [
    ['https://example.com/path', 'url'],
    ['44d88612fea8a8f36de82e1278abb02f', 'hash'],
  ]

  for (const [value, kind] of samples) {
    const state = describeIndicatorInput(value)
    assert.equal(state.canSubmit, true)
    assert.equal(state.kind, kind)
    assert.equal(state.tone, 'confirmed')
  }
})

test('keeps alert-like text submit-capable but directs users to complete alert mode', () => {
  const state = describeIndicatorInput('alert:suspicious-login')
  assert.equal(state.canSubmit, true)
  assert.equal(state.kind, 'alert')
  assert.equal(state.tone, 'warning')
})

test('blocks only empty input and leaves unknown formats to backend validation', () => {
  assert.equal(describeIndicatorInput('   ').canSubmit, false)

  const unknown = describeIndicatorInput('not a normal indicator')
  assert.equal(unknown.canSubmit, true)
  assert.equal(unknown.kind, 'backend_validated')
  assert.equal(unknown.tone, 'info')
})
