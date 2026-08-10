import test from 'node:test'
import assert from 'node:assert/strict'

import { describeAlertInput } from '../src/domain/alert.ts'

test('accepts a complete JSON object including a zero-IOC alert', () => {
  const state = describeAlertInput('{"agent":{"ip":"10.0.0.1"}}')
  assert.equal(state.canSubmit, true)
  assert.deepEqual(state.alert, { agent: { ip: '10.0.0.1' } })
})

test('rejects malformed JSON and non-object roots', () => {
  assert.equal(describeAlertInput('{bad').canSubmit, false)
  assert.equal(describeAlertInput('[{"dst_ip":"8.8.8.8"}]').canSubmit, false)
  assert.equal(describeAlertInput('').canSubmit, false)
})
