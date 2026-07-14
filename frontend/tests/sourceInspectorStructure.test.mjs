import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8')

test('Agent Lab includes Source Inspector v1 sections', () => {
  const requiredMarkers = [
    'source-inspector',
    'raw-data-viewer',
    'normalized-data-viewer',
    'source-logs',
    'grounded-claims',
    'chat-input-row',
    'disabled',
  ]

  for (const marker of requiredMarkers) {
    assert.match(appSource, new RegExp(marker), `missing ${marker}`)
  }
})

test('Agent Lab does not present sources as confirmed autonomous agents', () => {
  assert.doesNotMatch(appSource, /真实 agent/)
  assert.match(appSource, /mock-only/)
})
