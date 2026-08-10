import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8')
const cssSource = readFileSync(new URL('../src/App.css', import.meta.url), 'utf8')

test('AppShell exposes the required dashboard regions', () => {
  const requiredMarkers = [
    'app-shell',
    'topbar',
    'nav-tab',
    'ioc-input-band',
    'agent-log-panel',
    'source-strip',
    'report-workspace',
    'agent-lab',
  ]

  for (const marker of requiredMarkers) {
    assert.match(appSource, new RegExp(marker), `missing ${marker}`)
  }
})

test('AppShell theme uses dark operational dashboard tokens', () => {
  const requiredTokens = [
    '--surface-base',
    '--surface-panel',
    '--accent-teal',
    '--risk-red',
    '--risk-amber',
    '--status-blue',
  ]

  for (const token of requiredTokens) {
    assert.match(cssSource, new RegExp(token), `missing ${token}`)
  }
})

test('complete Alert is the default real input and supports JSON file import', () => {
  assert.match(appSource, /useState<InputMode>\('alert'\)/)
  assert.match(appSource, /placeholder="Enter an alert"/)
  assert.match(appSource, /accept="\.json,application\/json"/)
  assert.match(appSource, /Enter an IP, domain, URL, or file hash/)
})
