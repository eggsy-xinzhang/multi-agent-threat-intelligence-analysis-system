import { useState } from 'react'
import type { ReactNode } from 'react'
import type { Evidence, InvestigationResult } from './types'

export default function App() {
  const [indicator, setIndicator] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<InvestigationResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  async function handleRun() {
    if (!indicator.trim()) return
    setLoading(true)
    setResult(null)
    setError(null)
    try {
      const resp = await fetch('/api/v1/investigations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicator: indicator.trim() }),
      })
      if (!resp.ok) {
        const data = await resp.json() as { detail: string }
        throw new Error(data.detail ?? `HTTP ${resp.status}`)
      }
      setResult(await resp.json() as InvestigationResult)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{ maxWidth: 800, margin: '0 auto', padding: '2rem', fontFamily: 'monospace' }}>
      <h1 style={{ marginBottom: '1.5rem' }}>OSINT Agent</h1>

      <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1.5rem' }}>
        <input
          type="text"
          value={indicator}
          onChange={e => setIndicator(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter') void handleRun() }}
          placeholder="IP or domain — e.g. example.com"
          disabled={loading}
          style={{ flex: 1, padding: '0.5rem', fontSize: '1rem' }}
        />
        <button
          onClick={() => void handleRun()}
          disabled={loading || !indicator.trim()}
          style={{ padding: '0.5rem 1.25rem' }}
        >
          {loading ? 'Running…' : 'Run'}
        </button>
      </div>

      {error && <p style={{ color: 'red' }}>Error: {error}</p>}

      {result && <Report result={result} />}
    </div>
  )
}

function Report({ result }: { result: InvestigationResult }) {
  return (
    <div>
      <h2>
        {result.indicator}{' '}
        <span style={{ fontSize: '0.8em', color: '#666' }}>
          [{result.type}] — {result.status}
        </span>
      </h2>

      {/* L3 will fill this section */}
      <Section title="Threat Summary">
        <Placeholder>Summary available in L3.</Placeholder>
      </Section>

      <Section title="Evidence">
        {result.evidence.length === 0
          ? <p>No evidence collected.</p>
          : result.evidence.map(ev => <EvidenceCard key={ev.id} ev={ev} />)}
      </Section>

      {/* L3 will fill this section */}
      <Section title="Evidence Chain">
        <Placeholder>Evidence chain available in L3.</Placeholder>
      </Section>

      <Section title="Agent Log">
        {result.logs.length === 0
          ? <p>No log entries.</p>
          : (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85em' }}>
              <thead>
                <tr>
                  {['Step', 'Component', 'Action', 'Detail'].map(h => (
                    <th
                      key={h}
                      style={{ textAlign: 'left', borderBottom: '1px solid #ccc', padding: '0.25rem 0.5rem' }}
                    >
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {result.logs.map(log => (
                  <tr key={log.id}>
                    <td style={{ padding: '0.25rem 0.5rem' }}>{log.step}</td>
                    <td style={{ padding: '0.25rem 0.5rem' }}>{log.component}</td>
                    <td style={{ padding: '0.25rem 0.5rem' }}>{log.action}</td>
                    <td style={{ padding: '0.25rem 0.5rem' }}>{log.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
      </Section>
    </div>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div style={{ marginBottom: '1.5rem' }}>
      <h3 style={{ borderBottom: '1px solid #eee', paddingBottom: '0.25rem', marginBottom: '0.75rem' }}>
        {title}
      </h3>
      {children}
    </div>
  )
}

function Placeholder({ children }: { children: ReactNode }) {
  return (
    <div style={{ color: '#999', padding: '0.5rem 0.75rem', border: '1px dashed #ccc', borderRadius: 4 }}>
      {children}
    </div>
  )
}

function SignalFields({ signal }: { signal: Record<string, unknown> | undefined }) {
  if (!signal) return null
  const cats = signal.categories as string[] | undefined
  const score = signal.source_score as number | null | undefined
  if (!cats?.length && score == null) return null
  return (
    <>
      {cats && cats.length > 0 && (
        <div><span style={{ color: '#555' }}>categories:</span>{' '}{cats.join(', ')}</div>
      )}
      {score != null && (
        <div><span style={{ color: '#555' }}>score:</span>{' '}{score}</div>
      )}
    </>
  )
}

function EvidenceCard({ ev }: { ev: Evidence }) {
  const { source, verdict, error, normalized, derived_from } = ev
  return (
    <div style={{ border: '1px solid #ddd', borderRadius: 4, padding: '0.75rem', marginBottom: '0.5rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.25rem' }}>
        <span>
          <strong>{source.toUpperCase()}</strong>
          {derived_from && (
            <span style={{ marginLeft: '0.5rem', fontSize: '0.8em', color: '#888', fontStyle: 'italic' }}>
              pivot ← {derived_from}
            </span>
          )}
        </span>
        <span style={{ color: '#666' }}>{verdict}</span>
      </div>
      {error
        ? <p style={{ color: 'red', margin: 0 }}>{error}</p>
        : (
          <div style={{ fontSize: '0.85em' }}>
            {Object.entries(normalized)
              .filter(([k]) => k !== 'signal')
              .map(([k, v]) => (
                <div key={k}>
                  <span style={{ color: '#555' }}>{k}:</span>{' '}
                  {Array.isArray(v)
                    ? (v.length > 0 ? (v as unknown[]).map(String).join(', ') : <span style={{ color: '#999' }}>—</span>)
                    : v === null || v === undefined
                      ? <span style={{ color: '#999' }}>—</span>
                      : String(v)}
                </div>
              ))}
            <SignalFields signal={normalized.signal as Record<string, unknown> | undefined} />
          </div>
        )}
    </div>
  )
}
