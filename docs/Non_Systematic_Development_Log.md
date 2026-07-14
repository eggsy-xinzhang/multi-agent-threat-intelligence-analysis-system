# Non-Systematic Development Change Log

This document records user-requested implementation changes made outside the original
systematic staged task list. Each entry explains why the change was made, what changed,
what stayed intentionally unchanged, and how the change was verified.

## 2026-06-28 - Source-Level Evidence Chain Claims

### Purpose

The report Evidence Chain previously exposed low-level grounding ids and terse text such as
`source queried 'x': verdict=unknown`. The user wanted the report to show one readable
evidence-chain row per successful external OSINT source, similar to an analyst summary:
source label, source-level claim text, and a verdict badge.

### Design Decision

Keep the existing `Claim` schema:

- `Claim.text`
- `Claim.evidence_refs`

Do not add `source`, `verdict`, or display labels to the backend `Claim` model yet. The
frontend can resolve those display details by using `claim.evidence_refs` to find the
matching `Evidence` row, then reading `Evidence.source` and
`Evidence.normalized.signal.source_verdict`.

This avoids a backend contract migration while still hiding internal UUIDs from the main
report UI.

### Backend Changes

Added `backend/app/reasoning/evidence_claims.py`.

- Added `build_source_claims(summaries)`.
- It emits one `Claim` per successful source evidence.
- It skips errored evidence.
- Each claim remains grounded by exactly one real `evidence_id`.
- It creates source-specific readable text for:
  - DNS
  - WHOIS
  - AbuseIPDB
  - VirusTotal
  - AlienVault OTX
  - URLhaus

Updated `backend/app/reasoning/grounding.py`.

- `claim_floor()` now delegates to `build_source_claims()`.
- Existing callers continue to use `claim_floor()`.
- LLM claim validation, grounding checks, merge behavior, scoring, confidence, verdict, and
  report schema remain unchanged.

### Frontend Changes

Added `frontend/src/domain/evidenceChain.ts`.

- Added `buildEvidenceChainRows(claims, evidenceItems)`.
- It resolves:
  - source chip label from matching evidence source
  - verdict badge from `sourceSignalVerdict`
  - readable claim text from `Claim.text`
- It does not expose raw `evidence_refs` UUIDs in the main Evidence Chain rows.

Updated `frontend/src/App.tsx`.

- `EvidenceChain` now receives both `report.evidence_claims` and `investigation.evidenceItems`.
- It renders source chip + claim text + verdict badge.

Updated `frontend/src/App.css`.

- Added `.claim-row`, `.source-chip`, and `.verdict-badge` styles.

### Tests Added

Updated `backend/tests/test_reasoning_tools.py`.

- Added a test proving VirusTotal source claims summarize engine counts and categories in
  readable text.
- Added a test proving the builder emits one claim per successful source and skips errors.

Added `frontend/tests/evidenceChain.test.mjs`.

- Added tests proving claim rows resolve source labels and verdict labels without exposing
  evidence UUIDs.
- Added a missing-reference fallback test.

### Compatibility Notes

This change does not alter:

- `Claim` schema.
- `ReportContent` schema.
- database schema.
- API endpoint paths.
- scoring / confidence / verdict logic.
- LLM claim allowlist or grounding checks.

The main behavioral change is better deterministic text for `report.evidence_claims` and a
cleaner frontend presentation of those claims.

## 2026-06-28 - Query-Started Timeline Logs

### Purpose

After structured evidence observations were added, the log panel could show what each
source returned, but it still lacked a clear "agent is about to query this source" event.
The user wanted the timeline to look closer to an analyst console, where each source has
both an intent step and an observation step.

### Design Decision

Keep the same minimal compatibility boundary:

- Do not change the `AgentLog` schema.
- Keep `detail: str`.
- Do not add database columns.
- Do not change source execution, scoring, verdict, confidence, or report logic.
- Append `source_query_started` only after skip gates pass and immediately before the
  fetcher call.

This prevents disabled/no-key/no-fetcher sources from being displayed as if they were
actually queried.

### Backend Changes

Updated `backend/app/agents/log_events.py`.

- Added `source_query_started_payload(source, target, entity_type, derived_from)`.
- The payload includes:
  - `kind = source_query_started`
  - `source`
  - `target`
  - `title`
  - `summary`
  - `entity_type`
  - `entity_value`
  - `entity_role`
  - `derived_from`

Updated `backend/app/agents/executor.py`.

- After duplicate/disabled/no-key/no-fetcher skip checks pass, executor appends a
  `source_query_started` log.
- The log is written before `FETCHERS[source].fetch(...)`.
- Existing `queried`, `failed`, `skipped`, and `source_observed` behavior remains.

### Frontend Changes

Updated `frontend/src/domain/logPresentation.ts`.

- Added action label:
  - `source_query_started` -> `查询中`
- `formatLogDetail()` now recognizes `kind = source_query_started` and renders its
  `summary` instead of raw JSON.

### Tests Added

Updated `backend/tests/test_supervisor_nodes.py`.

- Added a test proving callable sources append `source_query_started`.
- The test also verifies that the new event appears before the legacy `queried` log.

Updated `frontend/tests/logPresentation.test.mjs`.

- Added a test proving `source_query_started` renders as readable text and does not expose
  raw JSON.
- Added an action-label assertion for `source_query_started`.

### Compatibility Notes

This change only adds rows to `logs[]`. It does not alter API schemas, database schemas,
source fetcher contracts, scoring, confidence, verdict, or report content.

## 2026-06-28 - Structured Evidence Timeline Logs

### Purpose

The frontend log panel could show execution steps, but it could not show a readable
evidence chain like "WHOIS returned X", "VirusTotal observed Y", or "Reasoning linked
claim Z to evidence ids". Backend `AgentLog.detail` only contained terse text such as
`dns ok: '1.2.3.4'`, while the actual facts lived separately in `Evidence` and `ReportContent`.

The goal of this change is to let the log panel display a readable investigation timeline
without moving business judgment into the frontend.

### Design Decision

Use the minimal compatible design:

- Do not change the `AgentLog` schema.
- Keep `detail: str`.
- Keep existing `queried`, `failed`, and `skipped` logs.
- Append new structured JSON logs for UI-friendly timeline events.
- Make frontend parsing best-effort: parse known JSON `kind` values, otherwise fall back to
  the raw text detail.

This keeps the API response shape and database schema stable.

### Backend Changes

Added `backend/app/agents/log_events.py`.

This helper builds compact log payloads:

- `source_observed_payload(evidence)` creates a UI-facing observation summary with:
  - `kind = source_observed`
  - `source`
  - `evidence_id`
  - `title`
  - `summary`
  - `source_verdict`
  - `source_score`
  - `entity_value`
  - `entity_type`
  - `entity_role`
- `grounded_claim_payload(claim)` creates a reasoning evidence-chain event with:
  - `kind = claim_grounded`
  - `claim`
  - `evidence_refs`

Updated `backend/app/agents/executor.py`.

- After a successful fetch is persisted as `Evidence`, executor still writes the old
  `queried` log.
- It now also appends a new `source_observed` log whose `detail` is JSON.
- Failed fetches still only write the existing `failed` log; no fake observation is created.

Updated `backend/app/agents/reasoning.py`.

- After `final_claims` are assembled into the report, reasoning appends one
  `claim_grounded` log per grounded claim.
- Each claim log references existing `evidence_refs`.
- Scoring, confidence, verdict, and report generation remain unchanged.

### Frontend Changes

Updated `frontend/src/domain/logPresentation.ts`.

- Added action labels:
  - `source_observed` -> `证据观察`
  - `claim_grounded` -> `证据链`
- `formatLogDetail()` now recognizes:
  - `kind = source_observed`: renders `title：summary`
  - `kind = claim_grounded`: renders `证据链：claim`
- Unknown JSON and plain text logs still fall back to `log.detail`.
- Skip logs continue to parse `skip_reason` and avoid showing raw JSON.

### Tests Added

Updated `backend/tests/test_supervisor_nodes.py`.

- Added a test proving executor appends `source_observed` logs while preserving the old
  `queried` logs.
- Added a test proving reasoning appends `claim_grounded` logs with evidence references.

Updated `frontend/tests/logPresentation.test.mjs`.

- Added a test proving structured evidence logs render as readable Chinese timeline text.
- Added action-label assertions for `source_observed` and `claim_grounded`.

### Verification

Targeted verification:

```bash
cd backend
uv run pytest tests/test_supervisor_nodes.py -q
```

Result:

```text
133 passed, 1 warning
```

```bash
cd frontend
node --test tests/logPresentation.test.mjs
```

Result:

```text
5 passed
```

### Compatibility Notes

This change does not alter:

- API endpoint paths.
- `InvestigationResult` schema.
- `AgentLog` schema.
- database schema.
- source fetcher behavior.
- scoring / confidence / verdict logic.
- report schema.

The only new behavior is additional log rows in `logs[]`.

### Follow-Up Options

If this pattern proves useful, a later non-minimal version can add a real
`AgentLog.payload: dict` field and a database `payload_json` column. That should be done
as a separate schema migration, not mixed into this minimal compatibility change.
