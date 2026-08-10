# OSINT Agent

Agentic threat intelligence analysis system. Input: one IOC (IP / domain / HTTP(S) URL / hash) or one complete JSON alert. Alerts are deterministically converted to zero or more public IOCs before the Orchestrator plans source queries. Output: an auditable multi-source evidence report.

External-source failures are handled by a deterministic reliability layer: configured
timeouts, bounded retries, continuation to alternative sources, SQLite TTL caching, and
explicit `records_found` / `no_records` / `tool_unavailable` statuses. Reports preserve
coverage limitations instead of treating an unavailable API as a negative lookup.
The configured deadline is propagated into DNS, WHOIS/RDAP, and HTTP transports. Stale
cache fallback is context-only: it is visibly marked `degraded` and is excluded from risk
scoring, confidence, early-stop, benign gates, and evidence-backed claims. Cache keys and
offline snapshots carry a per-adapter `request_version` so response-shape changes cannot
silently reuse incompatible data.

## Prerequisites

| Tool | Version | Install |
|---|---|---|
| Python | 3.11+ | https://www.python.org |
| uv | latest | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| Node.js | 18+ | https://nodejs.org |

## Setup

```bash
# 1. Clone
git clone https://github.com/<your-username>/OSINT_Agent.git
cd OSINT_Agent

# 2. Backend dependencies
cd backend
uv sync

# 3. Frontend dependencies
cd ../frontend
npm install
```

## Run

Open two terminals:

**Terminal 1 — Backend (port 8000):**
```bash
cd backend
uv run uvicorn app.api.main:app --reload
```

**Terminal 2 — Frontend (port 5173):**
```bash
cd frontend
npm run dev
```

Then open **http://localhost:5173** in your browser.

The API accepts exactly one input form:

```json
{"indicator":"8.8.8.8"}
```

```json
{"alert":{"src_ip":"10.0.0.5","dst_ip":"8.8.8.8","domain":"example.org"}}
```

An alert with no public IOC is a valid investigation and returns `uncertain` with
`stop_reason=no_actionable_ioc`; it does not call external OSINT tools.

## Development

```bash
# Backend type check + tests
cd backend
uv run pyright app
uv run pytest

# Frontend type check
cd frontend
npm run typecheck
```
