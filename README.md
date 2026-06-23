# OSINT Agent

Agentic threat intelligence analysis system. Input: one indicator (IP / domain). Output: multi-source evidence report.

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
