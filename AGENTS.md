# AGENTS.md

## 1. Project Positioning

Agentic AI threat intelligence analysis system: one raw indicator goes through a 3-agent supervisor loop to collect OSINT evidence, reason over it, and produce an explainable structured report.

The Goal and 7-layer Workflow in `docs/00_最终系统设计文档.md` §0.0 are the project INVARIANT. The 3-agent decomposition and the exact Orchestrator/Executor/Reasoning boundaries are the current best HYPOTHESIS serving that goal — not the goal itself — and may be revised if development evidence shows a boundary is wrong (the architecture already changed once: single-agent → 3-agent). When proposing a structural change, justify it against §0.0: it must keep the §2 hard constraints, stay auditable, and remain distinguishable from the B1 fixed pipeline so RQ1–3 still have an answer. Do not silently drift the agent boundaries — surface the proposal and log open boundary questions in `docs/待定决策清单.md`.

## 2. Tech Stack And Hard Constraints

- Architecture source of truth: `docs/00_最终系统设计文档.md`; unresolved choices live in `docs/待定决策清单.md`.
- Agent orchestration: LangGraph supervisor pattern, with Orchestrator as the only control point.
- Do not introduce crewAI or another agent orchestration runtime into the MVP execution path.
- LLM access: LiteLLM only. Do not call OpenAI/Qwen/Anthropic/Ollama/vLLM/vendor SDKs directly from business code.
- LiteLLM strategy: development points LiteLLM at Qwen API; later local vLLM replacement must be config-only, with no application code changes.
- Config strategy: `.env` for secrets/endpoints, `config.yaml` for non-secret runtime policy, `backend/app/core/config.py` for loading, `backend/app/core/llm.py` for the only LiteLLM wrapper.
- Backend: FastAPI.
- Storage: SQLite first, PostgreSQL later; use SQLAlchemy 2.x plus repository interfaces so changing DB is a connection/config change.
- Frontend: React + TypeScript.
- Observability: TruLens plus persisted `agent_logs`.
- Deployment: Docker.
- Python package management: `uv`; virtual environment: `.venv/`.
- Code and comments must be English. Current design docs are Chinese.
- Deterministic logic must stay deterministic: stop conditions, scoring formulas, schema validation, budgets, source de-duplication, and export formatting do not use LLMs.

## 3. Directory Structure

Planned structure should reflect the 7-layer architecture. The tags below are
ARCHITECTURE layers ①–⑦, NOT development-path phases (L0–L6); a module may be built
in an earlier dev phase than its layer number suggests (e.g. storage is Layer ④ but
shipped at dev-path L0).

```text
backend/
  app/
    api/                  # FastAPI routes and DTOs (entry point: app/api/main.py:app)
    core/                 # config, LiteLLM wrapper, logging, constants (introduced at dev L2b)
    models.py             # Pydantic schemas + ORM models (single module today)
    input/                # Layer ① indicator detection, normalization, validation
    agents/               # Layer ② LangGraph graph, Orchestrator, Executor, Reasoning
    osint/                # Layer ③ sources.yaml, fetcher tools, source adapters
    service.py            # B1 fixed pipeline: run_fixed_pipeline() (frozen baseline)
    storage/              # Layer ④ repositories, migrations, SQLite/PostgreSQL boundary
    reasoning/            # Layer ⑤ correlation, scorer, sufficiency, report content
    observability/        # Layer ⑥ TruLens hooks, trace writers, agent log helpers
    reporting/            # Layer ⑦ STIX/JSON, HTML, PDF exporters
  eval/                   # evaluation harness: runner, metrics, datasets (B0/B1/system)
frontend/
  src/                    # React + TS UI
docs/                     # authoritative design docs + per-layer 落地清单
tests/                    # backend/frontend tests as the project grows
docker/                   # deployment assets when introduced
```

Do not create folders just to satisfy this map. Add them when implementation reaches that layer.

## 4. Development Path Quick Reference

- L0: End-to-end product skeleton with one DNS fetcher, SQLite, API, and minimal React report.
- L1: Multi-source fixed pipeline via `sources.yaml`; this is B1 and must stay independently runnable.
- L1.5: Thin eval runner with smoke dataset and B0/system runner slots.
- L2a: LangGraph supervisor skeleton without LLM; hard stop rules and persisted `agent_logs`.
- L2b: LiteLLM wrapper, B0 baseline, and minimal LLM Reasoning.
- L3: Evidence chain, claim-to-evidence IDs, rubric risk scoring, confidence formula, main report UI.
- L3.5: Dev-set model validation for Qwen / Llama 3 / Mistral; freeze final model before holdout.
- L4: Adaptive planning: early stop, targeted gap filling, pivot, uncertain state.
- L5: Agent Lab, TruLens observability, JSON/STIX export, optional PDF/HTML.
- L6: Final evaluation and thesis results; not optional, not Critic.

## 5. Document Map

- `docs/README_文档索引.md`: entry point, core decisions, development path, quick lookup.
- `docs/00_最终系统设计文档.md`: architecture authority; follow this before local preference.
- `docs/待定决策清单.md`: open research/engineering/scope decisions; do not silently freeze them.
- `docs/L{n}落地清单.md`: per-layer implementation plan; canonical for that layer when present (e.g. `docs/L2a落地清单.md`). Its "Not in scope" list is binding.
- `AGENTS.md`: thin auto-loaded guardrails only; it does not replace design docs.

## 6. Commands

TODO: build command (no build pipeline yet).

Run:

```bash
cd backend && uv run uvicorn app.api.main:app --reload   # API on :8000
cd frontend && npm run dev                                # UI on :5173
```

Test:

```bash
cd backend && uv run pytest
```

Type check:

```bash
cd backend && uv run pyright app eval
cd frontend && npm run typecheck
```

## 7. Conventions And Rules

- Make the smallest change that satisfies the task. Do not refactor unrelated code.
- Implement only the current layer's scope. Do not pull forward later-layer features (LiteLLM/LLM reasoning, risk scoring, confidence formulas, adaptive/strategic planning, TruLens, exporters) before their dev-path layer. Each layer's `落地清单` "Not in scope" list is binding.
- If a requested change deviates from the design docs, explain why before changing direction.
- If two reasonable implementation paths remain, explain both options and let the user choose.
- After changing code, always run type check. If the type check command is still TODO, say that it is unavailable.
- Keep stable interfaces stable once introduced at their layer: Fetcher, Planner, Executor, Reasoning, Scorer (dev L3), Store, Exporter/Observer (dev L5). Planner is a skill inside Orchestrator, not a 4th agent.
- Treat Fetchers, exporters, and DB repositories as tools/harness code, not agents.
- Agents communicate through LangGraph state plus Orchestrator routing, not MCP or free agent-to-agent chat.
- Orchestrator owns planning, routing, budget, stop/continue/uncertain decisions, strategic pivot (ASN/registrant/campaign expansion), and final handoff.
- Executor owns tool choice, OSINT querying, fallback, and local pivot within one subgoal such as domain -> DNS -> IP -> AbuseIPDB/Shodan. It never decides strategic pivot or final verdict.
- Reasoning owns correlation, gaps, confidence rationale, recommendations, and final report content.
- Store raw evidence in DB; keep state as a working summary with normalized evidence and budget/status.
- Every claim or conclusion should reference evidence IDs when evidence exists.
- Do not write raw SQL in agents; use repository/tool interfaces.
- Prefer config-driven OSINT source registration over hard-coded source branching.
- Keep the OSINT source registry at `backend/app/osint/sources.yaml`.
- First frontend flow should wait for investigation completion, then show the report plus persisted agent trace/logs. Use live polling/SSE only if explicitly requested later.
- Do not add Critic, FAISS, SOAR integration, full alert parsing, or deep hash/URL workflows unless explicitly requested.
- Build baselines B0/B1 only when working on evaluation; avoid mixing evaluation shortcuts into product code.
- Preserve label-leakage awareness when creating datasets or evaluation logic.
- Keep reports deterministic for STIX/TLP/severity formatting; LLM may draft content, not schema guarantees.
- Before declaring work complete, verify what can be verified and name anything still TODO.
- Every prompt that requests structured LLM output must include: (1) explicit field type annotations (`list[str]`, not just the field name), (2) a minimal example JSON showing the exact expected shape, and (3) empty-value conventions (`[]` not null or omitted). This applies to B0, Reasoning, and any future LLM call point. The validation schema stays strict; the prompt is what must match it. Prompt text lives in code, not in design docs.
