# L2a Supervisor Skeleton — Implementation Plan (canonical, v4)

> **Status: canonical.** This document is the single source of truth for L2a.
> It supersedes all earlier v2/v3 drafts and the trailing v4 diff; no conflicting
> language (`remaining_sources`, Orchestrator-side pivot, source-list-driven Executor)
> remains.
> Baseline: L1.5 complete. B1 frozen at `app/service.py::run_fixed_pipeline()`.

---

## 0. Goal and agent boundary

Build a minimal **real** multi-agent supervisor on LangGraph — not a pipeline wearing
three agent hats. No LLM yet (that is L2b). The three agents and their decision
boundaries are authoritative for L2a and beyond:

| Concern | Owner | L2a behavior |
|---|---|---|
| Investigation-level plan (the subgoal this round) | **Orchestrator** | Issue one bounded subgoal: "enrich {indicator}" |
| Budget / iteration / round counting | **Orchestrator** | Count rounds, enforce `max_iterations` guard |
| Stop / continue decision | **Orchestrator** | `sufficient` / `no_further_leads` / `max_iterations` |
| Strategic pivot (ASN, campaign, same-cert/registrant expansion) | **Orchestrator** | **Reserved no-op slot** — documented, not implemented in L2a |
| Tool selection within a subgoal | **Executor** | Calls `registry.plan_for(type)` itself |
| **Local pivot** (domain→IP enrich, IP→PTR enrich) | **Executor** | Performed internally within one invocation, logged |
| Failure handling / dedup within a subgoal | **Executor** | Owns it |
| Evidence interpretation, gaps, sufficiency | **Reasoning** | Reads case file (state) only, never calls tools |
| Final verdict / risk / confidence | — | **Not in L2a** (L3) |

One sentence each:
- **Orchestrator** owns investigation-level planning and stopping.
- **Executor** owns bounded local tool-use and local pivot.
- **Reasoning** owns evidence interpretation and gap/sufficiency assessment.
- **Local pivot belongs to the Executor. Strategic pivot belongs to the Orchestrator**
  (reserved slot only in L2a).

Why this boundary: it mirrors real SOC flow. An analyst handed "enrich this domain"
resolves it, sees the IP, and enriches that IP **without going back to the shift lead**.
They escalate only for *strategic* expansion (pivot the whole investigation to an ASN,
hosting provider, registrant, or campaign cluster).

---

## 1. Fixed decisions

- **D1 — Executor owns the bounded subgoal end-to-end.** Within one `executor_node`
  invocation it selects tools and performs the local domain→IP pivot. The Orchestrator
  never hands it a source list and never detects/plans pivots.
- **D2 — agent_logs components.** Supervisor logs (`orchestrator`/`executor`/`reasoning`)
  coexist with source logs (`dns`/`whois`…) in the same `agent_logs` table, distinguished
  by `component`. This is the decision trail for the Agent Log UI (L3/L5).
- **D3 — API fields.** `iterations` and `stop_reason` are exposed directly on
  `InvestigationResult`. B1 returns `iterations=0, stop_reason=null`; system returns
  `iterations>=1, stop_reason` non-null.
- **D4 — Strategic pivot is a reserved slot.** L2a documents where L4 will issue a second
  strategic subgoal (consuming `executor_report` + `recommended_next`) but implements no
  strategic pivot. After round 1 the Orchestrator stops.

---

## 2. File plan

New files:
```
backend/app/agents/
  __init__.py
  state.py            # SupervisorState TypedDict + make_initial_state()
  orchestrator.py     # orchestrator_node + route_from_orchestrator
  executor.py         # executor_node (+ _fetch_or_skip local helper)
  reasoning.py        # reasoning_node (rule-based, no LLM, no tools)
  graph.py            # build_supervisor_graph() + run_supervisor_system()

backend/tests/
  test_supervisor_state.py    # T2
  test_supervisor_nodes.py    # T3–T5 (one class per node)
  test_supervisor_graph.py    # T6
```

Modified files (minimal):

| File | Change |
|---|---|
| `backend/pyproject.toml` | +`langgraph>=0.2` (and `uv.lock` updated) |
| `app/models.py` | +`StopReason`, +`ReasoningResult`, +`iterations`/`stop_reason` on `InvestigationResult` |
| `app/storage/schema.py` | +`iterations`, `stop_reason` columns on `InvestigationRow` (`Mapped`/`mapped_column` style) |
| `app/storage/repository.py` | +`update_agent_result()` on `Store` + `SqliteStore` |
| `app/api/routes.py` | Import + call `run_supervisor_system(body.indicator, store=store)` |
| `eval/runner.py` | Register `"system"` **and** inject a per-case eval Store (T7) |
| `backend/tests/conftest.py` | **New** — `tmp_db_store` / `mock_fetchers` / `mock_registry` / `no_default_db` (T2.5) |

---

## T0 — LangGraph dependency

**Input**: `backend/pyproject.toml` (no langgraph).

**Output**: `langgraph` declared and locked; importable in the venv.

**Implementation**:
```toml
# backend/pyproject.toml
dependencies = [
    ...
    "langgraph>=0.2",
]
```
```bash
cd backend && uv add langgraph        # updates pyproject.toml AND uv.lock
```

**Verify**:
```bash
cd backend && uv run python -c "from langgraph.graph import StateGraph; print('ok')"
cd backend && uv run pyright app
```

**DoD**: import prints `ok`; `uv.lock` updated; pyright no new errors
(`reportMissingTypeStubs = false` already set in pyproject).

---

## T1 — Model / schema / store extensions

**Input**: `app/models.py`, `app/storage/schema.py`, `app/storage/repository.py`.

**Output**: `StopReason`, `ReasoningResult`, new `InvestigationResult` fields,
`update_agent_result()` on the store, and the two new DB columns.

**Failing tests** (add to `tests/test_models.py` + `tests/test_repository.py`):
```python
def test_stop_reason_enum():
    assert StopReason.sufficient.value == "sufficient"
    assert StopReason.no_further_leads.value == "no_further_leads"

def test_reasoning_result_defaults():
    r = ReasoningResult()
    assert r.stop_signal is False and r.gaps == []

def test_investigation_result_new_fields():
    result = InvestigationResult(
        id="x", indicator="1.2.3.4", type=IndicatorType.ip,
        status=InvestigationStatus.completed, evidence=[], logs=[],
        iterations=2, stop_reason="sufficient",
    )
    assert result.iterations == 2

def test_update_agent_result_roundtrip(tmp_path):
    db_url = f"sqlite:///{tmp_path}/t.db"
    session = make_session_factory(build_engine(db_url))()
    store = SqliteStore(session)
    store.create_investigation("i1", "1.2.3.4", IndicatorType.ip, InvestigationStatus.running)
    store.update_agent_result("i1", iterations=2, stop_reason="sufficient",
                              status=InvestigationStatus.completed)
    result = store.get_investigation("i1")
    assert result.iterations == 2 and result.stop_reason == "sufficient"
    session.close()

def test_b1_still_zero_iterations(tmp_path):
    # Non-regression: B1 must keep returning iterations=0, stop_reason=None
    session = make_session_factory(build_engine(f"sqlite:///{tmp_path}/b1.db"))()
    # (with mocked fetchers per existing test_fixed_pipeline patterns)
```

**Implementation**:

`app/models.py`:
```python
class StopReason(str, Enum):
    sufficient       = "sufficient"        # Reasoning judged evidence enough
    no_further_leads = "no_further_leads"  # not sufficient, no strategic lead to pursue (L2a terminal)
    max_iterations   = "max_iterations"    # safety guard
    no_new_evidence  = "no_new_evidence"   # RESERVED for L4 (multi-round strategic loop)
    source_exhausted = "source_exhausted"  # RESERVED for L4
    error            = "error"             # RESERVED for L4 (unrecoverable failure)

class ReasoningResult(BaseModel):
    gaps: list[str] = Field(default_factory=list)
    recommended_next: list[str] = Field(default_factory=list)
    stop_signal: bool = False
    rationale: str = ""

# On InvestigationResult (backwards-compatible defaults):
iterations: int = 0
stop_reason: str | None = None
```

`app/storage/schema.py` — add to `InvestigationRow`, matching existing
`Mapped`/`mapped_column` style:
```python
iterations:  Mapped[int]        = mapped_column(Integer, default=0)
stop_reason: Mapped[str | None] = mapped_column(String, nullable=True)
```

`Store` protocol + `SqliteStore`:
```python
def update_agent_result(
    self, id: str, iterations: int,
    stop_reason: str | None, status: InvestigationStatus
) -> None: ...
```
`SqliteStore.get_investigation` reads the two new columns into `InvestigationResult`.

**Local DB note (do not auto-delete)**: `create_all(checkfirst=True)` adds missing
*tables* but not missing *columns*. If `backend/osint.db` is L1-era and lacks
`iterations`/`stop_reason`, writes raise `OperationalError: no such column`. If that
happens, delete `backend/osint.db` **manually** and restart. All tests use `tmp_path`
and are unaffected.

**Verify**:
```bash
cd backend && uv run pytest tests/test_models.py tests/test_repository.py -v
cd backend && uv run pyright app/models.py app/storage/
```

**DoD**: new tests green; `run_fixed_pipeline()` still returns
`iterations=0, stop_reason=None`; pyright clean.

---

## T2 — SupervisorState

**Input**: none (new file `app/agents/state.py`, plus `app/agents/__init__.py`).

**Output**: `SupervisorState` TypedDict, `OrchestratorPhase` enum, `make_initial_state()`.

> **Boundary note**: there is **no `remaining_sources`** field. A flat Orchestrator-owned
> source list was the mechanism of micromanagement and is intentionally absent. The
> Orchestrator hands the Executor a coarse `current_subgoal`; the Executor reports back
> via `executor_report`. `pivot_done`/`pivot_ip` are written by the **Executor**.

**Failing tests** (`tests/test_supervisor_state.py`):
```python
def test_make_initial_state_keys():
    state = make_initial_state("example.com", IndicatorType.domain, "inv-001", 3)
    required = {"indicator", "indicator_type", "investigation_id", "max_iterations",
                "phase", "iteration", "log_step", "current_subgoal", "queried_sources",
                "pivot_done", "pivot_ip", "executor_report",
                "evidence_count", "prev_evidence_count", "evidence_summaries",
                "gaps", "recommended_next", "rationale", "stop_signal",
                "stop_reason", "status"}
    assert required.issubset(state.keys())
    assert "remaining_sources" not in state          # boundary: no source-list field

def test_initial_state_values():
    state = make_initial_state("example.com", IndicatorType.domain, "i1", 3)
    assert state["phase"] == OrchestratorPhase.initial.value
    assert state["iteration"] == 0
    assert state["pivot_done"] is False
    assert state["pivot_ip"] is None
    assert state["current_subgoal"] is None
    assert state["executor_report"] == {}
    assert state["log_step"] == 0
    assert state["rationale"] == ""
    assert state["stop_reason"] is None

def test_next_step_is_monotonic():
    state = make_initial_state("example.com", IndicatorType.domain, "i1", 3)
    assert [_next_step(state) for _ in range(3)] == [1, 2, 3]

def test_orchestrator_phase_values():
    # Six explicit phases: routing-intent phases (set by Orchestrator) vs
    # completion phases (set by Executor / Reasoning). Separating them removes the
    # ambiguity where "after_executor" had to mean both "executor just ran" and
    # "route to reasoning" — which made the initial edge skip the executor.
    assert OrchestratorPhase.initial.value         == "initial"
    assert OrchestratorPhase.to_executor.value     == "to_executor"
    assert OrchestratorPhase.after_executor.value  == "after_executor"
    assert OrchestratorPhase.to_reasoning.value    == "to_reasoning"
    assert OrchestratorPhase.after_reasoning.value == "after_reasoning"
    assert OrchestratorPhase.terminal.value        == "terminal"

def test_routing_intent_phases_are_distinct_from_completion_phases():
    # Orchestrator only ever routes on intent phases; nodes only ever set completion phases.
    intent = {OrchestratorPhase.to_executor.value,
              OrchestratorPhase.to_reasoning.value,
              OrchestratorPhase.terminal.value}
    completion = {OrchestratorPhase.after_executor.value,
                  OrchestratorPhase.after_reasoning.value}
    assert intent.isdisjoint(completion)
```

**Implementation** (`app/agents/state.py`):
```python
class OrchestratorPhase(str, Enum):
    # Routing-intent phases — set by the Orchestrator; the conditional edge reads these:
    initial         = "initial"          # entry; Orchestrator will issue the subgoal
    to_executor     = "to_executor"      # → route to executor
    to_reasoning    = "to_reasoning"     # → route to reasoning
    terminal        = "terminal"         # → route to END
    # Completion phases — set by worker nodes; signal the Orchestrator who just ran:
    after_executor  = "after_executor"   # set by Executor on completion (edge → orchestrator)
    after_reasoning = "after_reasoning"  # set by Reasoning on completion (edge → orchestrator)

class SupervisorState(TypedDict):
    # Static inputs
    indicator: str
    indicator_type: str          # IndicatorType.value
    investigation_id: str
    max_iterations: int
    # Orchestrator control
    phase: str                   # OrchestratorPhase.value
    iteration: int
    log_step: int                # monotonic step counter shared by ALL agent/source logs;
                                 # every log write uses _next_step(state) (see T3/T4/T5)
    current_subgoal: dict | None # Orchestrator → Executor, e.g.
                                 # {"target": "example.com", "target_type": "domain", "scope": "enrich"}
    # Executor outputs
    queried_sources: list[list[str]]   # [[source_name, value], ...] dedup ledger
    pivot_done: bool             # written by Executor
    pivot_ip: str | None         # written by Executor
    executor_report: dict        # Executor → Orchestrator, e.g.
                                 # {"sources_queried": [...], "local_pivot_performed": bool,
                                 #  "pivot_target": str|None, "new_evidence_count": int}
    # Evidence summary (no raw_data; full evidence lives in DB)
    evidence_count: int
    prev_evidence_count: int
    evidence_summaries: list[dict]
    # Reasoning outputs (first-class shared-state fields, not only log details)
    gaps: list[str]
    recommended_next: list[str]
    rationale: str               # written by Reasoning; the human-readable assessment
    stop_signal: bool
    # Terminal
    stop_reason: str | None
    status: str                  # InvestigationStatus.value

def make_initial_state(indicator, indicator_type, investigation_id, max_iterations):
    # current_subgoal=None, executor_report={}, pivot_done=False, pivot_ip=None,
    # phase=initial, iteration=0, log_step=0, rationale="", status=running, all lists empty.
    ...

# Shared step counter — every agent/source log uses this so a single monotonic order
# exists across orchestrator/executor/reasoning/source logs (T6 relies on it):
def _next_step(state: SupervisorState) -> int:
    state["log_step"] += 1
    return state["log_step"]
```

**Verify**:
```bash
cd backend && uv run pytest tests/test_supervisor_state.py -v
cd backend && uv run pyright app/agents/state.py
```

**DoD**: 7 tests green (including the `remaining_sources not in state` assertion, the
intent-vs-completion phase disjointness check, and the monotonic `_next_step`); pyright
clean.

---

## T2.5 — Shared test fixtures (`backend/tests/conftest.py`)

**Why first**: `tmp_db_store`, `mock_fetchers`, `mock_registry`, and `no_default_db` are
referenced from T3 onward but **do not exist** in the repo today (`backend/tests/` has no
`conftest.py`; existing fixtures are scattered inside individual test modules). Centralize
them once so every supervisor test shares one definition.

**Input**: existing per-file fixture patterns in `tests/test_fixed_pipeline.py` /
`tests/test_eval_runner.py`.

**Output**: `backend/tests/conftest.py` providing four fixtures.

```python
# backend/tests/conftest.py
import pytest
from app.models import Source
# ... build_engine / make_session_factory / SqliteStore imports ...

@pytest.fixture
def tmp_db_store(tmp_path):
    session = make_session_factory(build_engine(f"sqlite:///{tmp_path}/t.db"))()
    try:
        yield SqliteStore(session)
    finally:
        session.close()

@pytest.fixture
def mock_fetchers(monkeypatch):
    # CRITICAL: patch the dict the EXECUTOR imports, not app.service.FETCHERS.
    # The supervisor's Executor reads app.agents.executor.FETCHERS.
    fake = {Source.dns: _FakeDns(), Source.whois: _FakeWhois()}
    monkeypatch.setattr("app.agents.executor.FETCHERS", fake)
    # Also patch app.service.FETCHERS so B1 non-regression tests stay offline.
    monkeypatch.setattr("app.service.FETCHERS", fake)
    return fake

@pytest.fixture
def mock_registry():
    # Lightweight registry returning a controlled SourcePlan for domain/ip; no YAML, no net.
    ...

@pytest.fixture
def no_default_db(monkeypatch, tmp_path):
    sentinel = f"sqlite:///{tmp_path}/sentinel.db"
    monkeypatch.setattr("app.service.DEFAULT_DB_URL", sentinel)
    monkeypatch.setattr("app.agents.graph.DEFAULT_DB_URL", sentinel, raising=False)
```

**DoD**: `conftest.py` exists; `mock_fetchers` patches **`app.agents.executor.FETCHERS`**
(and `app.service.FETCHERS`); the fixtures import cleanly; no existing test breaks
(`uv run pytest` still green after adding the file). `uv run pyright tests` (if configured)
or at least `uv run pytest --collect-only` succeeds.

> Note: the `no_default_db` definition that T6 referenced inline now lives here; T6/T7
> just `@pytest.mark.usefixtures("no_default_db")`.

---

## T3 — Orchestrator node (investigation-level only; no source/pivot logic)

**Input**: T1 models, T2 state, T0 langgraph; injected `Store` **only**.

**Output**: `make_orchestrator_node(store)` and `route_from_orchestrator(state)`.

> **Boundary**: the Orchestrator **takes no `SourceRegistry`** — it has no business
> selecting sources, so the affordance is removed entirely (stronger than a guard test).
> It **never** reads evidence to find A-records, **never** sets `pivot_ip`, **never**
> enumerates sources, **never** writes a `pivot_plan` log. It plans the subgoal, counts
> rounds, and decides stop. Source selection and local pivot belong to the Executor (T4).

**State machine** — the Orchestrator reads the **incoming** phase (set by the entry state
or by a worker node) and writes an explicit **routing-intent** phase. The conditional
edge then routes on that intent. This removes the bug where `after_executor` meant both
"executor just ran" and "go to reasoning", which made LangGraph's post-node edge read
skip the Executor on the first hop.

All log writes use `step=_next_step(state)` (T2) so orchestrator/executor/reasoning/source
logs share one monotonic order.

```
incoming phase=initial:                # entry state
    store.create_investigation(...)
    current_subgoal = {"target": indicator, "target_type": type, "scope": "enrich"}
    log: step=_next_step(state), component="orchestrator", action="plan",
         detail="subgoal: enrich {indicator} ({type})"
    phase = "to_executor"              # routing intent
    → route → executor

incoming phase=after_executor:         # set by the Executor node on completion
    iteration += 1
    log: step=_next_step(state), component="orchestrator", action="route",
         detail="executor done → reasoning"
    phase = "to_reasoning"            # routing intent
    → route → reasoning

incoming phase=after_reasoning:        # set by the Reasoning node on completion
    if state["stop_signal"]:                      # Reasoning said enough
        stop_reason = "sufficient";       status = completed
    elif iteration >= max_iterations:             # safety guard
        stop_reason = "max_iterations";   status = completed
    else:
        # --- Strategic pivot slot (RESERVED, no-op in L2a) ---
        # L4 will inspect executor_report + reasoning.recommended_next here and may
        # issue a NEW strategic subgoal (ASN expansion, campaign cluster, same-cert),
        # setting phase = "to_executor" again. L2a does NOT execute strategic pivots;
        # it may log action="strategic_pivot_considered" with the recommended_next it
        # WOULD pursue, then stop.
        stop_reason = "no_further_leads"; status = completed
    store.update_agent_result(id, iteration, stop_reason, status)
    log: step=_next_step(state), component="orchestrator", action="stop",
         detail="stop_reason={...} at iteration={...}"
    phase = "terminal"               # routing intent
    → route → END
```

**Routing** — pure function of the routing-intent phase the Orchestrator just wrote.
No `remaining_sources` sniffing, no `stop_reason` peeking; `terminal` is the only path
to END:
```python
def route_from_orchestrator(state: SupervisorState) -> str:
    phase = state["phase"]
    if phase == "to_executor":
        return "executor"
    if phase == "to_reasoning":
        return "reasoning"
    if phase == "terminal":
        return END
    # Defensive: the Orchestrator must always set a routing-intent phase before routing.
    raise ValueError(f"route_from_orchestrator: non-routing phase {phase!r}")
```

Worker nodes set their **completion** phase before handing control back via their plain
edge to the Orchestrator: the Executor sets `phase="after_executor"` (T4), the Reasoning
node sets `phase="after_reasoning"` (T5). The Orchestrator never sees `to_*` on entry and
never sets `after_*`.

**Stop-reason table (L2a)**:

| Priority | Condition | stop_reason | status |
|---|---|---|---|
| 1 | `stop_signal == True` (Reasoning sufficient) | `sufficient` | `completed` |
| 2 | `iteration >= max_iterations` (guard) | `max_iterations` | `completed` |
| 3 | else (no strategic lead to pursue) | `no_further_leads` | `completed` |

`no_new_evidence` / `source_exhausted` / `error` stay in the enum but are **reserved for
L4** and never fire in L2a.

**Failing tests** (`tests/test_supervisor_nodes.py::TestOrchestrator`). Note: the
Orchestrator is constructed with **store only** — `make_orchestrator_node(tmp_db_store)`,
no registry.
```python
def test_orchestrator_initial_routes_to_executor(tmp_db_store):
    # incoming phase="initial" → investigation row in DB, current_subgoal set,
    # phase becomes "to_executor", and routing goes to executor (NOT reasoning).
    node = make_orchestrator_node(tmp_db_store)
    result = node(make_initial_state("example.com", IndicatorType.domain, "i1", 3))
    assert result["phase"] == "to_executor"
    assert route_from_orchestrator(result) == "executor"

def test_orchestrator_takes_no_registry():
    # Boundary: the factory signature accepts store only — there is no way to inject a
    # SourceRegistry, so source planning is structurally impossible in the Orchestrator.
    import inspect
    params = inspect.signature(make_orchestrator_node).parameters
    assert list(params) == ["store"]

def test_orchestrator_issues_subgoal_not_sources(tmp_db_store):
    # current_subgoal == {"target":"example.com","target_type":"domain","scope":"enrich"}
    # state has no source list anywhere

def test_orchestrator_after_executor_routes_to_reasoning(tmp_db_store):
    # incoming phase="after_executor" → phase becomes "to_reasoning", routes to reasoning
    result = make_orchestrator_node(tmp_db_store)({**state, "phase": "after_executor"})
    assert result["phase"] == "to_reasoning"
    assert route_from_orchestrator(result) == "reasoning"

def test_orchestrator_never_sets_pivot_ip(tmp_db_store):
    # incoming phase="after_executor" with a DNS A-record present in evidence_summaries:
    # orchestrator does NOT set pivot_ip, does NOT plan IP sources, just routes to reasoning
    result = make_orchestrator_node(tmp_db_store)(
        {**state, "phase": "after_executor",
         "evidence_summaries": [{"source":"dns","error":None,
                                 "normalized":{"a_records":["1.2.3.4"]}}]})
    assert result.get("pivot_ip") is None
    assert result["phase"] == "to_reasoning"
    assert route_from_orchestrator(result) == "reasoning"

def test_orchestrator_stop_sufficient(tmp_db_store):
    # incoming phase="after_reasoning", stop_signal=True → stop_reason="sufficient",
    # phase="terminal", route==END
    result = make_orchestrator_node(tmp_db_store)(
        {**state, "phase": "after_reasoning", "stop_signal": True})
    assert result["stop_reason"] == "sufficient"
    assert result["phase"] == "terminal"
    assert route_from_orchestrator(result) == END

def test_orchestrator_stop_no_further_leads(tmp_db_store):
    # incoming phase="after_reasoning", stop_signal=False, iteration<max
    # → "no_further_leads", phase="terminal", route==END

def test_orchestrator_stop_max_iterations_guard(tmp_db_store):
    # incoming phase="after_reasoning", stop_signal=False, iteration>=max
    # → "max_iterations", phase="terminal", route==END

def test_route_rejects_non_routing_phase():
    # Defensive: a completion/entry phase must never reach the edge.
    with pytest.raises(ValueError):
        route_from_orchestrator({**state, "phase": "after_executor"})

def test_orchestrator_actions_are_investigation_level(tmp_db_store):
    # across all phases, logged actions ⊆ {"plan","route","stop","strategic_pivot_considered"};
    # never "pivot_plan" and never any source name
```

**Verify**:
```bash
cd backend && uv run pytest tests/test_supervisor_nodes.py::TestOrchestrator -v
cd backend && uv run pyright app/agents/orchestrator.py
```

**DoD**: ≥8 tests green; `initial` routes to **executor** (not reasoning),
`after_executor` routes to reasoning, `after_reasoning` routes to END via `terminal`;
the edge rejects non-routing phases; Orchestrator never sets `pivot_ip`, never does
source-level planning, emits only `plan`/`route`/`stop`/`strategic_pivot_considered`
(the last only when `recommended_next` is non-empty — it marks a recommendation, never
triggers execution); all three stop reasons covered; pyright clean.

---

## T4 — Executor node (self-select tools + local domain→IP pivot in one subgoal)

**Input**: T2 state, T1 models, `app/osint/dispatch.py::FETCHERS`, injected `Store` +
`SourceRegistry`.

**Output**: `make_executor_node(store, registry)`; sets `pivot_done`/`pivot_ip`/
`executor_report` and writes evidence + logs.

> **Boundary**: the Executor selects its own tools via `registry.plan_for(type)` and
> performs the local pivot **inside this one invocation**. It does not decide whether the
> investigation ends, the verdict, or any strategic pivot.

**Logic**:
```
executor_node(state):
    sub   = state["current_subgoal"]
    target, ttype = sub["target"], sub["target_type"]
    log: component="executor", action="start", detail="subgoal: enrich {target}"

    queried = {tuple(k) for k in state["queried_sources"]}
    summaries, sources_queried, new_count = [], [], 0

    # Phase A — enrich the primary target. Executor selects tools itself.
    for source in registry.plan_for(IndicatorType(ttype)).sources:
        new_count += _fetch_or_skip(source, target, None, queried, store, registry,
                                    state["investigation_id"], summaries, sources_queried)

    # Phase B — LOCAL PIVOT (Executor's own decision, still inside this subgoal)
    local_pivot, pivot_target = False, None
    if ttype == "domain":
        ip = _first_a_record(summaries)        # from THIS run's DNS evidence
        if ip:
            local_pivot, pivot_target = True, ip
            log: component="executor", action="local_pivot", detail="domain→IP {ip} enrichment"
            for source in registry.plan_for(IndicatorType.ip).sources:
                new_count += _fetch_or_skip(source, ip, target, queried, store, registry,
                                            state["investigation_id"], summaries, sources_queried)
    # IP target: reverse-PTR enrichment is part of plan_for(ip), handled in Phase A.

    state["pivot_done"] = local_pivot          # EXECUTOR writes these
    state["pivot_ip"]   = pivot_target
    state["executor_report"] = {
        "sources_queried": sources_queried,
        "local_pivot_performed": local_pivot,
        "pivot_target": pivot_target,
        "new_evidence_count": new_count,
    }
    state["prev_evidence_count"] = state["evidence_count"]
    state["evidence_count"]     += new_count
    state["evidence_summaries"] += summaries
    state["queried_sources"]     = [list(k) for k in queried]
    state["phase"] = "after_executor"      # completion signal; edge returns to orchestrator
    return state
```

> **Routing note**: the Executor sets `phase="after_executor"` as its last act so the
> Orchestrator (re-entered via the plain `executor → orchestrator` edge) knows the
> Executor just ran. The Executor never sets a `to_*`/`terminal` routing-intent phase —
> that is the Orchestrator's job (T3).

`_fetch_or_skip(...)` is an Executor-local helper (NOT imported from `service.py`) that
applies the same per-source rules as B1 and returns the **count of evidence rows it
wrote** (`0` for a skip, `1` for any fetch — success *or* failure):
- `(source, value)` already in `queried` → write `step=_next_step(state), component=source,
  action="skipped"`, return `0`
- `not cfg.enabled` / `cfg.requires_key` / `source not in FETCHERS` → skipped log, return `0`
- else fetch with a hard exception boundary (this is what makes the node "never raise"):
  ```python
  try:
      ev = FETCHERS[source].fetch(value, inv_id)
  except Exception as exc:                     # any fetcher bug/timeout becomes evidence
      ev = Evidence(investigation_id=inv_id, source=source, error=str(exc))
  ev.derived_from = derived_from
  store.add_evidence(ev)
  action = "failed" if ev.error else "queried"
  store.add_log(AgentLog(investigation_id=inv_id, step=_next_step(state),
                         component=source.value, action=action, detail=...))
  summaries.append({"source": source.value, "error": ev.error,
                    "normalized": ev.normalized, "derived_from": derived_from})
  queried.add((source, value))
  return 1                                       # a failed fetch still produced one evidence row
  ```
  Returning `1` on failure is deliberate: the failed `Evidence` row is real and lets
  Reasoning see the gap (T5's "pivot IP enrichment failed" / "WHOIS unavailable" rules).
  The helper takes `state` so it can call `_next_step(state)` for the shared step counter.

**Evidence summary format** (no `raw_data`):
```python
{"source": "dns", "error": None, "normalized": {"a_records": ["1.2.3.4"]}, "derived_from": None}
```

**Failing tests** (`tests/test_supervisor_nodes.py::TestExecutor`):
```python
def test_executor_self_selects_and_queries(tmp_db_store, mock_registry, mock_fetchers):
    # current_subgoal domain → dns+whois queried via registry (not from a passed list)
    # evidence_count increases; summaries carry no "raw_data" key
    # also: result["phase"] == "after_executor" (completion signal for the orchestrator)

def test_executor_performs_local_pivot(tmp_db_store, mock_registry, mock_fetchers):
    # DNS A-record present → executor enriches the IP within the SAME invocation
    # → evidence with derived_from == domain exists; sources_queried includes IP-plan sources

def test_executor_sets_pivot_fields(tmp_db_store, mock_registry, mock_fetchers):
    result = node(state_domain)
    assert result["pivot_done"] is True
    assert result["pivot_ip"] == "1.2.3.4"
    assert result["executor_report"]["local_pivot_performed"] is True
    assert result["executor_report"]["pivot_target"] == "1.2.3.4"

def test_executor_ip_target_no_local_pivot(tmp_db_store, mock_registry, mock_fetchers):
    result = node(state_ip)               # target_type="ip"
    assert result["pivot_done"] is False
    assert result["executor_report"]["local_pivot_performed"] is False

def test_executor_writes_start_and_local_pivot_logs(tmp_db_store, mock_registry, mock_fetchers):
    node(state_domain)
    logs = tmp_db_store.get_logs(inv_id)
    assert any(l.component=="executor" and l.action=="start" for l in logs)
    assert any(l.component=="executor" and l.action=="local_pivot" for l in logs)

def test_executor_skips_disabled_source(tmp_db_store, mock_registry, mock_fetchers):
    # disabled source → skipped log, evidence_count unchanged

def test_executor_deduplication(tmp_db_store, mock_registry, mock_fetchers):
    # (source,value) already in queried_sources → not refetched, skipped log

def test_executor_fetcher_exception_no_crash(tmp_db_store, mock_registry, mock_fetchers):
    # FETCHERS["dns"].fetch raises → evidence.error set, node returns, no exception
```

**Verify**:
```bash
cd backend && uv run pytest tests/test_supervisor_nodes.py::TestExecutor -v
cd backend && uv run pyright app/agents/executor.py
```

**DoD**: ≥7 tests green; Executor self-selects tools via registry, performs domain→IP
local pivot in a single call, writes `pivot_done`/`pivot_ip`/`executor_report` and the
`start`+`local_pivot` logs; no `raw_data` in state; never raises; pyright clean.

---

## T5 — Reasoning node (state-only analysis; no tools)

**Input**: T2 state only. Injected `Store` (for writing the `assess` log).

**Output**: `make_reasoning_node(store)`; sets `gaps`/`recommended_next`/`stop_signal`.

> **Boundary**: Reasoning **must not** import or reference `FETCHERS`, `registry`,
> `plan_for`, or call `.fetch(`. It reads `state` (including `executor_report`) and
> writes one `assess` log. It does not read the DB for evidence.

**Rules** (no LLM). Two phases: **first collect all gaps, then decide sufficiency** — so
a sufficiency verdict can never short-circuit a real gap (e.g. a failed pivot).

Phase 1 — collect gaps (append in this order; each is independent):

| Condition | gap appended |
|---|---|
| `evidence_count == 0` | `"no evidence gathered"` |
| DNS evidence has `error` AND `indicator_type == "domain"` | `"DNS failed — pivot blocked"` |
| `executor_report.local_pivot_performed` AND any pivot evidence (`derived_from` set) has `error` | `"pivot IP enrichment failed"` |
| WHOIS evidence has `error` | `"WHOIS unavailable"` |

Phase 2 — decide sufficiency from the collected gaps:

```
stop_signal = (evidence_count >= 2) and (gaps == [])
rationale   = "sufficient: 2+ sources, no gaps" if stop_signal
              else f"insufficient: {gaps or 'need more evidence'}"
```

So `stop_signal` is `True` **only** when there are ≥2 evidence items **and** zero gaps.
Whenever `local_pivot_performed` is `True` and a pivot-IP evidence carries an error, the
`"pivot IP enrichment failed"` gap is present, which forces `stop_signal = False` — it can
never be swallowed by the sufficiency rule.

Phase 3 — derive `recommended_next` from the collected gaps (still rule-based, no LLM).
Reasoning is a real analyst: it proposes leads even though L2a's Orchestrator will not
execute them. Fixed gap→suggestion map:

| gap | recommended_next entry |
|---|---|
| `"DNS failed — pivot blocked"` | `"retry_dns_or_use_alternative_resolution"` |
| `"pivot IP enrichment failed"` | `"revisit_ip_enrichment"` |
| `"WHOIS unavailable"` | `"retry_whois"` |
| `"no evidence gathered"` | `"recheck_indicator_and_sources"` |

`recommended_next == []` exactly when `gaps == []`. The Orchestrator's reserved
strategic-pivot slot (T3) may log `action="strategic_pivot_considered"` echoing this list
but **does not act on it** in L2a. Writes:
`store.add_log(step=_next_step(state), component="reasoning", action="assess", detail=rationale)`.

As its last act the Reasoning node sets `state["phase"] = "after_reasoning"` (completion
signal) before returning via the plain `reasoning → orchestrator` edge. It never sets a
`to_*`/`terminal` routing-intent phase — the stop decision is the Orchestrator's (T3).
Setting `phase` is the only control-flow field Reasoning writes; it touches no tools.

**Failing tests** (`tests/test_supervisor_nodes.py::TestReasoning`):
```python
def test_reasoning_stop_signal_two_successful(tmp_db_store):
    # 2 successful summaries → stop_signal=True, gaps=[]

def test_reasoning_dns_error_blocks_pivot(tmp_db_store):
    # DNS summary error, domain → "DNS failed" in gaps, stop_signal=False

def test_reasoning_zero_evidence(tmp_db_store):
    # evidence_count=0 → gaps=["no evidence gathered"], stop_signal=False

def test_reasoning_reads_executor_report(tmp_db_store):
    # local_pivot_performed=True, evidence_count>=2, but a pivot-IP evidence has an error:
    # "pivot IP enrichment failed" gap is present AND stop_signal is False
    # (sufficiency rule must NOT swallow the pivot failure)

def test_reasoning_writes_assess_log(tmp_db_store):
    # get_logs contains component="reasoning", action="assess"

def test_reasoning_sets_rationale(tmp_db_store):
    # rationale is a first-class state field, not only a log detail:
    result = make_reasoning_node(tmp_db_store)(state_two_successful)
    assert result["rationale"].startswith("sufficient")
    result2 = make_reasoning_node(tmp_db_store)(state_dns_error)
    assert result2["rationale"].startswith("insufficient")

def test_reasoning_recommends_next_from_gaps(tmp_db_store):
    # DNS error → recommended_next contains "retry_dns_or_use_alternative_resolution";
    # clean 2-source case → recommended_next == [] (mirrors gaps == [])
    assert "retry_dns_or_use_alternative_resolution" in node(state_dns_error)["recommended_next"]
    assert node(state_two_successful)["recommended_next"] == []

def test_reasoning_sets_after_reasoning_phase(tmp_db_store):
    # result["phase"] == "after_reasoning" (completion signal; orchestrator decides stop)

def test_reasoning_source_calls_no_tools():
    # Cheap static guard (can be fooled by comments — paired with the behavioral test below):
    import app.agents.reasoning as rz, inspect
    src = inspect.getsource(rz)
    assert "FETCHERS" not in src
    assert "plan_for" not in src
    assert ".fetch(" not in src
    assert "import" in src  # sanity: file actually read

def test_reasoning_behaviorally_uses_no_tools(monkeypatch, tmp_db_store):
    # Behavioral guard (robust): make every tool/DB-read path explode, then run the node.
    # If Reasoning touches any of them the test fails loudly; otherwise it runs clean.
    import app.agents.reasoning as rz
    boom = lambda *a, **k: (_ for _ in ()).throw(AssertionError("Reasoning used a tool"))
    monkeypatch.setattr(rz, "FETCHERS", _RaisingMapping(), raising=False)
    monkeypatch.setattr(tmp_db_store, "get_evidence", boom)
    monkeypatch.setattr(tmp_db_store, "get_investigation", boom)
    make_reasoning_node(tmp_db_store)(state_two_successful)   # must not raise
```

**Verify**:
```bash
cd backend && uv run pytest tests/test_supervisor_nodes.py::TestReasoning -v
cd backend && uv run pyright app/agents/reasoning.py
```

**DoD**: ≥8 tests green, including `rationale` as a state field, `recommended_next`
derived from gaps, the source-level no-tools assertion, and the **behavioral** no-tools
guard (tools/DB reads patched to raise); pyright clean.

---

## T6 — Graph integration + `run_supervisor_system()`

**Input**: T3–T5 nodes, T0 langgraph, T1 models.

**Output**: `build_supervisor_graph(store, registry=None)`,
`run_supervisor_system(indicator_str, store=None, max_iterations=3)`, plus the
`no_default_db` test guard.

**Implementation** (`app/agents/graph.py`):
```python
def build_supervisor_graph(store: Store, registry: SourceRegistry | None = None):
    r = registry or SourceRegistry()
    g = StateGraph(SupervisorState)
    g.add_node("orchestrator", make_orchestrator_node(store))
    g.add_node("executor",     make_executor_node(store, r))
    g.add_node("reasoning",    make_reasoning_node(store))
    g.set_entry_point("orchestrator")
    g.add_conditional_edges("orchestrator", route_from_orchestrator)
    g.add_edge("executor", "orchestrator")
    g.add_edge("reasoning", "orchestrator")
    return g.compile()

def run_supervisor_system(indicator_str, store=None, max_iterations=3) -> InvestigationResult:
    # Same store-creation pattern as run_fixed_pipeline (own session if store is None).
    # detect_and_validate(indicator_str); inv_id = uuid; build graph; graph.invoke(
    #   make_initial_state(indicator, type, inv_id, max_iterations)); return get_investigation(inv_id).
```

**Test isolation guard**: the `no_default_db` fixture is defined once in
`backend/tests/conftest.py` (see **T2.5**). Apply
`@pytest.mark.usefixtures("no_default_db")` to the `test_supervisor_graph.py` classes and
to the new `test_api.py` test so no test can write the real `backend/osint.db` even if a
`store=` argument is ever forgotten. (Note: this protects *tests*; the eval CLI is
protected separately by T7's explicit store injection.)

**Failing tests** (`tests/test_supervisor_graph.py`):
```python
@pytest.mark.usefixtures("no_default_db")
class TestSupervisorGraph:

    def test_run_supervisor_system_domain(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=3)
        assert r.status in (InvestigationStatus.completed, InvestigationStatus.uncertain)
        assert r.iterations >= 1
        assert r.stop_reason is not None
        assert len(r.evidence) >= 1

    def test_graph_step_order_is_total_and_strict(self, tmp_db_store, mock_fetchers):
        # The shared _next_step counter (T2) gives one strict monotonic order across all
        # components, so sorting by step is reliable (not the fragile per-node counters).
        r = run_supervisor_system("example.com", store=tmp_db_store, max_iterations=3)
        steps = [l.step for l in r.logs]
        assert len(steps) == len(set(steps))         # no duplicate steps — step counter is global

    def test_graph_must_traverse_executor_then_reasoning(self, tmp_db_store, mock_fetchers):
        # Regression for the initial-edge bug: the first hop MUST reach the executor,
        # reasoning MUST run, and the orchestrator stop MUST come last — proven via the
        # single shared step counter: executor.start < reasoning.assess < orchestrator.stop.
        r = run_supervisor_system("example.com", store=tmp_db_store)
        step = {(l.component, l.action): l.step for l in r.logs}
        assert ("executor", "start") in step
        assert ("reasoning", "assess") in step
        assert ("orchestrator", "stop") in step
        assert step[("executor", "start")] < step[("reasoning", "assess")]
        assert step[("reasoning", "assess")] < step[("orchestrator", "stop")]

    def test_graph_does_not_skip_executor_on_initial_hop(self, tmp_db_store, mock_fetchers):
        # The very first non-orchestrator component reached must be the executor,
        # never reasoning (guards against initial→reasoning routing regressions).
        r = run_supervisor_system("example.com", store=tmp_db_store)
        worker_seq = [l.component for l in sorted(r.logs, key=lambda x: x.step)
                      if l.component in ("executor", "reasoning")]
        assert worker_seq[0] == "executor"

    def test_executor_owns_local_pivot(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        # pivot evidence exists, attributed to executor, NOT to orchestrator:
        assert any(e.derived_from == "example.com" for e in r.evidence)
        assert any(l.component == "executor" and l.action == "local_pivot" for l in r.logs)
        assert not any(l.action == "pivot_plan" for l in r.logs)

    def test_orchestrator_is_investigation_level_only(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        orch_actions = {l.action for l in r.logs if l.component == "orchestrator"}
        assert orch_actions <= {"plan", "route", "stop", "strategic_pivot_considered"}

    def test_decision_trail_has_three_roles(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        assert {"orchestrator", "executor", "reasoning"} <= {l.component for l in r.logs}

    def test_ip_indicator_no_local_pivot(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("8.8.8.8", store=tmp_db_store)
        assert not any(l.action == "local_pivot" for l in r.logs)

    def test_stop_reason_is_l2a_valid(self, tmp_db_store, mock_fetchers):
        r = run_supervisor_system("example.com", store=tmp_db_store)
        assert r.stop_reason in {"sufficient", "no_further_leads", "max_iterations"}

    def test_b1_non_regression(self, tmp_db_store, mock_fetchers):
        r = run_fixed_pipeline("example.com", store=tmp_db_store)
        assert r.iterations == 0 and r.stop_reason is None
```

**Verify**:
```bash
cd backend && uv run pytest tests/test_supervisor_graph.py -v
cd backend && uv run pyright app/agents/graph.py
```

**DoD**: ≥10 tests green, including the strict shared-step ordering
(`executor.start < reasoning.assess < orchestrator.stop`), the executor-before-reasoning
traversal regression tests (full graph must pass through executor and reasoning; initial
hop never skips the executor), local-pivot-ownership, three-role trail, IP-no-pivot, and
B1 non-regression; graph compiles; pyright clean.

---

## T7 — Eval runner hook + API wiring

**Input**: T6 `run_supervisor_system`.

**Output**: eval runner injects an explicit per-case Store (P0 fix); `"system"` registered
in eval `RUNNERS`; the L1.5 contract test updated; API POST routed through the supervisor.

### T7a — eval runner injects an explicit Store (do this FIRST)

**Problem**: `eval/runner.py::_run_one_case` currently calls `runner_fn(case["indicator"])`
with no store, so each case opens its own session against `DEFAULT_DB_URL` —
`uv run python -m eval.runner --runner system` would silently write the **real**
`backend/osint.db`. `no_default_db` only protects *tests*, not the CLI. Fix the runner so
both `b1` and `system` get an explicit eval DB.

```python
# eval/runner.py — create one eval engine per run, hand each case a fresh Store.
# Default path is an eval-scoped DB, never ./osint.db.
EVAL_DB_DEFAULT = Path(__file__).parent / "results" / "eval_runs.db"

def run_eval(..., eval_db_url: str | None = None):
    if eval_db_url is None:
        EVAL_DB_DEFAULT.parent.mkdir(parents=True, exist_ok=True)
    engine = build_engine(eval_db_url or f"sqlite:///{EVAL_DB_DEFAULT}")
    session_factory = make_session_factory(engine)
    ...
    case_metrics = [_run_one_case(case, runner_fn, n, session_factory) for case in cases_data]

def _run_one_case(case, runner_fn, enabled_source_count, session_factory):
    session = session_factory()
    store = SqliteStore(session)
    try:
        result = runner_fn(case["indicator"], store=store)   # explicit store, both b1 & system
    except Exception as exc:
        error = str(exc); result = None
    finally:
        session.close()   # close the session directly, not via private store._s
    ...
```

**DoD (T7a)**: running `python -m eval.runner --runner system` (and `--runner b1`) writes
only the eval DB (`eval/results/eval_runs.db` or `--eval-db`), never `backend/osint.db`;
both runners receive `store=` explicitly.

### T7b — register the `"system"` runner

```python
from app.agents.graph import run_supervisor_system

RUNNERS: dict[str, Callable[..., InvestigationResult]] = {
    "b1": run_fixed_pipeline,
    "system": run_supervisor_system,   # ← newly registered in L2a
    # "b0": run_single_llm_baseline,   # added in L2b — backend/app/baselines/b0.py
}
```
`argparse choices` already derive from `sorted(RUNNERS)`, so `--runner system` works
with no further change.

**Update the L1.5 contract test** (`tests/test_eval_runner.py`) which currently asserts
`"system" not in RUNNERS` and would now fail:
```python
def test_b0_not_in_runners():                 # was test_b0_and_system_not_in_runners
    assert "b0" not in RUNNERS, "B0 must not exist as a stub before L2b"

def test_system_in_runners():                 # new L2a contract
    assert "system" in RUNNERS
    assert RUNNERS["system"] is run_supervisor_system
```

### T7c — API wiring

**`app/api/routes.py`** — switch import + call (note `store=store`, keep `201`):
```python
from app.agents.graph import run_supervisor_system

@router.post("/investigations", response_model=InvestigationResult, status_code=201)
def create_investigation(body: InvestigateRequest, store: StoreDep) -> InvestigationResult:
    try:
        return run_supervisor_system(body.indicator, store=store)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
```

**Failing tests**:
```python
# tests/test_api.py
@pytest.mark.usefixtures("no_default_db")
def test_post_investigation_has_new_fields(client, mock_fetchers):
    resp = client.post("/api/v1/investigations", json={"indicator": "example.com"})
    assert resp.status_code == 201
    data = resp.json()
    assert "iterations" in data and "stop_reason" in data
    assert data["iterations"] >= 1
    assert data["stop_reason"] is not None

# tests/test_eval_runner.py
@pytest.mark.usefixtures("no_default_db")
def test_eval_runner_system(tmp_path, mock_fetchers):
    # Self-contained: write a minimal smoke dataset to tmp_path. mock_fetchers keeps it
    # off the network; no_default_db keeps run_supervisor_system off the real osint.db.
    dataset = tmp_path / "smoke.json"
    dataset.write_text(json.dumps([
        {"indicator": "example.com", "type": "domain",
         "expected_sources": ["dns", "whois"], "pivot_expected": True, "split": "smoke"},
        {"indicator": "8.8.8.8", "type": "ip",
         "expected_sources": ["dns", "whois"], "pivot_expected": False, "split": "smoke"},
    ]), encoding="utf-8")

    summary = run_eval(dataset_path=dataset, runner_name="system", splits={"smoke"},
                       eval_db_url=f"sqlite:///{tmp_path}/eval.db")   # explicit eval DB (T7a)

    assert summary.runner == "system"
    assert summary.case_count == 2
    # B1-shaped metrics still hold for the system runner; verdict_accuracy stays null.
    assert summary.verdict_accuracy is None
```

> Triple isolation: T7a's explicit `eval_db_url` sends evidence to a `tmp_path` DB;
> `mock_fetchers` keeps it off the network; `no_default_db` is a belt-and-suspenders guard
> in case any code path still falls back to a default session. The real `backend/osint.db`
> is never touched and no network call is made.

**Verify**:
```bash
cd backend && uv run pytest tests/test_api.py tests/test_eval_runner.py -v
```

**DoD**: eval runner injects an explicit Store for every case (T7a) so neither `b1` nor
`system` writes `backend/osint.db`; `"system" in RUNNERS` and the old
`"system" not in RUNNERS` contract test is replaced; API returns 201 with `iterations>=1`
and non-null `stop_reason`; B1 eval metrics unchanged.

---

## 3. Final acceptance commands

```bash
# 1. Type check (0 errors required)
cd backend && uv run pyright app eval

# 2. Full test suite (all green)
cd backend && uv run pytest

# 3. B1 eval (verify B1 unmodified) — writes the eval DB, NOT backend/osint.db (T7a)
cd backend && uv run python -m eval.runner --dataset eval/data/smoke.json --runner b1

# 4. System eval (new) — also writes only the eval DB
cd backend && uv run python -m eval.runner --dataset eval/data/smoke.json --runner system

# 4b. Confirm the eval CLI did not touch the product DB
cd backend && test ! -f osint.db && echo "osint.db not created by eval ✓" || \
  echo "NOTE: osint.db exists — confirm it predates the eval run"

# 5. Manual smoke (network required)
cd backend && uv run python -c "
from app.agents.graph import run_supervisor_system
r = run_supervisor_system('example.com')
print('status:', r.status, '| iterations:', r.iterations, '| stop_reason:', r.stop_reason)
print('evidence:', [e.source for e in r.evidence])
print('log components:', sorted({l.component for l in r.logs}))
"
```

---

## 4. Boundary self-check (run before declaring L2a done)

- **Executor is not a passive function**: it calls `registry.plan_for()` itself and owns
  the domain→IP local pivot inside one invocation (`test_executor_owns_local_pivot`).
- **Orchestrator does not micromanage sources**: takes **no registry** at all
  (`test_orchestrator_takes_no_registry`), actions ⊆ `{plan, route, stop,
  strategic_pivot_considered}`, never sets `pivot_ip`, never writes `pivot_plan`.
- **Local vs strategic pivot separated**: local pivot in Executor; strategic pivot is a
  documented reserved Orchestrator slot, not implemented (it may only *log* a
  `strategic_pivot_considered` echoing Reasoning's `recommended_next`).
- **Reasoning has no tools**: both the source-level assertion AND the behavioral guard
  (tools/DB reads patched to raise) pass (`test_reasoning_behaviorally_uses_no_tools`).
- **Reasoning output is first-class**: `rationale` and `recommended_next` live in
  `SupervisorState`, not only in log details.
- **Single decision-trail order**: all logs use the shared `_next_step(state)` counter;
  `executor.start < reasoning.assess < orchestrator.stop` holds with no duplicate steps.
- **Eval never writes the product DB**: the runner injects an explicit eval Store per case
  (T7a); `python -m eval.runner --runner system` writes only the eval DB.
- **B1 untouched**: `run_fixed_pipeline` returns `iterations=0, stop_reason=None`.
- **L1.5 contract updated, not broken**: the `"system" not in RUNNERS` test is replaced by
  a `"system" in RUNNERS` contract; metrics/dataset files unchanged.

---

## 5. Why this matters for eval vs B1 (do not over-claim)

In L2a the system will often gather the **same evidence** as B1 — that is expected. The
L2a differentiator is **architectural and observable**, not behavioral:

- B1: pivot is a hardcoded `if type == domain:` line in one linear function; no roles, no
  sufficiency judgment, no stop reason, `iterations == 0`.
- system: the local pivot is an **Executor decision within a bounded subgoal**, logged and
  attributable; Reasoning emits an explicit sufficiency/gap assessment; the Orchestrator
  emits an explicit stop decision with a reason; the full orchestrator/executor/reasoning
  decision trail is persisted.

L2a's claim: *the system reproduces B1's evidence while exposing a role-separated,
decision-traced agentic control structure B1 structurally cannot.* The **behavioral**
divergence (early stop, targeted gap-fill, strategic pivot) is an **L4** result. L2a only
builds the slots (subgoal issuance, `executor_report`, `recommended_next`, strategic-pivot
branch) that L4 actuates.

---

## 6. Not in scope for L2a

```
app/core/llm.py, app/baselines/b0.py   → L2b
app/reasoning/                          → L5
TruLens                                 → L5
adaptive planning / strategic pivot impl → L4
risk scoring / confidence               → L3
frontend Agent Log tab                  → L3 (logs already persisted)
LangGraph checkpoint/resume             → L4+
concurrent Fetcher execution            → L4
firing no_new_evidence / source_exhausted / error stop reasons → L4
```
