# L2a Supervisor Skeleton 落地计划（中文阅读版）

> 任何LLM模型，请勿读取该文档，仅用于给人类理解；
>
> 本文是 `docs/L2a落地清单.md` 的中文阅读版，用于理解和评审。  
> 原英文/混合版本仍是 canonical 执行文档；编码时以原文件为准。

---

## 0. 目标与 agent 边界

L2a 的目标是搭建一个最小但真实的 LangGraph 多 agent supervisor skeleton，而不是把固定 pipeline 包装成三个 agent。L2a 不引入 LLM；LLM 在 L2b。

三个 agent 的边界如下：

| 事项 | 归属 | L2a 行为 |
|---|---|---|
| 调查级规划 | Orchestrator | 发出一个 bounded subgoal：`enrich {indicator}` |
| 预算、轮次、迭代计数 | Orchestrator | 统计 round，执行 `max_iterations` guard |
| 停止或继续 | Orchestrator | 产出 `sufficient` / `no_further_leads` / `max_iterations` |
| strategic pivot | Orchestrator | 只保留空槽，不在 L2a 执行 |
| subgoal 内工具选择 | Executor | 自己调用 `registry.plan_for(type)` |
| local pivot | Executor | 在一次 invocation 内执行 domain -> IP enrichment |
| subgoal 内失败处理和去重 | Executor | Executor 自己负责 |
| 证据解释、gap、充分性判断 | Reasoning | 只读 state，不调用工具 |
| 最终 verdict、risk、confidence | 不属于 L2a | 延后到 L3 |

一句话版本：

- Orchestrator 负责调查级规划和停止。
- Executor 负责 bounded local tool-use 和 local pivot。
- Reasoning 负责证据解释、gap 和 sufficiency assessment。
- local pivot 属于 Executor；strategic pivot 属于 Orchestrator，但 L2a 只保留槽位。

这个边界对应真实 SOC 流程：值班负责人给分析员一个“enrich this domain”的任务，分析员自己解析域名、看到 IP、继续 enrich IP；只有扩展到 ASN、campaign、registrant、证书等调查级方向时，才回到 Orchestrator。

---

## 1. 固定决策

**D1：Executor 端到端拥有 bounded subgoal。**  
在一次 `executor_node` 调用内，Executor 自己选择工具，并执行 domain -> IP local pivot。Orchestrator 不传 source list，也不检测或规划 pivot。

**D2：agent_logs 统一记录 supervisor 和 source 日志。**  
`orchestrator` / `executor` / `reasoning` 和 `dns` / `whois` 等 source logs 都写入同一张 `agent_logs` 表，通过 `component` 区分。

**D3：API 暴露 `iterations` 和 `stop_reason`。**  
B1 固定 baseline 返回 `iterations=0, stop_reason=null`；system runner 返回 `iterations>=1` 且 `stop_reason` 非空。

**D4：strategic pivot 是保留槽。**  
L2a 只记录 L4 将来在哪里消费 `executor_report` 和 `recommended_next`，不执行新的 strategic subgoal。L2a 第一轮后停止。

---

## 2. 文件规划

新增文件：

```text
backend/app/agents/
  __init__.py
  state.py
  orchestrator.py
  executor.py
  reasoning.py
  graph.py

backend/tests/
  test_supervisor_state.py
  test_supervisor_nodes.py
  test_supervisor_graph.py
```

修改文件：

| 文件 | 修改 |
|---|---|
| `backend/pyproject.toml` | 添加 `langgraph>=0.2` 并更新 `uv.lock` |
| `app/models.py` | 添加 `StopReason`、`ReasoningResult`，给 `InvestigationResult` 加 `iterations` / `stop_reason` |
| `app/storage/schema.py` | 给 `InvestigationRow` 加 `iterations`、`stop_reason` |
| `app/storage/repository.py` | 给 `Store` / `SqliteStore` 加 `update_agent_result()` |
| `app/api/routes.py` | POST investigation 改为调用 `run_supervisor_system(..., store=store)` |
| `eval/runner.py` | 注册 `"system"`，并为每个 eval case 显式注入 Store |
| `backend/tests/conftest.py` | 新增共享 fixtures：`tmp_db_store`、`mock_fetchers`、`mock_registry`、`no_default_db` |

---

## T0 — LangGraph 依赖

目标：只添加 LangGraph 依赖，不写 agent 代码。

实现：

```toml
dependencies = [
    ...
    "langgraph>=0.2",
]
```

验证：

```bash
cd backend && uv run python -c "from langgraph.graph import StateGraph; print('ok')"
cd backend && uv run pyright app
```

完成标准：

- import 输出 `ok`
- `uv.lock` 已更新
- pyright 无新增错误

---

## T1 — Model / schema / store 扩展

目标：为 supervisor 结果增加最小数据结构。

需要新增：

- `StopReason`
- `ReasoningResult`
- `InvestigationResult.iterations: int = 0`
- `InvestigationResult.stop_reason: str | None = None`
- `InvestigationRow.iterations`
- `InvestigationRow.stop_reason`
- `Store.update_agent_result(...)`

核心模型：

```python
class StopReason(str, Enum):
    sufficient = "sufficient"
    no_further_leads = "no_further_leads"
    max_iterations = "max_iterations"
    no_new_evidence = "no_new_evidence"      # L4 保留
    source_exhausted = "source_exhausted"    # L4 保留
    error = "error"                          # L4 保留

class ReasoningResult(BaseModel):
    gaps: list[str] = Field(default_factory=list)
    recommended_next: list[str] = Field(default_factory=list)
    stop_signal: bool = False
    rationale: str = ""
```

注意：

- B1 `run_fixed_pipeline()` 必须保持 `iterations=0, stop_reason=None`。
- 不自动删除或迁移 `backend/osint.db`。
- 测试必须使用 `tmp_path` DB。

验证：

```bash
cd backend && uv run pytest tests/test_models.py tests/test_repository.py -v
cd backend && uv run pyright app/models.py app/storage/
```

---

## T2 — SupervisorState

目标：定义 LangGraph 共享 state。

关键字段：

- 静态输入：`indicator`、`indicator_type`、`investigation_id`、`max_iterations`
- Orchestrator 控制字段：`phase`、`iteration`、`log_step`、`current_subgoal`
- Executor 输出：`queried_sources`、`pivot_done`、`pivot_ip`、`executor_report`
- evidence summary：`evidence_count`、`prev_evidence_count`、`evidence_summaries`
- Reasoning 输出：`gaps`、`recommended_next`、`rationale`、`stop_signal`
- 终止字段：`stop_reason`、`status`

明确禁止：

- 没有 `remaining_sources`
- Orchestrator 不拥有 source list

phase 分为两类：

```python
class OrchestratorPhase(str, Enum):
    initial = "initial"
    to_executor = "to_executor"
    to_reasoning = "to_reasoning"
    terminal = "terminal"
    after_executor = "after_executor"
    after_reasoning = "after_reasoning"
```

日志步进：

```python
def _next_step(state: SupervisorState) -> int:
    state["log_step"] += 1
    return state["log_step"]
```

所有 agent/source log 都必须使用 `_next_step(state)`，保证全局日志顺序唯一。

---

## T2.5 — 共享测试 fixtures

目标：新增 `backend/tests/conftest.py`，集中提供 supervisor 测试需要的 fixtures。

需要提供：

- `tmp_db_store`
- `mock_fetchers`
- `mock_registry`
- `no_default_db`

特别注意：

- `mock_fetchers` 必须 patch `app.agents.executor.FETCHERS`
- 同时 patch `app.service.FETCHERS`，保证 B1 非回归测试离线
- `no_default_db` 只保护测试，eval CLI 由 T7 显式 Store 注入保护

---

## T3 — Orchestrator node

目标：实现调查级 Orchestrator，不做 source/pivot 细节。

接口：

```python
make_orchestrator_node(store)
route_from_orchestrator(state)
```

关键边界：

- Orchestrator **不接收 `SourceRegistry`**
- 不读取 evidence 找 A-record
- 不设置 `pivot_ip`
- 不枚举 sources
- 不写 `pivot_plan`
- 只写调查级 action：`plan`、`route`、`stop`、可选 `strategic_pivot_considered`

状态机：

```text
incoming phase = initial:
  create investigation
  current_subgoal = {"target": indicator, "target_type": type, "scope": "enrich"}
  log orchestrator plan
  phase = to_executor

incoming phase = after_executor:
  iteration += 1
  log route
  phase = to_reasoning

incoming phase = after_reasoning:
  if stop_signal:
    stop_reason = sufficient
  elif iteration >= max_iterations:
    stop_reason = max_iterations
  else:
    可选 log strategic_pivot_considered
    stop_reason = no_further_leads
  update_agent_result
  log stop
  phase = terminal
```

路由：

```python
def route_from_orchestrator(state):
    if state["phase"] == "to_executor":
        return "executor"
    if state["phase"] == "to_reasoning":
        return "reasoning"
    if state["phase"] == "terminal":
        return END
    raise ValueError(...)
```

---

## T4 — Executor node

目标：实现真正的 tool-use agent。

接口：

```python
make_executor_node(store, registry)
```

Executor 职责：

- 读取 `current_subgoal`
- 自己调用 `registry.plan_for(IndicatorType(ttype))`
- 查询 primary target
- 如果 target 是 domain 且 DNS 有 A-record，在同一次 invocation 内执行 domain -> IP local pivot
- 写 `pivot_done`、`pivot_ip`、`executor_report`
- 写 evidence 和 source logs
- 最后设置 `phase = "after_executor"`

`_fetch_or_skip(...)` 规则：

- `(source, value)` 已查询：写 skipped log，返回 0
- disabled / requires key / no fetcher：写 skipped log，返回 0
- fetcher 正常或异常：都写 Evidence
- fetcher 异常必须转成 `Evidence(error=str(exc))`
- 成功或失败 fetch 都返回 1，因为失败 evidence 也会被 Reasoning 用来判断 gap
- state 里只保留 summary，不放 `raw_data`

summary 格式：

```python
{
    "source": "dns",
    "error": None,
    "normalized": {"a_records": ["1.2.3.4"]},
    "derived_from": None,
}
```

---

## T5 — Reasoning node

目标：实现 state-only analysis，不调用工具、不读 DB evidence。

接口：

```python
make_reasoning_node(store)
```

Reasoning 只读 state，包括：

- `evidence_count`
- `evidence_summaries`
- `executor_report`

Reasoning 写：

- `gaps`
- `recommended_next`
- `rationale`
- `stop_signal`
- `phase = "after_reasoning"`
- 一条 `component="reasoning", action="assess"` log

gap 规则：

| 条件 | gap |
|---|---|
| `evidence_count == 0` | `no evidence gathered` |
| domain 的 DNS evidence 有 error | `DNS failed — pivot blocked` |
| local pivot 已执行且 pivot evidence 有 error | `pivot IP enrichment failed` |
| WHOIS evidence 有 error | `WHOIS unavailable` |

sufficiency 规则：

```python
stop_signal = (evidence_count >= 2) and (gaps == [])
```

`recommended_next` 从 gaps 推导：

| gap | recommended_next |
|---|---|
| `DNS failed — pivot blocked` | `retry_dns_or_use_alternative_resolution` |
| `pivot IP enrichment failed` | `revisit_ip_enrichment` |
| `WHOIS unavailable` | `retry_whois` |
| `no evidence gathered` | `recheck_indicator_and_sources` |

禁止：

- 不 import / reference `FETCHERS`
- 不调用 `registry`
- 不调用 `.fetch(`
- 不调用 `store.get_evidence`
- 不调用 `store.get_investigation`

---

## T6 — Graph integration

目标：组装 LangGraph 并暴露 `run_supervisor_system()`。

核心结构：

```python
def build_supervisor_graph(store, registry=None):
    r = registry or SourceRegistry()
    g = StateGraph(SupervisorState)
    g.add_node("orchestrator", make_orchestrator_node(store))
    g.add_node("executor", make_executor_node(store, r))
    g.add_node("reasoning", make_reasoning_node(store))
    g.set_entry_point("orchestrator")
    g.add_conditional_edges("orchestrator", route_from_orchestrator)
    g.add_edge("executor", "orchestrator")
    g.add_edge("reasoning", "orchestrator")
    return g.compile()
```

`run_supervisor_system()`：

- 与 B1 类似，`store=None` 时自己创建 session
- 调用 `detect_and_validate`
- 创建 `inv_id`
- 调用 graph
- 最后从 store 读取 `InvestigationResult`

关键集成测试：

- graph 必须经过 executor，再经过 reasoning
- 初始 hop 不能跳过 executor
- `executor.start < reasoning.assess < orchestrator.stop`
- `step` 无重复
- domain local pivot 属于 executor
- IP target 不触发 local pivot
- 决策轨迹包含三个 role：orchestrator / executor / reasoning
- B1 仍返回 `iterations=0, stop_reason=None`

---

## T7 — Eval runner + API wiring

目标：让 eval runner 和 API 都能调用 L2a supervisor。

### T7a：eval runner 显式注入 Store

当前风险：`eval/runner.py::_run_one_case` 如果直接调用 `runner_fn(case["indicator"])`，会让 runner 默认写 `backend/osint.db`。

修复：

- eval runner 创建 eval 专用 DB
- 每个 case 创建 session + `SqliteStore`
- 调用 `runner_fn(case["indicator"], store=store)`
- session 显式关闭
- 默认 eval DB：`eval/results/eval_runs.db`
- 首次运行前创建 `eval/results/`

示意：

```python
EVAL_DB_DEFAULT = Path(__file__).parent / "results" / "eval_runs.db"

def run_eval(..., eval_db_url: str | None = None):
    if eval_db_url is None:
        EVAL_DB_DEFAULT.parent.mkdir(parents=True, exist_ok=True)
    engine = build_engine(eval_db_url or f"sqlite:///{EVAL_DB_DEFAULT}")
    session_factory = make_session_factory(engine)
    ...

def _run_one_case(..., session_factory):
    session = session_factory()
    store = SqliteStore(session)
    try:
        result = runner_fn(case["indicator"], store=store)
    finally:
        session.close()
```

### T7b：注册 system runner

```python
from app.agents.graph import run_supervisor_system

RUNNERS = {
    "b1": run_fixed_pipeline,
    "system": run_supervisor_system,
}
```

同时更新旧测试：

- 原来的 `"system" not in RUNNERS` 改掉
- 新增 `"system" in RUNNERS`
- B0 仍然不注册，留到 L2b

### T7c：API wiring

POST `/investigations` 改为：

```python
return run_supervisor_system(body.indicator, store=store)
```

必须保留：

- 201 status code
- `ValueError -> HTTP 422`
- `store=store` 注入，不能落默认 DB

---

## 3. 最终验收命令

```bash
cd backend && uv run pyright app eval
cd backend && uv run pytest
cd backend && uv run python -m eval.runner --dataset eval/data/smoke.json --runner b1
cd backend && uv run python -m eval.runner --dataset eval/data/smoke.json --runner system
cd backend && test ! -f osint.db && echo "osint.db not created by eval" || \
  echo "NOTE: osint.db exists — confirm it predates the eval run"
```

手动 smoke：

```bash
cd backend && uv run python -c "
from app.agents.graph import run_supervisor_system
r = run_supervisor_system('example.com')
print('status:', r.status, '| iterations:', r.iterations, '| stop_reason:', r.stop_reason)
print('evidence:', [e.source for e in r.evidence])
print('log components:', sorted({l.component for l in r.logs}))
"
```

---

## 4. 完成前边界自查

- Executor 不是 passive function：它自己 `registry.plan_for()`，并在一次 invocation 内做 domain -> IP local pivot。
- Orchestrator 不 micromanage sources：它不接收 registry，不设置 `pivot_ip`，不写 `pivot_plan`。
- local pivot 和 strategic pivot 分离：local pivot 在 Executor；strategic pivot 是 Orchestrator 保留槽，不执行。
- Reasoning 不调用工具：静态源码检查和行为测试都要通过。
- Reasoning 输出是一等字段：`rationale` 和 `recommended_next` 在 `SupervisorState` 中。
- 所有 logs 使用共享 `_next_step(state)`，顺序可验证。
- eval runner 不写产品 DB：所有 case 显式注入 eval Store。
- B1 不变：`run_fixed_pipeline()` 返回 `iterations=0, stop_reason=None`。
- L1.5 contract 是更新，不是破坏：`system` runner 正式注册，B0 仍保留到 L2b。

---

## 5. L2a 与 B1 的差异，不要过度宣传

L2a 通常会收集和 B1 相同的 evidence，这是预期行为。L2a 的价值不是准确率提升，而是架构和可观测性：

- B1：一个线性函数里的硬编码 domain -> IP pivot，没有角色、没有 sufficiency 判断、没有 stop reason。
- system：local pivot 是 Executor 在 bounded subgoal 内的决策；Reasoning 有 sufficiency/gap assessment；Orchestrator 有显式 stop decision；完整决策轨迹持久化到 `agent_logs`。

L2a 的 claim：

> system reproduces B1's evidence while exposing a role-separated, decision-traced agentic control structure B1 structurally cannot.

真正的行为差异，例如 early stop、targeted gap-fill、strategic pivot，要到 L4 才体现。L2a 只搭好这些槽位。

---

## 6. 不属于 L2a 的范围

```text
app/core/llm.py, app/baselines/b0.py     -> L2b
app/reasoning/                           -> L5
TruLens                                  -> L5
adaptive planning / strategic pivot impl -> L4
risk scoring / confidence                -> L3
frontend Agent Log tab                   -> L3
LangGraph checkpoint/resume              -> L4+
concurrent Fetcher execution             -> L4
no_new_evidence/source_exhausted/error   -> L4
```
