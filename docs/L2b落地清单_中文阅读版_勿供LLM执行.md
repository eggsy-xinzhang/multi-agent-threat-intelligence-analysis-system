# L2b 落地清单中文阅读版

> **仅供人类阅读。不要把本文件作为 LLM 编码输入。**
>
> 给 coding agent / LLM 执行任务时，请只让它读取：
>
> - `docs/L2b落地清单.md`
>
> 本文件是给项目成员理解 L2b 目标、边界和验收方式的中文说明版。它会解释“为什么这么做”和“每一步交付什么”，但不保证包含所有测试代码和实现细节。真正执行、验收、排错时，以 canonical 文件 `docs/L2b落地清单.md` 为准。

---

## 0. L2b 要解决什么

L2b 的主题是：

**LiteLLM + B0 + 最小 LLM Reasoning**

用更直白的话说，L2b 要做三件事：

1. 给项目装一个统一的 LLM 接口。
2. 增加一个最简单的 LLM baseline，叫 B0。
3. 让现有 Reasoning Agent 可以在配置打开时使用 LLM 生成解释、缺口和下一步建议。

L2b 不是为了立刻提高威胁判断准确率。它的核心价值是：

- LLM 接入方式统一；
- LLM 输出可校验；
- LLM 失败时不会把系统炸掉；
- eval runner 可以同时跑 B0、B1、system 三条线，方便以后比较。

---

## 1. L2b 的目标

L2b 要完成这些目标：

- `backend/app/core/llm.py` 成为唯一的 LiteLLM wrapper。
- 业务代码不能直接 import OpenAI、DashScope、千问 SDK 或其他供应商 SDK。
- 模型、API endpoint、API key 都通过配置控制。
- dev 阶段用千问 API。
- 以后切成本地 vLLM 时，只改配置，不改业务代码。
- 补齐 B0 baseline，也就是“裸 LLM baseline”。
- Reasoning Agent 支持最小 LLM 模式，生成：
  - `gaps`：当前证据缺口；
  - `recommended_next`：建议下一步；
  - `rationale`：分析理由。
- eval runner 可以分别运行：
  - `b0`
  - `b1`
  - `system`

---

## 2. L2b 不做什么

这些事情 L2b 明确不做：

- 不让业务代码直接调用供应商 SDK。
- 不让 LLM 生成确定性分数。
- 不让 LLM 生成 `risk_score`、`confidence`、`verdict_accuracy`。
- 不让 LLM 直接决定最终 verdict。
- 不做复杂 adaptive planning。
- 不做战略 pivot。
- 不做前端 dashboard。
- 不做模型评测和模型选型。
- 不扩数据库 schema 来保存 token / latency。

L2b 只把 token、latency、model name 这类信息写进 `agent_logs.detail`。

---

## 3. 架构决策

### D1：B0 是 indicator-only 的 single LLM baseline

B0 只接收原始 indicator，例如：

- `example.com`
- `8.8.8.8`

B0 不查 DNS，不查 WHOIS，不调用 Executor，也不读取 B1 / system 已经查出来的证据。

原因是：B0 要回答的问题是：

> 一个裸 LLM 在没有工具、没有证据的情况下，看到一个 IOC 能说出什么？

如果 B0 读取了 B1 或 system 的 evidence，它就不再是 baseline，而变成了“LLM 总结器”。

B0 的输出会保存到 log 里，但不会被当成最终 verdict。

---

### D2：Reasoning 用配置切换 rule / llm

现有 Reasoning node 不拆成两个 agent。

仍然保留：

```text
make_reasoning_node(store)
```

但内部通过配置选择模式：

```yaml
reasoning:
  mode: rule
```

或：

```yaml
reasoning:
  mode: llm
```

含义是：

- `rule`：沿用 L2a 的规则版 Reasoning。
- `llm`：调用 `core/llm.py`，让 LLM 生成 `gaps / recommended_next / rationale`。

这样做的好处是：

- L2a 的 LangGraph 结构不用改；
- L2a 的旧测试可以继续稳定通过；
- L2b 只是在 Reasoning 内部增加一个可选 LLM 模式。

---

### D3：LLM 只能生成分析字段，不能生成控制字段

LLM 允许输出：

```json
{
  "gaps": ["WHOIS unavailable"],
  "recommended_next": ["retry_whois"],
  "rationale": "WHOIS failed, but DNS evidence exists."
}
```

LLM 不允许输出并影响系统的字段包括：

- `stop_signal`
- `confidence`
- `risk_score`
- `verdict`
- `verdict_accuracy`
- `severity`

如果 LLM 输出了这些字段，系统会拒绝这次输出。

更准确地说：

- LLM 不能直接设置 `stop_signal`。
- 但是在 `reasoning.mode=llm` 下，LLM 生成的 `gaps` 会被 deterministic code 使用。
- 所以 LLM 会间接影响 `stop_reason` 是 `sufficient` 还是 `no_further_leads`。
- 但在 L2b 当前单轮流程下，它不会改变 graph 的轮数，也不会触发复杂规划。

---

### D4：LLM 输出必须结构化校验

这是 L2b 的关键安全线。

每一次 LLM 输出都必须先通过结构化校验，才能进入系统状态。

允许的原始输出形式只有两种：

1. 整段内容就是一个 JSON object。
2. 标准 fenced JSON block，例如：

```text
```json
{"gaps": [], "recommended_next": [], "rationale": "ok"}
```
```

不接受“散文里夹一个 JSON”这种形式。

例如这种不接受：

```text
Sure, here is the result: {"gaps": []}
```

原因是：如果系统从一段自然语言里强行抽 `{...}`，就会把不干净的 LLM 输出伪装成结构化结果。

---

### D5：LLM 失败必须受控

L2b 定义两类错误：

- `LLMCallError`
  - API 调用本身失败；
  - 例如 timeout、auth error、rate limit、connection error。

- `LLMOutputError`
  - API 返回了内容，但内容无法解析；
  - 例如不是 JSON、不是 object、缺少 content。

失败策略：

- B0 失败时：返回 `InvestigationStatus.failed`，写 `b0/llm_error` log，不炸 eval runner。
- Reasoning 失败时：fallback 到 rule mode，写 `reasoning/llm_fallback` log，并记录失败原因。

这样做的意义是：

> LLM 可以失败，但系统不能因为一次 LLM 失败就不可观测地崩掉。

---

### D6：eval runner 继续显式注入 Store

L2a 已经做了 eval DB 隔离，L2b 必须保持。

eval runner 调用 runner 时，仍然必须是：

```python
result = runner_fn(case["indicator"], store=store)
```

这适用于：

- B0
- B1
- system

eval 不能写真实产品库：

```text
backend/osint.db
```

---

### D7：pipeline_success 的语义要修正

以前只要 runner 没 crash、有 result，就可能被算成成功。

L2b 以后不够了，因为 B0 可能返回一个受控失败结果：

```text
result.status == failed
```

所以 L2b 要把成功定义改成：

```text
result is not None and result.status == completed
```

这能避免 B0 LLM 失败时被误算成 pipeline 成功。

---

## 4. 文件计划

### 新增文件

```text
backend/app/core/__init__.py
backend/app/core/config.py
backend/app/core/llm.py

backend/app/baselines/__init__.py
backend/app/baselines/b0.py

backend/config.yaml
backend/.env.example

backend/tests/test_config.py
backend/tests/test_llm_wrapper.py
backend/tests/test_b0_baseline.py
```

这些文件的职责：

- `core/config.py`
  - 读取 `.env` 和 `config.yaml`；
  - 生成配置对象。

- `core/llm.py`
  - 唯一 LiteLLM wrapper；
  - 负责调用模型；
  - 负责解析 JSON；
  - 负责包装 LLM 错误。

- `baselines/b0.py`
  - B0 baseline runner；
  - 只调用 LLM，不查工具，不进入 supervisor。

- `config.yaml`
  - 非秘密配置；
  - 模型名、endpoint、temperature、max_tokens 等。

- `.env.example`
  - 告诉开发者需要哪些环境变量；
  - 不放真实 key。

---

### 修改文件

```text
backend/pyproject.toml
backend/app/agents/reasoning.py
backend/eval/runner.py
backend/eval/metrics.py
backend/tests/test_eval_runner.py
backend/tests/test_metrics.py
backend/tests/test_supervisor_nodes.py
backend/tests/test_supervisor_graph.py
backend/tests/test_llm_boundaries.py
```

---

## 5. 当前推荐配置

开发打通阶段建议使用最省 token 的模型：

```yaml
llm:
  model: openai/qwen-turbo
  api_base: https://dashscope.aliyuncs.com/compatible-mode/v1
  api_key_env: DASHSCOPE_API_KEY
  temperature: 0.0
  max_tokens: 200
  timeout_seconds: 30
  response_format: json_object

reasoning:
  mode: rule

logging:
  log_llm_metadata: true
```

说明：

- `openai/qwen-turbo` 用来打通链路，便宜。
- `max_tokens: 200` 足够 L2b 返回结构化 JSON。
- `reasoning.mode: rule` 表示默认 system 不调用 LLM，省 token。
- 只有测试 B0 或 LLM Reasoning 时，才临时打开 LLM 模式。

真实 API key 放在：

```text
backend/.env
```

格式类似：

```bash
DASHSCOPE_API_KEY=你的真实 key
```

不要把真实 key 写进代码或提交到 git。

---

## 6. 任务拆分

### T0：依赖和配置骨架

目的：

先把 LiteLLM 和 dotenv 装进项目，并创建最小配置文件。

交付物：

- `backend/pyproject.toml` 加依赖：
  - `litellm`
  - `python-dotenv`
- `backend/config.yaml`
- `backend/.env.example`
- `backend/app/core/__init__.py`

验收：

```bash
cd backend && uv run python -c "import litellm, dotenv; print('ok')"
cd backend && uv run pyright app
cd backend && uv run pytest
```

完成标准：

- 依赖能 import；
- 配置文件存在；
- 没有提前写业务逻辑；
- 旧测试不回归。

当前状态：已完成。

---

### T1：配置加载器

目的：

实现 `app/core/config.py`，统一读取 `.env` 和 `config.yaml`。

交付物：

- `load_config()`
- `get_config(refresh=False)`
- `LLMConfig`
- `ReasoningConfig`
- `LoggingConfig`
- `AppConfig`

必须支持：

- 从 YAML 读取模型配置；
- 从环境变量读取 API key；
- `response_format` 可选；
- `reasoning.mode` 默认是 `rule`；
- 非法 mode 快速失败；
- `get_config()` 有缓存；
- `refresh=True` 可以强制重读。

验收：

```bash
cd backend && uv run pytest tests/test_config.py -v
cd backend && uv run pyright app/core/config.py tests/test_config.py
cd backend && uv run pytest
```

完成标准：

- config 测试全绿；
- config 模块不 import LiteLLM；
- 加载配置不会触发真实 LLM 调用。

当前状态：已完成。

---

### T2：LiteLLM wrapper

目的：

实现项目唯一的 LLM 调用入口：

```text
backend/app/core/llm.py
```

这个文件负责：

- 调用 LiteLLM；
- 传入 model、api_base、api_key、temperature、max_tokens；
- 支持 `response_format`;
- 解析 JSON object；
- 包装调用错误；
- 返回 LLM metadata。

重要边界：

- 全项目只有 `core/llm.py` 可以 import `litellm`。
- 其他业务代码只能调用 `complete_json()`。
- 测试不能真实调用千问 API。

需要支持的成功输出：

- 纯 JSON object；
- 标准 fenced JSON block。

需要拒绝的输出：

- 无效 JSON；
- JSON array；
- 空 content；
- 缺 content；
- 散文里夹 `{...}`。

失败处理：

- transport / vendor error 转成 `LLMCallError`；
- 输出解析错误转成 `LLMOutputError`。

验收：

```bash
cd backend && uv run pytest tests/test_llm_wrapper.py -v
cd backend && uv run pyright app/core/llm.py tests/test_llm_wrapper.py
cd backend && uv run pytest
```

完成标准：

- wrapper 测试全绿；
- pyright 零错误；
- 全量测试不回归；
- 没有真实 API 调用；
- `ModelResponse` 访问方式和 LiteLLM 真实返回结构对齐。

当前状态：已完成。

---

### T3：B0 single-LLM baseline

目的：

实现 B0 baseline：

```text
backend/app/baselines/b0.py
```

B0 的行为：

- 输入一个 indicator；
- 不查 DNS；
- 不查 WHOIS；
- 不调用 registry；
- 不进入 supervisor graph；
- 只调用一次 LLM；
- 把 LLM 输出写进 agent log；
- 返回 `InvestigationResult`。

B0 输出必须结构化校验，只接受：

- `gaps`
- `recommended_next`
- `rationale`

如果 LLM 输出非法：

- 返回 `InvestigationStatus.failed`；
- 写 `b0/llm_error`；
- 不 crash。

验收：

```bash
cd backend && uv run pytest tests/test_b0_baseline.py -v
cd backend && uv run pyright app/baselines/b0.py tests/test_b0_baseline.py
```

完成标准：

- B0 可以返回 `InvestigationResult`；
- B0 不碰 fetchers / registry / supervisor graph；
- B0 可以接受 eval 注入的 Store；
- B0 不写 verdict / risk / confidence；
- 失败时 controlled failure。

---

### T4：把 B0 接入 eval runner

目的：

让 eval CLI 支持：

```bash
--runner b0
```

并且修正 metrics 里的成功语义。

需要修改：

- `backend/eval/runner.py`
- `backend/eval/metrics.py`
- `backend/tests/test_eval_runner.py`
- `backend/tests/test_metrics.py`

关键点：

```text
pipeline_success = result is not None and result.status == completed
```

验收：

```bash
cd backend && uv run pytest \
  tests/test_metrics.py::test_failed_result_is_not_pipeline_success \
  tests/test_eval_runner.py::test_b0_in_runners \
  tests/test_eval_runner.py::test_eval_runner_b0 -v

cd backend && uv run pyright eval/runner.py eval/metrics.py tests/test_eval_runner.py tests/test_metrics.py
```

完成标准：

- `RUNNERS` 里有 `b0`；
- B0 接收 eval Store；
- B1 / system 不变；
- B0 failed 不会被算成 success；
- `verdict_accuracy` 仍然是 `None`。

---

### T5：Reasoning 支持 LLM 模式

目的：

让现有 Reasoning node 支持：

```yaml
reasoning:
  mode: llm
```

但保持 L2a 的 agent 边界：

- Reasoning 不调用 fetchers；
- Reasoning 不读 DB evidence；
- Reasoning 只读 state 里的 evidence summary 和 executor report。

LLM 模式成功时：

- 写入 `gaps`
- 写入 `recommended_next`
- 写入 `rationale`
- 写 `reasoning/llm_metadata`

LLM 模式失败时：

- fallback 到 rule mode；
- 写 `reasoning/llm_fallback`；
- fallback log 里要包含失败原因。

必须拒绝：

- missing fields；
- wrong field type；
- unsupported extra field；
- transport error。

验收：

```bash
cd backend && uv run pytest tests/test_supervisor_nodes.py::TestReasoning -v
cd backend && uv run pyright app/agents/reasoning.py tests/test_supervisor_nodes.py
```

完成标准：

- rule mode 保持 L2a 行为；
- llm mode 可以设置 `gaps / recommended_next / rationale`；
- `stop_signal` 仍由 deterministic code 计算；
- LLM 错误不向 graph 外传播；
- Reasoning 在 rule 和 llm 模式下都不读 DB evidence。

---

### T6：system graph 的 LLM Reasoning smoke

目的：

验证 LangGraph system 在 `reasoning.mode=llm` 下仍能跑通。

重点：

- 不改变 graph topology；
- 测试里 fake LLM；
- 不真实调用 API；
- 继续保留 L2a graph order 测试。

验收：

```bash
cd backend && uv run pytest tests/test_supervisor_graph.py -v
cd backend && uv run pyright tests/test_supervisor_graph.py
```

完成标准：

- system graph 在 LLM Reasoning 模式下能跑；
- 测试不联网；
- 旧的 rule-mode graph 测试不回归。

---

### T7：B0 / B1 / system 三条 eval smoke

目的：

让 eval runner 可以分别跑：

```bash
uv run python -m eval.runner --dataset eval/data/smoke.json --runner b0
uv run python -m eval.runner --dataset eval/data/smoke.json --runner b1
uv run python -m eval.runner --dataset eval/data/smoke.json --runner system
```

L2b 不做一个合并报表。

所谓“三方对比”是指：

- 同一 dataset；
- 三个 runner；
- 三次 summary；
- 人类可以并排看结果。

验收：

```bash
cd backend && uv run pytest tests/test_eval_runner.py -v
cd backend && uv run pyright eval/runner.py tests/test_eval_runner.py
```

完成标准：

- B0 / B1 / system 都注册；
- eval 使用显式 eval DB；
- eval 不写 `backend/osint.db`；
- B1 行为不变。

---

### T8：边界守护测试

目的：

加一批防止未来架构漂移的测试。

必须守住：

- 只有 `core/llm.py` import LiteLLM；
- app 代码不能直接 import OpenAI / DashScope / Anthropic；
- LLM-facing code 不写 deterministic score；
- validator 拒绝结构不合规的 LLM 输出。

验收：

```bash
cd backend && uv run pytest tests/test_llm_boundaries.py -v
```

完成标准：

- LiteLLM import 隔离；
- vendor SDK direct import 被禁止；
- LLM 输出 validator 拒绝缺字段、错类型、多余字段；
- LLM 不写 deterministic score。

---

## 7. 最终验收命令

L2b 全部完成后，需要跑：

```bash
# 类型检查
cd backend && uv run pyright app eval

# 全量测试
cd backend && uv run pytest

# B0 eval smoke
cd backend && uv run python -m eval.runner \
  --dataset eval/data/smoke.json \
  --runner b0 \
  --eval-db sqlite:///eval/results/l2b_b0_smoke.db

# B1 eval smoke
cd backend && uv run python -m eval.runner \
  --dataset eval/data/smoke.json \
  --runner b1 \
  --eval-db sqlite:///eval/results/l2b_b1_smoke.db

# system eval smoke
cd backend && uv run python -m eval.runner \
  --dataset eval/data/smoke.json \
  --runner system \
  --eval-db sqlite:///eval/results/l2b_system_smoke.db
```

还要确认 eval 没写产品库：

```bash
cd backend && test ! -f osint.db && echo "osint.db absent" || \
  echo "osint.db exists; confirm timestamp predates eval run"
```

手动 smoke 必须使用临时 Store，不能无参数直接写默认产品库。

---

## 8. 边界自检

最终必须能回答这些问题：

- `core/llm.py` 是不是唯一 LiteLLM wrapper？
- 有没有业务代码直接 import vendor SDK？
- B0 有没有污染 system agent？
- B0 有没有调用 fetchers / registry？
- Reasoning 有没有调用 fetchers？
- Reasoning 有没有读 DB evidence？
- LLM 有没有写 risk / confidence / verdict？
- LLM 输出有没有结构化校验？
- LLM 失败有没有 fallback 或 controlled error？
- eval 有没有继续注入显式 Store？
- eval 有没有避免写真实 `backend/osint.db`？
- B1 是否保持 non-regression？
- B0 / B1 / system 是否都能跑 smoke？

---

## 9. 和前端的关系

L2b 基本不改前端。

它主要是后端能力：

- LLM wrapper；
- B0 baseline；
- Reasoning 的 LLM mode；
- eval 三方 smoke；
- token / latency / model name log。

前端最多间接看到：

- `agent_logs` 里多了 LLM metadata；
- Reasoning rationale 可能更自然语言化；
- gaps / recommended_next 可能更丰富。

但 L2b 不做：

- 模型选择页面；
- token dashboard；
- eval dashboard；
- 前端输入 API key；
- 报告可视化。

---

## 10. 和本地 vLLM 的关系

L2b 默认使用一个全局 LLM 配置。

当前配置形态类似：

```yaml
llm:
  model: openai/qwen-turbo
  api_base: https://dashscope.aliyuncs.com/compatible-mode/v1
  api_key_env: DASHSCOPE_API_KEY
```

以后换成本地 vLLM，可以变成：

```yaml
llm:
  model: openai/local-qwen
  api_base: http://localhost:8000/v1
  api_key_env: LOCAL_VLLM_API_KEY
```

业务代码不应该改。

后续如果要不同 agent 用不同模型，可以扩展成：

```yaml
llm:
  default:
    model: openai/qwen-turbo
    api_base: https://dashscope.aliyuncs.com/compatible-mode/v1
    api_key_env: DASHSCOPE_API_KEY

  reasoning:
    model: openai/local-qwen-7b
    api_base: http://localhost:8000/v1
    api_key_env: LOCAL_VLLM_API_KEY

  orchestrator:
    model: openai/qwen-plus
    api_base: https://dashscope.aliyuncs.com/compatible-mode/v1
    api_key_env: DASHSCOPE_API_KEY
```

但这不是 L2b 要做的。

L2b 先做一个总插座；后续再做多插座配电箱。

---

## 11. 当前进度

截至本阅读版创建时：

- T0 已完成并验收通过。
- T1 已完成并验收通过。
- T2 已完成并验收通过。
- 下一步是 T3：实现 B0 single-LLM baseline。

T0-T2 已验证：

```text
T0: dependency/config skeleton 通过
T1: config tests 8/8 通过，全量 190 passed
T2: llm wrapper tests 12/12 通过，全量 202 passed
```

---

## 12. 给队友的一句话解释

L2b 不是在“让 AI 判断恶意不恶意”。

L2b 是在做一层安全、统一、可替换的 LLM 接入：

- 所有模型调用走一个入口；
- LLM 输出必须是结构化 JSON；
- LLM 失败不能让系统崩；
- B0 提供裸 LLM baseline；
- Reasoning 可以最小化使用 LLM 做解释；
- eval 可以同时跑 B0、B1、system。

真正的准确率、风险评分、报告质量，是后续 L3 以后再处理的事情。

