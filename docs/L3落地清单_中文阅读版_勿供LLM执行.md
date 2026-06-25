# L3 证据接地裁决 + 报告骨架 — 中文阅读版（draft v10）

> **重要标注：本文件仅供人类阅读。请不要把本文件提供给 LLM / AI coding agent 作为上下文、提示词或执行依据。**
>
> **AI 执行、代码实现、测试实现只允许以 `docs/L3落地清单.md` 为准。**
>
> 本文件是中文阅读版，用来帮助人理解 L3 要做什么、为什么这么做、边界在哪里。它不是 canonical plan，不是开发任务源，不参与验收。若本文件与 `docs/L3落地清单.md` 有任何冲突，以 `docs/L3落地清单.md` 为准。

---

## 0. 目标与非目标

### 0.1 L3 要实现什么

L3 的目标是让 `system` runner 产出一个真正基于证据的判断和最小可追踪报告，同时不越过“确定性规则 / LLM”边界。

具体目标：

1. `system` 能输出 `verdict`、`confidence`、`risk_score`、`risk_level`、`rationale`。
2. 产出一个最小报告骨架，不追求漂亮 UI，只要求结构稳定、可追踪，每条 claim 都引用真实存在的 evidence。
3. LLM 可以写叙述、理由、claim 文本，但不能发明 evidence，也不能设置或判断任何数字。
4. L3 中 `infrastructure_context` 是 inactive，不由 LLM 判断，不参与打分；未来 L4 再决定是否启用。
5. `verdict`、`confidence`、`risk_score` 必须由可解释、可测试的规则和 evidence-derived features 计算出来。
6. eval 能计算 `system` 的基础 `verdict_accuracy`，并带 `verdict_coverage` 防止系统靠大量 unknown 逃避评分。
7. B0 / B1 / system 仍然能独立运行、互相比较，L2a/L2b 的边界不被破坏。

### 0.2 L3 不做什么

以下内容推迟：

```text
adaptive planning / early stop / targeted gap-fill / strategic pivot execution  -> L4
multi-round confidence curve (RQ1)                                              -> L4
dev-set model comparison + final-model freeze                                   -> L3.5
holdout evaluation                                                              -> L6
TruLens / Agent Lab / observability tab                                         -> L5
STIX 2.1 / JSON / PDF / HTML export, MITRE ATT&CK mapping, TLP                   -> L5
Critic / verification agent                                                     -> future
复杂 conflict detector                                                           -> L4+
timeline builder                                                                -> L5
frontend report UI                                                              -> L3 FE task
B0 产生 verdict                                                                 -> out of scope
```

### 0.3 关键预期

L3 建的是机制，不是检测效果。

当前默认只启用 `dns` + `whois`，它们都是 context source，不是 verdict-capable source。因此 smoke 数据上大多数 verdict 会是 `unknown`，confidence 也低。

`benign` 不会因为“没查到恶意”自动出现。只有接入能够真正断言 benign 的 source，或至少第二个 verdict-capable source 形成足够覆盖之后，`benign` 才开始出现。

这不是 bug，是保守语义：

```text
L3 证明 scoring / grounding / report / eval 机制可运行、可解释、可测试；
不声称当前就能准确检测威胁。
```

---

## 1. 架构决策

### D1 — Verdict 归 Reasoning Agent；数字来自确定性工具

`verdict`、`confidence`、`risk_score`、`risk_level` 在现有 `reasoning_node` 内产生。

但 Reasoning Agent 不直接“拍脑袋”给数字，而是调用新的纯函数工具包：

```text
app/reasoning/
  scorer.py
  confidence.py
  verdict.py
  correlation.py
  grounding.py
  report.py
```

边界：

- Reasoning node 是 agent 节点，负责 state I/O、LLM 调用点、控制流。
- `app/reasoning/` 是 Layer-⑤ deterministic tool package，只放纯函数。
- 工具不读 state、不读 DB、不访问网络、不调用 LLM。
- Orchestrator 只持久化结果，不解释证据、不决定 verdict。
- 不新增第四个 agent。

### D2 — 确定性逻辑与 LLM 的边界

LLM 不能设置这些字段：

| 输出 | 来源 |
|---|---|
| `risk_score` | D3 的确定性加权规则 |
| `risk_level` | 对 `risk_score` 的固定阈值映射 |
| `verdict` | `risk_score` + confidence floor + benign gate |
| `confidence` | source reliability、成功 source 数、一致性公式 |
| `infrastructure_context` | L3 inactive，值为 0，不由 LLM 判断 |
| `stop_signal` | 沿用 L2a/L2b |
| claim 的 evidence refs 是否有效 | deterministic grounding checker |

LLM 可以做：

- 写 `rationale` 叙述。
- 草拟 `evidence_claims` 文本。
- 调整 `recommended_next` / `recommended_actions` 的表达。

LLM 不允许输出：

```text
risk_score
risk_level
verdict
confidence
stop_signal
verdict_accuracy
infrastructure_context score/category
不存在的 evidence id
```

如果 LLM payload 里出现这些字段，allowlist validator 失败，系统回退到 rule-mode。

### D3 — 风险评分规则

L3 实现的是可配置 scoring framework，不是行业标准公式。威胁情报领域没有单一通用 IOC risk score。

L3 冻结的是 scoring interface，不是最终参数。权重、阈值、K、source reliability 都在 `config.yaml` 里，L3.5 再基于 dev set 校准。

默认 factor：

| Factor | 输入来源 | 默认权重种子 |
|---|---|---|
| `malicious_signal` | verdict-capable source 的 `source_score × source_reliability` | 0.55 |
| `recency` | threat signal 的 `signal_time` 衰减，不是 fetch time | 0.15 |
| `infrastructure_context` | L3 inactive，保留槽位，值 0 | 0.20 unused |
| `conflict_penalty` | 最小一致/冲突信号，作为扣分项 | 0.10 |

L3 中 active positive factor 只有：

```text
malicious_signal
recency
```

因为 `infrastructure_context` inactive，如果不重新归一化，risk_score 最高只能到 0.70，`malicious` 和 `critical` 会几乎不可达。所以 L3 会把 active weights 归一化：

```text
malicious_signal: 0.55 / 0.70 = 0.7857
recency:          0.15 / 0.70 = 0.2143
infrastructure_context: 0
```

`FactorScore.weight` 记录实际使用的 renormalized weight，不是原始 seed。

### D3.1 malicious_signal

旧设计里可能有 `source_reputation + malicious_hits` 两个项。L3 将它们合并成一个产品：

```text
malicious_signal = clamp(Σ(source_score_i × source_reliability_i), 0, 1)
```

含义：

- `source_score` 是本次 evidence 对当前 IOC 的恶意信号，比如 AbuseIPDB `abuseConfidenceScore / 100`。
- `source_reliability` 是配置层面的静态 source 信任度。
- 多个 source 命中时可以累积，但最终 clamp 到 1。
- reliability 是风险折扣，不是投票权重。

### D3.2 recency

`recency` 只看 threat signal 的时间，不看我们刚刚 fetch 的时间。

正确语义：

```text
AbuseIPDB lastReportedAt / feed last-seen 这种才是 signal_time
DNS/WHOIS fetch time 不是 signal_time
```

而且 recency 只统计 adverse signal：

```text
source_verdict in {malicious, suspicious}
或者 source_score > 0
```

如果一个 benign/unknown source 有时间戳，它不能抬高 risk。否则“新鲜的 benign last-seen”会反而增加风险，这是错误的。

多个 adverse signal 有时间时，采用 freshest-wins：

```text
recency = decay(max(signal_time_i))
```

### D3a — Source signal schema 与 source 分类

L3 最重要的冻结项不是权重，而是 per-source normalized signal contract。未来接 AbuseIPDB、VT、OTX、URLhaus 时，所有 source 都要转换成这个 contract。

文档明确区分两种 shape：

#### 1. 持久化 signal sub-dict

写入：

```text
Evidence.normalized["signal"]
```

只包含 TI half + entity half，不嵌套 `normalized`、`evidence_id`、`source`、`derived_from`、`error`。

结构：

```python
Evidence.normalized["signal"] = {
  "source_score":   float | None,
  "source_verdict": str,
  "signal_time":    str | None,
  "categories":     list[str],
  "entity_type":    str,
  "entity_value":   str,
  "entity_role":    str,
}
```

#### 2. State-summary projection

Reasoning 读的是 `state["evidence_summaries"]`，它包含 signal 字段加上 Evidence row 的字段：

```python
{
  "evidence_id": str,
  "source": str,
  **Evidence.normalized["signal"],
  "normalized": dict,
  "derived_from": str | None,
  "error": str | None,
}
```

这样避免 `normalized["signal"]["normalized"]` 这种歧义。

### D3a.1 Entity hook

`entity_type`、`entity_value`、`entity_role` 是预留接口，不是 L3 的实体图功能。

L3 只填：

```text
primary: 原始 IOC
pivot: 由原始 IOC 派生出来的实体，例如 domain 解析出的 IP
```

这给 L4 留空间，例如未来表达“domain benign，但解析到 shared hosting malicious IP”这类多实体冲突。

### D3a.2 Source 分类

source 在 `config.yaml` 里分成：

```text
verdict_capable
context
benign_capable
```

默认：

```yaml
verdict_capable: [abuseipdb, virustotal, otx, urlhaus]
context: [dns, whois, shodan]
benign_capable: []
```

解释：

- `verdict_capable`：可以提供恶意/可疑判断的 source。
- `context`：只提供上下文，不参与 malicious sum，不单独支持 benign。
- `benign_capable`：真正允许输出 benign/harmless 的 source，必须是 `verdict_capable` 子集。L3 为空。

AbuseIPDB 是 verdict-capable，但不是 benign-capable。因为 `score 0` 只是 no reports，不是“证明干净”。

配置启动时要 cross-validate：

- `sources.yaml` 里的 enabled source 必须在 `{verdict_capable, context}` 中恰好出现一次。
- `benign_capable ⊆ verdict_capable`。
- 漏配或重复配置是启动错误。

### D4 — Confidence 公式

公式：

```text
n_eff = Σ source_reliability_i  over distinct successful sources
agree = agreement factor in [0,1]
confidence = clamp((1 - exp(-K * n_eff)) * agree, 0, 1)
```

L3 简化点：

- `source_reliability` 同时用于 risk weighting 和 confidence weighting。
- context source 的 reliability 设为 0，所以 DNS/WHOIS-only 情况 confidence 接近 0。
- 如果 L3.5 发现 context source 可以提高“调查充分性”但不能提高“恶意风险”，以后可以拆成两套配置。

### D5 — Verdict 阈值

规则：

```text
if confidence < CONF_FLOOR        -> unknown
elif risk_score >= T_MAL          -> malicious
elif risk_score >= T_SUS          -> suspicious
elif has_benign_support           -> benign
else                              -> unknown
```

核心语义：

```text
absence-of-malicious != benign
没有查到恶意，不等于证明 benign
```

所以 `benign` 需要 `has_benign_support`。

`has_benign_support` 有两条路径：

1. positive benign signal：
   - `source_verdict in {benign, harmless}`
   - 且 source 必须在 `benign_capable` allowlist 中
   - L3 中 `benign_capable` 为空，所以这条路径不可达

2. sufficient verdict-capable coverage：
   - `source_coverage >= min_coverage`
   - `successful_verdict_capable_count >= min_vc_sources`
   - 默认 `min_vc_sources = 2`

同时，任何 adverse verdict-capable signal 都 veto benign：

```python
no_vc_adverse = not any(source_verdict in ("malicious", "suspicious")
                       and source in verdict_capable)
has_benign_support = no_vc_adverse and (benign_signal or benign_coverage)
```

含义：

- 单个 AbuseIPDB `score 0` 不能 mint benign。
- 一个 source 说 harmless、另一个 source 有 stale suspicious，也不能 benign。
- 低 risk_score 只是低风险，不自动 benign。

### D5.1 Coverage 计算

coverage 的分母必须是“当前真的可调用的 source”，不是简单 `not requires_key`。

正确谓词：

```text
is_callable(s) = enabled and (not requires_key or key_available(s))
```

四个 state scalar：

```text
eligible_source_count
successful_source_count
successful_verdict_capable_count
source_coverage
```

Executor 计算这些值，Reasoning 只读 state，不读 registry。

### D5.2 risk_level 与 verdict 解耦

`risk_level` 是 presentation band：

```text
critical >= 0.90
high     >= 0.70
medium   >= 0.40
low      otherwise
```

它来自 `risk_score`，不是来自 `verdict`。

所以未来可能出现：

```text
verdict = unknown
risk_level = high
```

这不是矛盾。含义是：

```text
风险信号看起来严重，但证据不足以给出确定 verdict
```

### D6 — Report schema

新增模型：

```text
RiskLevel
SourceSignalVerdict
FactorScore
Claim
ReportContent
```

核心字段：

```python
ReportContent:
  verdict
  confidence
  risk_score
  risk_level
  risk_factors
  evidence_claims
  evidence_refs
  gaps
  recommended_actions
  rationale
```

每个字段都有唯一生产者：

| 字段 | 来源 |
|---|---|
| `verdict` | `app/reasoning/verdict.py` |
| `confidence` | `app/reasoning/confidence.py` |
| `risk_score/risk_level/risk_factors` | `app/reasoning/scorer.py` |
| `evidence_claims` | rule floor + validated LLM enrichment |
| `evidence_refs` | 从 claims 和 factor refs 汇总 |
| `gaps` | L2b Reasoning |
| `recommended_actions` | `recommended_next` 的直接别名 |
| `rationale` | rule string 或 validated LLM narrative |

### D7 — Evidence grounding

每条 `Claim` 必须引用至少一个真实存在的 evidence id。

LLM 草拟的 claim 会经过：

```text
check_claims(claims, valid_ids)
```

无效 claim 被丢掉。

同时 deterministic claim floor 永远存在：

```text
final_claims = merge(claim_floor(summaries), check_claims(llm_claims, valid_ids))
```

不是：

```text
check_claims(...) or claim_floor(...)
```

这样保证：

- LLM 不能把 unsupported claim 洗进报告。
- LLM 也不能削弱 deterministic floor。

### D8 — Reasoning 仍然 state-only

Reasoning 不 fetch，不读 DB。

Executor 负责：

- 调 source。
- 把 adapter 的 TI half 和 Executor 的 entity half 合并。
- 写入 `Evidence.normalized["signal"]`。
- 生成 `evidence_summaries`。
- 计算 coverage scalars。

Adapter 负责：

```text
source_score
source_verdict
signal_time
categories
```

Executor 负责：

```text
entity_type
entity_value
entity_role
derived_from
```

### D8.1 Adapter contract validation

verdict-capable adapter 成功返回时，必须有：

```text
source_score != None
source_score in [0,1]
source_verdict 合理
```

允许：

```text
source_score = 0.0
source_verdict = unknown
```

例如 AbuseIPDB `score 0`。

不允许：

- verdict-capable source 成功返回但 `source_score` 缺失。
- `malicious/suspicious` 但 score 为 null 或 0。
- `benign/harmless` 但 source 不在 `benign_capable` allowlist。

这类 contract violation 是开发错误，抛 `AdapterContractError`。

运行时网络、quota、timeout 失败不是 contract violation，仍走 `ev.error`，按 source graceful degrade。

contract violation 要在 `store.add_evidence` 前检查；失败时 investigation 标为 `failed`，避免 zombie `running`。

### D9 — DB 持久化

最小 L3 持久化方案：

1. `EvidenceRow` 不新增列；D3a signal 存在 `Evidence.normalized["signal"]`。
2. `InvestigationRow` 新增 nullable scalar：
   - `verdict`
   - `confidence`
   - `risk_score`
   - `risk_level`
3. `ReportRow` 新增 `content` JSON，并让 `investigation_id` UNIQUE。
4. `ClaimRow` 是 read-side projection，不是 source of truth。
5. source of truth 是 `ReportRow.content` 中完整 `ReportContent` JSON。

`save_report(investigation_id, report)` 必须是幂等 upsert：

```text
upsert ReportRow.content
delete + reinsert ClaimRows
update InvestigationRow scalar fields
one commit
```

重复调用不能产生重复 report / claim rows。

### D10 — Eval

新增：

```text
verdict_accuracy
verdict_coverage
predicted_verdict
risk_score
confidence
factor breakdown
```

`None` 有两层含义，不能混：

1. runner-level None：
   - B0/B1 不支持 verdict
   - `runner_supports_verdict=False`
   - 不进入 accuracy denominator

2. case-level None：
   - system 支持 verdict
   - 但 gold label 是 `unknown`
   - 该 case 不计算 correctness

对于 system：

```text
decisive gold: malicious / suspicious / benign
predicted unknown -> miss = 0
predicted None    -> miss = 0
predicted == gold -> 1
```

L3 不用 dev set 调参。L3 可以记录 dev 结果，但不能优化任何 weight / threshold / K / confidence floor / benign gate。

真正校准在 L3.5。

### D11 — 边界保持

- Executor 不做 verdict/scoring。
- Orchestrator 不读 raw evidence，不调用 scorer/LLM。
- Reasoning 不 fetch、不读 DB。
- `core/llm.py` 仍是唯一 LiteLLM wrapper。
- `app/reasoning/*` 是纯函数包。
- B0 保持 verdict-less baseline。

---

## 2. 文件计划

新增：

```text
backend/app/reasoning/
  __init__.py
  scorer.py
  confidence.py
  verdict.py
  correlation.py
  grounding.py
  report.py

backend/tests/
  test_reasoning_tools.py
  test_report_models.py
  test_report_store.py
```

修改：

| 文件 | 变化 |
|---|---|
| `backend/app/models.py` | 新增 RiskLevel / SourceSignalVerdict / FactorScore / Claim / ReportContent；InvestigationResult 增加 verdict 等字段 |
| `backend/app/osint/*` | DNS/WHOIS adapter 写 context-shaped signal |
| `backend/app/osint/abuseipdb.py` + `sources.yaml` | 新增 AbuseIPDB adapter，默认 disabled |
| `backend/tests/fixtures/abuseipdb_check.json` | recorded real response fixture |
| `backend/app/storage/schema.py` | 新增 report/scalar/claim refs 相关列 |
| `backend/app/storage/repository.py` | 新增 save_report / get_report |
| `backend/app/agents/state.py` | 新增 verdict/report/coverage state 字段 |
| `backend/app/agents/executor.py` | 写 entity half，生成 D3a summaries，写 coverage scalars |
| `backend/app/reasoning/` | 新纯函数工具包 |
| `backend/app/agents/reasoning.py` | 调 deterministic tools，生成 report，LLM 只能补 claims/rationale |
| `backend/app/agents/orchestrator.py` | terminal persist report，处理 failed 状态 |
| `backend/config.yaml` | 新增 scoring 配置 |
| `backend/app/core/config.py` | 加载 typed ScoringConfig |
| `backend/eval/metrics.py` | verdict_accuracy / coverage / factor breakdown |
| `backend/eval/runner.py` | runner_supports_verdict |
| `backend/app/api/routes.py` | response 暴露 verdict scalars，新增 report endpoint |

---

## 3. 任务 T0-T7

### T0 — Report models、config、schema、store

输入：

```text
app/models.py
config.yaml
app/core/config.py
app/storage/schema.py
app/storage/repository.py
```

输出：

- 新模型。
- 新 DB columns。
- `save_report` / `get_report`。
- `config.yaml` 的 `scoring:` block。

验收重点：

- ReportContent roundtrip。
- InvestigationResult 默认 `verdict=None`，不破坏 B0/B1。
- `save_report` 重复调用不产生重复 row。
- `ReportRow.investigation_id` UNIQUE。
- `ScoringConfig` typed load 成功。

### T1 — Layer-⑤ deterministic reasoning tools

新增纯函数：

```text
compute_risk
compute_confidence
decide_verdict
decide_risk_level
agreement
check_claims
claim_floor
merge
build_report
```

验收重点：

- context-only evidence risk 低。
- `malicious_signal = score × reliability`。
- 多 source malicious mass 累积并 clamp。
- active weights 归一化。
- strong evidence 可以达到 malicious，不是数学死区。
- recency 用 signal_time，不用 fetch time。
- confidence 随 reliability-weighted corroboration 单调增长。
- low risk without benign support -> unknown。
- infra factor inactive，contribution = 0。
- claim floor 永远存在。
- `app/reasoning/*` 不导入 LLM、不导入 Store、不 fetch。

### T2 — State + Executor summary enrichment

输出：

- State 增加 `verdict/confidence/risk_score/risk_level/report`。
- State 增加 coverage scalars。
- Executor summary 变成 D3a-shaped。
- D3a signal 持久化到 `Evidence.normalized["signal"]`。
- coverage denominator 使用 `is_callable`。
- verdict-capable adapter 缺失 source_score 时抛 `AdapterContractError`。

验收重点：

- initial state 字段存在且默认正确。
- DNS/WHOIS source_score 为 None。
- signal 写入 DB。
- key-gated source 无 key 不进 numerator/denominator。
- key-gated source 有 key 时 numerator/denominator 一致，coverage <= 1。

### T3 — Reasoning node: verdict + grounded report

Reasoning flow：

```text
gaps / recommended_next / rationale = rule or llm assess
agreement = correlation.agreement(summaries)
infra = None
risk = compute_risk(...)
confidence = compute_confidence(...)
benign_support = no_vc_adverse and (benign_signal or benign_coverage)
verdict = decide_verdict(...)
risk_level = decide_risk_level(...)
claims = merge(claim_floor, checked_llm_claims)
report = build_report(...)
state 写回 verdict/confidence/risk/report
stop_signal 保持原逻辑
```

LLM allowlist：

```text
evidence_refs
claims
rationale
```

不接受 `infrastructure_context`。

验收重点：

- context-only clean case -> unknown。
- 单个 AbuseIPDB score 0 -> unknown。
- benign 需要至少 2 个 verdict-capable source 或真正 benign-capable source。
- stale malicious veto benign coverage。
- adverse veto benign signal path。
- LLM 不能设置 verdict/confidence/risk_score。
- LLM ghost evidence id 被丢弃，floor 保留。
- Reasoning 仍不读 DB。

### T4 — Orchestrator terminal persists assessment

Orchestrator 只做：

```text
store.save_report(inv_id, state["report"])
log report_finalized
```

不读 raw evidence，不调用 scorer，不调用 LLM。

新增 failure-path wrapper：

- 捕获 `AdapterContractError` 等 uncaught node exception。
- 设置 `InvestigationRow.status = failed`。
- 记录 `adapter_contract_violation`。
- re-raise。
- 不留下 zombie running。
- 不写半坏 evidence row。

### T5 — Eval

新增 verdict metrics：

```text
verdict_accuracy
verdict_coverage
predicted_verdict
risk_score
confidence
factor breakdown
```

关键规则：

- B0/B1 runner-level verdict-less，所以 accuracy = None。
- system 支持 verdict。
- gold unknown 是 case-level None。
- system 在 decisive gold 上预测 unknown = miss。
- system 返回 None 也是 miss。
- 不允许系统靠 abstention 逃避 denominator。

Smoke 预期：

```text
当前 dns/whois-only registry 上 system verdict_accuracy ≈ 0.0
verdict_coverage ≈ 0.0
这是预期，不是回归
```

非零 metrics path 用 mock verdict-capable fixture 验证。

### T6 — API + boundary guards

输出：

- POST response 带 `verdict/confidence/risk_score/risk_level`。
- `GET /investigations/{id}/report` 返回 `ReportContent`。
- report 不存在时 404。
- `app/reasoning/*` 不导入 LiteLLM。
- LLM payload 不能写 deterministic fields。

### T7 — AbuseIPDB adapter（默认禁用）+ fixture contract test

目的：

```text
用一个真实 verdict-capable source payload 验证 D3a contract
```

设计：

- `abuseipdb` 在 `sources.yaml` 中 `enabled: false`。
- `requires_key: true`。
- `api_key_env: ABUSEIPDB_API_KEY`。
- CI 不需要 live key。
- 用 recorded real response fixture 测 mapping。

mapping：

```text
source_score = abuseConfidenceScore / 100
source_verdict:
  >= 0.5 -> malicious
  > 0    -> suspicious
  == 0   -> unknown
signal_time = lastReportedAt
categories = mapped report categories
```

关键语义：

```text
AbuseIPDB score 0 -> unknown，不是 harmless
```

原因：

```text
AbuseIPDB 是 abuse report aggregator。
score 0 表示没有 abuse reports on file。
它不能区分“确实干净”和“从没见过”。
所以不能把 score 0 当成 benign/harmless。
```

---

## 4. 最终验收命令

英文 canonical 文档中的命令保持为准：

```bash
cd backend && uv run pyright app eval
cd backend && uv run pytest
cd backend && uv run python -m eval.runner --dataset eval/data/smoke.json --runner system \
  --eval-db sqlite:///eval/results/l3_system_smoke.db
cd backend && uv run python -m eval.runner --dataset eval/data/smoke.json --runner b0 \
  --eval-db sqlite:///eval/results/l3_b0_smoke.db
cd backend && uv run python -m eval.runner --dataset eval/data/smoke.json --runner b1 \
  --eval-db sqlite:///eval/results/l3_b1_smoke.db
```

注意：

- 当前 registry 上 system smoke accuracy 接近 0 是预期。
- B0/B1 仍 verdict-less。
- eval 不应写 product DB。

---

## 5. 完成前边界自检

必须确认：

- verdict 属于 Reasoning Agent，但数字来自 deterministic tools。
- LLM 不设置任何数字。
- `infrastructure_context` 在 L3 inactive。
- 所有 claim 都 grounded。
- claim floor 永远存在，LLM 只能添加 grounded claim。
- coverage 永远 <= 1。
- verdict-capable adapter 缺失 source_score 会 loud fail。
- strong evidence 可以达到 malicious/critical，不是死区。
- AbuseIPDB score 0 -> unknown。
- benign 不因 absence-of-malicious 自动出现。
- D3a signal contract 至少用一个真实 AbuseIPDB fixture 验证。
- scoring interface 冻结，参数不冻结。
- eval 输出 calibration raw material。
- `save_report` 幂等。
- 仍然只有 Orchestrator / Executor / Reasoning 三个 agent。
- Executor 不做 verdict。
- Orchestrator 不读 raw evidence。
- Reasoning 仍 state-only。
- `core/llm.py` 是唯一 LLM wrapper。
- B0 不变。
- eval 诚实：unknown on decisive gold = miss。
- B1 non-regression。

---

## 6. 为什么这对 eval 有意义

L3 的差异不是检测性能，而是可解释、可追踪 assessment：

```text
B0: 单次 LLM，无 evidence，无 verdict
B1: 固定 fetch pipeline，无 reasoning，无 verdict
system: 基于 evidence 的 deterministic verdict + confidence + report
```

在只有 DNS/WHOIS 的情况下，system 大部分是 unknown。L3 的 claim 是：

```text
grounded scoring
claim validation
report schema
verdict_accuracy plumbing
```

不是：

```text
威胁检测已经准确
```

---

## 7. 决策状态

T0 已 unblock。

### 7.1 已确定的 scope decisions

**A. AbuseIPDB 进入 L3，但默认禁用。**

原因：

- 需要一个真实 verdict-capable payload 验证 D3a contract。
- 不要求 CI/live key。
- 不改变 smoke/B0/B1/system 默认行为。

**B. `infrastructure_context` 在 L3 inactive。**

原因：

- 避免 LLM 间接影响数字。
- 保留 FactorScore slot 和 config map。
- L4 再决定是否让 infra context 进入 risk_score、confidence 或 narrative。

### 7.2 已确定的 report persistence

```text
reports.investigation_id UNIQUE
reports.content 是 ReportContent source of truth
claims 是 denormalized projection
save_report 是 idempotent upsert
get_report 直接读 reports.content
```

### 7.3 L3 默认值，L3.5 再校准

| 项 | L3 默认 | L3.5 校准方向 |
|---|---|---|
| rubric weights / thresholds / K | malicious 0.55, recency 0.15, conflict 0.10, T_MAL 0.70, T_SUS 0.40, K 0.7, CONF_FLOOR 0.2 | dev-set verdict accuracy + factor breakdown |
| source classification + reliability | abuseipdb/vt/otx/urlhaus verdict-capable；dns/whois/shodan context；benign_capable 空 | per-source FP/agreement |
| infrastructure_context map | inactive | L4 决定是否启用 |
| benign gate | min_coverage 1.0 + min_vc_sources 2 | dev-set benign precision |
| risk_level bands | 0.40 / 0.70 / 0.90 | 展示层，低风险 |

结论：

```text
L3 可以进入开发。
它冻结的是接口、边界、可观测 breakdown 和持久化 contract。
它不冻结最终业务参数。
```
