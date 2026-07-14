# Eval Metrics Plan v0.1

> 项目：OSINT Agent 离线评测指标补齐计划  
> 日期：2026-07-01  
> 状态：可执行草案  
> 目标读者：后续 AI coding agent / 项目实现者 / 简历结果整理  
> 最高优先级：现有代码事实 > 当前 dev-set 字段 > 指标定义 > 展示文案

---

## 0. 结论

当前 `backend/eval` 已经能完成基础离线评测：

```text
dataset -> runner(b0/b1/system) -> per-case metrics -> JSON/CSV summary
```

但它还没有形成完整的三层评测报告。下一步不应大改 Agent 主链路，而应在 `backend/eval` 下补一个轻量聚合层：

```text
eval.runner      继续负责批量运行 case
eval.metrics     继续负责单 case 指标抽取
eval.report      新增，负责聚合 JSON 结果并生成完整评测报告
```

本计划目标是补齐：

1. 最终研判指标：accuracy、precision、recall、FPR、confusion matrix、verdict coverage。
2. 调查过程指标：query_count、source_coverage、stop_reason、iterations、expected_source_hit_rate、assessment_metrics 曲线。
3. 报告质量指标：claim grounding、grounding_fallback、claim refs validity。

这不是训练流程，也不是改模型参数；这是对现有 Agent 系统的离线评测与结果汇总。

---

## 1. 当前代码事实

### 1.1 Runner 入口

`backend/eval/runner.py` 中的 `RUNNERS` 定义三类被评测对象：

```python
RUNNERS = {
    "b0": run_single_llm_baseline,
    "b1": run_fixed_pipeline,
    "system": run_supervisor_system,
}
```

含义：

| runner | 代码入口 | 当前语义 | verdict 指标 |
|---|---|---|---|
| `b0` | `app/baselines/b0.py::run_single_llm_baseline` | 单次 LLM baseline，不查 OSINT 源 | 当前不支持 |
| `b1` | `app/service.py::run_fixed_pipeline` | 固定 OSINT pipeline，确定性 domain -> IP local pivot | 当前不支持 |
| `system` | `app/agents/graph.py::run_supervisor_system` | 完整 LangGraph Agent，含 Orchestrator/Executor/Reasoning | 支持 |

`RUNNER_SUPPORTS_VERDICT` 当前为：

```python
{
    "b0": False,
    "b1": False,
    "system": True,
}
```

因此 v0.1 中：

- `system` 才进入 accuracy / precision / recall / FPR / confusion matrix。
- `b0` / `b1` 仍可比较 pipeline_success、latency、query_count、source_coverage、pivot_fired。
- 不应强行给 `b0` / `b1` 填 verdict，以免破坏 baseline 口径。

### 1.2 已有 CaseMetrics

`backend/eval/metrics.py::CaseMetrics` 当前已有：

```text
case_id
indicator
pipeline_success
query_count
source_coverage
pivot_fired
verdict_accuracy
predicted_verdict
risk_score
confidence
factors
latency_ms
error
```

这些可以支撑基础 summary，但不足以生成完整评测报告。

### 1.3 Result 中可复用字段

`InvestigationResult` 已经包含：

```text
status
evidence[]
logs[]
iterations
stop_reason
verdict
confidence
risk_score
risk_level
report
```

`ReportContent` 已经包含：

```text
evidence_claims[]
evidence_refs[]
gaps[]
recommended_actions[]
rationale
uncertainty_reason
successful_sources
failed_sources
missing_capabilities
```

所以补指标时优先从 `InvestigationResult` 和 `logs` 中抽取，不要修改 Orchestrator/Executor/Reasoning 的主行为。

---

## 2. 数据集口径

### 2.1 dev-set 用途

`backend/eval/data/dev.json` 是调参和开发评测用集，不是最终 holdout。

用途：

- 调整 scoring / confidence / early stop 口径。
- 找误报、漏报、无效查询、报告 grounding 问题。
- 生成简历项目的第一版结果。

不应用途：

- 不作为最终论文 holdout。
- 不在看完结果后继续反复修改样本标签来刷分。

### 2.2 label 口径

有效 label 来自 `app.models.Verdict`：

```text
malicious
suspicious
benign
unknown
```

主 verdict metrics 只统计 decisive gold：

```text
decisive gold = malicious / suspicious / benign
```

`unknown` 不进入 accuracy / precision / recall / FPR 主指标，但进入：

```text
verdict_coverage
abstention_rate
uncertain_case_count
```

原因：unknown 样本没有明确正负类答案，强行纳入 precision/recall 会污染结论。

### 2.3 positive class 口径

安全场景中，`malicious` 和 `suspicious` 都会触发分析师关注，因此 v0.1 将二者合并为 adverse positive：

```text
positive = predicted in {malicious, suspicious}
negative = predicted == benign
abstain = predicted is None or predicted == unknown
```

gold 同理：

```text
gold positive = label in {malicious, suspicious}
gold negative = label == benign
```

同时保留 3-class confusion matrix，避免只看二分类而丢失 suspicious 的细节。

---

## 3. 指标定义

### 3.1 最终研判指标

#### 3.1.1 Verdict Coverage

在 decisive gold 样本中，系统给出非 unknown verdict 的比例：

```text
verdict_coverage = non_unknown_predictions / decisive_gold_count
```

其中：

```text
non_unknown_predictions = predicted in {malicious, suspicious, benign}
```

用途：

- 衡量系统愿不愿意给出明确结论。
- 与 accuracy 分开看，避免系统全部 abstain 但看起来“不犯错”。

#### 3.1.2 Accuracy

在 decisive gold 样本中，预测与标签完全一致的比例：

```text
accuracy = exact_match_count / decisive_gold_count
```

规则：

- `gold=malicious, predicted=malicious` 算对。
- `gold=suspicious, predicted=suspicious` 算对。
- `gold=benign, predicted=benign` 算对。
- `predicted=None` 或 `predicted=unknown` 在 decisive gold 上算错。
- pipeline crash 在 decisive gold 上算错。

#### 3.1.3 Precision / Recall

采用 adverse-positive 二分类口径：

```text
positive = malicious or suspicious
negative = benign
```

定义：

```text
TP = gold positive and predicted positive
FP = gold benign and predicted positive
TN = gold benign and predicted benign
FN = gold positive and predicted benign or unknown or None
```

指标：

```text
precision = TP / (TP + FP)
recall    = TP / (TP + FN)
```

当分母为 0：

- 输出 `null`。
- 不输出 0，避免误读为系统能力差。

#### 3.1.4 FPR

FPR 是安全场景必须单列的指标：

```text
FPR = FP / (FP + TN)
```

其中 FP 是：

```text
gold=benign, predicted in {malicious, suspicious}
```

解释：

- FPR 衡量良性 IOC 被误判为恶意/可疑的比例。
- 分析师最讨厌高 FP，因此简历和报告里必须单列。

#### 3.1.5 Confusion Matrix

保留 3-class confusion matrix：

```text
rows = gold labels
cols = predicted labels
labels = malicious / suspicious / benign / unknown
```

规则：

- `predicted=None` 归入 `unknown` 列。
- crash case 归入 `unknown` 列，并在 error summary 中单列。
- `gold=unknown` 不进入主 confusion matrix，可另生成 unknown-case table。

---

### 3.2 调查过程指标

#### 3.2.1 Query Count

当前已有：

```text
query_count = count(log.action in {"queried", "failed"})
```

含义：

- 成功查询和失败查询都算 API 调用尝试。
- `skipped` 不算。

用途：

- 衡量调查成本。
- 配合 accuracy/FPR 看 early stop 是否降低成本但不牺牲质量。

#### 3.2.2 Source Coverage

当前已有：

```text
source_coverage = distinct_reached_sources / callable_source_count
```

其中 reached source 来自：

```text
log.action in {"queried", "failed"}
```

注意：

- callable source = enabled 且 key available。
- 不应把 disabled 或 no-key source 放进 denominator。

#### 3.2.3 Iterations

新增 per-case 字段：

```text
iterations = result.iterations
```

聚合：

```text
mean_iterations
median_iterations
max_iterations
```

用途：

- 衡量 Agent 多轮调查行为。
- 对比早停前后是否减少调查轮数。

#### 3.2.4 Stop Reason Distribution

新增 per-case 字段：

```text
stop_reason = result.stop_reason
```

聚合：

```text
count by stop_reason
rate by stop_reason
```

重点 stop reasons：

```text
sufficient
no_new_evidence
no_further_leads
max_iterations
error
```

用途：

- `sufficient` 高，说明早停生效。
- `max_iterations` 高，说明策略可能没有及时停。
- `no_new_evidence` 高，说明 source 候选耗尽或重复推荐较多。

#### 3.2.5 Expected Source Hit Rate

每个 dataset case 已有：

```json
"expected_sources": ["dns", "whois", "abuseipdb"]
```

新增 per-case 字段：

```text
expected_source_hit_rate = called_expected_sources / expected_sources_count
```

规则：

- called source 来自 `log.action in {"queried", "failed"}`。
- `skipped` 不算 hit。
- 当 `expected_sources=[]` 时输出 `null`，不要输出 0。

用途：

- 衡量调查过程是否覆盖预期源。
- 注意它不是“正确性指标”，只是过程完整性指标。

#### 3.2.6 Assessment Metrics Curve

L4 已有每轮日志：

```text
log.action == "assessment_metrics"
```

detail 是固定 JSON：

```json
{
  "iteration": 1,
  "confidence": 0.62,
  "verdict": "suspicious",
  "risk_score": 0.44,
  "evidence_count": 3
}
```

新增 per-case 字段：

```text
assessment_metrics = list[dict]
```

聚合 v0.1 只做：

```text
mean_final_confidence
mean_final_risk_score
mean_evidence_count_by_iteration
```

更复杂的曲线图可后置。

---

### 3.3 报告质量指标

#### 3.3.1 Claim Count

新增 per-case 字段：

```text
claim_count = len(result.report.evidence_claims)
```

无 report 时：

```text
claim_count = null
```

#### 3.3.2 Invalid Claim Ref Count

定义：

```text
valid_evidence_ids = {e.id for e in result.evidence if e.error is None}
invalid_claim_ref_count = count(ref not in valid_evidence_ids for all claim refs)
empty_claim_ref_count = count(claim.evidence_refs == [])
```

报告层 grounding error：

```text
grounding_error_count = invalid_claim_ref_count + empty_claim_ref_count
```

v0.1 目标：

```text
grounding_error_count == 0
```

注意：

- 这是最终报告质量指标。
- LLM 可能尝试产生不合格 claim，但 Reasoning 已有 `grounding.check_claims()` 过滤。评测应看最终 report 是否仍有错误引用。

#### 3.3.3 Grounding Fallback Count

新增 per-case 字段：

```text
grounding_fallback_count = count(log.action == "grounding_fallback")
```

含义：

- LLM claims 被 grounding guard 拦截的次数。
- 这不是最终报告错误，而是系统护栏触发次数。

报告中应同时展示：

```text
final_grounding_error_rate
grounding_fallback_rate
```

解释：

- fallback 高，说明 LLM 原始输出不稳定。
- final error 低，说明护栏有效。

#### 3.3.4 Report Completeness v0.1

v0.1 不引入 LLM-as-judge。

只做确定性完整性检查：

```text
has_report = result.report is not None
has_rationale = bool(report.rationale)
has_evidence_refs = len(report.evidence_refs) > 0
has_recommendations = len(report.recommended_actions) > 0
```

是否把这些聚合成单一 score 后置。v0.1 只输出 count/rate。

---

## 4. 输出格式

### 4.1 新增聚合报告文件

新增模块：

```text
backend/eval/report.py
```

输入：

```text
eval/results/.../system_YYYYMMDDTHHMMSS.json
```

输出：

```text
eval/results/.../system_YYYYMMDDTHHMMSS_report.json
eval/results/.../system_YYYYMMDDTHHMMSS_report.md
```

`report.json` 给机器读，`report.md` 给人读和简历整理。

### 4.2 Report JSON 建议结构

```json
{
  "runner": "system",
  "dataset_path": "eval/data/dev.json",
  "case_count": 33,
  "verdict_metrics": {
    "decisive_count": 29,
    "accuracy": 0.0,
    "precision": null,
    "recall": null,
    "fpr": null,
    "verdict_coverage": 0.0,
    "confusion_matrix": {}
  },
  "process_metrics": {
    "pipeline_success_rate": 0.0,
    "mean_query_count": 0.0,
    "mean_source_coverage": 0.0,
    "mean_iterations": 0.0,
    "stop_reason_distribution": {},
    "expected_source_hit_rate": null
  },
  "report_metrics": {
    "report_present_rate": 0.0,
    "final_grounding_error_rate": null,
    "grounding_fallback_rate": null,
    "mean_claim_count": null
  },
  "errors": []
}
```

### 4.3 Report Markdown 建议结构

```text
# Eval Report

## Run Metadata
## Verdict Metrics
## Process Metrics
## Report Grounding Metrics
## Error Summary
## Notable Cases
```

Markdown 中必须明确：

- 这是 dev-set，不是 holdout。
- `unknown` gold 不进入主 accuracy/precision/recall/FPR。
- b0/b1 当前不支持 verdict metrics。
- 若 pipeline_success_rate < 100%，必须先解释失败原因，不能直接解读 accuracy。

---

## 5. 最小实现计划

### Step 1: 扩展 CaseMetrics

文件：

```text
backend/eval/metrics.py
```

新增字段：

```text
gold_label: str
status: str | None
stop_reason: str | None
iterations: int | None
expected_sources: list[str]
called_sources: list[str]
expected_source_hit_rate: float | None
assessment_metrics: list[dict]
claim_count: int | None
invalid_claim_ref_count: int | None
empty_claim_ref_count: int | None
grounding_fallback_count: int
report_present: bool
```

保持 `compute_case_metrics()` 纯函数，不读 DB、不访问网络、不调用 pipeline。

### Step 2: 新增 eval.report 聚合层

文件：

```text
backend/eval/report.py
```

职责：

```text
load runner JSON
compute verdict aggregate
compute process aggregate
compute report aggregate
write report JSON
write report Markdown
```

不要修改 `app/agents` 主链路。

### Step 3: CLI 接入

两种可选方式：

方案 A：独立命令，推荐先做。

```bash
uv run python -m eval.report --input eval/results/dev_system_fresh/system_xxx.json
```

优点：

- 不影响当前 `eval.runner`。
- 易于调试旧结果文件。

方案 B：runner 增加 `--report` 参数，后置。

```bash
uv run python -m eval.runner ... --report
```

v0.1 先做方案 A。

### Step 4: 测试

新增：

```text
backend/tests/test_eval_report.py
```

测试不依赖真实 API。

必须覆盖：

1. confusion matrix 正确计数。
2. FPR 只从 gold=benign 计算。
3. suspicious 与 malicious 合并为 adverse positive。
4. unknown gold 被排除出主 verdict metrics。
5. predicted unknown 在 decisive gold 上算 miss。
6. crash case 进入 error summary，并在 decisive gold 上算 miss。
7. invalid claim refs 被统计。
8. grounding_fallback_count 来自 logs。
9. stop_reason_distribution 正确。
10. expected_source_hit_rate 正确处理空 expected_sources。

---

## 6. 验收命令

### 6.1 先确保 fresh DB

不要复用旧 `eval/results/eval_runs.db`。每次正式 dev-set 评估建议指定 fresh DB：

```bash
cd backend

uv run python -m eval.runner \
  --dataset eval/data/dev.json \
  --runner system \
  --splits dev \
  --eval-db sqlite:///eval/results/dev_system_fresh.db \
  --output eval/results/dev_system_fresh
```

如果 summary 出现：

```text
pipeline_success_rate : 0.0%
mean_query_count      : 0.0
```

必须先看结果 JSON 中的 `error`，不要解读为模型效果差。

### 6.2 生成聚合报告

```bash
uv run python -m eval.report \
  --input eval/results/dev_system_fresh/system_YYYYMMDDTHHMMSS.json
```

### 6.3 回归测试

```bash
uv run pytest tests/test_eval_metrics.py tests/test_eval_report.py
```

---

## 7. 非目标

v0.1 不做：

- 不改 Agent 主链路。
- 不新增 LLM-as-judge。
- 不做可视化图表。
- 不让 b0/b1 伪装成 verdict-capable runner。
- 不把 dev-set 结果当最终 holdout。
- 不自动调参或训练模型。

---

## 8. 简历可用表述边界

完成本计划后，可以诚实写：

```text
构建 labeled IOC dev-set 与离线评测框架，对 Agent 的最终研判准确率、误报率、召回率、调查成本、源覆盖率和报告 grounding 进行评估，并基于误报与无效查询案例迭代信源加权和停止条件。
```

暂时不要写：

```text
训练了 IOC 分类模型。
```

也不要写：

```text
完成了全自动多跳威胁图谱调查。
```

当前更准确的定位是：

```text
Agentic OSINT investigation system evaluation, not model training.
```

---

## 9. 实施优先级

P0：

- 扩展 `CaseMetrics`。
- 新增 `eval.report` 聚合 verdict/process/report 三层指标。
- 新增 `test_eval_report.py`。

P1：

- runner 增加 `--report` 参数。
- Markdown report 增加 notable cases。
- 统计 per-source call/fail/skip 分布。

P2：

- 绘制 confidence/risk_score 曲线。
- 加入 report completeness rubric。
- 在 holdout 集上复跑并冻结最终结果。
