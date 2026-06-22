# Step 9：开发路径与里程碑（增量分层）

> 方法：walking skeleton / 垂直切片——先搭骨架与稳定接口，再逐层替换零件实现。
> 原则：**每次升级换一个零件，不拆整台机器**；每一层都能跑、都能演示，迭代是"替换模块"而非"重写"。
> 终点：见 [00 最终系统设计文档](00_最终系统设计文档.md)（7 层框架）。
> 日期：2026-06-21

---

## 0. 核心原则

1. **骨架先行**：第 0 层就把**完整的编排图 + 所有接口**搭出来（节点先用最简实现/桩）。后续层只替换某个节点的实现，**图结构和接口签名不变**。
2. **面向接口编程**：每个能力藏在一个稳定接口后面（见下表）。加源 = 多一份配置；升级 = 换一个实现类；都不动调用方。
3. **永不破坏前一层**：每层结束系统都可端到端运行；新层是"把桩换成真货"或"在已有接缝上挂新实现"。
4. **早期版本 = 评估基线**：L0 固定 pipeline ≈ 基线 B1；纯单次 LLM ≈ 基线 B0。早期代码最后直接当对照组（Step2 评估）。

---

## 1. 稳定接口（骨架，L0 定义后基本不变）

| 接缝 / 接口 | 契约（输入 → 输出） | L0 最简实现 | 终点实现 |
|---|---|---|---|
| `Fetcher` | `fetch(indicator) → Evidence[]` | 1 个源（WHOIS/DNS） | 7 源 + Threat Feeds，通用函数+配置 |
| `Planner` | `plan(indicator, state) → SourcePlan` | 硬编码"查那 1 个源" | LLM 按类型选源 + 可重规划 |
| `Executor` | `execute(plan) → 触发 Fetchers` | 顺序调 1 个 | 并发 + 限流 + 重试 + 降级 |
| `Scorer` | `score(evidence) → {risk, confidence}` | 返回固定值/极简规则 | 半确定性 rubric |
| `Synthesizer` | `synthesize(evidence, score) → ReportContent` | 模板字符串拼接 | LLM Reasoner + 摘要/建议 |
| `Store` | `save/load(investigation, evidence)` | SQLite | PostgreSQL（同接口，换驱动） |
| `Exporter` | `export(report) → files` | JSON | PDF / HTML / JSON(=STIX 2.1) |
| `Observer` | `log(step, data)` | print / 落库 | TruLens trace + 指标 |
| `Orchestrator`（编排图） | `run(indicator) → report` | 固定线性，含**预留的重规划回边**（暂不触发） | 带重规划循环 + 停止条件 |
| `API` / `UI` | `POST /investigate` | 端点 + 输入框 + 报告展示 | 完整 Dashboard + Agent Lab |

> 关键：**这些签名从 L0 起就定死**。例如 L0 的 Planner 虽然只会返回 1 个源，但它的返回类型就是终点要用的 `SourcePlan`；L2 把它的"实现"从硬编码换成 LLM 决策，调用方零改动。

---

## 2. 分层里程碑

> 工时为粗估（2 人协作，单位：人·天）；终点架构对应见每层标注。

### L0 — Walking Skeleton（骨架打通）
- **目标**：端到端跑通一条最细的线：输入 1 个指标 → 查 1 个源 → 存证据 → 出 JSON 报告 → 页面看到。
- **升级的零件**：从无到有，**搭全部接口 + 编排图（节点用桩/最简实现）**。
- **对应终点架构**：①输入(校验) → ②编排图骨架 → ③单个 Fetcher → ④Store(SQLite) → ⑤Synthesizer(模板) → ⑦Exporter(JSON) + 最简 UI。
- **完成标准 DoD**：
  - [ ] 输入一个 IP/domain，类型识别 + 校验通过。
  - [ ] 编排图按"plan→execute→store→synthesize→report"跑完（plan 硬编码 1 源）。
  - [ ] 1 个 Fetcher（建议 WHOIS 或 DNS，免 key）返回归一化 Evidence。
  - [ ] 证据写入 SQLite；报告导出 JSON。
  - [ ] 最简 UI：输入框 + "Run" + 报告展示。
  - [ ] 所有接口签名按 §1 定稿，重规划回边在图中**预留**（不触发）。
- **工时**：3–5 人·天。
- **能演示**：网页输入一个 IP，点 Run，看到一份（简陋的）JSON 报告。"管道通了。"

### L1 — 多源 OSINT（仍固定顺序）
- **目标**：把源从 1 个扩到多个，证据变丰富；类型→源映射成形。
- **升级的零件**：`Fetcher`（1→多，通用函数 + 各源配置）、`Planner`（硬编码 1 源 → 按类型返回固定源列表）、`Store` schema 完善。
- **对应终点架构**：③ OSINT 集成层（TIER1 WHOIS/DNS/AbuseIPDB/URLHaus + TIER2 VT/OTX/Shodan + Feeds）。
- **完成标准 DoD**：
  - [ ] 通用 Fetcher 接口 + 至少 4 个源接通（IP+domain 用到的优先）。
  - [ ] 类型→源映射表（5 类全写；IP+domain 真实可用）。
  - [ ] 限流/缓存/超时/单源失败降级（harness）。
  - [ ] 证据表记录 source/raw/normalized/timestamp/confidence。
- **工时**：4–6 人·天。
- **能演示**：一个 IP 跑出来自多个源的证据，单源挂了系统不崩。

### L2 — 单一 Agent 核（决策循环）
- **目标**：把"固定顺序"换成"agent 按 state 决定查哪些源"，受规则与预算约束。
- **升级的零件**：`Planner` 实现（固定列表 → **LLM 在硬约束内选源**）、`Orchestrator`（线性 → LangGraph state 机 + 停止条件 harness）。**图结构不变，换 plan 节点的脑子。**
- **对应终点架构**：② Agentic 层（Planning Agent + Tool select & execute Agent + Context Memory）。
- **完成标准 DoD**：
  - [ ] LangGraph state（Context Memory）承载计划/已查源/中间状态。
  - [ ] Planning Agent：硬约束（类型→可行源）+ LLM 在集合内选源。
  - [ ] 停止条件 harness：最大轮数/预算/源查完（先不做重规划回边）。
  - [ ] LLM 输出走 schema 校验（强制 JSON、失败重问）。
- **工时**：5–8 人·天。
- **能演示**：同一指标，agent 自己决定查哪些源（不同类型选源不同），且不会失控烧钱。

### L3 — 证据链 + 风险/置信度评分
- **目标**：结论可溯源，分数有理有据。
- **升级的零件**：`Scorer`（桩 → 半确定性 rubric）、`Synthesizer`（模板 → LLM Reasoner 解释 rationale + 每条 claim 绑定 evidence ID）。
- **对应终点架构**：⑤ 推理层（Correlation Engine + LLM Reasoner + Risk Scorer）+ ④ claims 表。
- **完成标准 DoD**：
  - [ ] Correlation：判多源一致/冲突。
  - [ ] Risk Scorer：rubric 公式算分（LLM 仅判 infrastructure context）→ risk + level。
  - [ ] Confidence：基于多源印证的公式。
  - [ ] 报告每条结论引用 evidence ID（claims 表）。
- **工时**：4–6 人·天。
- **能演示**：报告给出可解释的 risk/confidence，点结论能看到支撑证据。

### L4 — 重规划能力（迭代闭环）
- **目标**：证据不足/冲突时，agent 追加查询；实在不够则输出 uncertain。
- **升级的零件**：**激活 L0 预留的重规划回边**；`Planner` 增加"看结果→重规划"分支；停止条件补 continue/uncertain。
- **对应终点架构**：② 的迭代回边 + ⑤→② 反馈（RQ1 的 iterative refinement）。
- **完成标准 DoD**：
  - [ ] 置信度低/有冲突 + 有预算 → 自动补查 TIER2/新假设。
  - [ ] 预算耗尽仍不足 → 输出 uncertain + 标注低置信。
  - [ ] 回边受硬上限约束，可复现，无死循环。
- **工时**：3–5 人·天。
- **能演示**：一个证据不足的指标，agent 自己追加查询后给出更有把握的结论；或诚实地说"不确定"。

### L5 — 可观测性 + Agent Lab
- **目标**：把"黑箱"变"玻璃箱"，对齐导师 demo。
- **升级的零件**：`Observer`（print → TruLens）、UI（最简 → 完整 Dashboard + Agent Lab）、`Exporter`（+PDF/HTML/STIX）。
- **对应终点架构**：⑥ 可观测层（trace/confidence/decision logging/TruLens）+ ⑦ 报告层（时间线 + 多格式导出）。
- **完成标准 DoD**：
  - [ ] 实时 Agent Log（每步 tool call/reasoning/evidence）。
  - [ ] Agent Lab：逐源查看证据与解释。
  - [ ] TruLens 记录 trace、置信度、决策、评估指标。
  - [ ] 报告含时间线；导出 PDF/HTML/JSON(=STIX 2.1 + ATT&CK/TLP)。
- **工时**：5–7 人·天。
- **能演示**：完整的导师同款界面——左侧实时轨迹、证据链、时间线、可逐源追问、可导出。

### L6 —（可选）Critic Agent
- **目标**：加一道结论核查，进一步反幻觉。
- **升级的零件**：在 ⑤ 后挂 `Critic` 模块（或自主 agent），核查 unsupported/overstated；接 L4 的回边。
- **对应终点架构**：未来扩展（00 文档 §8）。
- **完成标准 DoD**：
  - [ ] 逐条 claim 判 supported/overstated/unsupported。
  - [ ] unsupported → 退回重写或降级（设迭代上限）。
  - [ ] 可做"注入诱导错误测捕获率"实验。
- **工时**：3–5 人·天（**时间够才做**）。
- **能演示**：故意造一个无证据的结论，系统能自己标出来。

---

## 3. 节奏建议（1–2 个月，2 人）

| 阶段 | 内容 | 大致周次 |
|---|---|---|
| 第 1 周 | L0 骨架 + L1 起步（多源） | W1 |
| 第 2–3 周 | L1 收尾 + L2 agent 核 | W2–W3 |
| 第 4 周 | L3 证据链 + 评分 | W4 |
| 第 5 周 | L4 重规划 + L5 可观测/UI 起步 | W5 |
| 第 6 周 | L5 收尾（Dashboard/导出）+ 评估跑数（Step12） | W6 |
| 第 7–8 周 | 缓冲 / L6 可选 / 论文与答辩材料（Step13–14） | W7–W8 |

> 评估（Step12）和论文（Step13）**从 L3 起就并行**：每完成一层就记录"该层能做什么 + 决策理由"，最后直接组装成论文。
> **保底线**：即使只到 L4 + 基础 UI，也是一个完整、可评估、能答辩的系统。L5/L6 是加分。

---

## 4. 两人分工建议（粗）

- **A（偏后端/agent）**：编排图、Planner/Executor、OSINT Fetchers、Scorer、Store。
- **B（偏前端/可观测）**：API、UI/Dashboard/Agent Lab、Observer/TruLens、导出。
- 每层结束**合并联调**，确保接口契约不破。
