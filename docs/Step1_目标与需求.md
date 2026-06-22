# Step 1：项目目标与需求

> 项目：Agentic AI 威胁情报分析系统
> 文档语言：中文（最终论文转英文）
> 日期：2026-06-21

---

## 1. 项目定位（电梯陈述）

> 一个由 **LLM Agent 编排**的威胁情报分析系统（单一 agent 核 + 协作模块）：输入单个原始指标（IP / 域名 / URL / 文件哈希 / 告警），系统自动规划调查策略、自主决定调用哪些 OSINT 源、迭代收集与修正证据，并输出**结构化分析报告**（风险评分 + 证据链 + 归因上下文 + 处置建议 + 置信度），全程记录**可解释、可核查**的调查轨迹。

---

## 2. 用户与场景

| 角色 | 场景 | 关心什么 |
|---|---|---|
| 安全分析师 / SOC 分析员 | 收到一个可疑指标，需快速判断风险并决定处置 | 结论是否可信、证据是否充分、能否快速看懂 |
| 安全系统（上游） | 自动把告警/指标喂给系统做初步研判 | 结构化输出（JSON）、可对接 |
| 论文评委 / 导师 | 评估学术贡献 | 创新点、可解释性、评估严谨性 |

---

## 3. 研究问题（Research Questions）

- **RQ1（自动化 / 编排）**：LLM agent 编排能否在最小人工干预下，自主规划并迭代执行跨多源 OSINT 的指标调查？
- **RQ2（可信度 / 可解释）**：引入证据链（结论可溯源）+ 置信度评分 + TruLens 可观测层，能否提升结果可解释性与可信度？（未来扩展：Critic 验证进一步缓解幻觉）
- **RQ3（有效性 / 评估）**：相比单次 LLM 调用 / 无编排基线，agentic 迭代方法在风险判定准确率与证据完整度上是否更优？

> 三个 RQ 直接对应论文三个贡献章节，也对应评估设计（Step 2 / Step 12）。

---

## 4. 功能需求（Functional Requirements）

- **FR1 指标输入与归一化**：接受 IP / domain / URL / hash / alert；自动识别类型并校验格式。
- **FR2 调查规划**：Orchestrator（C1）根据指标类型生成调查计划（应查哪些源），且计划**可在调查中重规划**。
- **FR3 多源 OSINT 采集**：Tool select & execute Agent 自主调用 TIER1（WHOIS / DNS / AbuseIPDB / URLHaus）+ TIER2（VirusTotal / OTX / Shodan）+ Threat Feeds，取数与解释分离。
- **FR4 证据存储**：每条证据记录 source / 原始数据 / timestamp / confidence，可溯源。
- **FR5 关联分析**：Correlation 子模块判断多源证据相互支持或冲突。
- **FR6 风险评分**：半确定性 rubric + LLM 辅助，输出可解释的风险分数与等级。
- **FR7 证据可溯源**：报告每条结论引用具体证据 ID（证据链可核查）。*未来扩展：Critic 自动核查结论与证据一致性（当前不做）。*
- **FR8 报告生成（双视图）**：从同一份证据数据产出两个面向的输出——
  - **分析师视图（人读）**：威胁摘要、证据链、风险评分、归因、处置建议（即 Dashboard 展示）。
  - **SIEM/SOAR 摄取视图（机器读，标准格式）**：**STIX 2.1** bundle+ **MITRE ATT&CK TTP 映射**（强烈建议）+ **TLP 标记**（顺手加）+ 稳定 JSON schema。这是导师明确要求的"formatted for analyst review or SIEM/SOAR ingestion"。
- **FR9 调查轨迹可视化**：UI 展示实时 Agent Log、各源状态、证据链、可逐源追问（Agent Lab）。
- **FR10 可观测性**：TruLens 记录调查轨迹、置信度、Agent 决策与评估指标。

## 5. 非功能需求（Non-Functional Requirements）

- **可解释性**：每个结论可溯源到具体证据 ID（核心，非可选）。
- **可控性**：调查必有硬停止条件（最大轮数 / 置信阈值 / 预算上限），不得无限循环。
- **可复现性**：风险评分逻辑确定、可拆解，不依赖 LLM "感觉"。
- **健壮性**：单个 OSINT 源失败不应导致整体调查崩溃（降级处理）。
- **成本可控**：缓存 OSINT 结果，控制 API 调用与 token 消耗。
- **可评估性**：每个模块边界产出可量化指标，便于实验。

---

## 6. 技术栈（已锁定）

| 层 | 选型 | 备注 |
|---|---|---|
| Agent 编排 | LangGraph | 核心，单一 agent 核状态图 |
| LLM 接入 | LiteLLM | 统一接口，便于切换模型 |
| LLM 模型 | **托管的开源权重模型**（如 Qwen / Llama / DeepSeek，经 DashScope / Together / Groq 等） | 满足"开源"要求；**不需本地 GPU**；论文表述为 open-weight model served via API |
| 后端 | FastAPI | |
| 数据库 | PostgreSQL / SQLite | 证据存储层，记录全部证据信息（MVP 可先 SQLite） |
| 向量存储 | FAISS | **后置**（加分项，跨调查语义检索） |
| 前端 | React + TypeScript | 按导师 demo UI |
| 可观测 | TruLens | 可解释性创新点 |
| OSINT | TIER1: WHOIS / DNS / AbuseIPDB / URLHaus；TIER2: VirusTotal / OTX / Shodan；+ Threat Feeds | 不含 URLScan |
| 容器化 | Docker | 最后阶段 |

---

## 7. 成功标准（毕设视角）

- ✅ 一条主链路端到端跑通：输入指标 → agent 编排调查 → 结构化报告。
- ✅ 可解释：证据链（结论可溯源）+ 置信度 + TruLens 轨迹可见。
- ✅ 有一组能写进论文的评估结果（对应 RQ1–3）。
- ✅ 有可演示的 UI（对齐导师 demo）。

## 8. 明确不做（Out of Scope，MVP）

- 实时流式监控 / 大规模批处理。
- 主动处置（自动封禁等）——只给建议，不执行。
- 跨调查语义检索（FAISS）——后置。
- `alert` 类型的复杂解析——后置（见 Step 2）。
- 闭源商业模型（GPT-4o / Claude 等）——不符合"开源"要求。
