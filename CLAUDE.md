> 本文件只放"每个 session 都要用、不内联就容易跑偏"的东西。
> **设计文档是唯一 source of truth**；细节一律去对应文档查，不在此复制。
> 架构权威：`docs/00_最终系统设计文档.md`。

## 1. 项目概述

LLM Agent 编排的**威胁情报分析系统**：分析师输入单个指标（IP / URL / Domain / File Hash / Alert），系统自动调查多个 OSINT 源、迭代取证，输出结构化报告（风险评分 + 证据链 + 时间线 + 归因 + 建议），报告供分析师阅读，也可被 SIEM/SOAR 摄取。硕士毕设；

## 2. 技术栈与硬约束

已定：
- 编排 **LangGraph**｜LLM 接入 **LiteLLM**｜后端 **FastAPI**｜前端 **React + TypeScript**｜可观测 **TruLens**｜容器化 **Docker**。
- 存储 **PostgreSQL 或 SQLite**（MVP 可先 SQLite，同接口换驱动）。
- LLM：**托管的开源权重模型**（免本地 GPU）。具体型号 **TBD**（Qwen / Llama / DeepSeek 之一）。
- OSINT 源：TIER1 `WHOIS / DNS / AbuseIPDB / URLHaus` + TIER2 `VirusTotal / OTX / Shodan` + `Threat Feeds`。
- 指标类型 MVP：**IP + domain 做深**；hash/URL 留桩；alert 后置。
- 向量库 FAISS、Critic 验证：**后置，不在 MVP**。
- 文档用中文；**代码与注释用英文**。

TBD（见 `docs/待导师确认清单.md`，未定前不要写死）：开源模型选型、风险评分权重/阈值、DB 表结构、**类型→源映射表**、评估数据集、置信度公式与基线。

## 3. 架构速览

数据流（7 层）：`①输入 → ②Agentic → ③OSINT → ④存储 → ⑤推理 → ⑥可观测 → ⑦报告`。
**单一 agent 核**：唯一决策循环在 ②（Planning Agent + Tool select & execute Agent + Context Memory）；⑤ 的 Correlation/Reasoner/Risk Scorer 是跑完即返回的模块。运行时有**重规划回边**（⑤ 证据不足 → 回 ②，受硬上限约束）。
模块拆分与接口契约见 `docs/Step4-5_架构与模块设计.md`；开发顺序见 `docs/Step9_开发路径与里程碑.md`。

## 4. Agent 专项（点到为止，详见文档）

- **控制流约定**（plan→execute→store→reason→report + 重规划 + 停止条件）→ `docs/Step3_流程设计.md`。
- **停止条件**：规则为主（轮数/预算/置信阈值/无新证据/源查完），LLM 软信号仅一票，规则引擎最终裁决。
- **Tool / Skill / Harness 分类与新增规范**（新增能力前先归类，LLM 不碰确定性逻辑）→ `docs/Step5b_Tool-Skill-Harness分类.md`。
- **评估指标**（RQ1–3 + 基线 B0/B1）→ `docs/Step2_MVP范围与评估指标.md`。
- **稳定接口契约**（Fetcher/Planner/Executor/Scorer/Synthesizer/Store/Exporter/Observer）→ `docs/Step9_开发路径与里程碑.md` §1。

## 5. 约定与规则

代码/命名：
- 代码与注释一律**英文**；模块目录按 `docs/Step4-5` 的拆分（`core/ osint/ synthesis/ memory/ storage/ llm/ observability/ api/ frontend/`）。
- 新增能力先判定 Tool / Skill / Harness（见 §4），放进对应位置。
- 面向接口编程：加源=多一份配置；升级=换实现，**不动调用方与图结构**。

工作方式（重要）：
- **改完代码就跑 type check。**
- **只做最小改动，不要重构无关代码。**
- **实现前若要偏离设计文档，先告诉我并说明原因**，不要擅自改架构。
- **不确定两种方案时，把两个都解释清楚让我选**，不要替我拍板。
- 遇到 TBD 项，按"建议版"标注假设并提示我确认，不要当成已定写死。
- **每个子任务完成后，自动输出：① 新增了什么功能（一张表，按文件/能力列）；② 用户可立即执行的验证命令（复制即跑）。**

## 6. 命令

> 以下命令均在 `backend/` 目录下执行。

- 构建（依赖安装）：`pip install -r requirements.txt`
- 运行 CLI（A4）：`python -m app.main <indicator>`（例：`python -m app.main 185.220.101.47`）
- 运行后端 API（H1 后）：`uvicorn app.api.main:app --reload`
- type check：`mypy app/`（待 mypy 加入 requirements 后启用）
- 测试：`python -m pytest tests/ -v`
- 评估（eval）：<!-- TODO: I 阶段补充 -->

## 7. 文档地图

- `docs/00_最终系统设计文档.md` — **★ 架构唯一权威**，按 7 层框架。
- `docs/README_文档索引.md` — 总索引 + 核心决策速查。
- `docs/Step0_可行性与创新点.md` — 选题可行性、创新点（早期，含已废弃的 Streamlit 讨论）。
- `docs/Step1_目标与需求.md` — 目标、用户、RQ、功能/非功能需求、技术栈。
- `docs/Step2_MVP范围与评估指标.md` — MVP 裁剪 + 评估指标 + 基线。
- `docs/Step3_流程设计.md` — 端到端流程、停止条件、UI 流程。
- `docs/Step4-5_架构与模块设计.md` — 分层架构、组件、风险评分 rubric、模块拆分。
- `docs/Step5b_Tool-Skill-Harness分类.md` — Tool/Skill/Harness 归类。
- `docs/Step6_数据与存储设计.md` — 代码数据模型 + DB schema + 存储策略。
- `docs/Step7_API设计.md` — FastAPI 端点、请求/响应 schema、实时策略。
- `docs/Step8_文件夹结构与实现计划.md` — 架构图、目录树、模块表、数据流、配置驱动示例、A→I 实现 backlog（AI 可执行）。
- `docs/Step9_开发路径与里程碑.md` — 增量分层、稳定接口、DoD、工时。
- `docs/待导师确认清单.md` — 所有 TBD 与待确认项。
