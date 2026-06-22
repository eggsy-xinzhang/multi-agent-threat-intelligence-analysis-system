# Step 4–5：技术架构与模块设计

> 日期：2026-06-21
> ⚠️ 架构层面以 [00_最终系统设计文档](00_最终系统设计文档.md) 为唯一权威；本文为开发记录，已同步关键决策。

---

## 1. 分层架构（7 层框架，按数据流向）

数据流向：**Threat Input → Agentic AI → OSINT Integration → Evidence Storage → Reasoning → Explainability & Observability → Reporting**

```
① Threat Input Layer 输入层
   IP / domain / URL / hash / alert + 归一化校验
        │
        ▼
② Agentic AI Layer  ★核心 (单一 agent 核：三件组件共享一个决策循环)
   Planning Agent (类型→源计划 + 可重规划)
   + Tool select & execute Agent (选工具/组查询/并发执行各源 Fetcher)
   + Context Memory (工作记忆: 当前计划/已查源/假设/中间状态, LangGraph state)
        │  (先规划、决定调哪些源；execute agent 去执行)
        ▼
③ OSINT Integration Layer OSINT 集成层
   TIER1(核心): WHOIS / DNS / AbuseIPDB / URLHaus  (+ Threat Feeds)
   TIER2(增强): VirusTotal / AlienVault OTX / Shodan
        │
        ▼
④ Evidence Storage Layer 证据存储层
   PostgreSQL: 结构化 finding + metadata + per-investigation 记录   [FAISS 后置]
        │
        ▼
⑤ Reasoning Layer 推理层  ★核心创新
   Correlation Engine + LLM Reasoner + Risk Scorer → Summary & recommendations
        │
        ▼
⑥ Explainability & Observability Layer 可解释与可观测层
   TruLens: 调查轨迹 / 置信度 / Agent 决策 / 评估指标
        │
        ▼
⑦ Reporting Layer 报告层
   内容: 威胁摘要 + 证据链 + 时间线; Dashboard(React)
   导出: PDF / HTML / JSON(=STIX 2.1, +MITRE ATT&CK/TLP)
```

> **层序要点**：**Agentic 层在 OSINT 层之前**——先规划、决定调用哪些源，再驱动 OSINT 集成层取数；证据进入存储层后，由推理层做关联/评分。
> 注意这是"主数据流"，实际运行有**迭代回边**（推理层证据不足 → 回到 Agentic 层重规划补查，受硬上限约束），详见 Step3 流程图。

技术映射：编排=LangGraph；LLM 接入=LiteLLM（开源权重模型，托管 API）；后端=FastAPI；存储=PostgreSQL(+FAISS 后置)；前端=React+TS；可观测=TruLens；部署=Docker。

---

## 2. Agentic Core 设计（单一 agent 核 + 模块）

> **架构决策（MVP）**：采用**单一 agent 核**——整个系统只有**一个自主决策循环**（② Agentic 层三件组件共享）。下游 ⑤ 的子模块被调用、跑完即返回，是模块/工具，不是独立 agent。
> 组件命名采用导师框架（Planning Agent / Tool select & execute Agent / Context Memory），下表保留 C 标签仅作内部实现映射。

### 2.1 核心组件（② Agentic 层共享唯一决策循环）

| 组件（框架命名） | 内部标签 | 类型 | 职责 |
|---|---|---|---|
| **Planning Agent** | C1 | 决策循环 | 制定/重制定计划（类型→源）、过程推理（够不够、下一步）、停止决策 |
| **Tool select & execute Agent** | C2 | 决策循环 | 在约束内选工具、组织查询、**并发执行各源 Fetcher**、调外部 OSINT 工具 |
| **Context Memory** | C3 | 基础设施 | 工作记忆（计划/已查源/假设/中间状态），LangGraph state |
| Reasoning & Synthesis（= ⑤ 推理层） | C4 | 模块集合 | 含子模块（见下表），跑一次返回，无自主循环 |

**⑤ Reasoning 子模块（MVP）**：

| 子模块 | 职责 | 档位 |
|---|---|---|
| Correlation Engine | 合并多源证据，判一致 / 冲突 | 必做 |
| LLM Reasoner | 关联发现、解释 rationale | 必做 |
| Risk Scorer | 半确定性 rubric + LLM 辅助算分 | 必做 |
| Report 内容生成（Summary & recommendations） | 摘要/归因/建议 | 必做 |
| ~~Critic~~ | 反幻觉核查 | **当前版本不做（移至未来扩展 §4）** |

**与导师 7 层的对应**：Planning + Tool exec + Context → 第②层 Agentic；Tool exec 触达第③层 OSINT；证据 → 第④层 Storage(PostgreSQL/SQLite)；C4 → 第⑤层 Reasoning；报告 → 第⑦层 Reporting；TruLens → 第⑥层（横切）。

> **为什么是单一 agent**：只有 ② 层在"规划→执行→看证据→判断→再决定"地循环；⑤ 子模块被调用即返回、无自主权。"组件有几个" / "并发查多源"都不构成多 agent——判据是**有几个独立的 LLM 决策循环**。

### 2.2 两种"记忆"别混淆（都是基础设施，非 agent）

- **Context Memory（C3 / 第②层）**：工作记忆/草稿纸——当前计划、已查源、假设、中间状态；支撑"下一步干嘛"的决策；LangGraph state，易失。
- **Evidence Storage（C3 / 第④层）**：持久化证据库——结构化 finding + metadata + per-investigation；PostgreSQL，留档可溯源（见 Step6）。

### 2.3 关键工程决策

1. **6 个源共用一套逻辑**：Fetcher 实现为**一个通用取数/归一化函数 + 每源一份配置**（端点 + 字段映射），不写 6 套代码。Agent Lab 逐源展示/追问靠绑定不同 source 上下文实现。

2. **取数与解释分离**：每个源 = `Fetcher`（纯 Python：调 API/解析/归一化，确定性、可单测、不烧 token）。跨源解释、关联、评分集中在 C4。（可选：给每源加轻量 LLM 解释，供 Agent Lab 展示。）

3. **可重规划**：先打 TIER1 → 看结果 → 决定是否升级查 TIER2 / 追加假设（RQ1 的迭代体现），受硬上限约束。

### 2.4 LangGraph 映射

- 整张图 = 单一 agent 的运行时；**唯一决策循环在 ② Agentic 层**（Planning + Tool exec）。
- 图的 state = **Context Memory（C3，第②层）**；证据持久化写入 **第④层 PostgreSQL**。
- 各组件/子模块 = 节点（跑完返回）；continue/stop、Critic 通过/不通过 = conditional edges。
- 迭代轮数计数器存在 state 里，作为硬停止条件。

---

## 3. 风险评分 rubric（半确定性 + LLM 辅助）

> 原则：**数字由确定性公式算，LLM 只把证据翻译成公式输入 + 写解释，不拍脑袋给分。** 保证可复现、可解释（能回答"91% 怎么来的"）。

| 因子 | 含义 | 取值来源 | 权重(示例) |
|---|---|---|---|
| Source reputation | 命中源的可信度（VT/AbuseIPDB 高，单 feed 低） | 规则：每源预设权重 | 25% |
| Malicious hits | 恶意判定数量/比例（如 VT 62/93） | 规则：从结构化证据直接算 | 30% |
| Recency | 最近活跃度（时间衰减） | 规则：衰减函数 | 15% |
| Infrastructure context | 可疑基础设施（Tor/C2/自签证书/无 PTR） | **LLM 判定** 0/1 或 0–1 分 + 必附证据引用 | 20% |
| Conflict penalty | 多源冲突扣分/降置信 | 规则：Correlation 输出 | 10% |

**计算流程**：
1. Fetcher 产出结构化证据。
2. 可直接算的因子（hits/recency/reputation/conflict）用公式算，LLM 不碰。
3. 需判断的因子（infrastructure context）由 LLM 输出分值 + 证据引用。
4. 确定性引擎加权求和 → 映射到 Low / Medium / High / Critical。

> 权重与区间阈值需与导师确认后定稿。

---

## 4. 未来扩展（非当前 MVP）

> 当前版本**不做 Critic**（按最新决策）。以下为后续如出现可信度问题时的扩展方向，结构上预留。

**Critic / Verification Agent（反幻觉验证）**：逐条核查报告结论是否有证据支撑、是否过度断言（supported / overstated / unsupported）。前提是报告每个 claim 带证据引用（本设计已具备，见 `claims` 表）。可实现为模块，或升级为自主 agent（能自行触发补查）——后者是唯一的多 agent 亮点。加入后将显著强化 RQ2，并支持"注入诱导错误测捕获率"的实验。

**其他**：FAISS 跨调查语义检索；SOAR 实际对接（REST/webhook）；alert 完整解析、hash/URL 深做。

---

## 4b. Report Generator 输出格式（双视图 + 标准格式）

导师要求：报告须 **formatted for analyst review or SIEM/SOAR ingestion**。Report Generator（C4 子模块）从同一份证据产出两个视图：

| 视图/导出 | 面向 | 内容 | 档位 |
|---|---|---|---|
| 分析师视图（Dashboard）+ PDF/HTML | 人读 | 威胁摘要 / 证据链 / **时间线** / 风险分 / 归因 / 建议 | 必做 |
| **JSON = STIX 2.1 bundle** | 机器读（SIEM/SOAR 摄取） | 稳定 schema，几乎所有 SIEM/SOAR 可直接摄取 | 必做 |
| 增强 | 关联与共享 | **MITRE ATT&CK TTP 映射**、**TLP 标记**、标准刻度 confidence/severity | 强烈建议 |
| 对接 | SOAR 实际接入 | REST 端点 / webhook 供 SOAR 拉取或接收 | 加分 |

要点：
- **STIX 2.1** 是威胁情报交换事实标准，几乎所有 SIEM/SOAR 可直接摄取——这是满足"ingestion"要求的核心交付物。STIX 对象：Indicator / Observed-Data / Identity / Relationship 等。
- **MITRE ATT&CK** 把行为映射到标准 TTP 编号（如 C2 → T1071），便于分析师与 SIEM 关联，论文也好写。
- **TLP**（Traffic Light Protocol）标记情报共享级别，近零成本。
- 论文价值：支撑"operational impact / 标准合规、可直接接入 SOC 工作流"的论点。
- ⚠️ 待导师确认：STIX 2.1 是否即目标格式，或是否指定了具体 SIEM/SOAR 平台/格式。

---

## 5. 模块拆分（开发单元）

| 模块 | 对应组件 | 内容 | 可独立测试 |
|---|---|---|---|
| `core/orchestrator` | C1 | LangGraph 图、state 定义、规划+推理+迭代/停止控制（唯一决策循环） | ✓ |
| `core/executor` | C2 | 工具选择（规则+LLM 混合）、查询组织、并发执行 Fetcher | ✓ |
| `osint/fetchers` | C2 | 各源 Fetcher（纯 Python，通用函数+各源配置，API+解析+归一化） | ✓（可 mock API） |
| `synthesis/correlation` | C4 | Correlation Engine：一致/冲突判定 | ✓ |
| `synthesis/reasoner` | C4 | LLM Reasoner：关联发现 + 解释 rationale | ✓ |
| `synthesis/risk_scorer` | C4 | rubric 计算引擎（确定性）+ LLM 因子接口 | ✓（公式部分纯单测） |
| `synthesis/report` | C4 | 报告内容+导出（分析师 + 时间线 + JSON=STIX/ATT&CK/TLP） | ✓ |
| ~~`synthesis/critic`~~ | C4 | 结论核查 — **当前版本不做（未来扩展 §4）** | — |
| `memory/context_memory` | C3 | 工作记忆（第②层，LangGraph state） | ✓ |
| `storage/evidence_store` | C3 | 证据库（第④层，PostgreSQL：finding/metadata/per-investigation） | ✓ |
| `llm/client` | — | LiteLLM 封装、模型配置 | ✓ |
| `observability/trulens` | — | 轨迹/指标记录（第⑥层，横切） | ✓ |
| `api/` | — | FastAPI 端点（Step 7 细化） | ✓ |
| `frontend/` | — | React UI（Investigate + Agent Lab） | — |

> 拆分原则：每个模块边界 = 一个可量化评估点 = 论文一行实验数据。

---

## 6. 待细化（后续步骤）

- 数据库表结构定稿（Step 6）。
- API 端点与 schema（Step 7）。
- 项目文件夹结构落地（Step 8）。
- 各 Agent prompt 模板（开发阶段）。
