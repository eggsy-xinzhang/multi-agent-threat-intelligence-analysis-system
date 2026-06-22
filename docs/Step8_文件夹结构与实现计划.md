# Step 8：系统架构、目录结构与实现计划（AI 可执行）

> 用途：交给 Claude Code 逐子任务实现的 playbook。架构权威：[00](00_最终系统设计文档.md)；接口契约：[Step9 §1](Step9_开发路径与里程碑.md)；数据模型：[Step6](Step6_数据与存储设计.md)；API：[Step7](Step7_API设计.md)。
> 原则：**骨架先行 + 稳定接口 + 换零件不拆机器**。每个子任务≈1 小时、独立可验收。

---

## 全局约束（每个子任务都必须遵守）

1. **代码与注释英文**；文档中文。
2. **改完就跑 type check**（mypy/pyright）+ 相关单测；绿了才算完成。
3. **只做该子任务的最小改动**，不重构无关代码。
4. **面向接口编程**：实现都藏在稳定接口后（Fetcher/Planner/Executor/Scorer/Synthesizer/Store/Exporter/Observer），**不改接口签名、不改编排图结构**——升级=换实现。
5. **LLM 不碰确定性逻辑**：类型识别、选源硬约束、评分公式、停止条件、schema 校验一律确定性代码（Harness）。新增能力先判定 Tool/Skill/Harness（见 [Step5b](Step5b_Tool-Skill-Harness分类.md)）。
6. **TBD 项**（rubric 权重、类型→源映射等）从 `config/*.yaml` 读，**不硬编码**；缺值用建议默认 + 注释 `# TBD`。
7. **OSINT key 走环境变量**（`.env`），不入库不入代码；缺 key 的源**优雅跳过**，不崩。
8. **每个 LLM 调用**：强制 JSON 输出 + Pydantic 校验，失败重试一次再降级。

---

## 5. 系统架构与模块设计

### 5.1 整体架构图（ASCII）

```
                 ┌─────────────────────────── FastAPI (api/) ───────────────────────────┐
   HTTP ───────► │  POST /investigations   GET /investigations/{id} /evidence /logs ...  │
                 └───────────────┬───────────────────────────────────┬──────────────────┘
                                 │ (写路径 Ingestion)                  │ (读路径 Query)
                                 ▼                                     ▼
        ┌──────────────── core/orchestrator (LangGraph) ────────┐   storage/repository
        │  ①input → ②plan → ②execute → ④store → ⑤reason/score   │        ▲  │
        │             ▲              │            │              │        │  ▼
        │   re-plan ──┘   (停止条件 harness)      ▼              │   PostgreSQL / SQLite
        │                                    ⑦ report/export     │
        └───────┬───────────────┬─────────────────┬─────────────┘
                │               │                 │
          ②planner/        ③osint/           ⑤synthesis/         ⑥observability/   llm/
          executor          fetchers          correlation         trace(TruLens)    client(LiteLLM)
                            (DNS/WHOIS/         risk_scorer
                             VT/OTX/...)        reasoner/report
```
（圈码=00 文档 7 层；core 是单一 agent 核，唯一决策循环在 ②。）

### 5.2 完整目录结构树

```
Master Thesis/
├── CLAUDE.md
├── .gitignore
├── docs/ ...                       # 设计文档（source of truth）
├── backend/
│   ├── requirements.txt
│   ├── README.md
│   ├── .env.example                # OSINT key / LLM key 占位
│   ├── config/
│   │   ├── sources.yaml            # 源注册表 + 类型→源映射（配置驱动）
│   │   └── scoring.yaml            # rubric 权重/阈值（TBD 默认）
│   ├── app/
│   │   ├── __init__.py
│   │   ├── config.py               # Settings(env) + yaml 加载
│   │   ├── models.py               # 全部 Pydantic 域模型（Step6）
│   │   ├── input_layer.py          # ①识别/校验/归一化（已建）
│   │   ├── main.py                 # CLI runner（已建）
│   │   ├── core/
│   │   │   ├── orchestrator.py     # LangGraph 图 + State + 循环 + 停止
│   │   │   ├── planner.py          # ②Planning：类型→源 + 重规划
│   │   │   └── executor.py         # ②Tool select&execute：并发调 fetcher
│   │   ├── osint/
│   │   │   ├── base.py             # Fetcher 协议（接口）
│   │   │   ├── registry.py         # 配置驱动注册表（从 sources.yaml）
│   │   │   ├── dns.py whois.py abuseipdb.py urlhaus.py
│   │   │   └── virustotal.py otx.py shodan.py threatfeeds.py
│   │   ├── synthesis/
│   │   │   ├── correlation.py      # ⑤一致/冲突
│   │   │   ├── risk_scorer.py      # ⑤rubric（确定性）+ LLM 单因子
│   │   │   ├── reasoner.py         # ⑤LLM Reasoner（解释 rationale）
│   │   │   └── report.py           # ⑦ReportContent 组装
│   │   ├── export/
│   │   │   ├── json_stix.py html.py pdf.py
│   │   ├── memory/
│   │   │   └── context.py          # InvestigationState 辅助
│   │   ├── storage/
│   │   │   ├── db.py               # engine/session（SQLite→PG 同接口）
│   │   │   ├── schema.py           # ORM 表（Step6 §4）
│   │   │   └── repository.py       # Store：save/load
│   │   ├── llm/
│   │   │   └── client.py           # LiteLLM 封装
│   │   ├── observability/
│   │   │   └── trace.py            # Observer：log→DB + TruLens
│   │   └── api/
│   │       ├── main.py             # FastAPI app
│   │       └── routes.py           # 端点（Step7）
│   ├── tests/                      # 与 app 镜像的单测
│   └── data/eval/                  # 评估数据集
└── frontend/                       # React+TS（Investigate + Agent Lab，后期）
```

### 5.3 模块职责说明表

| 模块 | 层 | 职责 | 类型 |
|---|---|---|---|
| `input_layer` | ① | 识别/校验/归一化指标 | Harness |
| `core/planner` | ② | 类型→源（硬约束）+ LLM 选源 + 重规划 | Harness+Skill |
| `core/executor` | ② | 选工具、并发调 fetcher、限流/重试/降级 | Harness+Tool |
| `core/orchestrator` | ② | LangGraph 图、State、迭代循环、停止条件 | Harness |
| `osint/*` | ③ | 各源 Fetcher（取数+归一化） | Tool |
| `osint/registry` | ③ | 配置驱动加载源 + 类型→源映射 | Harness |
| `storage/*` | ④ | 持久化 investigations/evidence/claims/reports/logs | Harness |
| `memory/context` | ②/state | InvestigationState 工作记忆 | Harness |
| `synthesis/correlation` | ⑤ | 多源一致/冲突 | Skill |
| `synthesis/risk_scorer` | ⑤ | rubric 算分（公式）+ LLM 单因子 | Harness+Skill |
| `synthesis/reasoner` | ⑤ | LLM 解释 rationale | Skill |
| `synthesis/report` + `export/*` | ⑦ | 报告组装 + PDF/HTML/JSON(=STIX) | Skill+Tool |
| `observability/trace` | ⑥ | 轨迹/置信/决策日志 + TruLens | Harness |
| `llm/client` | — | LiteLLM 统一接入 | Harness |
| `api/*` | ⑦入口 | FastAPI 端点 | Harness |

### 5.4 数据流

**Ingestion Flow（调查写路径）**：
`POST /investigations` → input_layer 得 Indicator → orchestrator 启动：planner 出 SourcePlan → executor 并发调 fetchers → 各 Evidence 写穿 storage → correlation → risk_scorer → orchestrator 决策(continue→回 executor / stop) → reasoner+report 组装 ReportContent → 落 reports 表。全程 trace 写 agent_logs。

**Query Flow（读路径）**：
`GET /investigations/{id}` / `/report` / `/evidence` / `/logs` → repository 从 DB 读 → API 返回。`/ask` = 读该调查证据 + LLM 生成带引用回答。`/export` = report.py + export/* 生成文件。

### 5.5 配置驱动设计示例（`config/sources.yaml`）

```yaml
# 源注册表：加源=加一段配置，不改调用方
sources:
  whois:      { tier: tier1, module: osint.whois,      auth_env: null }
  dns:        { tier: tier1, module: osint.dns,        auth_env: null }
  abuseipdb:  { tier: tier1, module: osint.abuseipdb,  auth_env: ABUSEIPDB_KEY }
  urlhaus:    { tier: tier1, module: osint.urlhaus,    auth_env: null }
  virustotal: { tier: tier2, module: osint.virustotal, auth_env: VT_KEY }
  otx:        { tier: tier2, module: osint.otx,        auth_env: OTX_KEY }
  shodan:     { tier: tier2, module: osint.shodan,     auth_env: SHODAN_KEY }
  threatfeeds:{ tier: feeds, module: osint.threatfeeds,auth_env: null }

# 类型→源映射（TBD：待导师确认，下为建议默认）
type_source_map:
  ip:     [whois, dns, abuseipdb, threatfeeds, virustotal, otx, shodan]
  domain: [whois, dns, urlhaus, threatfeeds, virustotal, otx]
  url:    [urlhaus, virustotal]          # 留桩
  hash:   [virustotal, otx]              # 留桩
  # alert: 后置
```
`osint/registry.py` 读此文件构造可用源集合；planner 用 `type_source_map` 做硬约束。`scoring.yaml` 同理存 rubric 权重/阈值。

---

## 6. 项目排期（A→I，约 1 小时一个可验收增量）

> 每子任务格式：**文件** / **实现** / **验收** / **测试**。约束见顶部全局约束。
> 阶段对应 [Step9](Step9_开发路径与里程碑.md) 的 L0–L6。

### 阶段 A — 骨架 + 输入层（L0a）｜目的：能跑、骨架就位
- **A1 项目骨架 + 配置**
  - 文件：`backend/{requirements.txt,.env.example}`、`app/config.py`、`config/sources.yaml`、`config/scoring.yaml`
  - 实现：`Settings`(读 env)、`load_yaml()`；`requirements` 含 pydantic、pyyaml
  - 验收：`from app.config import settings` 可加载；缺 key 不报错
  - 测试：`tests/test_config.py` 断言能加载 yaml
- **A2 数据模型** ✅（已建 `models.py`，含 `Indicator`）
  - 后续按需增 `Evidence/SourcePlan/RiskAssessment/...`（Step6），加一个测一个
- **A3 输入层** ✅（已建 `input_layer.py`：`detect_and_validate`）
  - 测试：`tests/test_input_layer.py` 覆盖 ip/domain/hash/url/非法
- **A4 CLI** ✅（已建 `main.py`）

### 阶段 B — 存储 + 编排骨架（L0b）｜目的：端到端最细管道打通
- **B1 存储层**
  - 文件：`app/storage/{db.py,schema.py,repository.py}`、`models.py`(加 Evidence)
  - 实现：`get_session()`；ORM `Investigation/Evidence`；`Repository.save_investigation/save_evidence/get_investigation`
  - 验收：能建 SQLite 库、写一条 investigation+evidence 再读回
  - 测试：`tests/test_repository.py`（用临时 sqlite）
- **B2 Fetcher 接口 + 桩**
  - 文件：`app/osint/base.py`
  - 实现：`Fetcher`(Protocol) `fetch(indicator) -> Evidence`；`StubFetcher`(返回固定 Evidence)
  - 验收：StubFetcher 返回合法 Evidence
  - 测试：`tests/test_fetcher_base.py`
- **B3 编排骨架**
  - 文件：`app/core/orchestrator.py`、`app/memory/context.py`、`models.py`(加 InvestigationState/ReportContent)
  - 实现：`run_investigation(indicator) -> InvestigationState`，固定线性 plan(硬编码1源=stub)→execute→store→synthesize(模板)→report；**预留 re-plan 分支(暂不触发)**
  - 验收：传一个 IP，跑完得到 status=completed + 一份 ReportContent
  - 测试：`tests/test_orchestrator_smoke.py`
- **B4 JSON 导出**
  - 文件：`app/export/json_stix.py`（先普通 JSON，STIX 后补）
  - 实现：`export_json(report) -> str`
  - 验收：输出合法 JSON 文件
  - 测试：`tests/test_export_json.py`

### 阶段 C — 第一个真实 Fetcher（L1a）｜目的：接通真实数据
- **C1 DNS Fetcher**
  - 文件：`app/osint/dns.py`、`models.py`(DnsNormalized)、`requirements`(dnspython)
  - 实现：`DnsFetcher.fetch` → PTR/A 记录 → Evidence(normalized=DnsNormalized, verdict 规则判定)
  - 验收：查 `example.com` 返回真实 A 记录
  - 测试：`tests/test_dns.py`（可 mock dns 解析）
- **C2 接入编排**
  - 文件：`app/core/orchestrator.py`（plan 节点对 domain/ip 选 dns 取代 stub）
  - 验收：investigate 一个域名 → 真实 DNS evidence 入库
  - 测试：扩展 smoke test

### 阶段 D — 多源 + 配置驱动（L1b）｜目的：广度 + 加源即配置
- **D1 注册表**
  - 文件：`app/osint/registry.py`
  - 实现：`SourceRegistry`(读 sources.yaml) `get_fetcher(source)`、`sources_for_type(type)`
  - 验收：按类型返回正确源集合
  - 测试：`tests/test_registry.py`
- **D2 TIER1 源**：`whois.py`、`abuseipdb.py`、`urlhaus.py`（各：fetch+normalize+verdict；缺 key 跳过）
  - 验收：各源单测通过；无 key 时返回带 error 的 Evidence 不崩
  - 测试：每源一个 `tests/test_<source>.py`（mock HTTP）
- **D3 TIER2 源**：`virustotal.py`、`otx.py`、`shodan.py`、`threatfeeds.py`（同上）
- **D4 Executor 并发 + 降级**
  - 文件：`app/core/executor.py`
  - 实现：`Executor.execute(plan)` 并发跑 fetchers、限流、超时、单源失败→error Evidence
  - 验收：一个 IP 并发查多源；杀掉一个源不影响整体
  - 测试：`tests/test_executor.py`

### 阶段 E — Agent 核（L2）｜目的：从固定顺序→自主选源
- **E1 LLM 客户端**
  - 文件：`app/llm/client.py`、`.env.example`、`requirements`(litellm)
  - 实现：`LLMClient.complete_json(prompt, schema) -> model`（强制 JSON+校验+重试）
  - 验收：给定 schema 返回校验通过的对象（可用 mock/小模型）
  - 测试：`tests/test_llm_client.py`（mock）
- **E2 Planner**
  - 文件：`app/core/planner.py`、`models.py`(SourcePlan)
  - 实现：`Planner.plan(indicator, state)`：硬约束(type_source_map) → LLM 在集合内选源/排序
  - 验收：hash 永不选 whois/shodan；选源在可行集合内
  - 测试：`tests/test_planner.py`（mock LLM，断言硬约束）
- **E3 循环 + 停止**
  - 文件：`app/core/orchestrator.py`、`models.py`(BudgetState/StopReason)
  - 实现：state 循环 + 决策节点(continue/stop) + 硬上限(max_iter/budget)；**暂不重规划**
  - 验收：达到上限必停；不会死循环
  - 测试：`tests/test_stop_conditions.py`

### 阶段 F — 证据链 + 评分（L3）｜目的：结论可溯源、分数可解释
- **F1 Correlation**：`synthesis/correlation.py` → `CorrelationResult`；测一致/冲突
- **F2 Risk Scorer**：`synthesis/risk_scorer.py`(读 scoring.yaml) + `models.py`(RiskAssessment/FactorScore)
  - 实现：确定性因子算分 + LLM 仅 infra_context；加权→level
  - 验收：相同输入分数可复现；breakdown 可拆解
  - 测试：`tests/test_risk_scorer.py`（纯公式单测，不依赖 LLM）
- **F3 Reasoner + Claims**：`synthesis/reasoner.py`、`report.py`、`models.py`(Claim)
  - 验收：报告每条 claim 带 evidence_ids；risk/confidence 出现在报告
  - 测试：`tests/test_report.py`

### 阶段 G — 重规划（L4）｜目的：迭代闭环
- **G1 重规划分支**：`planner.py` 增 `replan(state)`（缺口/冲突→补 TIER2/新假设）
- **G2 激活回边 + uncertain**：`orchestrator.py` 打开 re-plan edge；预算耗尽且证据不足→status=uncertain
  - 验收：低置信样本触发补查（受上限）；耗尽→uncertain
  - 测试：`tests/test_replan.py`（构造低置信场景）

### 阶段 H — API + 可观测 + 导出 + 前端（L5）｜目的：对齐 demo
- **H1 FastAPI 端点**：`app/api/{main.py,routes.py}`、`requirements`(fastapi,uvicorn)
  - 实现：Step7 端点（POST/GET investigations、evidence、logs、report、meta、health），异步用 BackgroundTasks
  - 验收：curl 全链路；`/docs` 可见
  - 测试：`tests/test_api.py`（TestClient）
- **H2 可观测**：`observability/trace.py`（log→agent_logs）+ TruLens 接入
- **H3 导出**：`export/{html.py,pdf.py}` + `json_stix.py` 升级为 STIX 2.1 + ATT&CK/TLP
- **H4 前端最简**：`frontend/`（输入框 + 报告 + 证据链 + Agent Log；先轮询 `/logs`，后接 SSE）
  - 验收：网页提交一个 IP，看到完整调查与报告

### 阶段 I — 评估 + 打磨（L5/eval）｜目的：出论文数据
- **I1 基线**：`app/baselines/{b0_single_llm.py,b1_fixed_pipeline.py}`（复用早期层）
- **I2 评估脚手架**：`eval/run_eval.py` 跑数据集→算 RQ1/2/3 指标
- **I3 数据集**：`data/eval/`（标注 IOC，恶意/良性各 30–50）
  - 验收：产出 本系统 vs B0/B1 对比表
  - 测试：`eval/run_eval.py --smoke` 小样本跑通

---

## 进度跟踪表

| 阶段 | 内容 | 对应层 | 状态 |
|---|---|---|---|
| A | 骨架 + 输入层 | L0a | 🟡 进行中（A2/A3/A4 ✅，A1 待补 config） |
| B | 存储 + 编排骨架 | L0b | ⬜ |
| C | DNS Fetcher | L1a | ⬜ |
| D | 多源 + 配置驱动 | L1b | ⬜ |
| E | Agent 核 | L2 | ⬜ |
| F | 证据链 + 评分 | L3 | ⬜ |
| G | 重规划 | L4 | ⬜ |
| H | API + 可观测 + 前端 | L5 | ⬜ |
| I | 评估 + 打磨 | eval | ⬜ |

> 保底线：到 G + 基础 API/UI 即完整可答辩；H 前端打磨、I 评估是加分。
> 评估(I) 与论文(Step13) 从 F 起并行：每阶段记录"做了什么 + 决策理由"。
