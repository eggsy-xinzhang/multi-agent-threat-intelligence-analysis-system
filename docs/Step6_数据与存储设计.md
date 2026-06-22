# Step 6：数据结构与存储设计

> 状态：**v1 建议版**——核心模型已定型；TBD 项（rubric 权重、类型→源映射、DB 最终定稿）按建议版标注，未拍板前不写死。
> 架构权威：[00 最终系统设计文档](00_最终系统设计文档.md)。接口契约见 [Step9 §1](Step9_开发路径与里程碑.md)。
> 表示法：Pydantic（FastAPI 后端自然选择）；DB 用 SQLModel/SQLAlchemy，MVP SQLite → PG 同接口换驱动。字段名英文。

---

## 0. 范围与原则

设计两类数据结构，**一一对应**：
- **(A) 代码内数据模型**：流经 Step9 稳定接口的契约对象（Fetcher→`Evidence[]`、Planner→`SourcePlan`…）。这是骨架接缝，**最先钉死**。
- **(B) 持久化 DB schema**：把 (A) 中需要落盘的对象存进 SQLite/PG。

原则：模型先于实现；新增源 = 多一份配置，不改模型；TBD 项留接口、标假设。

---

## 1. 枚举（Enums）

```python
class IndicatorType(str, Enum):      ip="ip"; domain="domain"; url="url"; hash="hash"; alert="alert"
class Source(str, Enum):             whois; dns; abuseipdb; urlhaus; virustotal; otx; shodan; threatfeeds
class SourceTier(str, Enum):         tier1; tier2; feeds
class Verdict(str, Enum):            malicious; suspicious; benign; unknown      # 单条证据判定
class RiskLevel(str, Enum):          low; medium; high; critical
class InvestigationStatus(str, Enum):pending; running; completed; uncertain; failed
class StopReason(str, Enum):         confidence_met; max_iterations; budget_exhausted; sources_exhausted; no_new_evidence
class TLP(str, Enum):                white; green; amber; red
class ClaimVerdict(str, Enum):       supported; overstated; unsupported          # 未来扩展（Critic），MVP 不填
```

---

## 2. 核心数据模型（代码内，流经接缝）

### 2.1 Indicator（输入层产物）
```python
class Indicator(BaseModel):
    value: str                  # 原始输入
    type: IndicatorType         # 识别结果
    normalized_value: str       # 规范化形式（小写域名、去 scheme 等）
    is_valid: bool
    validation_error: str | None = None
```

### 2.2 SourcePlan（Planner 产物）
```python
class SourcePlan(BaseModel):
    indicator: Indicator
    selected_sources: list[Source]      # 本轮要查的源（已过硬约束）
    iteration: int                      # 第几轮（0 起）
    rationale: str | None = None        # LLM 选源理由（可空；L2 起有）
```

### 2.3 Evidence（Fetcher 产物：一次源查询一条）
```python
class Evidence(BaseModel):
    id: UUID
    investigation_id: UUID
    source: Source
    indicator_value: str
    raw_data: dict                      # 原始 API 返回（JSON 存档）
    normalized: dict                    # 源专属结构化字段（见 2.3.1）
    verdict: Verdict
    confidence: float                   # 0–1，该源结果的可靠度
    summary: str | None = None          # 可选：逐源短解释（供 Agent Lab）
    fetched_at: datetime
    error: str | None = None            # 取数失败时填，触发降级（不崩）
```

#### 2.3.1 `normalized` 的源专属 schema（IP+domain 做深的源给类型化示例；其余先用 dict）
```python
class WhoisNormalized(BaseModel):       # WHOIS
    registrar: str | None; asn: str | None; country: str | None
    created_at: date | None; age_days: int | None
class DnsNormalized(BaseModel):         # DNS
    ptr: str | None; a_records: list[str]; resolves: bool
class AbuseIPDBNormalized(BaseModel):   # AbuseIPDB
    abuse_score: int; total_reports: int; last_reported_at: datetime | None
class VirusTotalNormalized(BaseModel):  # VirusTotal
    malicious: int; total_engines: int; categories: list[str]
# shodan / otx / urlhaus / threatfeeds：MVP 先用 dict，做深时再类型化
```

### 2.4 CorrelationResult（Correlation Engine 产物）
```python
class CorrelationResult(BaseModel):
    agreements: list[str]               # 互相印证的点
    conflicts: list[str]                # 冲突点
    corroboration: dict[Verdict, int]   # 各判定的独立源计数（喂置信度）
```

### 2.5 RiskAssessment（Risk Scorer 产物，强调可解释）
```python
class FactorScore(BaseModel):
    factor: str                         # source_reputation / malicious_hits / recency / infra_context / conflict
    value: float                        # 归一化 0–1
    weight: float                       # 权重（TBD，见 §6）
    contribution: float                 # value*weight
    evidence_ids: list[UUID] = []       # 该因子依据（infra_context 必填）
class RiskAssessment(BaseModel):
    score: float                        # 0–100，由 factor 加权得出
    level: RiskLevel
    breakdown: list[FactorScore]        # 可拆解 → 回答"分数怎么来的"
    confidence: float                   # 0–1，基于多源印证公式（≠ risk）
    confidence_basis: dict              # {independent_sources, conflicts}
```

### 2.6 Finding / Claim（报告里的结论，带引用）
```python
class Claim(BaseModel):
    id: UUID
    investigation_id: UUID
    text: str
    evidence_ids: list[UUID]            # 引用的证据（证据链可溯源，核心）
    critic_verdict: ClaimVerdict | None = None   # 未来扩展（Critic）
```

### 2.7 TimelineEvent
```python
class TimelineEvent(BaseModel):
    timestamp: datetime
    description: str
    source: Source | None = None
```

### 2.8 ReportContent（Synthesizer 产物；Exporter 输入）
```python
class ReportContent(BaseModel):
    threat_summary: str
    risk: RiskAssessment
    evidence_chain: list[Claim]
    timeline: list[TimelineEvent]
    attribution: dict                   # 归因上下文
    recommendations: list[str]          # 处置建议
    tlp: TLP = TLP.amber
    mitre_ttps: list[str] = []          # ATT&CK 编号（强烈建议）
    # 导出：PDF / HTML / JSON(=STIX 2.1)，由 Exporter 生成，不存进本对象
```

### 2.9 InvestigationState（Context Memory = LangGraph state，工作记忆）
```python
class BudgetState(BaseModel):
    max_iterations: int; iterations_used: int = 0
    max_api_calls: int; api_calls_used: int = 0
    max_tokens: int;    tokens_used: int = 0
class InvestigationState(BaseModel):
    investigation_id: UUID
    indicator: Indicator
    plan: SourcePlan | None = None
    queried_sources: list[Source] = []
    evidence: list[Evidence] = []           # 累积证据（写穿到 DB）
    correlation: CorrelationResult | None = None
    risk: RiskAssessment | None = None
    hypotheses: list[str] = []
    iteration: int = 0
    budget: BudgetState
    status: InvestigationStatus = InvestigationStatus.pending
    stop_reason: StopReason | None = None
```
> 这是 ② 层易失工作记忆，支撑"下一步"的决策；其中 `evidence` 等需落盘的部分写穿到 §4 的 DB。

### 2.10 AgentLog / TraceStep（可观测层）
```python
class AgentLog(BaseModel):
    id: UUID; investigation_id: UUID
    step: int; component: str            # planner / executor / correlation / scorer / report
    action: str; detail: str
    rationale: str | None = None         # 决策理由（可观测）
    timestamp: datetime
```

---

## 3. 接缝 ↔ 数据模型映射（与 Step9 §1 对齐）

| 接口 | 输入 → 输出 |
|---|---|
| `Planner.plan` | `(Indicator, InvestigationState) → SourcePlan` |
| `Executor.execute` | `SourcePlan → list[Evidence]`（并发各 Fetcher） |
| `Fetcher.fetch` | `indicator_value → Evidence` |
| `Correlation` | `list[Evidence] → CorrelationResult` |
| `Scorer.score` | `(list[Evidence], CorrelationResult) → RiskAssessment` |
| `Synthesizer` | `(InvestigationState) → ReportContent` |
| `Exporter.export` | `ReportContent → files(pdf/html/json=stix)` |
| `Store` | 持久化 `investigations/evidence/claims/reports/agent_logs` |
| `Observer.log` | `AgentLog → 落库 + TruLens` |

---

## 4. 持久化 DB schema（mirror §2）

```sql
investigations (
  id            UUID PK,
  indicator     TEXT, indicator_type TEXT,
  status        TEXT,                    -- running/completed/uncertain/failed
  risk_score    NUMERIC, risk_level TEXT,
  confidence    NUMERIC,
  iterations    INT, stop_reason TEXT,
  created_at    TIMESTAMP, completed_at TIMESTAMP
)
evidence (
  id            UUID PK, investigation_id UUID FK→investigations,
  source        TEXT, indicator_value TEXT,
  raw_data      JSONB, normalized JSONB,
  verdict       TEXT, confidence NUMERIC,
  summary       TEXT, error TEXT,
  fetched_at    TIMESTAMP,
  INDEX(investigation_id), INDEX(source)
)
claims (
  id            UUID PK, investigation_id UUID FK,
  text          TEXT, evidence_ids UUID[],     -- 证据引用
  critic_verdict TEXT NULL                       -- 未来扩展
)
agent_logs (
  id UUID PK, investigation_id UUID FK,
  step INT, component TEXT, action TEXT, detail TEXT, rationale TEXT,
  timestamp TIMESTAMP, INDEX(investigation_id)
)
reports (
  id UUID PK, investigation_id UUID FK,
  threat_summary TEXT, attribution JSONB, recommendations JSONB,
  evidence_chain JSONB, timeline JSONB,
  risk_breakdown JSONB,                          -- RiskAssessment.breakdown（复现评分）
  stix_bundle JSONB, mitre_ttps JSONB, tlp TEXT, severity TEXT,
  format_exports JSONB,                          -- pdf/html/json(=stix) 路径
  created_at TIMESTAMP
)
```

注：
- 类型映射 SQLite 适配：`UUID→TEXT`、`JSONB→JSON/TEXT`、`UUID[]→JSON`。用 ORM 抹平，**同接口换驱动**。
- `evidence.normalized` 存 JSON；类型化校验在代码层（§2.3.1），DB 不强约束，便于加源。

---

## 5. 三层存储策略（别混淆）

| 名称 | 层 | 是什么 | 技术 | MVP |
|---|---|---|---|---|
| **Context Memory** | ② | 单次调查工作记忆（`InvestigationState`） | LangGraph state，易失 | 要，核心 |
| **Evidence Storage** | ④ | 每次调查 + 全量证据持久化 | PostgreSQL / SQLite | 要，必须记全 |
| **FAISS** | ④扩展 | 跨调查语义检索（找相似历史 IOC） | FAISS | **后置**（非 MVP） |

- `InvestigationState` 跑动时在内存；`evidence/claims/report/logs` **写穿**到 DB（留档、可溯源、供 ⑤ 读取）。
- 开发顺序：先用 state 跑通主链路，再接 DB 落盘（Step9 L0 即接 SQLite）。

---

## 6. TBD / 待确认（见 [待导师确认清单](待导师确认清单.md)）

- **类型→源映射表**：`IndicatorType → list[Source]`（如 URLHaus 是否进 domain）。是 Planner 核心配置，建议版见 00 §③，待定稿。
- **rubric 权重/阈值**：`FactorScore.weight` 与 RiskLevel 区间（00 §⑤ 给了示例 25/30/15/20/10%）。
- **DB 最终定稿**：结合 Step7（API）确认字段/索引；是否需独立 `score_breakdown` 表（当前并入 reports）。
- **置信度公式**：`confidence_basis → confidence` 的具体算法。
- **per-source normalized**：Shodan/OTX/URLHaus/Threatfeeds 的类型化 schema（做深时补）。
