# Step 3：用户流程与系统流程设计

> 日期：2026-06-21
> ⚠️ 架构层面以 [00_最终系统设计文档](00_最终系统设计文档.md) 为准；本文为流程细化。

---

## 1. 系统主流程（端到端工作流）

核心是**迭代**而非线性：单一 agent 核——只有 **② Agentic 层**（Planning + Tool exec）在做决策循环；⑤ 各子模块跑完即返回。Agentic 层在风险评分后决定"继续 → 绕回补查"（受硬上限约束）。

```
① Input IOC
  └─► Normalize & validate indicator          # 识别类型 IP/domain/URL/hash/alert + 格式校验
        └─► ② Planning Agent 创建 plan         # 规划: 按类型定源集合 (Routing)
              └─► ② Tool select & execute Agent  # 选工具/组查询，并发派发各源 Fetcher
                    └─► ③ 各源 Fetcher (纯 Python, 无 LLM)   # 调 API、解析、归一化
                          └─► ④ 写入 Evidence Storage (PostgreSQL/SQLite)   # finding/metadata/log
                    └─► ⑤ Correlation Engine            # 多源一致 / 冲突判定
                          └─► ⑤ LLM Reasoner + Risk Scorer  # 解释 rationale + 半确定性评分
                                └─► ② 决策: continue / stop / uncertain
                                      ├─ continue ──► 回到 ② Tool exec (补查 TIER2/新假设)
                                      │                  ⚠ 受硬上限约束(最大轮数等)
                                      ├─ uncertain ─► 有预算→升级查; 无预算→stop+标注低置信
                                      └─ stop ───────► ⑤ 产出 Summary & recommendations
                                            └─► ⑦ Report: 威胁摘要+证据链+时间线
                                                  └─► 导出 PDF/HTML/JSON(=STIX) + UI(trace + Agent Lab)
```
> ⑥ Explainability & Observability（TruLens：trace / confidence / decision logging）横切记录全过程。

### 流程关键点

- **唯一决策循环在 ② Agentic 层**：图里的回边由它裁决；③/⑤ 跑完即返回，无自主权。
- **Normalize 先行**：类型识别决定选哪些源，必须先做且校验格式。
- **Fetch 与解释分离**：各源 Fetcher 只取数/归一化（确定性、可单测、不烧 token）；跨源解释/关联/评分集中在 ⑤。
- **迭代回边（一条）**：② 的 continue → 回到 Tool exec 补查，体现 RQ1 的"迭代 refinement"；受硬上限约束。
- **Critic 当前不做**：报告核查回路属未来扩展（见 00 文档 §8）。
- **所有回边设硬上限**（最大轮数 / 置信阈值 / 预算），防死循环烧钱（详见 §2）。

---

## 2. 停止条件（harness 控制层，规则为主）

> 属于控制层（harness），不是模型智能。在 LangGraph 里是 conditional edges + state 里的轮数计数器。

- **硬规则（强制，LLM 无权违反）**：达到最大迭代轮数 / 计划内源已查完 / 置信度 ≥ 阈值 / API/时间预算用尽 / 本轮无新增证据 → 停。
- **LLM 软信号（仅一票）**：C1 问 LLM"证据是否充分、是否需补查" → continue/stop/uncertain，作为规则引擎的输入，非最终裁决。
- **最终裁决永远在规则引擎**，硬上限兜底。

---

## 3. 用户流程（UI，对齐导师 demo）

### Tab 1：Investigate（主调查视图）

1. 用户在顶部输入框填入指标 → 点 "Run Investigation"。
2. 左侧 **Agent Log** 实时滚动展示调查轨迹（哪个 agent 在做什么、时间戳、状态）。
3. 顶部 **各源状态卡**（WHOIS/DNS/VT/Shodan/OTX/Feeds）显示每源结果摘要与红/绿状态。
4. 中部 **Threat Summary** + **Agent Confidence** 分数。
5. **Evidence Chain** 按源分条，每条带 malicious / suspicious / benign 标签，并含**时间线**视图。
6. 底部对话框：可就本次调查向 agent 追问。

### Tab 2：Agent Lab（逐源追问）

- 可单独选中某个源，查看它的原始证据与（可选的）逐源解释，并就该源单独提问。
- 实现上是"通用 Fetcher + 绑定该 source 上下文做一次 LLM 解释"的前端体现，不需要为每个源建独立 agent。

---

## 4. 待细化（后续步骤）

- 各 Agent 的 prompt 模板与输入/输出 schema（Step 5 / 开发阶段）。
- API 端点与前后端交互（Step 7）。
- 实时日志推送机制（如 WebSocket / SSE）（Step 7 / 实现阶段）。
