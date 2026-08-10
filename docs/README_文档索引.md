# 项目文档索引（精简套装）

> 项目：Agentic AI 威胁情报分析系统（multi-agent supervisor + 本地部署 LLM）
> 文档语言：中文（论文最终转英文）；代码与注释：英文
> 更新：2026-08-06（完整 Alert 输入与多 IOC Orchestrator 规划落地）

## 文档地图（只维护这几份）

- **[00_最终系统设计文档](00_最终系统设计文档.md)** — ★ 架构唯一权威，按 7 层框架，含全部设计细节。
- **[待定决策清单](待定决策清单.md)** — 我们仍需自己定/研究的点。
- **[Alert输入扩展落地清单](Alert输入扩展落地清单.md)** — 完整 JSON Alert → 0..N IOC → Orchestrator 多目标规划的可执行契约。
- **[L0落地清单](L0落地清单.md)** — L0 任务拆解(T0–T7) + 指挥 Claude Code 的 prompt。
- **本 README** — 索引 + 核心决策速查 + 开发路径。
- `CLAUDE.md` — 给 Claude Code 的薄约束（自动加载）。
- `backend/` / `frontend/` — 当前实现代码。

## 核心决策速查

- **架构：multi-agent supervisor（导师指定，≥3 agent）**
  - **Orchestrator Agent**（含 Planning）：主管/唯一控制点；规划、派活、动态调整、决定 continue/stop/uncertain、握预算与停止。
  - **Tool-use / Action Executor Agent**：tool-use agent；选工具、**跨源 pivot**（域名→DNS→IP→AbuseIPDB/Shodan）、出错降级、并发跑 Fetcher（Fetcher 是工具，不是 agent）。
  - **Reasoning Agent**：关联/评分/算置信度/判够不够（回报 `{verdict,confidence,gaps,recommended_next}`）/写最终报告内容。
  - 通信：数据走**共享 state（案卷）** + Orchestrator 路由控制权；**非 MCP**。
  - 规划**自适应**（早停/定向补缺/追线索/按类型变策略），非死 pipeline。
- **LLM：候选 Qwen / Llama 3 / Mistral**；统一经 LiteLLM 调用。开发期可先用 Qwen API；后期换本地 vLLM 只改配置。最终主模型需在 dev set 上验证后冻结，不能在 holdout 上边试边选。
- **OSINT**：TIER1 WHOIS/DNS/AbuseIPDB/URLHaus + TIER2 VirusTotal/OTX/Shodan + Threat Feeds（不含 URLScan）。
- **输入类型**：单 IOC 支持 IP/domain/HTTP(S) URL/hash 识别；完整 JSON Alert 已支持 Wazuh/AMiner 形态的确定性 0..N IOC 提取、路径留痕、私网/传感器元数据过滤。hash 尚无 source adapter。
- **存储**：Context Memory（②层工作记忆，LangGraph state）+ Evidence Storage（④层 PostgreSQL/SQLite）；FAISS 后置。
- **报告**：内容由 Reasoning 生成；导出 PDF/HTML/JSON(=STIX 2.1)+ATT&CK/TLP 为确定性工具。
- **停止条件**：硬规则（轮数≤2–3/预算/置信阈值/无新证据/源查完）+ LLM 软信号一票；有 uncertain 终态。
- **Critic**：当前不做，列为未来扩展（可作第 4 个 agent）。
- **评估**：B0 单次 LLM、B1 固定 pipeline（"死规矩"反衬自适应 planner）；测试集含 pivot 样本；注意标签泄漏。
- **模型选择**：L2b 接入 LiteLLM 后保持模型可配置；L3.5 用 dev set 比较 Qwen / Llama 3 / Mistral 的 schema 合规率、推理质量、延迟/显存、grounding，选定 final model 后再跑 L6 holdout。
- **评估状态**：已实现 AIT-ADS 150 条字段可追溯、出现聚合且场景隔离的 **pilot/dev** 候选、严格 OSINT snapshot replay、统一盲评 artifact 和 Expert Evaluation 统计工具。harrison/wardbeck 已参与转换器检查，不再声称是独立 holdout；来源独立主 holdout、专家定标和真实评分仍待完成。完整口径见 [00 §8](00_最终系统设计文档.md#8-limitations-与-future-work非当前-mvp) 和 [`backend/eval/README.md`](../backend/eval/README.md)。

## 开发路径（定稿｜增量分层，换零件不拆机器）

> 原则：先搭骨架 + 稳定接口，每层只替换某个零件实现，骨架不变；早期层复用为评估基线。
> **三条铁律**：① 编排锁 **LangGraph**（不用 crewAI）；② L0 只放"接口 + 最小可用实现"，**不堆空业务函数**（避免壳上套壳/假进度）；③ 三个基线**独立入口**从一开始就分开：`run_fixed_pipeline()`(B1) / `run_supervisor_system()` / `run_single_llm_baseline()`(B0)。
> 主报告前端从 L0 起逐层成形（**不拖到 L5**）；评估埋点从 L2 起持续记；LLM 一律走 `core/llm.py`，确定性逻辑（停止/评分/schema）不走 LLM。

### L0 — 端到端产品骨架

- **目标**：最小完整 investigation 跑通。
- **DoD**：FastAPI 收 IOC｜DNS fetcher 返回 evidence｜SQLite 写 `investigations/evidence/agent_logs`｜React 最简报告页显示 indicator/DNS evidence/log｜type check 通过。
- **预留**：5 表最小字段、`InvestigationState`、`Fetcher` interface、`Store` repository、`InvestigationResult`、前端 report layout。（`evidence.id` 从此稳定）
- **不要做**：LLM、LangGraph、风险评分、Agent Lab。

### L1 — 多源固定流程（= B1）
- **目标**：固定流程多源取证，形成可复用 baseline。
- **DoD**：`sources.yaml` + registry 加载｜多 fetcher 可运行｜domain resolve→IP 的**确定性** pivot｜单源失败降级｜**B1 可独立调用**｜前端显示 source cards。
- **预留**：`SourcePlan`、`SourceStatus`(queried/failed/skipped)、`normalized evidence`、`pivot_of/derived_from` 字段雏形。
- **不要做**：agent 动态选源、LLM 判断停止。

### L1.5 — 评估脚手架 v0

- **目标**：早期回归 + baseline runner。
- **DoD**：smoke dataset 10–20｜eval runner 可跑 B1｜输出 accuracy/query_count/source_coverage/latency｜结果存 JSON/CSV。
- **预留**：B0/system runner slot、metric collector、`pivot_required` 标记、**dev/holdout 切分策略（防泄漏）此时定**。eval runner 可断点续跑/缓存。
- **不要做**：正式论文结论、大规模调参（smoke 只做回归与管线验证）。

### L2a — Supervisor 骨架（先弱智能，无 LLM）
- **目标**：LangGraph 3-agent 结构跑通。
- **DoD**：Orchestrator/Executor/Reasoning 节点存在｜Executor 调 L1 dispatcher｜Reasoning 先**规则/模板**评估｜loop 回边接通｜**硬停止条件**生效｜agent_logs 每步落库｜前端调查后显示 Agent Log。
- **预留**：`ReasoningResult`、`gaps`、`recommended_next`、`BudgetState`、`stop_reason`。
- **不要做**：复杂 LLM prompt、adaptive 策略、TruLens。（规则版 Reasoning 是一次性脚手架，别投入太多）

### L2b — LiteLLM + B0 + 最小 LLM Reasoning
- **目标**：LLM 接入统一化 + 补齐 B0。
- **DoD**：`core/llm.py` 是唯一 LiteLLM wrapper（dev 指千问 API，后期换本地 vLLM 只改 config）｜`.env`/`config.yaml`/`config.py` 生效｜B0 可跑｜Reasoning Agent 生成 rationale/gaps｜eval runner 输出 B0/B1/system smoke 三方对比。
- **预留**：model config switch、prompt templates、token/latency logging。
- **不要做**：供应商 SDK 直连、让 LLM 算确定性分数。

### L3 — 可信报告
- **目标**：证据链 + 风险/置信度让报告站得住。
- **DoD**：claim 绑定 evidence_id｜risk score/level 由 **rubric 公式**算｜confidence 由**公式**算｜报告含 summary/evidence chain/recommendations｜主报告前端基本成型｜**dev 集 ~50 开始用于校准**。
- **预留**：`RiskAssessment`、`FactorScore`、`Claim`、`ReportContent`、confidence calibration fields。
- **不要做**：最终 holdout 评估、PDF/HTML 优化、把 confidence 完全交给 LLM。

### L4 — Adaptive Planner（RQ1 主战场）
- **目标**：证明不是固定 pipeline。
- **DoD**：early stop｜targeted gap filling｜pivot｜uncertain｜stop_reason｜per-iteration confidence｜外部来源 timeout/有界 retry/fallback/cache/source-status｜前端展示决策、pivot 与证据覆盖缺口｜eval 可算 RQ1 指标。
- **预留/用**：decision trace、query efficiency metric、confidence curve export。
- **不要做**：新增 Critic、大改前端结构。

### L5 — Agent Lab + 可观测 + 导出
- **目标**：增强 demo、解释性、交付格式。
- **已完成切片**：`audit-v2` 已验证带父子 ID 的 input→decision→execution→tool→evidence→assessment→risk/claim→output 因果链，并从冻结 run manifest + Evidence 重放 score/confidence；终态 audit append-once 持久化，API/eval/前端报告页可用；TruLens 支持 `fail_open`/`strict` 旁路模式。
- **剩余 DoD**：Agent Lab 按 source/tool/evidence 查看 raw/normalized/reasoning｜独立人工核验 Claim 的语义支持度（机器状态仍为 `not_evaluated`）｜冻结 TruLens feedback/retention/dashboard 口径并跑正式 holdout｜JSON/STIX 导出可用｜PDF/HTML 视时间实现。
- **预留**：exporter interface、observer interface、`/ask` 历史追问接口。
- **不要做**：改核心 agent 架构、让可观测逻辑回喂 agent state。

### L6 — 终评与论文结果（封版层，非开发层）
- **目标**：论文级实验结果。
- **DoD**：AIT-ADS pilot 用于协议和候选质量验证｜另建来源独立、标签可审计的主 holdout｜含 pivot 样本｜B0/B1/system 在冻结配置、clean worktree 与相同 OSINT snapshot 下全量跑完｜至少两名专家完成盲评｜报告五维评分、weighted kappa、ordinal alpha、效应量、Holm 校正与 scenario-cluster CI｜3–5 个 case study。
- **不要做**：临时改算法刷结果、混用 dev 和 holdout、修改 baseline 口径。

> 稳定接口：Fetcher / Planner / Executor / Reasoning / Scorer / Store / Exporter / Observer。签名先定死，后续换实现不动调用方。

## 待定决策
见 [待定决策清单](待定决策清单.md)。
