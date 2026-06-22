# 项目设计文档索引

> 项目：Agentic AI 威胁情报分析系统（单一 agent 核的 OSINT 自动化调查）
> 文档语言：中文（论文最终转英文）；代码与注释：英文
> 更新：2026-06-21

## 已完成

| 步骤 | 文档 | 状态 |
|---|---|---|
| **★ 权威** | [00 最终系统设计文档（按 7 层框架）](00_最终系统设计文档.md) | ✅ 架构唯一权威 |
| Step 0 | [可行性与创新点](Step0_可行性与创新点.md) | ✅ 完成 |
| Step 1 | [目标与需求](Step1_目标与需求.md) | ✅ 完成 |
| Step 2 | [MVP 范围与评估指标](Step2_MVP范围与评估指标.md) | ✅ 完成 |
| Step 3 | [流程设计](Step3_流程设计.md) | ✅ 完成 |
| Step 4–5 | [架构与模块设计](Step4-5_架构与模块设计.md) | ✅ 完成 |
| Step 5b | [Tool / Skill / Harness 分类](Step5b_Tool-Skill-Harness分类.md) | ✅ 完成 |
| Step 6 | [数据结构与存储设计](Step6_数据与存储设计.md) | ✅ v1 建议版 |
| Step 7 | [API 设计](Step7_API设计.md) | ✅ v1 建议版 |
| Step 8 | [文件夹结构与实现计划（A→I）](Step8_文件夹结构与实现计划.md) | ✅ 完成 |
| Step 9 | [开发路径与里程碑（增量分层）](Step9_开发路径与里程碑.md) | ✅ 完成 |

## 待进行

| 步骤 | 内容 |
|---|---|
| Step 10–11 | 分模块实现 + 迭代测试 |
| Step 12 | Evaluation 执行（指标已在 Step 2 前置定义） |
| Step 13 | 论文与文档（贯穿全程） |
| Step 14 | 答辩与展示材料 |

## 核心决策速查

- **前端**：React + TypeScript（按导师 demo UI）。
- **LLM**：托管的开源权重模型（Qwen/Llama/DeepSeek）+ LiteLLM；不需本地 GPU。
- **OSINT**：TIER1 WHOIS/DNS/AbuseIPDB/URLHaus + TIER2 VirusTotal/OTX/Shodan + Threat Feeds（不含 URLScan）；IP+domain 用到的源优先做深。
- **指标类型**：映射规则 5 类全写；IP+domain 做深，hash/URL 留桩，alert 后置。
- **架构：单一 agent 核 + 模块**（MVP）。架构权威见 [00 最终系统设计文档](00_最终系统设计文档.md)。唯一决策循环 = ② Agentic 层；判据：有几个独立 LLM 决策循环（"组件多/并发查多源"都不算多 agent）。
  - **② Agentic**：Planning Agent + Tool select & execute Agent + Context Memory。
  - **③ OSINT**：TIER1 WHOIS/DNS/AbuseIPDB/URLHaus + TIER2 VirusTotal/OTX/Shodan + Threat Feeds（不含 URLScan）。
  - **④ Storage**：PostgreSQL/SQLite。
  - **⑤ Reasoning**：Correlation Engine + LLM Reasoner + Risk Scorer → Summary & recommendations。
  - **⑥ Observability**：TruLens（trace/confidence/decision logging）。
  - **⑦ Reporting**：威胁摘要+证据链+时间线；导出 PDF/HTML/JSON(=STIX 2.1, +ATT&CK/TLP)。
- **Critic**：**当前版本不做**，列为未来扩展（后续如需可信度再扩列；可作自主 agent，是唯一多 agent 亮点）。
- **多/单 agent 决策**：先做单 agent 核（省力、可控、好评估）；省下时间投到评估。多 agent 性价比不划算，不强行做。
- **风险评分**：半确定性 rubric（公式算分）+ LLM 仅判定 infrastructure context。
- **停止条件**：规则为主（harness 硬上限）+ LLM 软信号一票；置信度阈值是其中一条"达标停"。
- **存储（两块分清）**：Context Memory（第②层工作记忆，LangGraph state）+ Evidence Storage（第④层 PostgreSQL，结构化 finding/metadata/per-investigation 全量证据）；FAISS 后置。
- **输出格式**：双视图——分析师视图（Dashboard）+ SIEM/SOAR 摄取视图（STIX 2.1 必做，MITRE ATT&CK + TLP 强烈建议）。

## 待导师确认

完整清单见 → [待导师确认清单](待导师确认清单.md)（已分高/中/低优先级，可直接带去沟通）。
