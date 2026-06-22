# Step 5b：Tool / Skill / Harness 分类

> Step 5（模块拆分）的补充：给系统每一块"定性"，指导分包与论文论证
> 日期：2026-06-21

---

## 0. 一句话判据

- **对外界做一个动作 / 取一份数据** → **Tool**（确定性、I/O、可 mock 测）。
- **LLM 反复做同一类判断/写作，且依赖领域知识** → **Skill**（可复用的"怎么做好 X"指令包：prompt + 少样本 + 输出 schema，可选辅助脚本）。
- **确定性的控制、安全、限额、校验、记账，绝不能让 LLM 拍脑袋** → **Harness**（非 LLM 脚手架）。

> 铁律：**凡是不能幻觉、必须可复现可测的 → Harness 或 Tool，不交给 LLM；凡是需要判断但反复出现的 → 抽成 Skill。**

---

## 1. Tools（动作 / 能力，主要在 C2）

| Tool | 说明 |
|---|---|
| OSINT Fetcher：TIER1 WHOIS/DNS/AbuseIPDB/URLHaus + TIER2 VirusTotal/OTX/Shodan + Threat Feeds | 各包一个 API，确定性，返回归一化结构（不含 URLScan） |
| STIX 2.1 导出器 | 把结论序列化成 STIX bundle（纯序列化） |
| MITRE ATT&CK 查表 | TTP 编号映射（查表是 tool；"判断属于哪个 TTP"是 skill） |
| 证据库读写 | PostgreSQL 存取（基础设施型 tool） |
| FAISS 相似检索（后置） | 找历史相似 IOC |

判据：都是"调一下、拿结果"，无需领域判断，可单测、可 mock。

---

## 2. 最适合写成 Skill 的地方（C4 + C1 的判断部分）

同一类专家判断反复出现，抽成 skill 收益最大：

1. **6 套逐源解读 playbook（最强候选）**：怎么读一份 WHOIS / VT / Shodan 结果并提取安全信号。等价于"通用 SourceAnalyst + 每源配置"——一份解读框架 + 6 份源专属指令/字段/few-shot。
2. **报告撰写 skill**：分析师视图的结构、措辞、证据引用规范。
3. **风险评分的"LLM 判断因子" skill**：只负责 infrastructure context 一格（Tor/C2/自签证书 → yes/no + 引用）。
4. **规划 / 选源 skill（Agentic 层判断部分）**：给定指标类型 + 当前发现，下一步该补查哪些源。
5. **（未来扩展）Critic 核查 skill**：当前不做；如加入，则用于判 supported/overstated/unsupported。

判据：需要 LLM 判断，但"套路"固定且重复，值得封装成带指令和示例的可复用单元。

> 实现：在 LangGraph 项目里，"skill"落地为**版本化的 prompt + 输出 schema 模块**（一个源一个文件）。关键是"位置"，不是用什么框架。

---

## 3. 属于 Harness 的地方（确定性脚手架，绝不交给 LLM）

| Harness | 在哪 |
|---|---|
| 编排循环本身（LangGraph 图执行、节点跳转） | C1 |
| 停止条件（最大轮数 / 预算 / 置信度阈值 / 无新证据） | C1 |
| continue/stop 仲裁（规则压过 LLM 软信号） | C1 |
| 指标类型识别 + 格式校验 | 入口 |
| 选源硬约束（类型 → 可行源集合，如 hash 不查 WHOIS） | C1/C2 |
| 风险分确定性计算引擎（加权求和、映射等级） | C4 |
| 置信度公式（多源印证的确定性算法） | C4 |
| 限流 / 缓存 / 重试 / 超时（OSINT 调用） | C2 |
| 预算与 token/API 调用记账 | C1/C2 |
| 状态管理（Context Memory 读写）、证据落盘 | C3 |
| LLM 输出 schema 校验（强制 JSON、失败重问） | 各 LLM 调用外层 |
| 降级处理（单源失败不崩） | C2 |
| 迭代轮数计数器 | C1 |

判据：全是"必须可复现、可测、不能出错"的逻辑——决定系统稳不稳、会不会失控、实验能不能复现，一律确定性代码。

---

## 4. 按组件速记

- **② Agentic（Planning + Tool exec）** = 主要 **Harness**（循环/停止/路由/记账）+ 一点 **Skill**（选源判断）。
- **C2 Executor** = **Tools**（fetchers/导出器）+ **Harness**（限流/重试/缓存/并发/校验）。
- **C3 Memory** = **Harness**（状态）+ **Tool**（DB）。
- **C4 Reasoning & Synthesis** = 主要 **Skill**（解读/关联/报告）+ **Harness**（确定性算分、schema 校验）+ **Tool**（STIX 导出）。（Critic 为未来扩展）

---

## 5. 为什么这个分类重要

- **分包**：直接对应代码目录划分（见 Step4-5 模块表）。
- **论文论证**：能清楚回答"哪里靠确定性保证可信、哪里靠 LLM 提供智能"——尤其能回答评委"你怎么防止 LLM 乱来"（答：关键控制全在 Harness，LLM 只在 Skill 内做受约束的判断，输出经 schema 校验）。
- **测试策略**：Tool/Harness 走单元测试（确定性）；Skill 走样例/评估集（质量）。
