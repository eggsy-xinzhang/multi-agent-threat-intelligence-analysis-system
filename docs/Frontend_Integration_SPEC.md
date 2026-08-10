# Frontend Integration SPEC v0.1

> 目标读者：后续 AI coding agent / 前端实现者  
> 项目：OSINT Agent 前端与后端集成  
> 日期：2026-06-28  
> 状态：可执行规格草案，基于当前 repo 后端代码、项目文档、参考 HTML 模板和最终效果图整理。  
> 最高优先级：后端真实代码 > 后端 SPEC/API 文档 > 产品目标说明 > 参考 HTML 模板 > 效果图中的假数据。

---

## 0. 结论与执行边界

当前信息足够进入前端实现规划，但第一版必须收窄边界：

- 第一版前端做“输入单 IOC 或完整 JSON Alert -> 调用后端同步调查 -> 展示提取 IOC、完成后的报告、证据、日志、源详情”。
- 不承诺运行中实时日志流，因为当前后端没有 `/logs`、SSE 或 WebSocket。
- Agent Lab 第一版应实现为“Source / Evidence Inspector”，不要把每个 OSINT source 称为真实 agent。
- 全局追问和单源追问没有后端 API，第一版应隐藏、禁用或明确标记 mock-only。
- 模板和截图里的 SOLARSHIFT、62/93、Tor 端口、6 个 source、Threat Feeds 等只代表视觉目标，不是后端 contract。

## 1. 材料读取结果

### 1.1 后端能力

从当前代码读取到的 confirmed 能力：

- FastAPI app 入口：`backend/app/api/main.py`
- API router：`backend/app/api/routes.py`
- 创建调查：`POST /api/v1/investigations`
- 查询调查：`GET /api/v1/investigations/{investigation_id}`
- 查询报告：`GET /api/v1/investigations/{investigation_id}/report`
- 健康检查：`GET /health`
- 调查入口要求 `{indicator:string}` 与 `{alert:object}` 二选一，并调用统一 `run_supervisor_system()`
- 结果模型为 `InvestigationResult`
- 报告模型为 `ReportContent`
- 持久化内容包括 investigations、investigation_inputs（脱敏 Alert + extracted_iocs）、evidence、agent_logs、reports、claims

后端目前没有看到的能力：

- 运行中日志轮询专用 endpoint
- SSE / WebSocket 实时流
- `/ask` 历史追问接口
- 单 source agent chat 接口
- export endpoint
- source capability / enabled-source 查询 endpoint

### 1.2 后端数据模型

核心模型来自 `backend/app/models.py`：

- `IndicatorType`: `ip | domain | url | hash | alert`
- `Source`: `dns | whois | abuseipdb | urlhaus | virustotal | otx | shodan`
- `Verdict`: `malicious | suspicious | benign | unknown`，用于系统级 verdict 和 `Evidence.verdict`
- `SourceSignalVerdict`: `malicious | suspicious | benign | harmless | unknown`，仅用于 `Evidence.normalized.signal.source_verdict`
- `RiskLevel`: `low | medium | high | critical`
- `InvestigationStatus`: `running | completed | failed | uncertain`
- `SourceStatus`: `queried | failed | skipped`
- `Evidence`: source raw/normalized/error/verdict/derived_from/fetched_at
- `AgentLog`: step/component/action/detail/timestamp；`detail` 在模型上是 string，但部分 action 会写入 JSON 字符串，前端 adapter 需要尝试解析
- `ReportContent`: verdict/confidence/risk_score/risk_level/risk_factors/evidence_claims/gaps/recommended_actions/rationale/uncertain fields
- `InvestigationResult`: investigation snapshot + evidence/logs + L3 scalar mirrors + report + `extracted_iocs/raw_alert/alert_context`

注意：

- 单 IOC 已确认 IP(v4/v6)/domain/HTTP(S) URL/hash 格式；Alert 必须通过独立的完整 JSON object 模式提交。hash 当前无 source adapter，可能得到 unknown/uncertain，但不会被输入验证拒绝。
- IP 判断由 Python `ipaddress.ip_address()` 完成，因此后端可接受 IPv4 和 IPv6。前端提示文案应写 `IP(v4/v6)/domain`，不要照搬参考 HTML 的 IPv4-only 正则。
- `Verdict` 与 `SourceSignalVerdict` 必须在前端 domain types 中分离；`harmless` 不能混入系统级 verdict。

### 1.3 参考 HTML 的布局 / 组件 / 样式特征

参考 HTML 是一个完整静态 demo shell：

- 顶部 topbar：品牌、两个 tab、source 数量 chip、LLM online chip
- Investigate 页面：IOC 输入区、左侧 Agent log、右侧 source strip、report area、bottom chat dock
- Agent Lab 页面：source sidebar、source detail、raw query result、reasoning chain、LLM suggested action、source chat panel
- 视觉：深色 SOC 控制台、teal 主色、red/amber/blue/purple 状态色、mono 字体、紧凑布局、细边框、低圆角
- 交互：定时器模拟 source 查询、日志追加、报告生成、chat 关键词回复

但 HTML 中所有业务数据都是 demo：

- `DEMO_IOC`
- `FEED_STEPS`
- `SOURCE_UPDATES`
- `REPORT_DATA`
- `AGENT_DATA`
- `GLOBAL_CHAT_RESPONSES`
- `chatMap`

这些字段和文案不能作为后端 contract。

### 1.4 效果图视觉目标

Image #1 目标：

- Investigate tab 激活
- 顶部输入区横向铺满，运行按钮高亮
- 左侧日志面板固定宽度
- 右侧顶部 source strip 横向展示 WHOIS/DNS/VT/Shodan/OTX 等源摘要
- 主体区域是 report cards：证据摘要、建议动作、底部 agent chat
- 视觉密度高，适合 analyst/SOC 场景

Image #2 目标：

- Agent Lab tab 激活
- 顶部 IOC badge + 提示文本
- 左侧 source sidebar
- 中间 source detail，包括原始结果表、推理链、建议动作
- 右侧 chat panel
- 选中状态、完成状态、异常状态通过边框/圆点/颜色呈现

### 1.5 产品目标

来自 `docs/00_最终系统设计文档.md` 和 `docs/README_文档索引.md`：

- 输入单个原始指标，自动执行 OSINT 调查
- 使用 LangGraph supervisor 架构：Orchestrator / Executor / Reasoning
- 输出结构化报告：风险结论、置信度、证据链、推荐动作
- 全程可审计：展示 `agent_logs` 和 evidence grounding
- 前端从早期层开始成型，不拖到 L5
- L5 才强化 Agent Lab、可观测和导出

## 2. 后端能力清单

| 能力 | endpoint / source | 请求参数 | 响应字段 | 状态 | 说明 |
|---|---|---|---|---|---|
| 健康检查 | `GET /health` | 无 | `{status:"ok"}` | confirmed | 可用于简单连接状态 |
| 创建调查 | `POST /api/v1/investigations` | `{indicator:string}` xor `{alert:object}` | `201 + InvestigationResult` | confirmed | 同步执行并返回完整 snapshot；Alert 可提取 0..N IOC |
| 查询调查 | `GET /api/v1/investigations/{id}` | path id | `InvestigationResult` | confirmed | 用于刷新/恢复历史结果 |
| 查询报告 | `GET /api/v1/investigations/{id}/report` | path id | `ReportContent` | confirmed | report 不存在返回 404 |
| 正式审计 | `GET /api/v1/investigations/{id}/audit` | path id | `AuditReport` | confirmed | 返回持久化 audit-v2：profile、complete、score、checks（含 applicable）、broken_links、semantic_grounding_status；调查不存在返回 404 |
| 输入类型枚举 | `IndicatorType` | `ip/domain/url/hash/alert` | enum | confirmed | `alert` 表示完整 JSON Alert 调查 |
| 后端实际输入验证 | `parse_threat_input()` | IOC string 或 JSON object | normalized input + extracted_iocs 或 422 | confirmed | Alert 过滤私网/传感器元数据，记录 source_paths |
| investigation status | `InvestigationStatus` | 无 | `running/completed/failed/uncertain` | confirmed | 前端必须全量处理 |
| system verdict | `Verdict` | 无 | `malicious/suspicious/benign/unknown/null` | confirmed | result scalar 可能为 null |
| evidence verdict | `Evidence.verdict` | 无 | `malicious/suspicious/benign/unknown` | confirmed | Pydantic 默认 `unknown`，响应里按非 nullable 处理 |
| source signal verdict | `normalized.signal.source_verdict` | 无 | `malicious/suspicious/benign/harmless/unknown` | confirmed | 只属于 source signal；UI 不可混淆 source signal verdict 和 system verdict |
| risk level | `RiskLevel` | 无 | `low/medium/high/critical/null` | confirmed | risk pill 使用 |
| evidence | `Evidence` | 无 | raw/normalized/error/derived_from | confirmed | source detail 和 Evidence Chain 依赖 |
| logs | `AgentLog` | 无 | step/component/action/detail/timestamp | confirmed | 左侧 trace 依赖 |
| L3 report | `ReportContent` | 无 | claims/risk/gaps/actions/rationale | confirmed | 主报告依赖 |
| source registry | `sources.yaml` | config | source list + key requirement | draft | 无 API 给前端；前端只能静态或从结果推导 |
| realtime logs | 无 | 无 | 无 | blocker | 需要新增轮询/SSE 才能真运行中展示 |
| chat ask | 无 | 无 | 无 | blocker | 不可实现真实追问 |
| export | 文档目标 | 无 API | 无 | blocker | 先不做按钮或禁用 |
| Threat Feeds | 模板/文档提及 | 无 enum/API | 无 | mock-only | 后端 Source enum 没有 `feeds` |
| Shodan | enum/config | disabled, no fetcher mapping | 无真实 evidence | mock-only/blocker | 截图可作为未来视觉状态；即使配置启用，当前 executor 也只能记录 `no_fetcher` skip，不能产出真实 Shodan evidence |

### 错误类型

| 场景 | 后端表现 | 前端处理 |
|---|---|---|
| missing body / invalid schema | 422 validation error；`detail` 通常是 `{loc,msg,type}[]` | 归一化为可读文本后展示 |
| unrecognized indicator / invalid Alert JSON object | 422 detail string/validation list | 保留输入并展示具体格式错误 |
| investigation id not found | 404 | detail page 显示 not found |
| report not found | 404 | report card 显示暂无报告，不应崩溃 |
| backend exception | 500 或 fetch error | 全局 error state + retry |
| source failed/skipped | `AgentLog.action` + `Evidence.error` | source tile 标为 failed/skipped，不当作页面失败 |

日志 detail 处理约定：

- `action === "skipped"` 时，当前 Executor 写入的 `detail` 是 JSON 字符串：`{"skip_reason":"duplicate|disabled|no_key|unplanned|no_fetcher","detail":"..."}`。
- `action ∈ {"queried","failed"}` 的 Executor 结果使用 `kind="source_query_outcome"`，包含 `evidence_id/source/target/status/error/error_kind/derived_from`；前端应显示紧凑结果，机器审计用 `evidence_id` 连接 Evidence。
- 前端 adapter 必须 `try/catch JSON.parse(log.detail)`，解析成功则保留 `parsedDetail`，用于 source status 推导和友好文案。
- skip label 建议：`duplicate -> 已跳过重复查询`、`disabled -> 来源已禁用`、`no_key -> 缺少 API key`、`unplanned -> 不在当前计划`、`no_fetcher -> 来源未实现`。
- 其它 log action 的 `detail` 也可能是 JSON 字符串，例如 `llm_fallback`、`llm_metadata`、`next_action_dropped`；adapter 应采用通用“可解析则结构化、不可解析则纯文本”的规则。

## 3. 前端页面与后端接口映射

### 3.1 Investigate Page

页面目标：

- 默认进入“完整 Alert”，可切换到“单个 IOC”；Alert 支持 textarea 和 `.json` 文件导入，并在浏览器侧校验 JSON object
- 触发后端调查
- 展示完整调查结果、证据链、推荐动作和 agent log

API：

- `POST /api/v1/investigations`
- body: `{ "indicator": string }` 或 `{ "alert": object }`，必须二选一
- Alert 响应读取 `extracted_iocs[]`，即使长度为 0 也正常展示；0 IOC 终态为 `uncertain/no_actionable_ioc`
- success response: `201 + InvestigationResult`

UI 映射：

| UI 区域 | 后端字段 | 处理规则 |
|---|---|---|
| IOC 输入框 | 用户输入 | 前端只做轻量格式提示；真实验证以后端为准 |
| IOC meta | local detect + normalized 422 detail | IP(v4/v6)/domain 标为 supported；URL/hash/alert 标为 draft/unsupported；真实验证以后端 422 为准 |
| 顶部状态 chips | `/health` 可选 + static config | 不要显示 LLM online，除非后端提供真实状态 |
| 左侧日志 | `logs[]` | 按 `step` 排序；component/action/detail/timestamp 分别展示 |
| source strip | `evidence[]` + `logs[]` | 按 source 分组，状态从 evidence.error/log.action 推导 |
| risk pill | `risk_level` 或 `report.risk_level` | null 显示 Unknown |
| verdict | `verdict` 或 `report.verdict` | null 显示 Unknown |
| confidence bar | `confidence` 或 `report.confidence` | null 隐藏或 muted 0% |
| summary | `report.rationale` | 不是模板 `summary` 字段，因为后端没有 `summary` |
| Evidence Chain | `report.evidence_claims[]` | claim text + evidence refs；可点击/高亮相关 evidence |
| Risk Breakdown | `report.risk_factors[]` | 因子名、value、weight、contribution、refs |
| Recommendations | `report.recommended_actions[]` | 字符串列表，不自造 severity |
| Gaps / uncertainty | `report.gaps[]`, `report.uncertainty_reason`, `successful_sources`, `failed_sources`, `missing_capabilities` | status=uncertain 时优先展示 |

状态：

- loading：提交后显示全局 running 状态；因为后端同步返回，source 动画只能是 skeleton，不可模拟真实 source facts
- empty：未运行时显示 placeholder
- error：422/404/500/fetch error 单独展示；422 `detail` 可能是字符串或 FastAPI validation error 数组，必须先归一化
- success：`status=completed` 且有 report/evidence/logs
- partial data：`report=null`、`status=uncertain`、`status=failed`、`evidence=[]`、`logs=[]` 都必须可渲染

### 3.2 Investigation Detail / Restore

页面目标：

- 根据 investigation id 恢复之前结果
- 可用于刷新浏览器后继续查看

API：

- `GET /api/v1/investigations/{investigation_id}`

UI 映射：

- 与 Investigate success view 复用同一套 `InvestigationReportView`
- id 可以保存在 query string 或 local state

状态：

- loading：读取中
- not found：404
- success：渲染 snapshot

### 3.3 Report Fetch

页面目标：

- 在 result.report 为空时尝试按 id 拉取 report

API：

- `GET /api/v1/investigations/{investigation_id}/report`

处理：

- 首选仍使用 `InvestigationResult.report`
- 单独 report endpoint 作为补充
- 404 不应当作整个 investigation 失败

### 3.4 Agent Lab / Source Inspector

页面目标：

- 按 source 查看 raw result、normalized evidence、source logs、相关 claims

API：

- v1 不新增 API
- 使用当前 `InvestigationResult.evidence/logs/report`

UI 映射：

| UI 区域 | 字段 | 处理规则 |
|---|---|---|
| source sidebar | `unique(evidence.source)` + known source order | known order 基于后端 Source enum：dns/whois/abuseipdb/urlhaus/virustotal/otx/shodan；不要照抄 demo 的 6 源。没出现的 source 不显示或显示 disabled |
| source status dot | grouped evidence/logs + `normalized._reliability` | `tool_unavailable`/error -> failed；`no_records` -> 未发现记录；fresh cache -> 缓存命中；stale cache -> 缓存降级；queried -> done；skipped only -> skipped；不得把 unavailable 显示成 no records |
| raw data card | `evidence.raw_data` | JSON viewer，默认折叠 |
| normalized card | `evidence.normalized` | 常见字段 KV + JSON fallback |
| signal card | `normalized.signal` | source_score/source_verdict/categories/entity fields；`source_verdict` 使用独立 `SourceSignalVerdict` union，包含 `harmless` |
| pivot badge | `evidence.derived_from` | 不为空显示 pivot from |
| source logs | logs where `component === source` | 按 step 展示 |
| reasoning chain | report claims where `evidence_refs` 包含该 source evidence id | 没有则显示暂无 grounded claim |
| suggested action | `report.recommended_actions` | 全局 recommended actions，不伪造 per-source LLM action |
| chat panel | no API | disabled 或 mock-only |

### 3.5 Global Chat

状态：blocker。

原因：当前没有 `/ask`、history reader、chat session、message schema。第一版应隐藏或 disabled，并显示“后端追问接口未接入”。

## 4. 数据字段映射表

| 后端字段名 | 前端 domain 字段名 | UI 展示位置 | 类型 | 必填 | 空值处理 | contract 状态 |
|---|---|---|---|---|---|---|
| `id` | `investigationId` | route/local state/header debug | string | yes | 不展示但保存 | confirmed |
| `indicator` | `indicator` | IOC badge/header | string | yes | `-` | confirmed |
| `type` | `indicatorType` | IOC meta/header | enum | yes | `unknown` | confirmed |
| `status` | `status` | status badge | enum | yes | error fallback | confirmed |
| `evidence` | `evidenceItems` | source strip/source detail | array | yes | empty state | confirmed |
| `logs` | `agentLogs` | left log panel | array | yes | empty log state | confirmed |
| `iterations` | `iterations` | trace meta | number | no | `0` | confirmed |
| `stop_reason` | `stopReason` | terminal meta | string/null | no | hide or `none` | confirmed |
| `verdict` | `systemVerdict` | risk header | string/null | no | `unknown` | confirmed |
| `confidence` | `confidence` | confidence bar | number/null | no | hide/muted | confirmed |
| `risk_score` | `riskScore` | risk breakdown/header | number/null | no | hide | confirmed |
| `risk_level` | `riskLevel` | risk pill | string/null | no | neutral pill | confirmed |
| `report` | `report` | report cards | object/null | no | report empty state | confirmed |
| `evidence[].id` | `evidenceId` | claim refs/detail anchor | string | yes | skip link | confirmed |
| `evidence[].source` | `source` | source tile/sidebar | enum | yes | raw text fallback | confirmed |
| `evidence[].raw_data` | `rawData` | Source Inspector raw panel | object | no | `{}` | confirmed |
| `evidence[].normalized` | `normalized` | Source Inspector normalized panel | object | no | `{}` | confirmed |
| `evidence[].normalized.signal` | `sourceSignal` | source signal chip/card | object | no | hide signal section | confirmed |
| `evidence[].normalized.signal.source_verdict` | `sourceSignalVerdict` | source signal chip/card | enum | no | `unknown` | confirmed |
| `evidence[].normalized._reliability` | `reliability` | source tile/normalized panel | object | no | legacy evidence fallback | confirmed；含 status/availability/cache/attempt/timeout |
| `evidence[].verdict` | `evidenceVerdict` | Source Inspector schema/raw detail only；不要用于 source card 着色或标签 | enum | yes | `unknown` | confirmed；当前所有 fetcher 均不写业务 verdict，实际恒定为 `unknown` |
| `evidence[].error` | `sourceError` | source tile/detail error | string/null | no | success if null | confirmed |
| `evidence[].derived_from` | `derivedFrom` | pivot badge | string/null | no | hide | confirmed |
| `evidence[].fetched_at` | `fetchedAt` | source detail timestamp | datetime | no | hide | confirmed |
| `logs[].step` | `step` | log row | number | yes | sort fallback by index | confirmed |
| `logs[].component` | `component` | log row/source filter | string | yes | `system` | confirmed |
| `logs[].action` | `action` | log row/status | string | yes | `event` | confirmed |
| `logs[].detail` | `detail` / `parsedDetail` | log body/status derivation | string, optionally JSON string | yes | empty text；JSON parse 失败则按纯文本展示 | confirmed |
| `logs[].timestamp` | `timestamp` | log time | datetime | no | local placeholder | confirmed |
| `report.verdict` | `reportVerdict` | report header | enum | yes if report | use result scalar fallback | confirmed |
| `report.confidence` | `reportConfidence` | confidence bar | number | yes if report | use result scalar fallback | confirmed |
| `report.risk_score` | `reportRiskScore` | risk score | number | yes if report | use result scalar fallback | confirmed |
| `report.risk_level` | `reportRiskLevel` | risk pill | enum | yes if report | use result scalar fallback | confirmed |
| `report.risk_factors[]` | `riskFactors` | risk breakdown card | array | no | hide/empty | confirmed |
| `report.evidence_claims[]` | `claims` | Evidence Chain | array | no | empty chain | confirmed |
| `report.evidence_refs[]` | `evidenceRefs` | claim source linking | array | no | no links | confirmed |
| `report.gaps[]` | `gaps` | gaps/partial panel | array | no | hide | confirmed |
| `report.recommended_actions[]` | `recommendedActions` | action list | array | no | empty action state | confirmed |
| `report.rationale` | `rationale` | Threat Summary | string | no | `暂无推理说明` | confirmed |
| `report.uncertainty_reason` | `uncertaintyReason` | uncertain panel | string/null | no | hide | confirmed |
| `report.successful_sources` | `successfulSources` | coverage panel | string[] | no | hide | confirmed |
| `report.failed_sources` | `failedSources` | coverage panel | string[] | no | hide | confirmed |
| `report.degraded_sources` | `degradedSources` | coverage panel | string[] | no | hide | confirmed; stale cache only, not a successful live source |
| `report.live_source_coverage` | `liveSourceCoverage` | coverage panel | number | no | 0 | confirmed; excludes stale fallback |
| `report.degraded_source_coverage` | `degradedSourceCoverage` | coverage panel | number | no | 0 | confirmed |
| `report.target_source_coverage` | `targetSourceCoverage` | per-IOC coverage panel | object | no | empty state | confirmed; alert investigations must prefer this over the aggregate |
| `report.missing_capabilities` | `missingCapabilities` | coverage panel | string[] | no | hide | confirmed |
| `report.source_statuses[]` | `sourceStatuses` | Source Reliability | array | no | empty state | confirmed |
| `report.evidence_limitations[]` | `evidenceLimitations` | Evidence Limitations | string[] | no | empty state | confirmed；确定性生成，不由 LLM 编写 |
| template `REPORT_DATA.summary` | none | none | demo | no | do not use | mock-only |
| template `AGENT_DATA.action` | none | none | demo | no | do not use as truth | mock-only |
| screenshot `SOLARSHIFT` | none | none | demo | no | do not use | mock-only |
| screenshot `6 OSINT sources` | `sourceCount` only if derived | top chip | number | no | derive from result/config | draft |

Scalar mirror rule: when `report` exists, top-level `verdict/confidence/risk_score/risk_level` are backend mirrors of `report.verdict/confidence/risk_score/risk_level`. Frontend may choose one canonical source in the adapter, but should not try to reconcile divergent values in UI; divergence would be a backend contract bug.

## 5. 参考 HTML / 效果图提炼

### 5.1 页面布局

推荐保持两个主 tab：

- `调查` / Investigate
- `特工实验室` 可以保留标题，但正文建议改为 `源代理` 或 `源检查器`，避免架构误导

Investigate 布局：

- App topbar fixed height
- Header input band
- Main body split:
  - left: log panel, fixed width around 300px
  - right: source strip + report scroll + optional bottom dock

Agent Lab 布局：

- Banner with IOC badge
- left: source sidebar
- center: selected source result/detail/reasoning
- right: chat placeholder panel, v1 disabled

### 5.2 组件结构

可复用组件形态：

- `TopBar`
- `NavTabs`
- `StatusChip`
- `IocInputBar`
- `AgentLogPanel`
- `SourceStrip`
- `SourceTile`
- `ReportCard`
- `RiskHeader`
- `ConfidenceBar`
- `EvidenceClaimRow`
- `RecommendationRow`
- `SourceSidebar`
- `SourceDetail`
- `JsonViewer`
- `EmptyState`
- `ErrorState`

### 5.3 视觉层级

- teal 用于 active / primary / success-like online state
- red 用于 malicious/high/critical/failed
- amber 用于 suspicious/warning/uncertain
- blue 用于 querying/info
- purple 只用于 reasoning/LLM/analysis 元素，不要过量
- 页面密度应偏 operational dashboard，不做 landing page

### 5.4 间距和密度

- 顶栏 48-56px
- 输入区域 110-130px
- 左侧 log panel 280-330px
- source strip 48-72px
- report cards 12-16px padding
- card radius 8px 左右，不用大圆角
- 表格/KV 行高紧凑，但长文本必须换行

### 5.5 表格 / 卡片 / 导航 / 按钮 / 状态标签规则

- Source tile 状态：idle、querying、done、flagged、failed、skipped、disabled
- Log icon 映射：orchestrator/reasoning/executor/source/error/skip
- Risk pill 映射：
  - critical/high -> red
  - medium -> amber
  - low -> green/teal
  - unknown/null -> muted
- Verdict 映射：
  - malicious -> red
  - suspicious -> amber
  - benign -> green
  - unknown/null -> muted
- SourceSignalVerdict 映射：
  - malicious -> red
  - suspicious -> amber
  - benign -> green
  - harmless -> green 或 muted green
  - unknown/null -> muted
- Source card / source strip 的颜色、风险标签和 source 级可疑性必须来自 `normalized.signal.source_verdict`，即前端 `sourceSignalVerdict`；不要使用 `evidence.verdict`。当前后端 fetcher 中 `Evidence.verdict` 实际全部为 `unknown`，只能如实保留为 schema/detail 字段。
- Recommended actions 使用统一中性 action row + 序号。后端 `recommended_actions` 是 `string[]`，没有 severity；前端不得沿用 demo 的 `critical/warning/info` 三色规则，除非后端先扩展 action schema。
- Button：
  - Run 用 primary teal
  - Reset 用 ghost
  - Chat send 如果 disabled 则 muted

### 5.6 可以复用的设计

- 暗色 theme tokens
- 顶部 tab shell
- 输入区布局
- 左 log + 右 report 双栏
- source strip
- Agent Lab 三栏结构
- risk/confidence/report/action card 视觉样式

### 5.7 只是 demo，不应进入真实实现的内容

- 每源 “agent” 的业务设定
- SOLARSHIFT attribution
- 62/93 detection ratio
- Tor 端口确认
- Threat Feeds source
- 91% confidence
- LeaseWeb 固定数据
- keyword chat response
- 定时器模拟 source 查询结果
- 任何没有 evidence/ref 支撑的推荐动作

## 6. 前端架构建议

### 6.1 页面结构

建议文件结构：

```text
frontend/src/
  api/
    investigations.ts
  adapters/
    investigationAdapter.ts
  domain/
    investigation.ts
  components/
    shell/
    investigate/
    report/
    source-inspector/
    states/
  fixtures/
    investigations.ts
  App.tsx
  index.css
```

### 6.2 组件拆分

页面级：

- `AppShell`
- `InvestigatePage`
- `SourceInspectorPage`

数据展示：

- `InvestigationSummaryHeader`
- `AgentLogPanel`
- `SourceStrip`
- `ReportView`
- `EvidenceChain`
- `RiskBreakdown`
- `RecommendationList`
- `CoveragePanel`
- `SourceSidebar`
- `SourceDetailPanel`

状态组件：

- `LoadingPanel`
- `EmptyInvestigationState`
- `ApiErrorBanner`
- `PartialDataNotice`

### 6.3 API client / adapter 层设计

API client 只做 HTTP：

- `createInvestigation(indicator: string)`
- `getInvestigation(id: string)`
- `getReport(id: string)`
- `getHealth()`

Adapter 负责把 DTO 转成 UI-safe domain：

- 统一 null fallback
- sort logs by step
- group evidence by source
- derive source status
- derive report fields from result scalar fallback
- attach claims to evidence refs
- normalize unknown enum values into safe display labels

组件只消费 adapter 后的 domain object，不直接解析后端 DTO。

### 6.4 Mock data 策略

- fixture 必须长得像真实 `InvestigationResult`
- 不允许使用模板里的虚构字段名
- fixture 可覆盖四类状态：
  - completed with report
  - uncertain with gaps
  - failed with logs
  - completed but report null

### 6.5 Domain types

建议前端 domain 关键类型：

- `Investigation`
- `Report`
- `EvidenceItem`
- `SourceGroup`
- `AgentLogEntry`
- `RiskFactor`
- `EvidenceClaim`
- `InvestigationStatus`
- `Verdict`
- `SourceSignalVerdict`
- `RiskLevel`
- `SourceStatus`

### 6.6 必须留给后端的逻辑

- IOC 最终合法性判断
- OSINT source 调用
- pivot 决策
- verdict
- risk_score
- risk_level
- confidence
- stop_reason
- evidence claim grounding
- recommended_actions
- LLM rationale
- source_score / source_verdict

### 6.7 可以在前端展示层处理的逻辑

- 日期格式化
- source 分组
- 日志排序/筛选
- 颜色映射
- 长文本折叠
- JSON viewer 展开/收起
- evidence refs 点击高亮
- empty/error/loading 状态
- unknown/null fallback

## 7. Mock 策略

### 7.1 可以 mock 的数据

- 未运行 empty state
- loading skeleton
- API error state
- source strip idle/querying 视觉状态
- Agent Lab disabled chat placeholder
- demo fixture 中的 `InvestigationResult`，但字段必须遵守后端 schema

### 7.2 mock 必须遵守的 schema

mock 顶层必须遵守：

- `id`
- `indicator`
- `type`
- `status`
- `evidence`
- `logs`
- optional `iterations`
- optional `stop_reason`
- optional `verdict`
- optional `confidence`
- optional `risk_score`
- optional `risk_level`
- optional `report`

mock report 必须遵守：

- `verdict`
- `confidence`
- `risk_score`
- `risk_level`
- `risk_factors`
- `evidence_claims`
- `evidence_refs`
- `gaps`
- `recommended_actions`
- `rationale`

### 7.3 不能由前端自造的字段

- system verdict
- source verdict
- confidence
- risk score
- risk level
- malicious attribution
- campaign name
- related IOC count
- recommended action content
- evidence claim
- source_score
- source categories

### 7.4 后端接口完成后如何替换 mock

- 保持 `InvestigationProvider` 接口不变
- mock provider 和 real provider 都返回同一个 domain type
- 从 mock 切到 real 时，只替换 provider wiring
- UI components 不直接 import fixture
- 测试继续保留 fixture，作为视觉状态回归样本

## 8. AI Coding 任务拆解

### Task 1: 更新前端类型契约

- 输入：`backend/app/models.py`、OpenAPI schema、当前 `frontend/src/types.ts`
- 输出：完整 TS DTO/domain types
- 完成标准：现有 `frontend/src/types.ts` 是过时残本，需整体替换而非增量补丁；覆盖 `InvestigationResult`、`Evidence`、`AgentLog`、`ReportContent`、`FactorScore`、`Claim`、nullable scalar、enum union；必须单独生成 `Verdict` 和 `SourceSignalVerdict`，其中 `SourceSignalVerdict` 包含 `harmless`
- 测试方法：`npm run typecheck`
- 依赖 confirmed contract：是
- 允许 mock：否

### Task 2: 实现 API client

- 输入：`backend/app/api/routes.py`
- 输出：`createInvestigation`、`getInvestigation`、`getReport`、`getHealth`
- 完成标准：`POST /api/v1/investigations` 成功码为 201；成功判定使用 `response.ok` / 2xx，不写死 200；HTTP status 非 2xx 时返回统一错误对象；422 detail 支持 string 和 `{loc,msg,type}[]` 两种形态并归一化为可读文本
- 测试方法：mock fetch 覆盖 201、422 string detail、422 validation-array detail、404、500；或手动连接本地后端
- 依赖 confirmed contract：是
- 允许 mock：否

### Task 3: 实现 adapter 层

- 输入：后端 DTO + fixture
- 输出：UI-safe domain object
- 完成标准：null/empty/unknown 不导致组件崩溃；source status 可推导；`Verdict` 和 `SourceSignalVerdict` 分别映射；`harmless` 有颜色/label fallback；source 卡片颜色/标签来自 `sourceSignalVerdict`，不依赖恒定 `unknown` 的 `evidenceVerdict`；422 error detail 可归一化；`AgentLog.detail` 可尝试 JSON parse 并输出 `parsedDetail`；`action=skipped` 时用 `skip_reason` 推导 disabled/no_key/no_fetcher 等状态；top-level scalar 与 report scalar 选择一个 canonical source
- 测试方法：fixture adapter tests 覆盖 `source_verdict=harmless`、`report=null`、scalar null、skipped JSON detail、failed logs、两种 422 detail；或 Story/manual fixture render
- 依赖 confirmed contract：是
- 允许 mock：是

### Task 4: 建 AppShell 和主题

- 输入：参考 HTML、效果图
- 输出：深色 dashboard shell + 双 tab
- 完成标准：视觉接近截图；无 landing page；不显示假业务事实；结构上必须包含 topbar、双 tab、IOC input band、左 log panel、右 source strip + report area、Agent Lab/Source Inspector 三栏骨架
- 测试方法：desktop/mobile screenshot
- 依赖 confirmed contract：否
- 允许 mock：是

### Task 5: 实现 Investigate 输入和运行流程

- 输入：API client + adapter
- 输出：IOC 输入、Run、Reset、loading/error/success
- 完成标准：IP(v4/v6)/domain 可提交；URL/hash/alert 提示未 confirmed；后端 422 可展示；客户端格式提示不得拦截合法 IPv6
- 测试方法：手动输入 `example.com`、`8.8.8.8`、合法 IPv6、无效字符串、空输入
- 依赖 confirmed contract：部分
- 允许 mock：是

### Task 6: 实现报告视图

- 输入：domain `Investigation.report`
- 输出：risk header、confidence、rationale、Evidence Chain、Risk Breakdown、Recommendations、Gaps
- 完成标准：所有内容来自后端字段；无模板假数据
- 测试方法：completed/uncertain/report-null fixtures
- 依赖 confirmed contract：是
- 允许 mock：是

### Task 7: 实现日志面板和 source strip

- 输入：`logs[]`、`evidence[]`
- 输出：左侧 log panel、右侧 source summary tiles
- 完成标准：queried/failed/skipped/error/unknown 状态清晰；skip 日志显示解析后的 `skip_reason` 友好文案，不直接展示原始 JSON；长 detail 不溢出
- 测试方法：包含 `skip_reason=no_key/disabled/no_fetcher`、failed、queried 的 fixture
- 依赖 confirmed contract：是
- 允许 mock：是

### Task 8: 实现 Source Inspector / Agent Lab v1

- 输入：`evidence[]`、`logs[]`、`report.evidence_claims[]`
- 输出：source sidebar、raw/normalized viewer、source logs、grounded claims
- 完成标准：不宣称每个 source 是真实 agent；chat disabled 或 mock-only
- 测试方法：大 JSON、空 raw_data、多 evidence per source
- 依赖 confirmed contract：是
- 允许 mock：是

### Task 9: 完善全状态处理

- 输入：所有 fixture + API error
- 输出：loading、empty、error、success、partial data 状态
- 完成标准：`report=null`、`evidence=[]`、`logs=[]`、`failed`、`uncertain` 都能正常显示
- 测试方法：fixture matrix + manual API failure
- 依赖 confirmed contract：是
- 允许 mock：是

### Task 10: 视觉 QA 与响应式

- 输入：效果图、HTML 模板
- 输出：desktop/mobile 可用页面
- 完成标准：无文字溢出、无元素重叠、source strip 可响应式处理、三栏布局在小屏可降级
- 测试方法：Playwright screenshot 或浏览器手动截图
- 依赖 confirmed contract：否
- 允许 mock：是

## 9. 视觉验收清单

- 顶栏高度、tab 激活态、品牌点是否接近效果图
- 输入区是否横向铺满，Run/Reset 是否清晰
- 左侧 log panel 是否固定宽度，长日志是否换行
- source strip 是否能展示多源状态，窄屏不挤爆
- report cards 是否有明确层级：risk -> confidence -> rationale -> evidence -> actions
- Agent Lab 三栏是否在桌面清晰，在移动端降级为 tab/accordion
- 所有 chip、button、input 文本不溢出
- 长 IOC、长 source detail、长 JSON 不破坏布局
- loading 不展示虚假 source fact
- empty/error/partial/success 都完整
- `uncertain` 状态有独立表达，不伪装成 completed
- `failed` 状态保留日志，帮助定位失败
- source error 不导致整页失败
- chat 无后端时隐藏或 disabled，不伪装真实回答

## 10. 风险与开放问题

### 10.1 后端 contract 风险

- `IndicatorType` 枚举包含 URL/hash/alert，但实际 validation 只确认 IP(v4/v6)/domain。
- 真实 source 集合不能照抄 demo 的 6 源：后端 enum 是 `dns/whois/abuseipdb/urlhaus/virustotal/otx/shodan`；demo 漏掉了真实存在的 `abuseipdb`，同时包含后端不存在的 `Feeds`。
- `sources.yaml` 中 enabled/key 状态与运行环境相关，前端不能硬编码 “6 sources ready”。
- `urlhaus` 已有 fetcher 但当前 config disabled；`abuseipdb` 有 fetcher 且 config enabled，但运行时还取决于 `ABUSEIPDB_API_KEY`；`shodan` 只有 enum/config 占位、当前没有 fetcher，启用配置也不能产生真实 Shodan evidence，只会被 executor 记为 `no_fetcher` skip。
- `normalized` 是 source-specific JSON，不是稳定统一字段表。
- `ReportContent` 当前没有 `summary` 字段，只有 `rationale`。
- `recommended_actions` 是字符串数组，没有 severity。前端不能自造 critical/warning，除非后端扩 schema。

### 10.2 UI 实现风险

- 参考模板强烈暗示“每个 source 是 agent”，容易写偏。
- 截图的 source 结果很丰富，但真实后端某些 source 可能 skipped/no-key/error。
- 同步 API 可能运行时间长，前端需要处理长 loading 和超时体验。
- 暗色高密度 UI 容易在小屏溢出。

### 10.3 数据字段不确定点

- 是否需要后端新增 source capability endpoint。
- 是否需要后端新增 `GET /api/v1/investigations/{id}/logs` 或 SSE。
- 是否要把 `recommended_actions` 升级为 `{text,severity,evidence_refs}`。
- 是否要把 `rationale` 拆成 `summary`、`reasoning`、`attribution_context`。
- Agent Lab chat 是否进入本阶段。

### 10.4 可能导致 AI coding agent 写偏的地方

- 直接把 pasted HTML 转 React，并保留 demo data。
- 把 `FEED_STEPS` 当真实 agent log。
- 在前端根据 source 数量自己算 confidence。
- 把 source fetcher 叫成真实 agent。
- 给 recommended actions 自造 severity。
- 误以为 URL/hash/alert 已可用。
- 照搬参考 HTML 的 IPv4-only 正则，错误拦截合法 IPv6。
- 把 demo 的 6 源当作真实 source 列表，漏掉 `abuseipdb` 或加入不存在的 `Feeds`。
- 硬编码 185.220.101.47 或 SOLARSHIFT。

### 10.5 下一步必须确认的问题

1. 第一版是否接受“同步调查完成后展示”，暂不做运行中实时流？
2. Agent Lab 文案是否改成“源检查器 / Source Inspector”，还是继续保留“特工实验室”但解释为展示层？
3. Chat 功能第一版是隐藏、禁用，还是保留 mock demo 明确标注？
4. 是否需要新增后端 endpoint 来返回 source capability / enabled / key availability？
5. 是否要把 `recommended_actions` 的 severity 和 evidence refs 加入后端 contract？
6. 前端是否需要支持历史 investigation 列表？当前后端没有 list endpoint。
