# Alert 输入扩展落地清单（2026-08-06）

## 1. 目标与边界

把产品入口从“只接受一个 IOC 字符串”扩展为二选一：

- `indicator: str`：保持原单 IOC 路径兼容；
- `alert: object`：接收一条完整 JSON Alert，确定性提取 0..N 个 IOC，由 Orchestrator 逐 IOC 建立 subgoal 并决定后续补查/pivot。

这次不改变三 Agent 边界：输入解析是 Layer ① harness；Orchestrator 仍是唯一控制点；Executor 仍持有 registry 和工具选择；Reasoning 仍只解释累计证据。B1 `run_fixed_pipeline()` 保持单 IOC、独立可运行，避免基线口径漂移。

不在本次范围：跨多条 Alert correlation、去重聚合、攻击图、厂商专用 schema 全覆盖、SIEM webhook、hash adapter、逐 Alert ground-truth 构造。

## 2. 输入与提取契约

`POST /api/v1/investigations` 必须且只能提供一个字段：

```json
{"indicator": "8.8.8.8"}
```

或：

```json
{"alert": {"src_ip": "10.0.0.5", "dst_ip": "8.8.8.8", "domain": "example.org"}}
```

提取规则是确定性的：递归遍历 JSON；识别结构化 network/IOC 字段以及 Wazuh `full_log`、AMiner `LogData.RawLogData`；支持 IP/domain/HTTP(S) URL/MD5/SHA-1/SHA-256；规范化、按 `(type,value)` 去重，并保存所有 JSON path。

安全过滤：不把 private/loopback/link-local/reserved/multicast IP 发给公网 OSINT；`agent`、`manager`、`AMiner` 元数据以及私网 IP 不进入查询 allowlist，但作为 `alert_context.internal_entities` 保留供分析师理解事件；忽略日志文件路径和常见文件扩展名伪域名。嵌在 `RawLogData` 中的 JSON 会先解析为结构化对象，避免把 `system.cpu` 一类 dataset 名误判为域名。

每个 IOC 同时记录字段角色 `roles[]`（如 `source`、`destination`、`dns_query`、`url`、`file_hash`、`indicator`）以及 `queryable=true`。Alert context 只保留时间、规则 ID/名称、severity、event type 和 `queryable=false` 的内部实体；它可以帮助 Orchestrator 排优先级和 Reasoning 解释场景，但不能被当成 OSINT 证据，也不能被 Executor 查询。

持久化前递归脱敏 key 名含 authorization/cookie/password/secret/token/api_key 等的字段；`token_count` 等纯计数字段不脱敏。原始未脱敏 Alert 不进入数据库、Agent state 的 LLM context 或 API 响应。

约束：Alert 顶层必须是 object；序列化后最多 1 MB；最多 32 个公网 IOC。超过限制返回 422，不静默丢 IOC。

## 3. Orchestrator 规划契约

State 新增：

- `extracted_iocs: list[{value,type,source_paths,roles,queryable}]`
- `enriched_ioc_keys: list[str]`
- `available_sources_by_ioc: dict[str,list[str]]`
- `target_coverage: dict[str,object]`
- `raw_alert: object|null`
- `alert_context: object|null`

执行顺序：

1. Input harness 产出 IOC allowlist，Orchestrator 持久化脱敏 Alert/提取结果并写 `input:iocs_extracted`。
2. 0 IOC：直接输出 `uncertain + no_actionable_ioc`，不调用 Executor。
3. 1..N IOC：Orchestrator 为第一个 IOC 发全量 baseline enrichment；每次 Executor 返回后先交 Reasoning。
4. 若仍有未 baseline 的输入 IOC，Orchestrator 确定性选择下一个，优先于 strategic pivot，防止后排 IOC 饥饿。
5. baseline 完成后，LLM planner 可在 gaps、证据和预算基础上补查或 pivot；enrich target 必须来自 `input_iocs`，source 必须来自对应 `available_sources_by_ioc`。
6. `max_iterations` 始终是 Executor ACT 轮数的硬上限，不因 IOC 数自动提升。若预算小于 IOC 数，按确定性顺序调查前 N 个，终态必须是 `uncertain/max_iterations`，报告明确列出未调查 IOC；调用者若要求完整 baseline，应显式提供至少等于 IOC 数的预算。

## 4. 持久化与报告

新增 `investigation_inputs` 表，保存脱敏后的 `raw_alert` 与 `extracted_iocs`；避免修改既有 `investigations` 表造成旧 SQLite 文件迁移失败。`alert_context` 从持久化的脱敏 Alert 确定性重建，无需新增数据库列。`InvestigationResult` 返回 `extracted_iocs/raw_alert/alert_context`，前端可显示提取结果与安全上下文。

Alert 级 verdict 是对累计证据的整体判断：任一输入 IOC 的 primary adverse 可支撑 adverse verdict；benign 则要求每个输入 IOC 都达到 benign signal 或最小 verdict-capable 来源覆盖，防止“只查清一个 IOC”把整个 Alert 洗成 benign。hash 无 adapter 时保持 unknown/uncertain。

## 5. 前端

Investigate 顶部默认进入“完整 Alert”，同时保留“单个 IOC”兼容切换。Alert 支持 textarea 粘贴和 `.json` 文件导入，在提交前只校验“合法 JSON object”；后端负责权威提取。结果页显示 IOC 数量、`type:value`、角色、规则上下文、未送公网查询的内部实体数和脱敏计数。同步等待完成、报告和 Agent Log 展示模式不变。根目录 `osint-agent-variant.html` 只是静态视觉 Mock，已明确标记未连接后端；真实产品入口以 React 应用为准。

## 6. 验证矩阵

- 0 IOC：仅 sensor/private metadata → uncertain/no_actionable_ioc，无 Executor；audit-v2 使用显式 `no_actionable_ioc` profile，并将 tool/score/claim 三项标为 N/A，而非空集合真空通过。
- 1 IOC：Wazuh DNS `rrname` 或 AMiner raw log 公网 IP。
- 2 IOC：公网 IP + domain，重复出现的值合并路径。
- 3 IOC：URL + IP + hash；URL host 不在输入层重复计数。
- 多 IOC + 足够预算：每个输入 IOC 都有一条 `execution_completed.target`。
- 多 IOC + 不足预算：Executor 次数不超过硬上限，终态 uncertain，报告列出未调查 IOC。
- 安全：敏感字段持久化前脱敏；raw Alert 不进入 LLM context；私网/sensor 实体只出现在非查询上下文。
- 回归：旧 `{indicator}` API、B1、单 IOC supervisor、schema/type checks 保持通过。

测试入口：`backend/tests/test_alert_input.py`、`backend/tests/test_api.py`、`frontend/tests/alertInput.test.mjs`。
