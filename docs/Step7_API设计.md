# Step 7：API 设计（FastAPI）

> 状态：**v1 建议版**。schema 直接复用 [Step6 数据模型](Step6_数据与存储设计.md)；端点对齐 [Step3 UI 流程](Step3_流程设计.md) 与 7 层（[00](00_最终系统设计文档.md)）。
> 每个端点标注所属开发层（[Step9](Step9_开发路径与里程碑.md)）。字段名英文。

---

## 0. 设计原则

- **REST + JSON**；统一前缀 `/api/v1`（版本化，便于演进）。
- **请求/响应模型 = Step6 的 Pydantic 模型**（FastAPI 自动生成 OpenAPI 文档 `/docs`）。
- **调查是异步的**：一次调查含多次 OSINT 调用 + 多次 LLM，秒级~分钟级。`POST` 立即返回 `202 + investigation_id`，前端再轮询/订阅。
- **错误统一格式**：`{ "error": { "code", "message", "detail"? } }` + 标准 HTTP 状态码。
- **认证**：MVP 单用户，先不做鉴权（TBD，见 §7）。

---

## 1. 端点总览

| 方法 | 路径 | 作用 | 层 |
|---|---|---|---|
| POST | `/api/v1/investigations` | 提交指标，启动调查（异步） | **L0** |
| GET | `/api/v1/investigations/{id}` | 调查状态 + 结果（含报告） | **L0** |
| GET | `/api/v1/investigations/{id}/report` | 取报告内容 | L3 |
| GET | `/api/v1/investigations/{id}/evidence` | 取证据（可按源过滤）→ Agent Lab | L1 |
| GET | `/api/v1/investigations/{id}/logs` | 取调查轨迹（轮询） | L2 |
| GET | `/api/v1/investigations/{id}/stream` | 调查轨迹实时推送（SSE） | L5 |
| POST | `/api/v1/investigations/{id}/ask` | 就本次调查追问 | L5 |
| GET | `/api/v1/investigations/{id}/export` | 导出 pdf/html/json(=STIX) | L5 |
| GET | `/api/v1/investigations` | 历史列表 | L1 |
| GET | `/api/v1/meta` | 头部信息（LLM 在线、源列表/数量） | L0 |
| GET | `/api/v1/health` | 健康检查 | L0 |

---

## 2. 端点详细

### 2.1 POST `/api/v1/investigations`  — 启动调查
请求：
```json
{ "indicator": "185.220.101.47", "type": "ip" }   // type 可省略，后端自动识别
```
响应 `202 Accepted`：
```json
{ "investigation_id": "uuid", "status": "running", "indicator": "185.220.101.47", "type": "ip", "created_at": "..." }
```
错误：`400`（指标格式非法 / 不支持的类型）。行为：建记录(status=running) → 后台任务跑编排图（见 §3）。

### 2.2 GET `/api/v1/investigations/{id}` — 状态 + 结果
响应 `200`（`InvestigationDetail`）：
```json
{
  "investigation_id": "uuid",
  "indicator": "185.220.101.47", "type": "ip",
  "status": "completed",                 // running/completed/uncertain/failed
  "iteration": 2, "stop_reason": "confidence_met",
  "risk": { "score": 91, "level": "high", "confidence": 0.9, "breakdown": [ ... ] },
  "report": { ...ReportContent... },     // status=completed/uncertain 时有，否则 null
  "source_status": [ { "source": "virustotal", "verdict": "malicious", "ok": true }, ... ],
  "created_at": "...", "completed_at": "..."
}
```
错误：`404`。前端在 `running` 时可轮询此端点或订阅 `/stream`。

### 2.3 GET `/api/v1/investigations/{id}/report` — 报告
响应 `200`：`ReportContent`（threat_summary / risk / evidence_chain / timeline / attribution / recommendations / tlp / mitre_ttps）。`404` 或 `409`（未完成）。

### 2.4 GET `/api/v1/investigations/{id}/evidence` — 证据（Agent Lab）
查询：`?source=shodan`（可选）。响应 `200`：`list[Evidence]`（含 raw_data / normalized / verdict / confidence / summary）。

### 2.5 GET `/api/v1/investigations/{id}/logs` — 轨迹（轮询）
查询：`?after_step=12`（增量拉取）。响应 `200`：`list[AgentLog]`。

### 2.6 GET `/api/v1/investigations/{id}/stream` — 轨迹（SSE，L5）
`text/event-stream`，事件：
```
event: log    data: {AgentLog}
event: status data: {"status":"running","iteration":2}
event: done   data: {"status":"completed"}
```
见 §4 实时策略。

### 2.7 POST `/api/v1/investigations/{id}/ask` — 追问
请求：`{ "question": "为什么判定为 C2？" }`
响应 `200`：`{ "answer": "...", "citations": ["evidence_id", ...] }`（基于已存证据回答，带引用）。

### 2.8 GET `/api/v1/investigations/{id}/export` — 导出
查询：`?format=pdf|html|json`（`json` = STIX 2.1 bundle）。响应：对应 `Content-Type` 的文件流。

### 2.9 GET `/api/v1/meta` — 头部信息
```json
{ "llm_online": true, "version": "0.1.0",
  "sources": [ {"source":"whois","tier":"tier1","enabled":true}, ... ] }
```
对应 demo 头部"N OSINT sources / LLM online"。

### 2.10 GET `/api/v1/health` → `{ "status": "ok" }`

---

## 3. 异步执行模型

- `POST` → 建 `investigations` 记录(status=running) → 启动**后台任务**跑 LangGraph 编排图 → 过程中写 `evidence/agent_logs`（写穿）→ 结束写 `reports`、更新 status。
- **MVP 实现**：FastAPI `BackgroundTasks` 或 `asyncio` 任务即可（单机、低并发）。
- **扩展（TBD，非 MVP）**：高并发再上任务队列（Celery / RQ + Redis）。
- 状态机：`pending → running → completed | uncertain | failed`（对应 `InvestigationState.status`）。

---

## 4. 实时轨迹策略（建议 + 备选，请你定）

UI 左侧"Agent Log"要实时滚动。三种方案：

- **方案 A（推荐，分阶段）**：**L2–L4 用轮询** `GET /logs?after_step=N`（零额外设施，最简）；**L5 升级为 SSE** `/stream`（浏览器原生 `EventSource`，单向推送，比 WebSocket 简单）。符合增量原则。
- **方案 B**：直接上 WebSocket。双向，但这里只需单向推送 + 追问可用普通 POST，**WS 收益不大、复杂度更高**，不推荐。
- **方案 C**：始终只轮询。最省事，但 L5 演示的"实时感"略弱。

> 建议 A。追问（2.7）始终是普通 `POST`，与日志通道无关。

---

## 5. 错误处理与状态码

| 场景 | 码 |
|---|---|
| 指标非法/类型不支持 | 400 |
| 资源不存在 | 404 |
| 调查未完成却取报告 | 409 |
| 单源失败 | 不报错——`evidence.error` 记录，整体降级继续（见 Step6） |
| 内部错误 | 500 + `error` 体 |

---

## 6. 端点 ↔ 开发层（增量交付）

- **L0**：`POST /investigations`（同步跑通也行）、`GET /investigations/{id}`、`/meta`、`/health`。
- **L1**：`/evidence`、`/investigations`（列表）。
- **L2**：`/logs`（轮询）。
- **L3**：`/report`（证据链 + 评分齐全后）。
- **L5**：`/stream`(SSE)、`/ask`、`/export`。

---

## 7. TBD / 待确认

- 实时方案 A/B/C（见 §4，建议 A）。
- 认证鉴权：MVP 是否需要（单用户可先不做）。
- 异步执行：MVP BackgroundTasks vs 任务队列（建议先 BackgroundTasks）。
- OSINT key 管理：经环境变量注入（`.env`），不入库不入代码（实现约定）。
- 结合本设计**回填 Step6 的 DB 字段/索引**最终定稿。
