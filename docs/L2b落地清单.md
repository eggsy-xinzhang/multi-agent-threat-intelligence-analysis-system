# L2b LiteLLM + B0 + Minimal LLM Reasoning — Implementation Plan (canonical, v1)

> **Status: draft for review.** This document is the execution plan for L2b.
> It assumes L2a is complete: B1 is frozen at `app/service.py::run_fixed_pipeline()`,
> the supervisor system is runnable through `app/agents/graph.py::run_supervisor_system()`,
> and eval already supports `"b1"` / `"system"` with explicit eval DB injection.

---

## 0. Goal and non-goals

Build the smallest LLM layer that is useful and testable:

- one and only one LiteLLM wrapper: `backend/app/core/llm.py`
- config-driven model/endpoint settings: `.env` for secrets/endpoints, `config.yaml` for
  non-secret runtime policy, `app/core/config.py` for loading
- B0 single-LLM baseline as an eval runner, independent from the supervisor system
- minimal LLM-assisted Reasoning in the existing Reasoning node, preserving L2a control flow
- eval CLI can run `b0`, `b1`, and `system` as three independent runners over the same
  dataset, each printing its own summary for side-by-side human comparison (no aggregated
  comparison table or combined report in L2b — that is L3+)

Non-goals:

- no vendor SDK direct calls from business code
- no LLM-generated deterministic risk score, confidence, verdict, or `verdict_accuracy`
- no adaptive planning, early stop beyond L2a rules, strategic pivot execution, or L3 report scoring
- no schema/database expansion for token or latency in L2b; log metadata goes into `agent_logs.detail`
- no holdout/model selection work; dev-set model comparison is L3.5

---

## 1. Architecture decisions

### D1 — B0 is single-shot LLM baseline over the indicator only

**Decision**: B0 receives only the raw indicator string and asks an LLM for a structured
analysis stub. It does **not** fetch OSINT evidence and does **not** read B1/system evidence.

Reason:

- B0 should answer the evaluation question: "What does one LLM call do with only the IOC?"
- If B0 reads fetched evidence, it becomes a summarizer over B1/system work and stops being a
  clean baseline.
- Because L2b must not introduce verdict/risk scoring, B0 returns a completed
  `InvestigationResult` with no evidence, one or more `agent_logs`, `iterations=0`, and
  `stop_reason=None`. Its LLM output is stored in log detail and not treated as a verdict.

### D2 — LLM Reasoning is config-selected inside the existing Reasoning node

**Decision**: keep `make_reasoning_node(store)` as the public entry point. Internally it
chooses rule mode or LLM mode from config:

- `reasoning.mode: rule` keeps the L2a deterministic implementation
- `reasoning.mode: llm` calls `core/llm.py` to produce `gaps`, `recommended_next`, and
  `rationale`

Reason:

- The graph wiring and agent boundary remain stable.
- L2a tests can force rule mode and stay deterministic.
- L2b system smoke can force llm mode without creating a second Reasoning agent.

### D3 — LLM may propose gaps/recommended_next/rationale; deterministic code owns stop_signal

LLM output structure:

```json
{
  "gaps": ["WHOIS unavailable"],
  "recommended_next": ["retry_whois"],
  "rationale": "WHOIS failed, but DNS evidence exists."
}
```

Rules:

- Every LLM response must pass structured validation before it can affect a runner or
  `SupervisorState`.
- `core/llm.py` owns two controlled error classes; no vendor exception type ever leaks to
  callers:
  - `LLMCallError` — the `litellm.completion()` call itself failed (timeout, auth,
    rate-limit, connection, or any other transport/vendor exception). The wrapper wraps the
    call in `try/except Exception` and re-raises as `LLMCallError`.
  - `LLMOutputError` — the call returned, but the content is unusable: missing/empty
    content, not parseable as a JSON **object** under the accepted forms below.
- **Accepted output forms** (everything else → `LLMOutputError`; never greedy-extract a
  brace from prose):
  1. the whole content is a single JSON object, or
  2. the content is a standard ```` ```json … ``` ```` fenced block whose body is a single
     JSON object.
  - `response_format=json_object` is passed to LiteLLM when configured **and** the fenced /
    plain-object parsing above still runs as a belt-and-suspenders fallback — DashScope's
    `response_format` support is model-dependent and must not be the only guard.
- Caller-specific code owns schema validation via an **allowlist** (both B0 and Reasoning):
  only `gaps`, `recommended_next`, `rationale` are accepted; any extra field (including
  `stop_signal`, verdict, confidence, risk score, severity) fails validation.
- **`stop_signal` is never read from the LLM.** Deterministic code computes it:
  ```python
  stop_signal = (state["evidence_count"] >= 2) and (gaps == [])
  ```
  Note the LLM cannot *set* `stop_signal`, but in `mode=llm` the `gaps` it produces are
  consumed by this predicate, so the LLM **indirectly influences the stop label**. In L2a's
  single-round loop (no strategic pivot, `iteration` always ends at 1) this only changes
  `stop_reason` between `sufficient` and `no_further_leads`; it does not change the number of
  rounds.
- If B0 LLM output is invalid (`LLMCallError`, `LLMOutputError`, or allowlist failure), B0
  returns a controlled failed baseline result and writes an `agent_logs` error detail; it
  must not crash the eval runner or a manual call.
- If Reasoning LLM output fails for any of those same reasons, Reasoning falls back to rule
  mode and logs `llm_fallback` with the failure reason in `detail` (so a permanent fallback
  is observable, not silent).

### D4 — Token/latency/model metadata is logged, not schema-expanded

L2b records model metadata in `agent_logs.detail` as compact JSON strings:

```json
{"mode":"llm","model":"openai/qwen-plus","latency_ms":1234,"prompt_tokens":10,"completion_tokens":40}
```

No `agent_logs` schema change in L2b.

### D5 — eval runner keeps explicit Store injection

`eval/runner.py` must keep the L2a pattern:

```python
result = runner_fn(case["indicator"], store=store)
```

This applies to `b0`, `b1`, and `system`; eval never writes `backend/osint.db`.

### D6 — deterministic metrics remain deterministic

`eval/metrics.py` stays deterministic in L2b, with **one** required semantic fix:

- `verdict_accuracy` remains `None`
- no confidence/risk scoring is introduced
- **`pipeline_success` must mean `result is not None and result.status == completed`**, not
  merely "did not crash". B0 is the first runner that returns a non-`None` result with
  `status == failed` (controlled LLM failure); the old `result is not None` test would
  mis-count those as successes and inflate the comparison's success rate. B1/system always
  complete, so this change is inert for them.
- B0/B1/system are compared on pipeline success, query count, source coverage, pivot fired,
  latency, and logged LLM metadata where useful

---

## 2. File plan

New files:

```text
backend/app/core/
  __init__.py
  config.py          # load .env + config.yaml; expose AppConfig / get_config()
  llm.py             # only LiteLLM wrapper; structured JSON call helper

backend/app/baselines/
  __init__.py
  b0.py              # run_single_llm_baseline()

backend/config.yaml  # non-secret runtime config
backend/.env.example # secret/env variable documentation

backend/tests/
  test_config.py
  test_llm_wrapper.py
  test_b0_baseline.py
```

Modified files:

| File | Change |
|---|---|
| `backend/pyproject.toml` | add `litellm`, `python-dotenv` |
| `backend/app/agents/reasoning.py` | add config-selected rule/LLM mode without changing graph contract |
| `backend/eval/runner.py` | register `"b0"` and keep explicit eval Store injection |
| `backend/tests/test_eval_runner.py` | update B0 contract and add three-runner smoke tests |
| `backend/tests/test_supervisor_nodes.py` | add LLM Reasoning tests and keep no-tools boundary for fetchers/DB |
| `backend/tests/conftest.py` | optional fake LLM fixture via monkeypatching `app.core.llm` |

---

## T0 — Dependencies and config skeleton

**Input**: `backend/pyproject.toml`; current repo has no `backend/app/core/`, no
`backend/config.yaml`, and no `backend/.env.example`.

**Output**: dependency declarations plus minimal config files.

**Files**:

- Modify: `backend/pyproject.toml`
- Create: `backend/app/core/__init__.py`
- Create: `backend/config.yaml`
- Create: `backend/.env.example`
- Test: no new runtime code yet; import/dependency checks only

**Failing tests / checks**:

```bash
cd backend && uv run python -c "import litellm, dotenv; print('ok')"
```

Expected before implementation: import fails if dependencies are missing.

**Implementation**:

Add dependencies:

```toml
dependencies = [
    ...
    "litellm",
    "python-dotenv",
]
```

Create `backend/config.yaml`:

```yaml
llm:
  # `model` MUST be a complete LiteLLM model id including the provider prefix that selects
  # the OpenAI-compatible route, e.g. `openai/qwen-plus`. A bare `qwen-plus` makes LiteLLM
  # guess the provider and mis-routes. To swap to local vLLM later, change `model` to
  # `openai/<served-model>` and `api_base` only — no application code change.
  model: openai/qwen-plus
  api_base: https://dashscope.aliyuncs.com/compatible-mode/v1
  api_key_env: DASHSCOPE_API_KEY
  temperature: 0.0
  max_tokens: 700
  timeout_seconds: 30
  response_format: json_object   # passed through when set; parsing fallback still applies

reasoning:
  mode: rule          # rule | llm

logging:
  log_llm_metadata: true
```

> The standalone `provider` field is intentionally **removed**: it was loaded but never used
> by the wrapper (dead config). Provider selection lives entirely in the `model` prefix.

Create `backend/.env.example`:

```bash
# L2b dev default: Qwen/DashScope through LiteLLM OpenAI-compatible endpoint.
DASHSCOPE_API_KEY=replace-with-your-key

# Optional override for experiments; config.yaml remains the default source.
OSINT_CONFIG_PATH=config.yaml
```

Create empty package file:

```python
# backend/app/core/__init__.py
```

**Verify**:

```bash
cd backend && uv sync
cd backend && uv run python -c "import litellm, dotenv; print('ok')"
cd backend && uv run pyright app
```

**DoD**:

- `litellm` and `python-dotenv` import successfully
- `backend/config.yaml` and `backend/.env.example` exist
- no business code imports LiteLLM yet
- pyright remains green

---

## T1 — Config loader

**Input**: T0 config files.

**Output**: typed config loader with environment variable support.

**Files**:

- Create: `backend/app/core/config.py`
- Test: `backend/tests/test_config.py`

**Failing tests**:

```python
from pathlib import Path

import pytest

from app.core.config import get_config, load_config


def test_load_config_reads_yaml_and_env(tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: TEST_LLM_KEY
  temperature: 0.1
  max_tokens: 123
  timeout_seconds: 9
reasoning:
  mode: llm
logging:
  log_llm_metadata: true
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("TEST_LLM_KEY", "secret")

    cfg = load_config(cfg_file)

    assert cfg.llm.model == "openai/qwen-plus"
    assert cfg.llm.api_key == "secret"
    assert cfg.reasoning.mode == "llm"
    assert cfg.logging.log_llm_metadata is True


def test_load_config_rejects_unknown_reasoning_mode(tmp_path):
    cfg_file = tmp_path / "bad.yaml"
    cfg_file.write_text(
        """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: TEST_LLM_KEY
  temperature: 0
  max_tokens: 100
  timeout_seconds: 30
reasoning:
  mode: magic
logging:
  log_llm_metadata: true
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="reasoning.mode"):
        load_config(cfg_file)


def test_get_config_uses_osint_config_path(tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: TEST_LLM_KEY
  temperature: 0
  max_tokens: 100
  timeout_seconds: 30
reasoning:
  mode: rule
logging:
  log_llm_metadata: false
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("OSINT_CONFIG_PATH", str(cfg_file))
    monkeypatch.setenv("TEST_LLM_KEY", "secret")

    assert get_config(refresh=True).llm.api_key == "secret"
```

**Implementation**:

`backend/app/core/config.py`:

```python
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from dotenv import load_dotenv


ReasoningMode = Literal["rule", "llm"]


@dataclass(frozen=True)
class LLMConfig:
    model: str                       # complete LiteLLM model id, e.g. "openai/qwen-plus"
    api_base: str
    api_key_env: str
    api_key: str | None
    temperature: float
    max_tokens: int
    timeout_seconds: int
    response_format: str | None      # e.g. "json_object"; None disables the passthrough


@dataclass(frozen=True)
class ReasoningConfig:
    mode: ReasoningMode


@dataclass(frozen=True)
class LoggingConfig:
    log_llm_metadata: bool


@dataclass(frozen=True)
class AppConfig:
    llm: LLMConfig
    reasoning: ReasoningConfig
    logging: LoggingConfig


_DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config.yaml"
_CACHE: AppConfig | None = None


def load_config(path: str | Path | None = None) -> AppConfig:
    load_dotenv()
    cfg_path = Path(path) if path is not None else Path(os.getenv("OSINT_CONFIG_PATH", _DEFAULT_CONFIG))
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("config.yaml must contain a mapping")

    llm_raw = raw.get("llm", {})
    reasoning_raw = raw.get("reasoning", {})
    logging_raw = raw.get("logging", {})

    mode = str(reasoning_raw.get("mode", "rule"))
    if mode not in {"rule", "llm"}:
        raise ValueError("reasoning.mode must be 'rule' or 'llm'")

    key_env = str(llm_raw.get("api_key_env", ""))
    response_format = llm_raw.get("response_format")
    return AppConfig(
        llm=LLMConfig(
            model=str(llm_raw["model"]),
            api_base=str(llm_raw["api_base"]),
            api_key_env=key_env,
            api_key=os.getenv(key_env) if key_env else None,
            temperature=float(llm_raw.get("temperature", 0.0)),
            max_tokens=int(llm_raw.get("max_tokens", 700)),
            timeout_seconds=int(llm_raw.get("timeout_seconds", 30)),
            response_format=str(response_format) if response_format else None,
        ),
        reasoning=ReasoningConfig(mode=mode),  # type: ignore[arg-type]
        logging=LoggingConfig(
            log_llm_metadata=bool(logging_raw.get("log_llm_metadata", True))
        ),
    )


def get_config(*, refresh: bool = False) -> AppConfig:
    global _CACHE
    if refresh or _CACHE is None:
        _CACHE = load_config()
    return _CACHE
```

**Verify**:

```bash
cd backend && uv run pytest tests/test_config.py -v
cd backend && uv run pyright app/core/config.py tests/test_config.py
```

**DoD**:

- config loader reads YAML
- `.env` / environment variables populate secrets
- invalid reasoning mode fails fast
- no LLM call is made in config tests

---

## T2 — LiteLLM wrapper (`core/llm.py`)

**Input**: T1 config loader.

**Output**: the only module allowed to import/call LiteLLM.

**Files**:

- Create: `backend/app/core/llm.py`
- Test: `backend/tests/test_llm_wrapper.py`

**Failing tests**:

```python
import json

from app.core.config import AppConfig, LLMConfig, LoggingConfig, ReasoningConfig
from app.core.llm import LLMCallError, LLMOutputError, LLMResponse, complete_json


def _cfg():
    return AppConfig(
        llm=LLMConfig(
            model="openai/qwen-plus",
            api_base="https://example.test/v1",
            api_key_env="TEST_LLM_KEY",
            api_key="secret",
            temperature=0.0,
            max_tokens=100,
            timeout_seconds=30,
            response_format="json_object",
        ),
        reasoning=ReasoningConfig(mode="llm"),
        logging=LoggingConfig(log_llm_metadata=True),
    )


def test_complete_json_passes_config_to_litellm(monkeypatch):
    calls = {}

    def fake_completion(**kwargs):
        calls.update(kwargs)
        return {
            "choices": [{"message": {"content": "{\"gaps\": [], \"rationale\": \"ok\"}"}}],
            "usage": {"prompt_tokens": 2, "completion_tokens": 5},
        }

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)

    result = complete_json(
        messages=[{"role": "user", "content": "test"}],
        config=_cfg(),
    )

    assert result.data == {"gaps": [], "rationale": "ok"}
    assert calls["model"] == "openai/qwen-plus"   # provider prefix preserved, no re-derivation
    assert calls["api_key"] == "secret"
    assert calls["api_base"] == "https://example.test/v1"
    assert calls["response_format"] == {"type": "json_object"}
    assert result.prompt_tokens == 2
    assert result.completion_tokens == 5
    assert result.latency_ms >= 0


def test_complete_json_parses_fenced_json(monkeypatch):
    # A standard ```json fenced block is accepted; the body is parsed as one object.
    def fake_completion(**kwargs):
        return {
            "choices": [{"message": {"content": "```json\n{\"gaps\": [], \"rationale\": \"ok\"}\n```"}}],
            "usage": {},
        }

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)
    result = complete_json(messages=[{"role": "user", "content": "x"}], config=_cfg())
    assert result.data == {"gaps": [], "rationale": "ok"}


def test_complete_json_rejects_brace_buried_in_prose(monkeypatch):
    # No greedy extraction: prose around a brace is NOT structured output.
    def fake_completion(**kwargs):
        return {"choices": [{"message": {"content": "Sure! {\"gaps\": []} hope that helps"}}], "usage": {}}

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)
    try:
        complete_json(messages=[{"role": "user", "content": "x"}], config=_cfg())
    except LLMOutputError:
        pass
    else:
        raise AssertionError("expected LLMOutputError for brace-in-prose")


def test_complete_json_wraps_transport_error(monkeypatch):
    # Any litellm/vendor exception becomes a controlled LLMCallError — never leaks.
    from app.core.llm import LLMCallError

    def fake_completion(**kwargs):
        raise RuntimeError("simulated timeout from litellm")

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)
    try:
        complete_json(messages=[{"role": "user", "content": "x"}], config=_cfg())
    except LLMCallError as exc:
        assert "simulated timeout" in str(exc)
    else:
        raise AssertionError("expected LLMCallError")


def test_complete_json_rejects_invalid_json(monkeypatch):
    def fake_completion(**kwargs):
        return {"choices": [{"message": {"content": "not json"}}], "usage": {}}

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)

    try:
        complete_json(messages=[{"role": "user", "content": "x"}], config=_cfg())
    except LLMOutputError as exc:
        assert "valid JSON" in str(exc)
    else:
        raise AssertionError("expected LLMOutputError")


def test_complete_json_rejects_non_object_json(monkeypatch):
    def fake_completion(**kwargs):
        return {"choices": [{"message": {"content": "[]"}}], "usage": {}}

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)

    try:
        complete_json(messages=[{"role": "user", "content": "x"}], config=_cfg())
    except LLMOutputError as exc:
        assert "JSON object" in str(exc)
    else:
        raise AssertionError("expected LLMOutputError")


def test_complete_json_rejects_missing_content(monkeypatch):
    def fake_completion(**kwargs):
        return {"choices": [{"message": {}}], "usage": {}}

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)

    try:
        complete_json(messages=[{"role": "user", "content": "x"}], config=_cfg())
    except LLMOutputError as exc:
        assert "message content" in str(exc)
    else:
        raise AssertionError("expected LLMOutputError")
```

**Implementation**:

`backend/app/core/llm.py`:

```python
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any

import litellm

from app.core.config import AppConfig, get_config


Message = dict[str, str]

# Accepts a single ```json … ``` (or bare ```) fenced block whose body is the object.
_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL)


@dataclass(frozen=True)
class LLMResponse:
    data: dict[str, Any]
    model: str
    latency_ms: float
    prompt_tokens: int | None
    completion_tokens: int | None


class LLMCallError(RuntimeError):
    """Raised when the litellm.completion() call itself fails (timeout/auth/rate-limit/etc.).

    Wraps every vendor/transport exception so no litellm-specific type leaks to callers.
    """


class LLMOutputError(RuntimeError):
    """Raised when the call returned but the content is not a usable JSON object."""


def _extract_json_object(content: str) -> dict[str, Any]:
    """Accept ONLY a plain JSON object or a standard ```json fenced object. No greedy
    brace extraction from prose — that would launder dirty output into 'structured'."""
    text = content.strip()
    fenced = _FENCE_RE.match(text)
    if fenced is not None:
        text = fenced.group(1).strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMOutputError("LLM response must be a valid JSON object or ```json block") from exc
    if not isinstance(data, dict):
        raise LLMOutputError("LLM response JSON must be a JSON object")
    return data


def complete_json(
    messages: list[Message],
    *,
    config: AppConfig | None = None,
) -> LLMResponse:
    cfg = config or get_config()
    kwargs: dict[str, Any] = dict(
        model=cfg.llm.model,
        messages=messages,
        api_key=cfg.llm.api_key,
        api_base=cfg.llm.api_base,
        temperature=cfg.llm.temperature,
        max_tokens=cfg.llm.max_tokens,
        timeout=cfg.llm.timeout_seconds,
    )
    if cfg.llm.response_format:
        kwargs["response_format"] = {"type": cfg.llm.response_format}

    start = time.monotonic()
    try:
        response = litellm.completion(**kwargs)
    except Exception as exc:  # transport/vendor error → controlled, type-erased
        raise LLMCallError(f"litellm.completion failed: {exc}") from exc
    latency_ms = (time.monotonic() - start) * 1000

    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise LLMOutputError("LLM response missing message content") from exc
    if not isinstance(content, str) or content.strip() == "":
        raise LLMOutputError("LLM response missing message content")

    data = _extract_json_object(content)

    usage = response.get("usage", {}) or {}
    return LLMResponse(
        data=data,
        model=cfg.llm.model,
        latency_ms=latency_ms,
        prompt_tokens=usage.get("prompt_tokens"),
        completion_tokens=usage.get("completion_tokens"),
    )
```

**Boundary test**:

```python
def test_only_core_llm_imports_litellm():
    from pathlib import Path

    offenders = []
    for path in (Path(__file__).resolve().parents[1] / "app").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "import litellm" in text or "from litellm" in text:
            if path.name != "llm.py":
                offenders.append(str(path))
    assert offenders == []
```

**Verify**:

```bash
cd backend && uv run pytest tests/test_llm_wrapper.py -v
cd backend && uv run pyright app/core/llm.py tests/test_llm_wrapper.py
```

**DoD**:

- `app/core/llm.py` is the only app module importing LiteLLM
- wrapper returns parsed JSON plus model/token/latency metadata
- `model` is passed to litellm verbatim (provider prefix preserved, e.g. `openai/qwen-plus`);
  the wrapper never re-derives the provider
- `response_format` is passed through when configured, **and** parsing still accepts a plain
  JSON object or a standard ```` ```json ``` ```` block as a fallback
- malformed response content, invalid JSON, non-object JSON, and a brace buried in prose all
  raise `LLMOutputError`
- every `litellm.completion()` exception (timeout/auth/rate-limit/connection) is wrapped as
  `LLMCallError`; no vendor exception type leaks
- no vendor SDK import exists in app code

> **Implementation caveat (verify against a real response, not only the fake):** the wrapper
> reads `response["choices"][0]["message"]["content"]` and `response.get("usage")`. LiteLLM
> returns a `ModelResponse` object; confirm dict-style access works on the installed version,
> or switch to attribute access (`response.choices[0].message.content`,
> `response.model_dump()`). If they diverge, add one test built from a real `ModelResponse`
> (or its `model_dump()`) so the fake-dict tests aren't the only coverage.

---

## T3 — B0 single-LLM baseline

**Input**: T2 wrapper; current eval runner has a commented B0 slot.

**Output**: `run_single_llm_baseline()` baseline runner.

**Files**:

- Create: `backend/app/baselines/__init__.py`
- Create: `backend/app/baselines/b0.py`
- Test: `backend/tests/test_b0_baseline.py`

**Failing tests**:

```python
from app.baselines.b0 import run_single_llm_baseline
from app.models import InvestigationStatus


def test_b0_calls_llm_and_returns_completed_result(monkeypatch, tmp_db_store):
    def fake_complete_json(messages, config=None):
        class R:
            data = {
                "gaps": ["needs OSINT evidence"],
                "recommended_next": ["run_osint_enrichment"],
                "rationale": "A single LLM call cannot verify the indicator.",
            }
            model = "fake-model"
            latency_ms = 12.0
            prompt_tokens = 10
            completion_tokens = 20
        return R()

    monkeypatch.setattr("app.baselines.b0.complete_json", fake_complete_json)

    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    assert result.status == InvestigationStatus.completed
    assert result.evidence == []
    assert result.iterations == 0
    assert result.stop_reason is None
    assert any(l.component == "b0" and l.action == "llm_baseline" for l in result.logs)


def test_b0_invalid_indicator_raises(tmp_db_store):
    import pytest

    with pytest.raises(ValueError):
        run_single_llm_baseline("not valid !!", store=tmp_db_store)


def test_b0_invalid_llm_output_returns_controlled_failure(monkeypatch, tmp_db_store):
    def fake_complete_json(messages, config=None):
        class R:
            data = {"rationale": "missing required list fields"}
            model = "fake-model"
            latency_ms = 1.0
            prompt_tokens = 1
            completion_tokens = 1
        return R()

    monkeypatch.setattr("app.baselines.b0.complete_json", fake_complete_json)

    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    assert result.status == InvestigationStatus.failed
    assert result.evidence == []
    assert any(l.component == "b0" and l.action == "llm_error" for l in result.logs)


def test_b0_transport_error_returns_controlled_failure(monkeypatch, tmp_db_store):
    from app.core.llm import LLMCallError

    def fake_complete_json(messages, config=None):
        raise LLMCallError("litellm.completion failed: timeout")

    monkeypatch.setattr("app.baselines.b0.complete_json", fake_complete_json)
    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    assert result.status == InvestigationStatus.failed
    assert any(l.component == "b0" and l.action == "llm_error" for l in result.logs)


def test_b0_rejects_extra_verdict_field(monkeypatch, tmp_db_store):
    def fake_complete_json(messages, config=None):
        class R:
            data = {"gaps": [], "recommended_next": [], "rationale": "x", "verdict": "malicious"}
            model = "fake-model"
            latency_ms = 1.0
            prompt_tokens = 1
            completion_tokens = 1
        return R()

    monkeypatch.setattr("app.baselines.b0.complete_json", fake_complete_json)
    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    assert result.status == InvestigationStatus.failed
    assert any(l.component == "b0" and l.action == "llm_error" for l in result.logs)


def test_b0_does_not_import_fetchers_or_registry():
    import inspect
    import app.baselines.b0 as b0

    src = inspect.getsource(b0)
    assert "FETCHERS" not in src
    assert "SourceRegistry" not in src
    assert "plan_for" not in src
```

**Implementation**:

`backend/app/baselines/b0.py`:

```python
from __future__ import annotations

import json
import uuid
from typing import Any

from app.core.llm import LLMCallError, LLMOutputError, complete_json
from app.models import AgentLog, IndicatorType, InvestigationResult, InvestigationStatus
from app.service import DEFAULT_DB_URL, detect_and_validate
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore, Store

# DEFAULT_DB_URL reused from app.service — do NOT redefine a second product-DB path here.

_B0_ALLOWED = {"gaps", "recommended_next", "rationale"}


class B0OutputError(ValueError):
    pass


def _require_str_list(data: dict[str, Any], key: str) -> list[str]:
    value = data.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise B0OutputError(f"B0 LLM output field {key!r} must be list[str]")
    return value


def _validate_b0_output(data: dict[str, Any]) -> dict[str, Any]:
    # Allowlist (mirrors Reasoning): any extra key — including a verdict/score field — fails.
    extra = set(data) - _B0_ALLOWED
    if extra:
        raise B0OutputError(f"B0 LLM output contains unsupported fields: {sorted(extra)}")
    gaps = _require_str_list(data, "gaps")
    recommended_next = _require_str_list(data, "recommended_next")
    rationale = data.get("rationale")
    if not isinstance(rationale, str) or rationale.strip() == "":
        raise B0OutputError("B0 LLM output field 'rationale' must be a non-empty string")
    return {"gaps": gaps, "recommended_next": recommended_next, "rationale": rationale}


def _messages(indicator: str, indicator_type: IndicatorType) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": (
                "You are a threat-intelligence assistant. Return JSON only with "
                "keys gaps, recommended_next, rationale. Do not output risk score, "
                "confidence, verdict, or severity."
            ),
        },
        {
            "role": "user",
            "content": f"Indicator: {indicator}\nType: {indicator_type.value}",
        },
    ]


def run_single_llm_baseline(
    indicator_str: str,
    store: Store | None = None,
) -> InvestigationResult:
    owned_session = None
    active_store: Store
    if store is None:
        engine = build_engine(DEFAULT_DB_URL)
        owned_session = make_session_factory(engine)()
        active_store = SqliteStore(owned_session)
    else:
        active_store = store

    try:
        indicator_type = detect_and_validate(indicator_str)
        inv_id = str(uuid.uuid4())
        active_store.create_investigation(
            id=inv_id,
            indicator=indicator_str,
            type=indicator_type,
            status=InvestigationStatus.running,
        )
        try:
            llm_result = complete_json(_messages(indicator_str, indicator_type))
            validated_output = _validate_b0_output(llm_result.data)
        except (LLMCallError, LLMOutputError, B0OutputError) as exc:
            active_store.add_log(AgentLog(
                investigation_id=inv_id,
                step=1,
                component="b0",
                action="llm_error",
                detail=json.dumps({"error": str(exc)}, ensure_ascii=False),
            ))
            active_store.update_status(inv_id, InvestigationStatus.failed)
            result = active_store.get_investigation(inv_id)
            if result is None:
                raise RuntimeError(f"Investigation {inv_id} not found after B0 failure")
            return result
        detail = {
            "model": llm_result.model,
            "latency_ms": llm_result.latency_ms,
            "prompt_tokens": llm_result.prompt_tokens,
            "completion_tokens": llm_result.completion_tokens,
            "output": validated_output,
        }
        active_store.add_log(AgentLog(
            investigation_id=inv_id,
            step=1,
            component="b0",
            action="llm_baseline",
            detail=json.dumps(detail, ensure_ascii=False),
        ))
        active_store.update_status(inv_id, InvestigationStatus.completed)
        result = active_store.get_investigation(inv_id)
        if result is None:
            raise RuntimeError(f"Investigation {inv_id} not found after B0 run")
        return result
    finally:
        if owned_session is not None:
            owned_session.close()
```

**Verify**:

```bash
cd backend && uv run pytest tests/test_b0_baseline.py -v
cd backend && uv run pyright app/baselines/b0.py tests/test_b0_baseline.py
```

**DoD**:

- B0 runner returns `InvestigationResult`
- B0 has no fetchers, no SourceRegistry, no supervisor graph
- B0 logs LLM output and metadata
- B0 validates structured LLM output via an **allowlist** (`gaps`/`recommended_next`/
  `rationale` only); any extra field, including a verdict/score field, fails
- invalid B0 LLM output, transport error (`LLMCallError`), or allowlist failure all return
  `InvestigationStatus.failed` with a `b0/llm_error` log — never crash the runner or a manual
  call
- B0 does not write verdict/risk/confidence
- B0 reuses `app.service.DEFAULT_DB_URL` (no second product-DB path)
- B0 can accept injected eval Store

---

## T4 — Register B0 in eval runner

**Input**: T3 B0 runner.

**Output**: eval runner supports `--runner b0`.

**Files**:

- Modify: `backend/eval/runner.py`
- Modify: `backend/eval/metrics.py` (pipeline_success semantics, D6)
- Modify: `backend/tests/test_eval_runner.py`
- Modify: `backend/tests/test_metrics.py`

**Failing tests**:

```python
from app.baselines.b0 import run_single_llm_baseline
from eval.runner import RUNNERS, run_eval


def test_b0_in_runners():
    assert "b0" in RUNNERS
    assert RUNNERS["b0"] is run_single_llm_baseline


def test_failed_result_is_not_pipeline_success():
    # D6: a controlled-failure result (status=failed, non-None) must NOT count as success.
    from app.models import IndicatorType, InvestigationResult, InvestigationStatus
    from eval.metrics import compute_case_metrics

    failed = InvestigationResult(
        id="x", indicator="example.com", type=IndicatorType.domain,
        status=InvestigationStatus.failed, evidence=[], logs=[],
    )
    case = {"id": "c1", "indicator": "example.com", "pivot_required": False}
    metrics = compute_case_metrics(failed, case, enabled_source_count=2)
    assert metrics.pipeline_success is False


def test_eval_runner_b0(tmp_path, monkeypatch):
    from app.models import InvestigationResult, IndicatorType, InvestigationStatus

    def fake_b0(indicator: str, store=None):
        assert store is not None
        return InvestigationResult(
            id="b0-test",
            indicator=indicator,
            type=IndicatorType.domain,
            status=InvestigationStatus.completed,
            evidence=[],
            logs=[],
        )

    monkeypatch.setitem(RUNNERS, "b0", fake_b0)
    dataset = tmp_path / "smoke.json"
    dataset.write_text(
        '[{"id":"b0-1","indicator":"example.com","type":"domain","split":"smoke",'
        '"label":"benign","pivot_required":false,"expected_sources":[],"notes":""}]',
        encoding="utf-8",
    )

    summary = run_eval(
        dataset_path=dataset,
        runner_name="b0",
        splits={"smoke"},
        eval_db_url=f"sqlite:///{tmp_path}/eval.db",
    )

    assert summary.runner == "b0"
    assert summary.case_count == 1
    assert summary.verdict_accuracy is None
```

**Implementation**:

Update `eval/runner.py`:

```python
from app.baselines.b0 import run_single_llm_baseline

RUNNERS: dict[str, Callable[..., InvestigationResult]] = {
    "b0": run_single_llm_baseline,
    "b1": run_fixed_pipeline,
    "system": run_supervisor_system,
}
```

Update `eval/metrics.py` — `pipeline_success` must reflect completion, not "did not crash"
(D6). B0 is the first runner that returns a non-`None` result with `status == failed`:

```python
# compute_case_metrics(): the result-present branch
from app.models import InvestigationStatus
...
pipeline_success = result.status == InvestigationStatus.completed
return CaseMetrics(
    ...
    pipeline_success=pipeline_success,
    ...
)
```

B1/system always complete, so this is inert for them; only B0's controlled failures flip
from (wrongly) `True` to `False`.

**Verify**:

```bash
cd backend && uv run pytest \
  tests/test_metrics.py::test_failed_result_is_not_pipeline_success \
  tests/test_eval_runner.py::test_b0_in_runners \
  tests/test_eval_runner.py::test_eval_runner_b0 -v
cd backend && uv run pyright eval/runner.py eval/metrics.py tests/test_eval_runner.py tests/test_metrics.py
```

**DoD**:

- `--runner b0` appears in CLI choices
- B0 receives explicit eval Store
- B1/system registration unchanged
- `pipeline_success` now means `status == completed`; a controlled-failure B0 case is counted
  as a failure, not a success
- `verdict_accuracy` remains `None`

---

## T5 — LLM Reasoning mode

**Input**: existing `app/agents/reasoning.py` rule implementation; T1 config; T2 LLM wrapper.

**Output**: Reasoning supports config-selected `rule` or `llm` mode.

**Files**:

- Modify: `backend/app/agents/reasoning.py`
- Test: `backend/tests/test_supervisor_nodes.py`

**Failing tests**:

```python
def test_reasoning_rule_mode_preserves_l2a_behavior(tmp_db_store, monkeypatch):
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="rule"))
    result = make_reasoning_node(tmp_db_store)(_two_successful())
    assert result["stop_signal"] is True
    assert result["gaps"] == []
    assert result["rationale"].startswith("sufficient")


def test_reasoning_llm_mode_sets_gaps_rationale(monkeypatch, tmp_db_store):
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="llm"))

    def fake_complete_json(messages, config=None):
        class R:
            data = {
                "gaps": ["WHOIS unavailable"],
                "recommended_next": ["retry_whois"],
                "rationale": "WHOIS failed; DNS exists.",
            }
            model = "fake-model"
            latency_ms = 10.0
            prompt_tokens = 5
            completion_tokens = 9
        return R()

    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)
    state = _r_state(evidence_count=2, evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_ERR_SUMMARY])

    result = make_reasoning_node(tmp_db_store)(state)

    assert result["gaps"] == ["WHOIS unavailable"]
    assert result["recommended_next"] == ["retry_whois"]
    assert result["rationale"] == "WHOIS failed; DNS exists."
    assert result["stop_signal"] is False


def test_reasoning_llm_cannot_set_stop_signal(monkeypatch, tmp_db_store):
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="llm"))

    def fake_complete_json(messages, config=None):
        class R:
            data = {
                "gaps": [],
                "recommended_next": [],
                "rationale": "looks sufficient",
                "stop_signal": False,
                "confidence": 0.99,
            }
            model = "fake-model"
            latency_ms = 1.0
            prompt_tokens = 1
            completion_tokens = 1
        return R()

    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)
    state = _r_state(evidence_count=2, evidence_summaries=[_DNS_OK_SUMMARY, _WHOIS_OK_SUMMARY])

    result = make_reasoning_node(tmp_db_store)(state)

    assert result["stop_signal"] is True   # deterministic rule fallback still decides stop
    assert "confidence" not in result
    assert any(l.component == "reasoning" and l.action == "llm_fallback"
               for l in tmp_db_store.get_logs(R_INV_ID))


def test_reasoning_llm_invalid_json_falls_back_to_rule(monkeypatch, tmp_db_store):
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="llm"))

    def fake_complete_json(messages, config=None):
        from app.core.llm import LLMOutputError

        raise LLMOutputError("LLM response must be valid JSON")

    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)
    result = make_reasoning_node(tmp_db_store)(_dns_error())

    assert "DNS failed — pivot blocked" in result["gaps"]
    assert any(l.component == "reasoning" and l.action == "llm_fallback"
               for l in tmp_db_store.get_logs(R_INV_ID))


def test_reasoning_llm_missing_required_field_falls_back(monkeypatch, tmp_db_store):
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="llm"))

    def fake_complete_json(messages, config=None):
        class R:
            data = {"gaps": [], "rationale": "missing recommended_next"}
            model = "fake-model"
            latency_ms = 1.0
            prompt_tokens = 1
            completion_tokens = 1
        return R()

    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)
    result = make_reasoning_node(tmp_db_store)(_dns_error())

    assert "DNS failed — pivot blocked" in result["gaps"]
    assert any(l.component == "reasoning" and l.action == "llm_fallback"
               for l in tmp_db_store.get_logs(R_INV_ID))


def test_reasoning_llm_transport_error_falls_back(monkeypatch, tmp_db_store):
    # A transport error (timeout/auth) must NOT propagate; it falls back to rule mode and
    # the llm_fallback log records the reason.
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="llm"))

    def fake_complete_json(messages, config=None):
        from app.core.llm import LLMCallError

        raise LLMCallError("litellm.completion failed: timeout")

    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)
    result = make_reasoning_node(tmp_db_store)(_dns_error())   # must not raise

    assert "DNS failed — pivot blocked" in result["gaps"]
    fallback = [l for l in tmp_db_store.get_logs(R_INV_ID)
               if l.component == "reasoning" and l.action == "llm_fallback"]
    assert fallback and "timeout" in fallback[0].detail   # reason is observable


def test_reasoning_llm_mode_reads_no_db_evidence(monkeypatch, tmp_db_store):
    # Behavioral no-DB guard in LLM mode: if Reasoning reads evidence from the DB the test
    # explodes; a clean run proves it works from state only.
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="llm"))

    def fake_complete_json(messages, config=None):
        class R:
            data = {"gaps": [], "recommended_next": [], "rationale": "enough"}
            model = "fake-model"
            latency_ms = 1.0
            prompt_tokens = 1
            completion_tokens = 1
        return R()

    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)
    boom = lambda *a, **k: (_ for _ in ()).throw(AssertionError("Reasoning read the DB"))
    monkeypatch.setattr(tmp_db_store, "get_evidence", boom)
    monkeypatch.setattr(tmp_db_store, "get_investigation", boom)

    make_reasoning_node(tmp_db_store)(_two_successful())   # must not raise


def test_reasoning_llm_wrong_field_type_falls_back(monkeypatch, tmp_db_store):
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="llm"))

    def fake_complete_json(messages, config=None):
        class R:
            data = {"gaps": "none", "recommended_next": [], "rationale": "bad type"}
            model = "fake-model"
            latency_ms = 1.0
            prompt_tokens = 1
            completion_tokens = 1
        return R()

    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)
    result = make_reasoning_node(tmp_db_store)(_dns_error())

    assert "DNS failed — pivot blocked" in result["gaps"]
    assert any(l.component == "reasoning" and l.action == "llm_fallback"
               for l in tmp_db_store.get_logs(R_INV_ID))
```

**Implementation points**:

Refactor `reasoning.py` into small helpers:

```python
def _rule_assess(state: SupervisorState) -> ReasoningResult:
    ...

def _llm_assess(state: SupervisorState) -> tuple[ReasoningResult, LLMResponse]:
    ...

def _deterministic_stop_signal(evidence_count: int, gaps: list[str]) -> bool:
    return evidence_count >= 2 and gaps == []

def _validate_reasoning_output(data: dict[str, object]) -> ReasoningResult:
    allowed = {"gaps", "recommended_next", "rationale"}
    extra = set(data) - allowed
    if extra:
        raise ValueError(f"LLM reasoning output contains unsupported fields: {sorted(extra)}")
    gaps = data.get("gaps")
    recommended_next = data.get("recommended_next")
    rationale = data.get("rationale")
    if not isinstance(gaps, list) or not all(isinstance(item, str) for item in gaps):
        raise ValueError("LLM reasoning output field 'gaps' must be list[str]")
    if not isinstance(recommended_next, list) or not all(isinstance(item, str) for item in recommended_next):
        raise ValueError("LLM reasoning output field 'recommended_next' must be list[str]")
    if not isinstance(rationale, str) or rationale.strip() == "":
        raise ValueError("LLM reasoning output field 'rationale' must be a non-empty string")
    return ReasoningResult(
        gaps=gaps,
        recommended_next=recommended_next,
        rationale=rationale,
        stop_signal=False,
    )
```

LLM prompt must pass summaries only:

```python
messages = [
    {
        "role": "system",
        "content": (
            "Return JSON only with keys gaps, recommended_next, rationale. "
            "Do not include verdict, risk, confidence, severity, or stop_signal."
        ),
    },
    {
        "role": "user",
        "content": json.dumps(
            {
                "indicator": state["indicator"],
                "indicator_type": state["indicator_type"],
                "evidence_summaries": state["evidence_summaries"],
                "executor_report": state["executor_report"],
            },
            ensure_ascii=False,
        ),
    },
]
```

Validation:

- `gaps` must be `list[str]`
- `recommended_next` must be `list[str]`
- `rationale` must be `str`
- only `gaps`, `recommended_next`, and `rationale` are accepted
- any extra field, including `stop_signal`, `confidence`, `risk`, or `verdict`, fails
  validation and triggers rule-mode fallback

Fallback trigger set — `_llm_assess` wraps `complete_json` and catches **all three** of
`LLMCallError` (transport/timeout/auth), `LLMOutputError` (unparseable content), and
`ValueError` (allowlist/schema failure). Any of them → rule-mode fallback. A transport error
must never propagate out of `reasoning_node` (that would 500 the API and crash the graph).

Logging:

- `reasoning/assess` detail remains human-readable rationale
- if LLM mode succeeds, add `reasoning/llm_metadata` with model/tokens/latency
- if LLM mode fails, add `reasoning/llm_fallback` whose `detail` includes the failure reason
  (the exception text), then use the rule result — a permanent fallback must be observable in
  the log trail, not silent

**Verify**:

```bash
cd backend && uv run pytest tests/test_supervisor_nodes.py::TestReasoning -v
cd backend && uv run pyright app/agents/reasoning.py tests/test_supervisor_nodes.py
```

**DoD**:

- rule mode preserves L2a tests
- llm mode can set `gaps`, `recommended_next`, and `rationale`
- deterministic code computes `stop_signal` (LLM never sets it directly; see D3 on indirect
  influence via `gaps`)
- invalid JSON, missing fields, wrong field types, unsupported extra fields, **and transport
  errors (`LLMCallError`)** all fall back to rule mode; no error propagates out of the node
- the `llm_fallback` log records the failure reason in `detail`
- Reasoning still does not call fetchers or read DB evidence, proven behaviorally in **both**
  rule mode (L2a) and llm mode (`test_reasoning_llm_mode_reads_no_db_evidence`)

---

## T6 — System eval with LLM Reasoning and fake LLM

**Input**: T5 LLM Reasoning.

**Output**: graph/eval tests cover system in LLM mode without network.

**Files**:

- Modify: `backend/tests/test_supervisor_graph.py`
- Modify: `backend/tests/conftest.py` if a reusable fake LLM fixture is cleaner

**Failing tests**:

```python
def test_system_graph_llm_reasoning_mode(monkeypatch, tmp_db_store, mock_fetchers):
    monkeypatch.setattr("app.agents.reasoning.get_config", lambda: _cfg(mode="llm"))

    def fake_complete_json(messages, config=None):
        class R:
            data = {"gaps": [], "recommended_next": [], "rationale": "LLM says enough evidence."}
            model = "fake-model"
            latency_ms = 5.0
            prompt_tokens = 10
            completion_tokens = 20
        return R()

    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)

    r = run_supervisor_system("example.com", store=tmp_db_store)

    assert r.stop_reason == "sufficient"
    assert any(l.component == "reasoning" and l.action == "llm_metadata" for l in r.logs)
    assert any("LLM says enough evidence" in l.detail for l in r.logs if l.action == "assess")
```

**Implementation points**:

- no graph topology change
- tests monkeypatch config and `complete_json`; no real API key needed
- keep existing T6 graph order tests unchanged

**Verify**:

```bash
cd backend && uv run pytest tests/test_supervisor_graph.py -v
cd backend && uv run pyright tests/test_supervisor_graph.py
```

**DoD**:

- system graph works in `reasoning.mode=llm`
- no network call in tests
- L2a rule-mode graph tests remain green

---

## T7 — Three-runner eval CLI comparison

**Input**: T4 B0 registration; T6 system LLM-mode tests.

**Output**: eval can run B0/B1/system smoke comparisons.

**Files**:

- Modify: `backend/eval/runner.py`
- Modify: `backend/tests/test_eval_runner.py`

**Failing tests**:

```python
def test_eval_runner_has_three_runners():
    assert {"b0", "b1", "system"} <= set(RUNNERS)


def test_eval_three_runner_smoke(tmp_path, monkeypatch, mock_fetchers):
    dataset = tmp_path / "smoke.json"
    dataset.write_text(
        '[{"id":"s-1","indicator":"example.com","type":"domain","split":"smoke",'
        '"label":"benign","pivot_required":true,"expected_sources":["dns","whois"],"notes":""}]',
        encoding="utf-8",
    )

    def fake_complete_json(messages, config=None):
        class R:
            data = {"gaps": [], "recommended_next": [], "rationale": "ok"}
            model = "fake-model"
            latency_ms = 1.0
            prompt_tokens = 1
            completion_tokens = 1
        return R()

    monkeypatch.setattr("app.core.llm.complete_json", fake_complete_json)
    monkeypatch.setattr("app.baselines.b0.complete_json", fake_complete_json)
    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)

    summaries = [
        run_eval(dataset, runner_name=name, splits={"smoke"}, eval_db_url=f"sqlite:///{tmp_path}/{name}.db")
        for name in ("b0", "b1", "system")
    ]

    assert [s.runner for s in summaries] == ["b0", "b1", "system"]
    assert all(s.case_count == 1 for s in summaries)
```

**CLI behavior**:

L2b keeps one-runner invocation:

```bash
uv run python -m eval.runner --dataset eval/data/smoke.json --runner b0
uv run python -m eval.runner --dataset eval/data/smoke.json --runner b1
uv run python -m eval.runner --dataset eval/data/smoke.json --runner system
```

The "three-way comparison" is three runs with the same dataset/output directory. A
multi-runner CLI flag is not required in L2b.

**Verify**:

```bash
cd backend && uv run pytest tests/test_eval_runner.py -v
cd backend && uv run pyright eval/runner.py tests/test_eval_runner.py
```

**DoD**:

- B0/B1/system all registered
- eval tests prove all three runners work with explicit eval DBs
- B1 behavior and metrics remain unchanged
- `backend/osint.db` is not touched by eval tests

---

## T8 — Boundary and vendor-SDK guards

**Input**: T0-T7.

**Output**: tests that prevent future LLM boundary drift.

**Files**:

- Create: `backend/tests/test_llm_boundaries.py`

**Failing tests**:

```python
from pathlib import Path


APP = Path(__file__).resolve().parents[1] / "app"


def _py_files():
    return [p for p in APP.rglob("*.py") if ".venv" not in p.parts]


def test_only_core_llm_imports_litellm():
    offenders = []
    for path in _py_files():
        text = path.read_text(encoding="utf-8")
        if "import litellm" in text or "from litellm" in text:
            if path.as_posix().endswith("/app/core/llm.py"):
                continue
            offenders.append(str(path))
    assert offenders == []


def test_no_vendor_sdk_direct_imports_in_app_code():
    banned = ["import openai", "from openai", "import dashscope", "from dashscope", "import anthropic", "from anthropic"]
    offenders = []
    for path in _py_files():
        text = path.read_text(encoding="utf-8")
        for token in banned:
            if token in text:
                offenders.append(f"{path}: {token}")
    assert offenders == []


def test_llm_does_not_write_deterministic_score_fields():
    text = (APP / "agents" / "reasoning.py").read_text(encoding="utf-8")
    forbidden_write_patterns = [
        '"confidence":',
        "'confidence':",
        ".confidence =",
        '"risk_score":',
        "'risk_score':",
        ".risk_score =",
        '"verdict_accuracy":',
        "'verdict_accuracy':",
        ".verdict_accuracy =",
    ]
    offenders = [pattern for pattern in forbidden_write_patterns if pattern in text]
    assert offenders == []


def test_reasoning_validator_rejects_unstructured_llm_output():
    from app.agents.reasoning import _validate_reasoning_output

    invalid_payloads = [
        {"gaps": [], "rationale": "missing recommended_next"},
        {"gaps": "none", "recommended_next": [], "rationale": "wrong type"},
        {"gaps": [], "recommended_next": [], "rationale": "x", "confidence": 0.99},
        {"gaps": [], "recommended_next": [], "rationale": "x", "stop_signal": True},
    ]

    for payload in invalid_payloads:
        try:
            _validate_reasoning_output(payload)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected validation failure for {payload}")
```

**Verify**:

```bash
cd backend && uv run pytest tests/test_llm_boundaries.py -v
```

**DoD**:

- LiteLLM imports are isolated
- vendor SDK direct imports are blocked
- LLM-facing output validators reject missing fields, wrong field types, and unsupported
  deterministic fields
- deterministic score fields are not assigned by LLM-facing code

---

## 3. Final acceptance commands

```bash
# 1. Type check
cd backend && uv run pyright app eval

# 2. Full tests
cd backend && uv run pytest

# 3. B0 eval smoke; use explicit eval DB
cd backend && uv run python -m eval.runner \
  --dataset eval/data/smoke.json \
  --runner b0 \
  --eval-db sqlite:///eval/results/l2b_b0_smoke.db

# 4. B1 eval smoke; B1 unchanged
cd backend && uv run python -m eval.runner \
  --dataset eval/data/smoke.json \
  --runner b1 \
  --eval-db sqlite:///eval/results/l2b_b1_smoke.db

# 5. System eval smoke
cd backend && uv run python -m eval.runner \
  --dataset eval/data/smoke.json \
  --runner system \
  --eval-db sqlite:///eval/results/l2b_system_smoke.db

# 6. Confirm eval did not update product DB
cd backend && test ! -f osint.db && echo "osint.db absent" || \
  echo "osint.db exists; confirm timestamp predates eval run"

# 7. Manual B0 smoke with configured LLM — explicit throwaway store, NOT the product DB
#    (storeless run_single_llm_baseline('example.com') would write app.service.DEFAULT_DB_URL,
#     i.e. backend/osint.db, and contradict step 6).
cd backend && uv run python -c "
import tempfile, os
from app.baselines.b0 import run_single_llm_baseline
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore
db = os.path.join(tempfile.mkdtemp(), 'smoke.db')
store = SqliteStore(make_session_factory(build_engine(f'sqlite:///{db}'))())
r = run_single_llm_baseline('example.com', store=store)
print(r.status, len(r.evidence), [(l.component, l.action) for l in r.logs])
"

# 8. Manual system smoke with configured mode — same explicit throwaway store
cd backend && uv run python -c "
import tempfile, os
from app.agents.graph import run_supervisor_system
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore
db = os.path.join(tempfile.mkdtemp(), 'smoke.db')
store = SqliteStore(make_session_factory(build_engine(f'sqlite:///{db}'))())
r = run_supervisor_system('example.com', store=store)
print(r.status, r.iterations, r.stop_reason)
print([(l.component, l.action) for l in r.logs])
"
```

---

## 4. Boundary self-check

- **Only `core/llm.py` calls LiteLLM**: `test_only_core_llm_imports_litellm`.
- **No vendor SDK direct calls**: `test_no_vendor_sdk_direct_imports_in_app_code`.
- **B0 is independent baseline**: `test_b0_does_not_import_fetchers_or_registry` and
  `test_b0_in_runners`.
- **B0 does not pollute system agent**: B0 lives under `app/baselines/`; system graph still
  builds from Orchestrator/Executor/Reasoning only.
- **LLM does not compute deterministic score**: no confidence/risk/verdict fields are read
  from LLM output; `stop_signal` is deterministic.
- **B1 unchanged**: existing `test_b1_non_regression` and B1 eval smoke still pass.
- **Reasoning remains a state-only analyst**: LLM Reasoning reads `evidence_summaries` and
  `executor_report`, not fetchers or DB evidence.
- **eval three-way smoke works**: `b0`, `b1`, and `system` all run through explicit eval DB.
- **No holdout/model selection**: L2b does not tune model choice or prompt on holdout data.

---

## 5. Not in scope for L2b

```text
risk scoring / confidence formula      -> L3
verdict assignment / verdict_accuracy  -> L3
claim-to-evidence report content       -> L3
model comparison and final freeze      -> L3.5
adaptive planning / strategic pivot    -> L4
TruLens and Agent Lab observability    -> L5
holdout evaluation                     -> L6
```

---

## 6. Can T0 start?

Yes, after review. The current repo is ready for T0 because:

- L2a runner boundaries are stable
- eval already injects explicit Stores
- config/core folders are absent and can be added cleanly
- B0 has a commented slot in eval runner

The only decision to confirm before coding is operational, not architectural: which Qwen
model id and endpoint should be the default in `backend/config.yaml`. The plan uses
`openai/qwen-plus` (LiteLLM provider-prefixed) against the DashScope OpenAI-compatible
endpoint as the dev default. Later vLLM swap = change `model` to `openai/<served-model>` plus
`api_base`, no code change.

Post-review revisions folded in (do these before coding the affected task, not after):

- **T2**: `complete_json` wraps every `litellm.completion` exception as `LLMCallError`;
  accepts only a plain JSON object or a ```` ```json ``` ```` block (no greedy brace
  extraction); passes `response_format` through; `model` forwarded verbatim with its provider
  prefix.
- **T3**: B0 uses an allowlist (not a blocklist), catches `LLMCallError`, reuses
  `app.service.DEFAULT_DB_URL`.
- **T4**: `pipeline_success` means `status == completed` (D6), so a failed B0 is not counted
  as a success.
- **T5**: Reasoning falls back on `LLMCallError` too; `llm_fallback` log carries the reason;
  llm-mode no-DB behavior is tested.
