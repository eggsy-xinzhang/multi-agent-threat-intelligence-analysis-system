# 它在架构里的作用：把 LLM 当成一个可替换、可监控、可失败、输出必须受控的外部服务。

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any

import litellm

from app.core.config import AppConfig, get_config

Message = dict[str, str]

# Accepts a standard ```json … ``` (or bare ```) fenced block whose body is a JSON object.
_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL)


@dataclass(frozen=True)
class LLMResponse:
    data: dict[str, Any]
    model: str
    latency_ms: float
    prompt_tokens: int | None
    completion_tokens: int | None


class LLMCallError(RuntimeError):
    """litellm.completion() 调用本身失败（timeout / auth / rate-limit / connection 等）。

    包裹所有 vendor/transport 异常，不向调用方暴露具体 vendor 异常类型。
    """


class LLMOutputError(RuntimeError):
    """调用成功返回，但内容无法解析为所需的 JSON object。"""


def _extract_json_object(content: str) -> dict[str, Any]:
    """只接受两种形式；其余一律 LLMOutputError，不做贪婪 brace 抽取。

    1. 整体就是一个 JSON object
    2. 标准 ```json … ``` 围栏块，其 body 是一个 JSON object
    """
    text = content.strip()
    fenced = _FENCE_RE.match(text)
    if fenced is not None:
        text = fenced.group(1).strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMOutputError(
            "LLM response must be a valid JSON object or ```json block"
        ) from exc
    if not isinstance(data, dict):
        raise LLMOutputError("LLM response JSON must be a JSON object")
    return data


def complete_json(
    messages: list[Message],
    *,
    config: AppConfig | None = None,
) -> LLMResponse:
    """向 LiteLLM 发起一次调用，返回解析后的 JSON object 及元数据。

    - transport 层异常 → LLMCallError
    - 内容无法解析   → LLMOutputError
    """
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
    except Exception as exc:
        raise LLMCallError(f"litellm.completion failed: {exc}") from exc
    latency_ms = (time.monotonic() - start) * 1000

    # Use attribute access — ModelResponse supports it and pyright confirms it;
    # dict-style access fails pyright because CustomStreamWrapper is in the return union.
    try:
        content = response.choices[0].message.content  # type: ignore[union-attr]
    except (AttributeError, IndexError, TypeError) as exc:
        raise LLMOutputError("LLM response missing message content") from exc
    if not isinstance(content, str) or not content.strip():
        raise LLMOutputError("LLM response missing message content")

    data = _extract_json_object(content)

    usage = getattr(response, "usage", None)
    prompt_tokens: int | None = getattr(usage, "prompt_tokens", None)
    completion_tokens: int | None = getattr(usage, "completion_tokens", None)

    return LLMResponse(
        data=data,
        model=cfg.llm.model,
        latency_ms=latency_ms,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
    )
