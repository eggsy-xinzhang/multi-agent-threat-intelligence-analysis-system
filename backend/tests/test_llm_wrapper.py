from __future__ import annotations

import pytest

from app.core.config import AppConfig, LLMConfig, LoggingConfig, ReasoningConfig
from app.core.llm import LLMCallError, LLMOutputError, LLMResponse, complete_json


def _cfg(response_format: str | None = "json_object") -> AppConfig:
    return AppConfig(
        llm=LLMConfig(
            model="openai/qwen-plus",
            api_base="https://example.test/v1",
            api_key_env="TEST_LLM_KEY",
            api_key="secret",
            temperature=0.0,
            max_tokens=100,
            timeout_seconds=30,
            response_format=response_format,
        ),
        reasoning=ReasoningConfig(mode="llm"),
        logging=LoggingConfig(log_llm_metadata=True),
    )


class _FakeUsage:
    def __init__(self, prompt_tokens: int, completion_tokens: int) -> None:
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens


class _FakeMessage:
    def __init__(self, content: str) -> None:
        self.content = content


class _FakeChoice:
    def __init__(self, content: str) -> None:
        self.message = _FakeMessage(content)


class _FakeResponse:
    def __init__(self, content: str, prompt_tokens: int = 2, completion_tokens: int = 5) -> None:
        self.choices = [_FakeChoice(content)]
        self.usage = _FakeUsage(prompt_tokens, completion_tokens)


def _fake_response(content: str, prompt_tokens: int = 2, completion_tokens: int = 5) -> _FakeResponse:
    return _FakeResponse(content, prompt_tokens, completion_tokens)


# ---------------------------------------------------------------------------
# 正常路径
# ---------------------------------------------------------------------------

def test_complete_json_passes_config_to_litellm(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict = {}

    def fake_completion(**kwargs):
        calls.update(kwargs)
        return _fake_response('{"gaps": [], "rationale": "ok"}')

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)

    result = complete_json([{"role": "user", "content": "test"}], config=_cfg())

    assert result.data == {"gaps": [], "rationale": "ok"}
    assert calls["model"] == "openai/qwen-plus"       # provider 前缀原样传入
    assert calls["api_key"] == "secret"
    assert calls["api_base"] == "https://example.test/v1"
    assert calls["response_format"] == {"type": "json_object"}
    assert result.prompt_tokens == 2
    assert result.completion_tokens == 5
    assert result.latency_ms >= 0


def test_complete_json_no_response_format_when_not_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: dict = {}

    def fake_completion(**kwargs):
        calls.update(kwargs)
        return _fake_response('{"gaps": []}')

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)
    complete_json([{"role": "user", "content": "x"}], config=_cfg(response_format=None))

    assert "response_format" not in calls


def test_complete_json_parses_fenced_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.core.llm.litellm.completion",
        lambda **kw: _fake_response('```json\n{"gaps": [], "rationale": "ok"}\n```'),
    )
    result = complete_json([{"role": "user", "content": "x"}], config=_cfg())
    assert result.data == {"gaps": [], "rationale": "ok"}


def test_complete_json_parses_bare_fenced_block(monkeypatch: pytest.MonkeyPatch) -> None:
    # ``` 不带 json 标注的围栏也接受
    monkeypatch.setattr(
        "app.core.llm.litellm.completion",
        lambda **kw: _fake_response('```\n{"gaps": []}\n```'),
    )
    result = complete_json([{"role": "user", "content": "x"}], config=_cfg())
    assert result.data == {"gaps": []}


# ---------------------------------------------------------------------------
# LLMOutputError：内容无效
# ---------------------------------------------------------------------------

def test_complete_json_rejects_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.core.llm.litellm.completion",
        lambda **kw: _fake_response("not json"),
    )
    with pytest.raises(LLMOutputError, match="valid JSON"):
        complete_json([{"role": "user", "content": "x"}], config=_cfg())


def test_complete_json_rejects_non_object_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.core.llm.litellm.completion",
        lambda **kw: _fake_response("[]"),
    )
    with pytest.raises(LLMOutputError, match="JSON object"):
        complete_json([{"role": "user", "content": "x"}], config=_cfg())


def test_complete_json_rejects_missing_content(monkeypatch: pytest.MonkeyPatch) -> None:
    class _NoContent:
        choices = [type("C", (), {"message": type("M", (), {"content": None})()})()]
        usage = None

    monkeypatch.setattr("app.core.llm.litellm.completion", lambda **kw: _NoContent())
    with pytest.raises(LLMOutputError, match="message content"):
        complete_json([{"role": "user", "content": "x"}], config=_cfg())


def test_complete_json_rejects_empty_content(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.core.llm.litellm.completion",
        lambda **kw: _fake_response("   "),
    )
    with pytest.raises(LLMOutputError, match="message content"):
        complete_json([{"role": "user", "content": "x"}], config=_cfg())


def test_complete_json_rejects_brace_buried_in_prose(monkeypatch: pytest.MonkeyPatch) -> None:
    # 散文中夹带花括号不能被当成结构化输出
    monkeypatch.setattr(
        "app.core.llm.litellm.completion",
        lambda **kw: _fake_response('Sure! {"gaps": []} hope that helps'),
    )
    with pytest.raises(LLMOutputError):
        complete_json([{"role": "user", "content": "x"}], config=_cfg())


# ---------------------------------------------------------------------------
# LLMCallError：transport 异常
# ---------------------------------------------------------------------------

def test_complete_json_wraps_transport_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_completion(**kwargs):
        raise RuntimeError("simulated timeout from litellm")

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)
    with pytest.raises(LLMCallError, match="simulated timeout"):
        complete_json([{"role": "user", "content": "x"}], config=_cfg())


def test_complete_json_wraps_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_completion(**kwargs):
        raise ConnectionError("connection refused")

    monkeypatch.setattr("app.core.llm.litellm.completion", fake_completion)
    with pytest.raises(LLMCallError):
        complete_json([{"role": "user", "content": "x"}], config=_cfg())


# ---------------------------------------------------------------------------
# 边界：只有 core/llm.py 可以 import litellm
# ---------------------------------------------------------------------------

def test_only_core_llm_imports_litellm() -> None:
    from pathlib import Path

    app_dir = Path(__file__).resolve().parents[1] / "app"
    offenders = []
    for path in app_dir.rglob("*.py"):
        if ".venv" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        if "import litellm" in text or "from litellm" in text:
            if not path.as_posix().endswith("/app/core/llm.py"):
                offenders.append(str(path))
    assert offenders == [], f"litellm imported outside core/llm.py: {offenders}"
