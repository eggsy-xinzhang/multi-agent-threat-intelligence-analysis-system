from __future__ import annotations

from pathlib import Path

import pytest

from app.core.config import get_config, load_config


def _write_cfg(tmp_path: Path, content: str) -> Path:
    p = tmp_path / "config.yaml"
    p.write_text(content, encoding="utf-8")
    return p


_VALID_YAML = """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: TEST_LLM_KEY
  temperature: 0.1
  max_tokens: 123
  timeout_seconds: 9
  response_format: json_object
reasoning:
  mode: llm
logging:
  log_llm_metadata: true
"""


def test_load_config_reads_yaml_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.setenv("TEST_LLM_KEY", "secret")

    cfg = load_config(cfg_file)

    assert cfg.llm.model == "openai/qwen-plus"
    assert cfg.llm.api_key == "secret"
    assert cfg.llm.api_key_env == "TEST_LLM_KEY"
    assert cfg.llm.temperature == 0.1
    assert cfg.llm.max_tokens == 123
    assert cfg.llm.timeout_seconds == 9
    assert cfg.llm.response_format == "json_object"
    assert cfg.reasoning.mode == "llm"
    assert cfg.logging.log_llm_metadata is True


def test_load_config_missing_key_env_gives_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.delenv("TEST_LLM_KEY", raising=False)

    cfg = load_config(cfg_file)

    assert cfg.llm.api_key is None


def test_load_config_response_format_optional(tmp_path: Path) -> None:
    yaml_no_rf = """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: UNUSED
  temperature: 0.0
  max_tokens: 100
  timeout_seconds: 30
reasoning:
  mode: rule
logging:
  log_llm_metadata: false
"""
    cfg = load_config(_write_cfg(tmp_path, yaml_no_rf))
    assert cfg.llm.response_format is None


def test_load_config_rejects_unknown_reasoning_mode(tmp_path: Path) -> None:
    cfg_file = _write_cfg(tmp_path, """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: UNUSED
  temperature: 0
  max_tokens: 100
  timeout_seconds: 30
reasoning:
  mode: magic
logging:
  log_llm_metadata: true
""")
    with pytest.raises(ValueError, match="reasoning.mode"):
        load_config(cfg_file)


def test_load_config_defaults_reasoning_mode_to_rule(tmp_path: Path) -> None:
    cfg_file = _write_cfg(tmp_path, """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: UNUSED
  temperature: 0
  max_tokens: 100
  timeout_seconds: 30
logging:
  log_llm_metadata: false
""")
    cfg = load_config(cfg_file)
    assert cfg.reasoning.mode == "rule"


def test_get_config_uses_osint_config_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.setenv("OSINT_CONFIG_PATH", str(cfg_file))
    monkeypatch.setenv("TEST_LLM_KEY", "env-secret")

    cfg = get_config(refresh=True)

    assert cfg.llm.api_key == "env-secret"
    assert cfg.llm.model == "openai/qwen-plus"


def test_get_config_caches_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.setenv("OSINT_CONFIG_PATH", str(cfg_file))
    monkeypatch.setenv("TEST_LLM_KEY", "x")

    a = get_config(refresh=True)
    b = get_config()           # should hit cache, not re-read
    assert a is b


def test_load_config_no_llm_call_made(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Loading config must never trigger a real LLM call.
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.setenv("TEST_LLM_KEY", "x")

    import app.core.config as mod
    assert not hasattr(mod, "litellm"), "config module must not import litellm"
    load_config(cfg_file)   # must not raise or call anything
