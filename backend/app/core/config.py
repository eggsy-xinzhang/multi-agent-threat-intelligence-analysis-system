from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from dotenv import load_dotenv

ReasoningMode = Literal["rule", "llm"]

_DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config.yaml"
_CACHE: AppConfig | None = None


@dataclass(frozen=True)
class LLMConfig:
    model: str                  # complete LiteLLM model id, e.g. "openai/qwen-plus"
    api_base: str
    api_key_env: str
    api_key: str | None
    temperature: float
    max_tokens: int
    timeout_seconds: int
    response_format: str | None  # e.g. "json_object"; None disables the passthrough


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


def load_config(path: str | Path | None = None) -> AppConfig:
    load_dotenv()
    cfg_path = Path(path) if path is not None else Path(
        os.getenv("OSINT_CONFIG_PATH", str(_DEFAULT_CONFIG))
    )
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("config.yaml must contain a mapping")

    llm_raw = raw.get("llm", {})
    reasoning_raw = raw.get("reasoning", {})
    logging_raw = raw.get("logging", {})

    mode = str(reasoning_raw.get("mode", "rule"))
    if mode not in {"rule", "llm"}:
        raise ValueError(f"reasoning.mode must be 'rule' or 'llm', got {mode!r}")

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
