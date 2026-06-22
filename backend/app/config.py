"""Application settings and YAML config loader.

Settings reads from environment variables (and an optional .env file).
All OSINT keys default to empty string — callers must check and skip gracefully.
"""

from pathlib import Path
from typing import Any

import yaml
from pydantic_settings import BaseSettings

_CONFIG_DIR = Path(__file__).parent.parent / "config"


class Settings(BaseSettings):
    # OSINT API keys — empty string means key absent; source should skip gracefully
    abuseipdb_key: str = ""
    vt_key: str = ""
    otx_key: str = ""
    shodan_key: str = ""

    # LLM via LiteLLM (L2+) — TBD: model pending supervisor confirmation
    llm_model: str = ""
    llm_api_key: str = ""
    llm_api_base: str = ""

    # Investigation hard limits
    max_iterations: int = 5
    max_api_calls: int = 50
    max_tokens: int = 100_000

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": False,
        "extra": "ignore",
    }


def load_yaml(filename: str) -> dict[str, Any]:
    """Load a YAML file from the config directory and return its contents."""
    path = _CONFIG_DIR / filename
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


settings = Settings()
