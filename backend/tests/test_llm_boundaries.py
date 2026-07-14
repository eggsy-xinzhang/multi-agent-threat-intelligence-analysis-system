"""T8 — LLM boundary and vendor-SDK guard tests.

These tests are static analysis guards: they scan source text to prevent
future drift, not just catch today's bugs.
"""
from __future__ import annotations

from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1] / "app"


def _py_files() -> list[Path]:
    return [p for p in APP.rglob("*.py") if ".venv" not in p.parts]


def test_only_core_llm_imports_litellm() -> None:
    offenders = []
    for path in _py_files():
        text = path.read_text(encoding="utf-8")
        if "import litellm" in text or "from litellm" in text:
            if path.as_posix().endswith("/app/core/llm.py"):
                continue
            offenders.append(str(path))
    assert offenders == [], f"litellm imported outside core/llm.py: {offenders}"


def test_no_vendor_sdk_direct_imports_in_app_code() -> None:
    banned = [
        "import openai", "from openai",
        "import dashscope", "from dashscope",
        "import anthropic", "from anthropic",
    ]
    offenders = []
    for path in _py_files():
        text = path.read_text(encoding="utf-8")
        for token in banned:
            if token in text:
                offenders.append(f"{path}: {token}")
    assert offenders == [], f"vendor SDK imported directly: {offenders}"


def test_llm_does_not_write_deterministic_score_fields() -> None:
    text = (APP / "agents" / "reasoning.py").read_text(encoding="utf-8")
    forbidden_write_patterns = [
        '"confidence":',   "'confidence':",   ".confidence =",
        '"risk_score":',   "'risk_score':",   ".risk_score =",
        '"verdict_accuracy":', "'verdict_accuracy':", ".verdict_accuracy =",
        # T6: verdict must never appear as a raw key read from LLM output
        '"verdict":',      "'verdict':",
    ]
    offenders = [p for p in forbidden_write_patterns if p in text]
    assert offenders == [], f"reasoning.py writes forbidden score fields: {offenders}"


def test_reasoning_tools_import_no_litellm() -> None:
    reasoning_pkg = APP / "reasoning"
    offenders = []
    for path in reasoning_pkg.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "import litellm" in text or "from litellm" in text:
            offenders.append(str(path))
    assert offenders == [], f"app/reasoning/* imports litellm: {offenders}"


def test_reasoning_validator_rejects_unstructured_llm_output() -> None:
    # L4 Plan A-2: Reasoning is analyst-only — its output is {gaps, rationale}. Any planning
    # or scoring field (next_actions, decision, confidence, stop_signal) must be rejected.
    from app.agents.reasoning import _validate_reasoning_output

    invalid_payloads = [
        {"gaps": []},  # missing rationale
        {"gaps": "none", "rationale": "wrong type"},
        {"gaps": [], "rationale": "x", "confidence": 0.99},
        {"gaps": [], "rationale": "x", "next_actions": []},
        {"gaps": [], "rationale": "x", "decision": "stop"},
    ]

    for payload in invalid_payloads:
        with pytest.raises(ValueError):
            _validate_reasoning_output(payload)


def test_b0_validator_rejects_unstructured_llm_output() -> None:
    from app.baselines.b0 import B0OutputError, _validate_b0_output

    invalid_payloads = [
        {"gaps": [], "rationale": "missing recommended_next"},
        {"gaps": "none", "recommended_next": [], "rationale": "wrong type"},
        {"gaps": [], "recommended_next": [], "rationale": "x", "confidence": 0.99},
        {"gaps": [], "recommended_next": [], "rationale": "x", "verdict_accuracy": 1.0},
    ]

    for payload in invalid_payloads:
        with pytest.raises((ValueError, B0OutputError)):
            _validate_b0_output(payload)
