from __future__ import annotations

import pytest

from app.baselines.b0 import run_single_llm_baseline
from app.models import InvestigationStatus


# ---------------------------------------------------------------------------
# fake LLM helper
# ---------------------------------------------------------------------------

class _FakeLLMResult:
    """模拟 LLMResponse dataclass 的结构（直接属性，而非 usage 嵌套）。"""
    model = "fake-model"
    latency_ms = 12.0
    prompt_tokens = 10
    completion_tokens = 20

    def __init__(self, data: dict) -> None:
        self.data = data


def _good_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    """Patch complete_json to return a valid B0 output."""
    monkeypatch.setattr(
        "app.baselines.b0.complete_json",
        lambda messages, **kw: _FakeLLMResult({
            "gaps": ["needs OSINT evidence"],
            "recommended_next": ["run_osint_enrichment"],
            "rationale": "A single LLM call cannot verify the indicator.",
        }),
    )


# ---------------------------------------------------------------------------
# 正常路径
# ---------------------------------------------------------------------------

def test_b0_calls_llm_and_returns_completed_result(
    monkeypatch: pytest.MonkeyPatch,
    tmp_db_store,
) -> None:
    _good_llm(monkeypatch)

    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    assert result.status == InvestigationStatus.completed
    assert result.evidence == []
    assert result.iterations == 0
    assert result.stop_reason is None
    assert any(
        l.component == "b0" and l.action == "llm_baseline" for l in result.logs
    )


def test_b0_logs_llm_metadata(monkeypatch: pytest.MonkeyPatch, tmp_db_store) -> None:
    _good_llm(monkeypatch)
    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    import json as _json
    baseline_log = next(
        l for l in result.logs if l.component == "b0" and l.action == "llm_baseline"
    )
    detail = _json.loads(baseline_log.detail)
    assert detail["model"] == "fake-model"
    assert detail["mode"] == "llm"
    assert "latency_ms" in detail
    assert "output" in detail


# ---------------------------------------------------------------------------
# 无效 indicator
# ---------------------------------------------------------------------------

def test_b0_invalid_indicator_raises(tmp_db_store) -> None:
    with pytest.raises(ValueError):
        run_single_llm_baseline("not valid !!", store=tmp_db_store)


# ---------------------------------------------------------------------------
# LLM 失败路径：受控失败，不崩 runner
# ---------------------------------------------------------------------------

def test_b0_invalid_llm_output_returns_controlled_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_db_store,
) -> None:
    monkeypatch.setattr(
        "app.baselines.b0.complete_json",
        lambda messages, **kw: _FakeLLMResult({"rationale": "missing required list fields"}),
    )

    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    assert result.status == InvestigationStatus.failed
    assert result.evidence == []
    assert any(l.component == "b0" and l.action == "llm_error" for l in result.logs)


def test_b0_transport_error_returns_controlled_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_db_store,
) -> None:
    from app.core.llm import LLMCallError

    monkeypatch.setattr(
        "app.baselines.b0.complete_json",
        lambda messages, **kw: (_ for _ in ()).throw(LLMCallError("timeout")),
    )

    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    assert result.status == InvestigationStatus.failed
    assert any(l.component == "b0" and l.action == "llm_error" for l in result.logs)


def test_b0_llm_error_log_contains_reason(
    monkeypatch: pytest.MonkeyPatch,
    tmp_db_store,
) -> None:
    from app.core.llm import LLMCallError

    monkeypatch.setattr(
        "app.baselines.b0.complete_json",
        lambda messages, **kw: (_ for _ in ()).throw(LLMCallError("simulated timeout")),
    )

    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    import json as _json
    error_log = next(l for l in result.logs if l.action == "llm_error")
    assert "simulated timeout" in _json.loads(error_log.detail)["error"]


# ---------------------------------------------------------------------------
# Allowlist：多余字段被拒绝
# ---------------------------------------------------------------------------

def test_b0_rejects_extra_verdict_field(
    monkeypatch: pytest.MonkeyPatch,
    tmp_db_store,
) -> None:
    monkeypatch.setattr(
        "app.baselines.b0.complete_json",
        lambda messages, **kw: _FakeLLMResult({
            "gaps": [],
            "recommended_next": [],
            "rationale": "ok",
            "verdict": "malicious",
        }),
    )

    result = run_single_llm_baseline("example.com", store=tmp_db_store)

    assert result.status == InvestigationStatus.failed
    assert any(l.component == "b0" and l.action == "llm_error" for l in result.logs)


def test_b0_rejects_stop_signal_field(
    monkeypatch: pytest.MonkeyPatch,
    tmp_db_store,
) -> None:
    monkeypatch.setattr(
        "app.baselines.b0.complete_json",
        lambda messages, **kw: _FakeLLMResult({
            "gaps": [],
            "recommended_next": [],
            "rationale": "ok",
            "stop_signal": True,
        }),
    )

    result = run_single_llm_baseline("example.com", store=tmp_db_store)
    assert result.status == InvestigationStatus.failed


# ---------------------------------------------------------------------------
# 边界：B0 不引用 fetchers / registry
# ---------------------------------------------------------------------------

def test_b0_does_not_import_fetchers_or_registry() -> None:
    import inspect
    import app.baselines.b0 as b0

    src = inspect.getsource(b0)
    assert "FETCHERS" not in src
    assert "SourceRegistry" not in src
    assert "plan_for" not in src
