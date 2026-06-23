from __future__ import annotations

from app.models import AgentLog, Evidence, IndicatorType, InvestigationResult, InvestigationStatus
from eval.metrics import CaseMetrics, compute_case_metrics

_CASE = {"id": "c-1", "indicator": "example.com", "pivot_required": False}
_ENABLED = 2


def _result(status: InvestigationStatus) -> InvestigationResult:
    return InvestigationResult(
        id="x",
        indicator="example.com",
        type=IndicatorType.domain,
        status=status,
        evidence=[],
        logs=[],
    )


# ---------------------------------------------------------------------------
# D6 语义：pipeline_success == (status == completed)
# ---------------------------------------------------------------------------

def test_completed_result_is_pipeline_success() -> None:
    m = compute_case_metrics(_result(InvestigationStatus.completed), _CASE, _ENABLED)
    assert m.pipeline_success is True


def test_failed_result_is_not_pipeline_success() -> None:
    # B0 受控失败返回 status=failed 但 result 非 None；不应被误算为成功。
    m = compute_case_metrics(_result(InvestigationStatus.failed), _CASE, _ENABLED)
    assert m.pipeline_success is False


def test_running_result_is_not_pipeline_success() -> None:
    m = compute_case_metrics(_result(InvestigationStatus.running), _CASE, _ENABLED)
    assert m.pipeline_success is False


def test_none_result_is_not_pipeline_success() -> None:
    m = compute_case_metrics(None, _CASE, _ENABLED, error="crashed")
    assert m.pipeline_success is False


# ---------------------------------------------------------------------------
# verdict_accuracy 永远为 None（L2b 不评分）
# ---------------------------------------------------------------------------

def test_verdict_accuracy_always_none() -> None:
    m = compute_case_metrics(_result(InvestigationStatus.completed), _CASE, _ENABLED)
    assert m.verdict_accuracy is None
