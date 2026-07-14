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
# pipeline_success 语义（L4 T8 修订）：status in {completed, uncertain} —
# 衡量"跑完没崩"，跟 verdict_accuracy(对不对/有没有判出来)是两件事。
# uncertain 现在是真实可达的终态（resolve_terminal_status），一次诚实的"证据不足"
# 是成功的 pipeline run，不该被算成失败。只有 failed(崩溃)/running(没到终态,别处的 bug)
# 不算 pipeline_success。
# ---------------------------------------------------------------------------

def test_completed_result_is_pipeline_success() -> None:
    m = compute_case_metrics(_result(InvestigationStatus.completed), _CASE, _ENABLED)
    assert m.pipeline_success is True


def test_uncertain_result_is_pipeline_success() -> None:
    # L4 T8: 跑完了、诚实地停在"证据不足"，不是 pipeline 失败。
    m = compute_case_metrics(_result(InvestigationStatus.uncertain), _CASE, _ENABLED)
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
