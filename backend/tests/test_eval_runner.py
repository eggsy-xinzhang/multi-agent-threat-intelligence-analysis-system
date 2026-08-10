"""Tests for eval.runner.run_eval — originally written red in T1.5-4.

All tests mock RUNNERS with a fake that returns pre-built InvestigationResults
so no real pipeline / network calls are made.

Enabled source counts (from real sources.yaml, precomputed once):
  domain: dns + whois = 2
  ip:     dns + whois = 2
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.models import (
    AgentLog,
    Evidence,
    IndicatorType,
    InvestigationResult,
    InvestigationStatus,
    Source,
    SourceStatus,
    Verdict,
)
from app.agents.graph import run_supervisor_system
from eval.runner import RUNNER_SUPPORTS_VERDICT, RUNNERS, EvalSummary, run_eval  # fails until T1.5-4 implementation


# ---------------------------------------------------------------------------
# Factories
# ---------------------------------------------------------------------------


def _log(component: str, action: str, step: int) -> AgentLog:
    return AgentLog(investigation_id="x", step=step, component=component, action=action, detail="")


def _ev(source: Source, derived_from: str | None = None) -> Evidence:
    return Evidence(investigation_id="x", source=source, derived_from=derived_from)


def _domain_result(indicator: str = "example.com") -> InvestigationResult:
    """Simulates a successful domain investigation with pivot.

    query_count = 4 (dns queried + whois queried + dns failed on pivot + whois queried on pivot)
    distinct sources queried/failed = {dns, whois} → source_coverage = 2/2 = 1.0
    pivot_fired = True (2 evidence have derived_from == indicator)
    """
    q, f, s = SourceStatus.queried.value, SourceStatus.failed.value, SourceStatus.skipped.value
    return InvestigationResult(
        id="inv-domain",
        indicator=indicator,
        type=IndicatorType.domain,
        status=InvestigationStatus.completed,
        evidence=[
            _ev(Source.dns),
            _ev(Source.whois),
            _ev(Source.dns, derived_from=indicator),
            _ev(Source.whois, derived_from=indicator),
        ],
        logs=[
            _log("dns", q, 1),
            _log("whois", q, 2),
            _log("urlhaus", s, 3),
            _log("dns", f, 4),
            _log("whois", q, 5),
            _log("abuseipdb", s, 6),
        ],
    )


def _ip_result(indicator: str = "1.1.1.1") -> InvestigationResult:
    """Simulates a successful IP investigation (no pivot).

    query_count = 2 (dns + whois queried)
    source_coverage = 2/2 = 1.0
    pivot_fired = None (pivot_required=False)
    """
    q, s = SourceStatus.queried.value, SourceStatus.skipped.value
    return InvestigationResult(
        id="inv-ip",
        indicator=indicator,
        type=IndicatorType.ip,
        status=InvestigationStatus.completed,
        evidence=[_ev(Source.dns), _ev(Source.whois)],
        logs=[
            _log("dns", q, 1),
            _log("whois", q, 2),
            _log("abuseipdb", s, 3),
        ],
    )


def _fake_runner(indicator: str, store: object = None) -> InvestigationResult:
    """Returns a canned result based on indicator type."""
    try:
        import ipaddress
        ipaddress.ip_address(indicator)
        return _ip_result(indicator)
    except ValueError:
        return _domain_result(indicator)


# Two-case inline dataset for most tests (no real smoke.json needed).
_TWO_CASES = [
    {
        "id": "t-001",
        "indicator": "example.com",
        "type": "domain",
        "split": "smoke",
        "label": "benign",
        "pivot_required": True,
        "expected_sources": ["dns", "whois"],
        "notes": "",
    },
    {
        "id": "t-002",
        "indicator": "1.1.1.1",
        "type": "ip",
        "split": "smoke",
        "label": "benign",
        "pivot_required": False,
        "expected_sources": ["dns", "whois"],
        "notes": "",
    },
]


def _write_dataset(tmp_path: Path, cases: list[dict] = _TWO_CASES) -> Path:
    p = tmp_path / "test_dataset.json"
    p.write_text(__import__("json").dumps(cases), encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# RUNNERS registry contract
# ---------------------------------------------------------------------------


def test_b1_is_in_runners() -> None:
    assert "b1" in RUNNERS


def test_b0_in_runners() -> None:
    from app.baselines.b0 import run_single_llm_baseline
    assert "b0" in RUNNERS
    assert RUNNERS["b0"] is run_single_llm_baseline


def test_system_in_runners() -> None:
    assert "system" in RUNNERS
    assert RUNNERS["system"] is run_supervisor_system


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_run_eval_returns_eval_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path), runner_name="b1")
    assert isinstance(summary, EvalSummary)


def test_run_eval_case_count_matches_dataset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path))
    assert summary.case_count == 2


def test_run_eval_case_ids_preserved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path))
    ids = {c.case_id for c in summary.cases}
    assert ids == {"t-001", "t-002"}


def test_run_eval_timing_is_populated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path))
    assert all(c.latency_ms is not None and c.latency_ms >= 0 for c in summary.cases)


# ---------------------------------------------------------------------------
# Unknown runner raises early
# ---------------------------------------------------------------------------


def test_run_eval_unknown_runner_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not registered"):
        run_eval(_write_dataset(tmp_path), runner_name="nonexistent")


# ---------------------------------------------------------------------------
# Metric aggregation
# ---------------------------------------------------------------------------


def test_run_eval_pipeline_success_rate_all_succeed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path))
    assert summary.pipeline_success_rate == pytest.approx(1.0)


def test_run_eval_partial_failure_reduces_success_rate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def crashing_runner(indicator: str, store: object = None) -> InvestigationResult:
        if indicator == "crash.example":
            raise RuntimeError("network timeout")
        return _ip_result(indicator)

    cases = [
        {**_TWO_CASES[0], "id": "t-crash", "indicator": "crash.example"},
        _TWO_CASES[1],
    ]
    monkeypatch.setitem(RUNNERS, "b1", crashing_runner)

    summary = run_eval(_write_dataset(tmp_path, cases))

    assert summary.pipeline_success_rate == pytest.approx(0.5)
    failed = next(c for c in summary.cases if c.case_id == "t-crash")
    assert failed.pipeline_success is False
    assert failed.error == "network timeout"
    assert failed.latency_ms is not None


def test_run_eval_mean_query_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # domain: 4 queried/failed; ip: 2 queried/failed → mean = (4+2)/2 = 3.0
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path))
    assert summary.mean_query_count == pytest.approx(3.0)


def test_run_eval_mean_source_coverage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Hermetic: clear verdict-capable keys so only dns+whois are CALLABLE (D5 denominator),
    # independent of the developer's .env (config.py load_dotenv would otherwise make
    # abuseipdb/virustotal callable and lower the fake runner's coverage). With only
    # dns+whois callable, both domain and ip have coverage 2/2 = 1.0 → mean = 1.0.
    for k in ("ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY", "OTX_API_KEY",
              "URLHAUS_API_KEY", "SHODAN_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path))
    assert summary.mean_source_coverage == pytest.approx(1.0)


def test_run_eval_pivot_fired_rate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # domain case has pivot_required=True and pivot fires → rate = 1/1 = 1.0
    # ip case has pivot_required=False → excluded from denominator
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path))
    assert summary.pivot_fired_rate == pytest.approx(1.0)


def test_run_eval_pivot_fired_rate_none_when_no_pivot_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Dataset with only IP cases (pivot_required=False) → pivot_fired_rate = None
    ip_only = [_TWO_CASES[1]]  # only the IP case
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path, ip_only))
    assert summary.pivot_fired_rate is None


def test_run_eval_verdict_accuracy_none_for_b1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # B1 has runner_supports_verdict=False → verdict_accuracy is always None.
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path))
    assert summary.verdict_accuracy is None
    assert all(c.verdict_accuracy is None for c in summary.cases)


def test_run_eval_empty_dataset_returns_zero_case_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dev_only = [{**_TWO_CASES[0], "split": "dev"}]
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)

    summary = run_eval(_write_dataset(tmp_path, dev_only), splits={"smoke"})

    assert summary.case_count == 0
    assert summary.cases == []
    assert summary.pipeline_success_rate == 0.0
    assert summary.mean_query_count == 0.0
    assert summary.mean_source_coverage == 0.0
    assert summary.pivot_fired_rate is None
    assert summary.mean_latency_ms is None


# ---------------------------------------------------------------------------
# File output
# ---------------------------------------------------------------------------


def test_run_eval_writes_json_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    out = tmp_path / "results"
    run_eval(_write_dataset(tmp_path), output_dir=out)
    json_files = list(out.glob("*.json"))
    assert len(json_files) == 1
    data = json.loads(json_files[0].read_text())
    assert data["runner"] == "b1"
    assert data["case_count"] == 2
    assert data["verdict_accuracy"] is None
    assert len(data["cases"]) == 2
    assert len(data["outputs"]) == 2
    assert data["outputs"][0]["report"]["schema_version"] == 1
    assert "report_kind" not in data["outputs"][0]["report"]


def test_run_eval_writes_csv_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    out = tmp_path / "results"
    run_eval(_write_dataset(tmp_path), output_dir=out)
    csv_files = list(out.glob("*.csv"))
    assert len(csv_files) == 1
    rows = csv_files[0].read_text(encoding="utf-8").splitlines()
    assert len(rows) == 3  # header + 2 data rows


def test_run_eval_no_output_without_output_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(RUNNERS, "b1", _fake_runner)
    results_dir = tmp_path / "results"
    run_eval(_write_dataset(tmp_path))  # output_dir=None
    # runner must not create the results directory when output_dir is not given
    assert not results_dir.exists()


# ---------------------------------------------------------------------------
# System runner end-to-end (T7b)
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_default_db")
def test_eval_runner_system(tmp_path: Path, mock_fetchers) -> None:
    dataset = tmp_path / "smoke.json"
    dataset.write_text(json.dumps([
        {"id": "s-001", "indicator": "example.com", "type": "domain", "split": "smoke",
         "label": "benign", "pivot_required": True,
         "expected_sources": ["dns", "whois"], "notes": ""},
        {"id": "s-002", "indicator": "8.8.8.8", "type": "ip", "split": "smoke",
         "label": "benign", "pivot_required": False,
         "expected_sources": ["dns", "whois"], "notes": ""},
    ]), encoding="utf-8")

    summary = run_eval(
        dataset_path=dataset,
        runner_name="system",
        splits={"smoke"},
        eval_db_url=f"sqlite:///{tmp_path}/eval.db",
    )

    assert summary.runner == "system"
    assert summary.case_count == 2
    assert summary.pipeline_success_rate == pytest.approx(1.0)
    # With context-only (dns+whois) sources, system returns verdict=unknown on every
    # decisive-gold case → verdict_accuracy=0.0 (abstention is a miss, D10).
    assert summary.verdict_accuracy == pytest.approx(0.0)
    assert summary.verdict_coverage == pytest.approx(0.0)


# ---------------------------------------------------------------------------
# B0 runner (T4)
# ---------------------------------------------------------------------------


def test_eval_runner_b0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeLLMResult:
        model = "fake-model"
        latency_ms = 1.0
        prompt_tokens = 1
        completion_tokens = 1

        def __init__(self) -> None:
            self.data = {
                "gaps": ["needs OSINT evidence"],
                "recommended_next": ["run_osint_enrichment"],
                "rationale": "single LLM call only",
            }

    monkeypatch.setattr(
        "app.baselines.b0.complete_json",
        lambda messages, **kw: _FakeLLMResult(),
    )

    dataset = tmp_path / "smoke.json"
    dataset.write_text(
        json.dumps([{
            "id": "b0-1", "indicator": "example.com", "type": "domain",
            "split": "smoke", "label": "benign",
            "pivot_required": False, "expected_sources": [], "notes": "",
        }]),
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
    assert summary.pipeline_success_rate == pytest.approx(1.0)
    assert summary.verdict_accuracy is None


# ---------------------------------------------------------------------------
# T7 — Three-runner consolidated checks
# ---------------------------------------------------------------------------


def test_eval_runner_has_three_runners() -> None:
    assert {"b0", "b1", "system"} <= set(RUNNERS)


@pytest.mark.usefixtures("no_default_db")
def test_eval_three_runner_smoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mock_fetchers
) -> None:
    dataset = tmp_path / "smoke.json"
    dataset.write_text(
        json.dumps([{
            "id": "s-1", "indicator": "example.com", "type": "domain",
            "split": "smoke", "label": "benign",
            "pivot_required": True, "expected_sources": ["dns", "whois"], "notes": "",
        }]),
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

    # Patch both import sites; app.core.llm patch is belt-and-suspenders.
    monkeypatch.setattr("app.baselines.b0.complete_json", fake_complete_json)
    monkeypatch.setattr("app.agents.reasoning.complete_json", fake_complete_json)

    summaries = [
        run_eval(
            dataset,
            runner_name=name,
            splits={"smoke"},
            eval_db_url=f"sqlite:///{tmp_path}/{name}.db",
        )
        for name in ("b0", "b1", "system")
    ]

    assert [s.runner for s in summaries] == ["b0", "b1", "system"]
    assert all(s.case_count == 1 for s in summaries)
    assert all(s.pipeline_success_rate == pytest.approx(1.0) for s in summaries)
    # b0 + b1: runner_supports_verdict=False → None. system: context-only → unknown → 0.0 (miss).
    b0_s, b1_s, sys_s = summaries
    assert b0_s.verdict_accuracy is None
    assert b1_s.verdict_accuracy is None
    assert sys_s.verdict_accuracy == pytest.approx(0.0)


# ---------------------------------------------------------------------------
# T5 — verdict_accuracy + verdict_coverage runner-level checks (D10)
# ---------------------------------------------------------------------------


def test_runner_supports_verdict_map() -> None:
    from eval.runner import RUNNER_SUPPORTS_VERDICT
    assert RUNNER_SUPPORTS_VERDICT.get("b0") is False
    assert RUNNER_SUPPORTS_VERDICT.get("b1") is False
    assert RUNNER_SUPPORTS_VERDICT.get("system") is True


def test_b0_runner_verdict_accuracy_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B0 has runner_supports_verdict=False → summary verdict_accuracy is always None."""
    monkeypatch.setitem(RUNNERS, "b0", _fake_runner)
    summary = run_eval(_write_dataset(tmp_path), runner_name="b0")
    assert summary.verdict_accuracy is None
    assert summary.verdict_coverage is None


def test_system_runner_verdict_coverage_is_float_or_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When system runner is patched with a fake, verdict_coverage is float | None."""
    def _fake_system(indicator: str, store: object = None) -> InvestigationResult:
        r = _domain_result(indicator)
        return InvestigationResult(
            id=r.id, indicator=r.indicator, type=r.type, status=r.status,
            evidence=r.evidence, logs=r.logs, verdict="unknown",
        )
    monkeypatch.setitem(RUNNERS, "system", _fake_system)
    summary = run_eval(_write_dataset(tmp_path), runner_name="system")
    # Both cases have label="benign" (decisive gold), system predicts "unknown" → miss → 0.0
    assert summary.verdict_accuracy == pytest.approx(0.0)
    assert summary.verdict_coverage == pytest.approx(0.0)


@pytest.mark.usefixtures("no_default_db")
def test_eval_path_scores_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2-4: prove the eval path produces non-zero accuracy with a decisive verdict.

    On the real dns/whois-only registry, system returns verdict=unknown → accuracy=0.0.
    This test injects a fake system runner that returns verdict=benign to prove the
    metric computation path works end-to-end (not a detection quality claim).
    """
    from app.models import ReportContent, RiskLevel, Verdict as V

    def _fake_system_benign(indicator: str, store: object = None) -> InvestigationResult:
        report = ReportContent(
            verdict=V.benign, confidence=0.9, risk_score=0.1,
            risk_level=RiskLevel.low, risk_factors=[], evidence_claims=[],
            evidence_refs=[], gaps=[], recommended_actions=[],
            rationale="mocked benign",
        )
        return InvestigationResult(
            id="mock-inv", indicator=indicator, type=IndicatorType.domain,
            status=InvestigationStatus.completed, evidence=[], logs=[],
            verdict="benign", confidence=0.9, risk_score=0.1, risk_level="low",
            report=report,
        )

    monkeypatch.setitem(RUNNERS, "system", _fake_system_benign)

    dataset = tmp_path / "one_benign.json"
    dataset.write_text(
        json.dumps([{
            "id": "mock-001", "indicator": "example.com", "type": "domain",
            "split": "smoke", "label": "benign",
            "pivot_required": False, "expected_sources": [], "notes": "",
        }]),
        encoding="utf-8",
    )

    summary = run_eval(
        dataset_path=dataset,
        runner_name="system",
        splits={"smoke"},
        eval_db_url=f"sqlite:///{tmp_path}/e.db",
    )

    assert summary.verdict_accuracy == pytest.approx(1.0)
    assert summary.verdict_coverage == pytest.approx(1.0)
    # Calibration raw material present
    case = summary.cases[0]
    assert case.risk_score == pytest.approx(0.1)
    assert case.confidence == pytest.approx(0.9)


def test_system_runner_crash_on_decisive_gold_counts_as_zero_accuracy_and_zero_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1 fix: a system crash on a decisive-gold case is a miss, not a silent exclusion.

    If the runner raises, the case must still count in the accuracy denominator as 0.0
    so that a broken system cannot game the metric by crashing on hard cases.
    """
    def _crashing_system(indicator: str, store: object = None) -> InvestigationResult:
        raise RuntimeError("simulated crash")

    monkeypatch.setitem(RUNNERS, "system", _crashing_system)

    dataset = tmp_path / "crash.json"
    dataset.write_text(
        json.dumps([{
            "id": "crash-001", "indicator": "evil.com", "type": "domain",
            "split": "smoke", "label": "malicious",
            "pivot_required": False, "expected_sources": [], "notes": "",
        }]),
        encoding="utf-8",
    )

    summary = run_eval(
        dataset_path=dataset,
        runner_name="system",
        splits={"smoke"},
        eval_db_url=f"sqlite:///{tmp_path}/crash.db",
    )

    assert summary.pipeline_success_rate == pytest.approx(0.0)
    # decisive gold + crash → miss (0.0), NOT excluded from denominator
    assert summary.verdict_accuracy == pytest.approx(0.0)
    assert summary.verdict_coverage == pytest.approx(0.0)
    assert summary.cases[0].verdict_accuracy == pytest.approx(0.0)
    assert summary.cases[0].error == "simulated crash"


def test_formal_holdout_rejects_live_unfrozen_osint(tmp_path: Path) -> None:
    dataset = tmp_path / "holdout.json"
    dataset.write_text(
        json.dumps([{
            "id": "h-001", "indicator": "example.com", "type": "domain",
            "split": "holdout", "label": "benign", "pivot_required": False,
            "expected_sources": [], "notes": "",
        }]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="requires --snapshot"):
        run_eval(dataset, runner_name="b1", splits={"holdout"})
