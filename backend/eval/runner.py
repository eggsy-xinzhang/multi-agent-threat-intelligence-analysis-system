"""Eval runner for OSINT agent baselines.

Usage (from backend/):
    uv run python -m eval.runner --dataset eval/data/smoke.json --runner b0
    uv run python -m eval.runner --dataset eval/data/smoke.json --runner b1
    uv run python -m eval.runner --dataset eval/data/smoke.json --runner system

Runner registry (as of L3):
    b0     — run_single_llm_baseline: single LLM call over the raw indicator, no OSINT fetch
    b1     — run_fixed_pipeline: multi-source fixed pipeline (B1 frozen baseline)
    system — run_supervisor_system: full LangGraph supervisor loop
"""

from __future__ import annotations

import argparse
import csv
import json
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from dotenv import load_dotenv

load_dotenv()

from app.agents.graph import run_supervisor_system
from app.baselines.b0 import run_single_llm_baseline
from app.models import IndicatorType, InvestigationResult
from app.osint.registry import SourceRegistry
from app.service import run_fixed_pipeline
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore
from eval.dataset import DatasetCase, load_dataset
from eval.metrics import CaseMetrics, compute_case_metrics

RUNNERS: dict[str, Callable[..., InvestigationResult]] = {
    "b0": run_single_llm_baseline,       # added in L2b
    "b1": run_fixed_pipeline,
    "system": run_supervisor_system,
}

# D10: runner-level verdict support flag. Decided here, never inferred from result.verdict.
# b0/b1 never emit a verdict; system does after L3.
RUNNER_SUPPORTS_VERDICT: dict[str, bool] = {
    "b0": False,
    "b1": False,
    "system": True,
}

_DATASET_DEFAULT = Path(__file__).parent / "data" / "smoke.json"
# Default eval DB — never writes to backend/osint.db.
EVAL_DB_DEFAULT = Path(__file__).parent / "results" / "eval_runs.db"

_registry = SourceRegistry()


@dataclass
class EvalSummary:
    runner: str
    dataset_path: str
    splits_used: list[str]
    case_count: int
    cases: list[CaseMetrics]
    pipeline_success_rate: float
    mean_query_count: float
    mean_source_coverage: float
    pivot_fired_rate: float | None  # None when no pivot_required cases in dataset
    mean_latency_ms: float | None
    verdict_accuracy: float | None  # mean over decisive-gold cases; None for b0/b1 or no decisive
    verdict_coverage: float | None  # non-unknown predictions / decisive-gold; None for b0/b1


def run_eval(
    dataset_path: Path | str = _DATASET_DEFAULT,
    runner_name: str = "b1",
    splits: set[str] | None = None,
    output_dir: Path | None = None,
    eval_db_url: str | None = None,
) -> EvalSummary:
    """Run evaluation over dataset cases and return an EvalSummary.

    Args:
        dataset_path: Path to a JSON dataset file. Defaults to smoke.json.
        runner_name: Key in RUNNERS. Raises ValueError if not registered.
        splits: Split filter forwarded to load_dataset. None → {"smoke"}.
        output_dir: If set, writes {runner}_{timestamp}.json and .csv here.
        eval_db_url: SQLAlchemy URL for the eval DB. Defaults to EVAL_DB_DEFAULT
            (never writes to backend/osint.db).
    """
    if runner_name not in RUNNERS:
        raise ValueError(
            f"runner {runner_name!r} not registered; available: {sorted(RUNNERS)}"
        )
    runner_fn = RUNNERS[runner_name]
    supports_verdict = RUNNER_SUPPORTS_VERDICT.get(runner_name, False)
    actual_splits = splits if splits is not None else {"smoke"}

    if eval_db_url is None:
        EVAL_DB_DEFAULT.parent.mkdir(parents=True, exist_ok=True)
    engine = build_engine(eval_db_url or f"sqlite:///{EVAL_DB_DEFAULT}")
    session_factory = make_session_factory(engine)

    cases_data = load_dataset(dataset_path, splits=splits)
    case_metrics = [
        _run_one_case(
            case, runner_fn, session_factory,
            runner_supports_verdict=supports_verdict,
        )
        for case in cases_data
    ]

    summary = _build_summary(
        runner=runner_name,
        dataset_path=str(dataset_path),
        splits_used=sorted(actual_splits),
        cases=case_metrics,
        runner_supports_verdict=supports_verdict,
    )

    if output_dir is not None:
        _write_output(summary, Path(output_dir))

    return summary


def _coverage_denominator(
    indicator_type_str: str, result: InvestigationResult | None
) -> int:
    """Callable-source count for the coverage DENOMINATOR, expanded to cover local pivot.

    Uses `is_callable`, not raw `enabled`: a key-gated source enabled without its key
    (e.g. abuseipdb/virustotal in a keyless run) is not reachable, so counting it would
    inflate the denominator and break the 0..1 invariant (the D5 bug).

    The numerator (distinct reached sources) can include IP-only sources such as AbuseIPDB
    queried after a domain→IP local pivot. Counting only the PRIMARY indicator type's sources
    then pushes coverage above 1.0 (the >100% seen on pivoted domain cases). So when the run
    locally pivoted (any evidence carries derived_from), expand the denominator to the UNION of
    callable sources over the primary type AND the pivot target type. Local pivot is domain→IP
    (the Executor's only pivot), so the expansion target is IndicatorType.ip. Union, not sum, so
    a source callable for both types (e.g. otx) is counted once.
    """
    types = {IndicatorType(indicator_type_str)}
    if result is not None and any(ev.derived_from for ev in result.evidence):
        types.add(IndicatorType.ip)
    callable_sources = {
        s
        for t in types
        for s in _registry.plan_for(t).sources
        if _registry.config_for(s).is_callable()
    }
    return len(callable_sources)


def _run_one_case(
    case: DatasetCase,
    runner_fn: Callable[..., InvestigationResult],
    session_factory: Callable,
    runner_supports_verdict: bool = False,
) -> CaseMetrics:
    error: str | None = None
    result: InvestigationResult | None = None
    start = time.monotonic()
    session = session_factory()
    store = SqliteStore(session)
    try:
        result = runner_fn(case["indicator"], store=store)
    except Exception as exc:
        error = str(exc)
    finally:
        session.close()
    latency_ms = (time.monotonic() - start) * 1000
    # Denominator computed AFTER the run: it depends on whether a local pivot fired.
    enabled_source_count = _coverage_denominator(case["type"], result)
    return compute_case_metrics(
        result, case, enabled_source_count, error=error, latency_ms=latency_ms,
        runner_supports_verdict=runner_supports_verdict,
    )


def _build_summary(
    runner: str,
    dataset_path: str,
    splits_used: list[str],
    cases: list[CaseMetrics],
    runner_supports_verdict: bool = False,
) -> EvalSummary:
    n = len(cases)
    if n == 0:
        return EvalSummary(
            runner=runner,
            dataset_path=dataset_path,
            splits_used=splits_used,
            case_count=0,
            cases=[],
            pipeline_success_rate=0.0,
            mean_query_count=0.0,
            mean_source_coverage=0.0,
            pivot_fired_rate=None,
            mean_latency_ms=None,
            verdict_accuracy=None,
            verdict_coverage=None,
        )

    pipeline_success_rate = sum(1 for c in cases if c.pipeline_success) / n
    mean_query_count = sum(c.query_count for c in cases) / n
    mean_source_coverage = sum(c.source_coverage for c in cases) / n

    pivot_cases = [c for c in cases if c.pivot_fired is not None]
    pivot_fired_rate: float | None = (
        sum(1 for c in pivot_cases if c.pivot_fired is True) / len(pivot_cases)
        if pivot_cases
        else None
    )

    timed = [c.latency_ms for c in cases if c.latency_ms is not None]
    mean_latency_ms: float | None = sum(timed) / len(timed) if timed else None

    # D10 verdict accuracy + coverage (system runner only)
    verdict_accuracy: float | None = None
    verdict_coverage: float | None = None
    if runner_supports_verdict:
        scored = [c for c in cases if c.verdict_accuracy is not None]
        verdict_accuracy = sum(c.verdict_accuracy for c in scored) / len(scored) if scored else None  # type: ignore[arg-type]
        # verdict_coverage = fraction of decisive-gold cases with a non-unknown prediction
        decisive_cases = [
            c for c in cases
            if c.verdict_accuracy is not None  # decisive gold only
        ]
        if decisive_cases:
            non_abstaining = sum(
                1 for c in decisive_cases
                if c.predicted_verdict is not None and c.predicted_verdict != "unknown"
            )
            verdict_coverage = non_abstaining / len(decisive_cases)
        else:
            verdict_coverage = None

    return EvalSummary(
        runner=runner,
        dataset_path=dataset_path,
        splits_used=splits_used,
        case_count=n,
        cases=cases,
        pipeline_success_rate=pipeline_success_rate,
        mean_query_count=mean_query_count,
        mean_source_coverage=mean_source_coverage,
        pivot_fired_rate=pivot_fired_rate,
        mean_latency_ms=mean_latency_ms,
        verdict_accuracy=verdict_accuracy,
        verdict_coverage=verdict_coverage,
    )


def _write_output(summary: EvalSummary, output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    stem = f"{summary.runner}_{ts}"

    json_path = output_dir / f"{stem}.json"
    json_path.write_text(
        json.dumps(asdict(summary), indent=2, default=str), encoding="utf-8"
    )

    csv_path = output_dir / f"{stem}.csv"
    if summary.cases:
        fieldnames = list(asdict(summary.cases[0]).keys())
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for c in summary.cases:
                writer.writerow(asdict(c))
    else:
        csv_path.write_text("", encoding="utf-8")

    return json_path, csv_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run OSINT eval over a smoke/dev dataset.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--dataset", type=Path, default=_DATASET_DEFAULT,
        help="dataset JSON file",
    )
    parser.add_argument(
        "--runner", default="b1", choices=sorted(RUNNERS),
        help="runner to use",
    )
    parser.add_argument(
        "--splits", default="smoke",
        help="comma-separated split names (default: smoke)",
    )
    parser.add_argument(
        "--output", type=Path, default=None,
        help="output directory for JSON/CSV results",
    )
    parser.add_argument(
        "--eval-db", default=None,
        help="SQLAlchemy URL for the eval DB (default: eval/results/eval_runs.db)",
    )
    args = parser.parse_args()

    splits = {s.strip() for s in args.splits.split(",")}
    summary = run_eval(
        dataset_path=args.dataset,
        runner_name=args.runner,
        splits=splits,
        output_dir=args.output,
        eval_db_url=args.eval_db,
    )

    print(f"\n=== Eval: {summary.runner}  |  {summary.case_count} cases  |  splits={summary.splits_used} ===")
    print(f"  pipeline_success_rate : {summary.pipeline_success_rate:.1%}")
    print(f"  mean_query_count      : {summary.mean_query_count:.1f}")
    print(f"  mean_source_coverage  : {summary.mean_source_coverage:.1%}")
    if summary.pivot_fired_rate is not None:
        print(f"  pivot_fired_rate      : {summary.pivot_fired_rate:.1%}")
    if summary.mean_latency_ms is not None:
        print(f"  mean_latency_ms       : {summary.mean_latency_ms:.0f} ms")
    if summary.verdict_accuracy is not None:
        print(f"  verdict_accuracy      : {summary.verdict_accuracy:.1%}")
    elif RUNNER_SUPPORTS_VERDICT.get(summary.runner, False):
        print(f"  verdict_accuracy      : null (no decisive-gold cases in dataset)")
    else:
        print(f"  verdict_accuracy      : null (runner does not support verdict)")
    if summary.verdict_coverage is not None:
        print(f"  verdict_coverage      : {summary.verdict_coverage:.1%}")
    else:
        print(f"  verdict_coverage      : null")
    if args.output:
        print(f"  results written to    : {args.output}/")


if __name__ == "__main__":
    main()
