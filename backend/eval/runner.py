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

# Environment variables must be loaded before importing modules that initialize config.
# ruff: noqa: E402

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import time
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv

load_dotenv()

from app.agents.graph import run_supervisor_system
from app.baselines.b0 import run_single_llm_baseline
from app.models import IndicatorType, InvestigationResult
from app.osint.registry import SourceRegistry
from app.osint.reliability import strict_replay
from app.service import run_fixed_pipeline
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore
from eval.dataset import DatasetCase, load_dataset
from eval.metrics import CaseMetrics, compute_case_metrics
from eval.snapshot import import_snapshot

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
    outputs: list[EvalCaseOutput]
    run_manifest: dict[str, Any]


@dataclass
class EvalCaseOutput:
    """Sanitized per-case output retained for blinded expert review.

    Metrics stay in CaseMetrics. This artifact preserves what an analyst would see
    without exposing agent traces, runner identity inside the report body, or DB rows.
    """

    case_id: str
    indicator: str
    indicator_type: str
    split: str
    gold_label: str
    runner: str
    status: str
    error: str | None
    report: dict[str, Any]
    case_metadata: dict[str, Any]


def run_eval(
    dataset_path: Path | str = _DATASET_DEFAULT,
    runner_name: str = "b1",
    splits: set[str] | None = None,
    output_dir: Path | None = None,
    eval_db_url: str | None = None,
    snapshot_path: Path | None = None,
    require_clean: bool = False,
    model_freeze_id: str | None = None,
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
    active_db_url = eval_db_url or f"sqlite:///{EVAL_DB_DEFAULT}"
    cases_data = load_dataset(dataset_path, splits=splits)
    run_manifest = _build_run_manifest(
        Path(dataset_path), runner_name, snapshot_path=snapshot_path,
        model_freeze_id=model_freeze_id,
    )
    formal_holdout = "holdout" in actual_splits
    if formal_holdout and snapshot_path is None:
        raise ValueError("formal holdout requires --snapshot strict offline replay")
    if formal_holdout and not model_freeze_id:
        raise ValueError("formal holdout requires a non-empty --model-freeze-id")
    unresolved = [
        case["id"] for case in cases_data
        if case["label"] == "unknown" or bool(dict(case).get("requires_expert_label"))
    ]
    if formal_holdout and unresolved:
        raise ValueError(
            "formal holdout contains unresolved expert labels: "
            f"{len(unresolved)} case(s)"
        )
    if (require_clean or formal_holdout) and run_manifest["git"]["dirty"]:
        raise ValueError("formal evaluation requires a clean git worktree")
    if snapshot_path is not None:
        run_manifest["snapshot_import"] = import_snapshot(active_db_url, snapshot_path)
    engine = build_engine(active_db_url)
    session_factory = make_session_factory(engine)

    replay_context = strict_replay() if snapshot_path is not None else nullcontext()
    with replay_context:
        case_runs = [
            _run_one_case(
                case, runner_fn, session_factory, runner_name=runner_name,
                runner_supports_verdict=supports_verdict,
            )
            for case in cases_data
        ]
    case_metrics = [metric for metric, _ in case_runs]
    case_outputs = [output for _, output in case_runs]

    summary = _build_summary(
        runner=runner_name,
        dataset_path=str(dataset_path),
        splits_used=sorted(actual_splits),
        cases=case_metrics,
        outputs=case_outputs,
        run_manifest=run_manifest,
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
    runner_name: str,
    runner_supports_verdict: bool = False,
) -> tuple[CaseMetrics, EvalCaseOutput]:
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
    metric = compute_case_metrics(
        result, case, enabled_source_count, error=error, latency_ms=latency_ms,
        runner_supports_verdict=runner_supports_verdict,
    )
    output = _build_case_output(case, runner_name, result, error)
    return metric, output


def _build_case_output(
    case: DatasetCase,
    runner_name: str,
    result: InvestigationResult | None,
    error: str | None,
) -> EvalCaseOutput:
    """Create one stable, runner-neutral report view for expert evaluation."""
    if result is None:
        return EvalCaseOutput(
            case_id=case["id"], indicator=case["indicator"],
            indicator_type=case["type"], split=case["split"],
            gold_label=case["label"], runner=runner_name, status="failed",
            error=error, report=_empty_report(),
            case_metadata=_case_metadata(case),
        )

    evidence = [
        {
            "source": item.source.value,
            "verdict": item.verdict.value,
            "normalized": item.normalized,
            "error": item.error,
            "derived_from": item.derived_from,
        }
        for item in result.evidence
    ]
    if result.report is not None:
        content = result.report
        report: dict[str, Any] = {
            "schema_version": 1,
            "verdict": content.verdict.value,
            "confidence": content.confidence,
            "risk_score": content.risk_score,
            "risk_level": content.risk_level.value,
            "summary": content.rationale,
            "claims": [claim.model_dump(mode="json") for claim in content.evidence_claims],
            "gaps": content.gaps,
            "recommendations": content.recommended_actions,
            "evidence": evidence,
        }
    elif runner_name == "b0":
        output: dict[str, Any] = {}
        for log in result.logs:
            if log.component == "b0" and log.action == "llm_baseline":
                try:
                    detail = json.loads(log.detail)
                    candidate = detail.get("output", {})
                    if isinstance(candidate, dict):
                        output = candidate
                except (json.JSONDecodeError, AttributeError):
                    pass
                break
        report = {
            "schema_version": 1,
            "verdict": None,
            "confidence": None,
            "risk_score": None,
            "risk_level": None,
            "summary": str(output.get("rationale", "")),
            "claims": [],
            "gaps": output.get("gaps", []),
            "recommendations": output.get("recommended_next", []),
            "evidence": [],
        }
    else:
        report = {
            "schema_version": 1,
            "verdict": None,
            "confidence": None,
            "risk_score": None,
            "risk_level": None,
            "summary": "",
            "claims": [],
            "gaps": [],
            "recommendations": [],
            "evidence": evidence,
        }

    return EvalCaseOutput(
        case_id=case["id"], indicator=case["indicator"],
        indicator_type=case["type"], split=case["split"],
        gold_label=case["label"], runner=runner_name,
        status=result.status.value, error=error, report=report,
        case_metadata=_case_metadata(case),
    )


def _empty_report() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "verdict": None,
        "confidence": None,
        "risk_score": None,
        "risk_level": None,
        "summary": "",
        "claims": [],
        "gaps": [],
        "recommendations": [],
        "evidence": [],
    }


def _case_metadata(case: DatasetCase) -> dict[str, Any]:
    keys = (
        "evaluation_role", "scenarios", "detectors", "temporal_context",
        "attack_phases", "occurrence_count", "attack_window_occurrences",
        "background_occurrences", "source_paths", "role_counts",
        "provenance_samples", "adjudicated_reference", "label_evidence",
        "requires_expert_label",
    )
    raw_case: dict[str, Any] = dict(case)
    return {key: raw_case[key] for key in keys if key in raw_case}


def _build_summary(
    runner: str,
    dataset_path: str,
    splits_used: list[str],
    cases: list[CaseMetrics],
    outputs: list[EvalCaseOutput],
    run_manifest: dict[str, Any],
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
            outputs=outputs,
            run_manifest=run_manifest,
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
        outputs=outputs,
        run_manifest=run_manifest,
    )


def _sha256_file(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def _sha256_python_tree(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        if "results" in path.parts:
            continue
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _build_run_manifest(
    dataset_path: Path,
    runner_name: str,
    *,
    snapshot_path: Path | None,
    model_freeze_id: str | None,
) -> dict[str, Any]:
    backend_root = Path(__file__).parents[1]
    repo_root = backend_root.parent
    git_sha: str | None = None
    dirty: bool | None = None
    try:
        git_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=repo_root, check=True,
            capture_output=True, text=True,
        ).stdout.strip()
        dirty = bool(subprocess.run(
            ["git", "status", "--porcelain"], cwd=repo_root, check=True,
            capture_output=True, text=True,
        ).stdout.strip())
    except (OSError, subprocess.CalledProcessError):
        pass
    return {
        "schema_version": 1,
        "runner": runner_name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "path": str(dataset_path),
            "sha256": _sha256_file(dataset_path),
        },
        "configuration": {
            "model_freeze_id": model_freeze_id,
            "config_yaml_sha256": _sha256_file(backend_root / "config.yaml"),
            "sources_yaml_sha256": _sha256_file(
                backend_root / "app" / "osint" / "sources.yaml"
            ),
            "python_tree_sha256": _sha256_python_tree(backend_root),
        },
        "snapshot": {
            "strict_replay": snapshot_path is not None,
            "path": str(snapshot_path) if snapshot_path is not None else None,
            "sha256": _sha256_file(snapshot_path) if snapshot_path is not None else None,
        },
        "git": {"commit": git_sha, "dirty": dirty},
    }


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
        description="Run OSINT eval over a smoke/dev/holdout dataset.",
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
    parser.add_argument(
        "--snapshot", type=Path, default=None,
        help="sealed cache snapshot; enables strict offline replay with no live fallback",
    )
    parser.add_argument(
        "--require-clean", action="store_true",
        help="reject the run when the git worktree has uncommitted changes",
    )
    parser.add_argument(
        "--model-freeze-id", default=None,
        help="pre-registered model/decoding selection ID; mandatory for holdout",
    )
    args = parser.parse_args()

    splits = {s.strip() for s in args.splits.split(",")}
    summary = run_eval(
        dataset_path=args.dataset,
        runner_name=args.runner,
        splits=splits,
        output_dir=args.output,
        eval_db_url=args.eval_db,
        snapshot_path=args.snapshot,
        require_clean=args.require_clean,
        model_freeze_id=args.model_freeze_id,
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
        print("  verdict_accuracy      : null (no decisive-gold cases in dataset)")
    else:
        print("  verdict_accuracy      : null (runner does not support verdict)")
    if summary.verdict_coverage is not None:
        print(f"  verdict_coverage      : {summary.verdict_coverage:.1%}")
    else:
        print("  verdict_coverage      : null")
    if args.output:
        print(f"  results written to    : {args.output}/")


if __name__ == "__main__":
    main()
