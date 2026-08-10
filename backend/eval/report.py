"""Aggregate a runner's per-case metrics into a business-readable eval report.

Added 2026-07-02. This is a pure aggregation layer over eval.metrics.CaseMetrics:
per-case facts are computed once in eval.metrics; nothing here re-scores a case or
touches the agent main chain, the DB, or the network.

Five metric groups (see docs/评测指标说明.md):
    1. verdict   — accuracy / precision / recall / FPR / confusion matrix
    2. grounding — invalid-ref rate, grounding-fallback rate, claim counts
    3. stop      — stop_reason distribution, iteration depth
    4. cost      — latency + token totals
    5. audit     — trace completeness and evidence-reference correctness

CLI:
    uv run python -m eval.report --input eval/results/dev_system_fresh/system_XXXX.json
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import fields
from pathlib import Path
from typing import Any

from eval.metrics import CaseMetrics

_DECISIVE = {"malicious", "suspicious", "benign"}
_ADVERSE = {"malicious", "suspicious"}  # positive class: analyst-attention-worthy
_MATRIX_LABELS = ["malicious", "suspicious", "benign", "unknown"]


# ---------------------------------------------------------------------------
# small stats helpers (no numpy)
# ---------------------------------------------------------------------------
def _mean(xs: list[float]) -> float | None:
    return sum(xs) / len(xs) if xs else None


def _median(xs: list[float]) -> float | None:
    if not xs:
        return None
    s = sorted(xs)
    n = len(s)
    mid = n // 2
    return s[mid] if n % 2 else (s[mid - 1] + s[mid]) / 2


def _percentile(xs: list[float], pct: float) -> float | None:
    if not xs:
        return None
    s = sorted(xs)
    k = max(0, min(len(s) - 1, round((pct / 100) * (len(s) - 1))))
    return s[k]


# ---------------------------------------------------------------------------
# group 1: verdict correctness (adverse-positive binary + 3-class matrix)
# ---------------------------------------------------------------------------
def aggregate_verdict(cases: list[CaseMetrics]) -> dict[str, Any]:
    """Verdict metrics over decisive-gold cases only (gold != unknown).

    positive = predicted in {malicious, suspicious}; negative = benign.
    Abstention (predicted None/unknown) on decisive gold is a miss, never excluded.
    """
    decisive = [c for c in cases if c.gold_label in _DECISIVE]
    if not decisive:
        return {"decisive_count": 0, "note": "no decisive-gold cases in dataset"}

    matrix = {g: {p: 0 for p in _MATRIX_LABELS} for g in ("malicious", "suspicious", "benign")}
    tp = fp = tn = fn = 0
    non_abstaining = 0
    correct = 0

    for c in decisive:
        pred = c.predicted_verdict or "unknown"
        if pred not in _MATRIX_LABELS:
            pred = "unknown"
        matrix[c.gold_label][pred] += 1
        if pred != "unknown":
            non_abstaining += 1
        if pred == c.gold_label:
            correct += 1

        gold_pos = c.gold_label in _ADVERSE
        pred_pos = pred in _ADVERSE
        if gold_pos and pred_pos:
            tp += 1
        elif c.gold_label == "benign" and pred_pos:
            fp += 1
        elif c.gold_label == "benign" and pred == "benign":
            tn += 1
        elif gold_pos and not pred_pos:  # predicted benign / unknown / None
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    fpr = fp / (fp + tn) if (fp + tn) > 0 else None

    return {
        "decisive_count": len(decisive),
        "accuracy": correct / len(decisive),
        "verdict_coverage": non_abstaining / len(decisive),
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "counts": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},  # raw — n is small, see the counts
        "confusion_matrix": matrix,
    }


# ---------------------------------------------------------------------------
# group 2: grounding / no-hallucination
# ---------------------------------------------------------------------------
def aggregate_grounding(cases: list[CaseMetrics]) -> dict[str, Any]:
    n = len(cases)
    reported = [c for c in cases if c.report_present]
    total_claims = sum((c.claim_count or 0) for c in reported)
    invalid = sum((c.invalid_ref_count or 0) for c in reported)
    empty = sum((c.empty_ref_claim_count or 0) for c in reported)
    grounding_errors = invalid + empty
    fallback_total = sum(c.grounding_fallback_count for c in cases)
    cases_with_fallback = sum(1 for c in cases if c.grounding_fallback_count > 0)

    return {
        "report_present_rate": (len(reported) / n) if n else None,
        "total_claims": total_claims,
        "mean_claim_count": (total_claims / len(reported)) if reported else None,
        "invalid_ref_count": invalid,
        "empty_ref_claim_count": empty,
        "grounding_error_count": grounding_errors,
        # per-claim error rate — target 0.0
        "grounding_error_rate": (grounding_errors / total_claims) if total_claims else None,
        "grounding_fallback_total": fallback_total,
        "grounding_fallback_case_rate": (cases_with_fallback / n) if n else None,
    }


# ---------------------------------------------------------------------------
# group 3: adaptive stop
# ---------------------------------------------------------------------------
def aggregate_stop(cases: list[CaseMetrics]) -> dict[str, Any]:
    n = len(cases)
    dist = Counter(c.stop_reason or "none" for c in cases)
    iters = [float(c.iterations) for c in cases if c.iterations is not None]
    return {
        "stop_reason_counts": dict(dist),
        "stop_reason_rates": {k: v / n for k, v in dist.items()} if n else {},
        "mean_iterations": _mean(iters),
        "median_iterations": _median(iters),
        "max_iterations": max(iters) if iters else None,
    }


# ---------------------------------------------------------------------------
# group 4: cost & latency
# ---------------------------------------------------------------------------
def aggregate_cost(cases: list[CaseMetrics]) -> dict[str, Any]:
    lat = [c.latency_ms for c in cases if c.latency_ms is not None]
    toks = [float(c.total_tokens) for c in cases if c.total_tokens is not None]
    prompts = [float(c.prompt_tokens) for c in cases if c.prompt_tokens is not None]
    comps = [float(c.completion_tokens) for c in cases if c.completion_tokens is not None]
    queries = [float(c.query_count) for c in cases]
    successful_evidence = [float(c.successful_evidence_count) for c in cases]
    failed_queries = [float(c.failed_query_count) for c in cases]
    yields = [c.evidence_yield for c in cases]
    strategic_pivots = [float(c.strategic_pivot_count) for c in cases]
    return {
        "mean_latency_ms": _mean(lat),
        "median_latency_ms": _median(lat),
        "p95_latency_ms": _percentile(lat, 95),
        "max_latency_ms": max(lat) if lat else None,
        "mean_query_count": _mean(queries),
        # T13 vs B1 comparison axes: evidence gained, calls that returned errors, and
        # evidence per actual source call. These remain raw descriptive metrics; whether
        # the extra evidence improves correctness is answered by verdict metrics.
        "mean_successful_evidence_count": _mean(successful_evidence),
        "mean_failed_query_count": _mean(failed_queries),
        "mean_evidence_yield": _mean(yields),
        "mean_strategic_pivot_count": _mean(strategic_pivots),
        "token_cases": len(toks),  # how many cases actually reported token usage
        "mean_total_tokens": _mean(toks),
        "sum_total_tokens": int(sum(toks)) if toks else None,
        "mean_prompt_tokens": _mean(prompts),
        "mean_completion_tokens": _mean(comps),
    }


def aggregate_source_reliability(cases: list[CaseMetrics]) -> dict[str, Any]:
    """Aggregate explicit external-source outcomes without folding outages into negatives."""
    attempts = sum(case.source_attempt_count for case in cases)
    live = sum(case.live_success_count for case in cases)
    fresh_cache = sum(case.fresh_cache_count for case in cases)
    stale = sum(case.stale_cache_count for case in cases)
    unavailable = sum(case.unavailable_attempt_count for case in cases)
    source_latencies = [
        case.mean_source_latency_ms
        for case in cases
        if case.mean_source_latency_ms is not None
    ]
    return {
        "attempt_count": attempts,
        "live_success_count": live,
        "fresh_cache_count": fresh_cache,
        "stale_fallback_count": stale,
        "unavailable_attempt_count": unavailable,
        "retry_recovery_count": sum(case.retry_recovery_count for case in cases),
        "answer_rate": (live + fresh_cache) / attempts if attempts else None,
        "degraded_rate": stale / attempts if attempts else None,
        "unavailable_rate": unavailable / attempts if attempts else None,
        "mean_source_latency_ms": _mean(source_latencies),
    }


# ---------------------------------------------------------------------------
# group 5: formal auditability / observability
# ---------------------------------------------------------------------------
def aggregate_auditability(cases: list[CaseMetrics]) -> dict[str, Any]:
    measured = [case for case in cases if case.audit_complete is not None]
    scores = [case.audit_score for case in measured if case.audit_score is not None]
    check_names = sorted({name for case in measured for name in case.audit_checks})
    check_pass_rates = {
        name: (
            sum(1 for case in measured if case.audit_checks.get(name) is True)
            / sum(1 for case in measured if name in case.audit_checks)
        )
        for name in check_names
        if any(name in case.audit_checks for case in measured)
    }
    return {
        "measured_case_count": len(measured),
        "complete_case_count": sum(case.audit_complete is True for case in measured),
        "complete_rate": (
            sum(case.audit_complete is True for case in measured) / len(measured)
            if measured else None
        ),
        "mean_audit_score": _mean([float(score) for score in scores]),
        "total_broken_links": sum(case.audit_issue_count or 0 for case in measured),
        "check_pass_rates": check_pass_rates,
    }


# ---------------------------------------------------------------------------
# assemble
# ---------------------------------------------------------------------------
def build_report(
    cases: list[CaseMetrics], runner: str, dataset_path: str
) -> dict[str, Any]:
    errors = [
        {"case_id": c.case_id, "indicator": c.indicator, "error": c.error}
        for c in cases
        if not c.pipeline_success
    ]
    return {
        "runner": runner,
        "dataset_path": dataset_path,
        "case_count": len(cases),
        "splits": sorted({c.split for c in cases}),
        "pipeline_success_rate": (
            sum(1 for c in cases if c.pipeline_success) / len(cases) if cases else None
        ),
        "verdict_metrics": aggregate_verdict(cases),
        "grounding_metrics": aggregate_grounding(cases),
        "stop_metrics": aggregate_stop(cases),
        "cost_metrics": aggregate_cost(cases),
        "source_reliability_metrics": aggregate_source_reliability(cases),
        "auditability_metrics": aggregate_auditability(cases),
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# I/O — load an existing runner JSON, tolerant of older field sets
# ---------------------------------------------------------------------------
def load_cases_from_runner_json(path: Path) -> tuple[list[CaseMetrics], str, str]:
    """Rebuild CaseMetrics from a runner {runner}_{ts}.json file.

    Tolerant of JSONs written before 2026-07-02 (missing the new fields): unknown
    keys are dropped and absent keys fall back to CaseMetrics defaults, so those
    reports simply show null for the newer metrics rather than crashing.
    """
    payload = json.loads(path.read_text(encoding="utf-8"))
    valid_names = {f.name for f in fields(CaseMetrics)}
    cases = [
        CaseMetrics(**{k: v for k, v in row.items() if k in valid_names})
        for row in payload.get("cases", [])
    ]
    return cases, payload.get("runner", "unknown"), payload.get("dataset_path", "unknown")


def _fmt(x: Any) -> str:
    if x is None:
        return "null"
    if isinstance(x, float):
        return f"{x:.3f}"
    return str(x)


def render_markdown(report: dict[str, Any]) -> str:
    v = report["verdict_metrics"]
    g = report["grounding_metrics"]
    s = report["stop_metrics"]
    c = report["cost_metrics"]
    a = report["auditability_metrics"]
    lines: list[str] = []
    lines.append("# Eval Report")
    lines.append("")
    splits = report.get("splits", ["unknown"])
    if splits == ["holdout"]:
        lines.append("> independent holdout run. `unknown` gold is excluded from verdict metrics.")
    elif "dev" in splits:
        lines.append("> development-set run, NOT holdout. `unknown` gold is excluded from verdict metrics.")
    else:
        lines.append("> split provenance: " + ", ".join(str(item) for item in splits) + ".")
    lines.append("> b0/b1 do not emit verdicts. If pipeline_success_rate < 100%, read errors first.")
    lines.append("")
    lines.append("## Run Metadata")
    lines.append(f"- runner: `{report['runner']}`")
    lines.append(f"- dataset: `{report['dataset_path']}`")
    lines.append(f"- case_count: {report['case_count']}")
    lines.append(f"- splits: {', '.join(str(item) for item in splits)}")
    lines.append(f"- pipeline_success_rate: {_fmt(report['pipeline_success_rate'])}")
    lines.append("")
    lines.append("## Verdict Metrics")
    if v.get("decisive_count", 0) == 0:
        lines.append("- (no decisive-gold cases)")
    else:
        lines.append(f"- decisive_count: {v['decisive_count']}")
        lines.append(f"- accuracy: {_fmt(v['accuracy'])}")
        lines.append(f"- precision: {_fmt(v['precision'])}")
        lines.append(f"- recall: {_fmt(v['recall'])}")
        lines.append(f"- **FPR: {_fmt(v['fpr'])}**")
        lines.append(f"- verdict_coverage: {_fmt(v['verdict_coverage'])}")
        ct = v["counts"]
        lines.append(f"- counts: TP={ct['tp']} FP={ct['fp']} TN={ct['tn']} FN={ct['fn']}")
        lines.append("")
        lines.append("| gold \\ pred | malicious | suspicious | benign | unknown |")
        lines.append("|---|---|---|---|---|")
        for gold in ("malicious", "suspicious", "benign"):
            row = v["confusion_matrix"][gold]
            lines.append(
                f"| {gold} | {row['malicious']} | {row['suspicious']} | "
                f"{row['benign']} | {row['unknown']} |"
            )
    lines.append("")
    lines.append("## Grounding Metrics")
    lines.append(f"- report_present_rate: {_fmt(g['report_present_rate'])}")
    lines.append(f"- total_claims: {g['total_claims']}  (mean/case: {_fmt(g['mean_claim_count'])})")
    lines.append(f"- **grounding_error_count: {g['grounding_error_count']}** "
                 f"(invalid={g['invalid_ref_count']}, empty={g['empty_ref_claim_count']})")
    lines.append(f"- grounding_error_rate: {_fmt(g['grounding_error_rate'])}  (target 0.0)")
    lines.append(f"- grounding_fallback_total: {g['grounding_fallback_total']} "
                 f"(case_rate: {_fmt(g['grounding_fallback_case_rate'])})")
    lines.append("")
    lines.append("## Stop / Depth Metrics")
    lines.append(f"- stop_reason_counts: {s['stop_reason_counts']}")
    lines.append(f"- mean_iterations: {_fmt(s['mean_iterations'])} "
                 f"(median {_fmt(s['median_iterations'])}, max {_fmt(s['max_iterations'])})")
    lines.append("")
    lines.append("## Cost & Latency Metrics")
    lines.append(f"- mean_latency_ms: {_fmt(c['mean_latency_ms'])} "
                 f"(median {_fmt(c['median_latency_ms'])}, p95 {_fmt(c['p95_latency_ms'])})")
    lines.append(f"- mean_query_count: {_fmt(c['mean_query_count'])}")
    lines.append(f"- token_cases: {c['token_cases']}/{report['case_count']}")
    lines.append(f"- mean_total_tokens: {_fmt(c['mean_total_tokens'])} "
                 f"(prompt {_fmt(c['mean_prompt_tokens'])}, completion {_fmt(c['mean_completion_tokens'])})")
    lines.append(f"- sum_total_tokens: {_fmt(c['sum_total_tokens'])}")
    lines.append("")
    lines.append("## Formal Auditability & Observability")
    if a["measured_case_count"] == 0:
        lines.append("- not applicable to this runner")
    else:
        lines.append(f"- measured_case_count: {a['measured_case_count']}")
        lines.append(f"- **complete_rate: {_fmt(a['complete_rate'])}**")
        lines.append(f"- mean_audit_score: {_fmt(a['mean_audit_score'])}")
        lines.append(f"- total_broken_links: {a['total_broken_links']}")
        lines.append(f"- check_pass_rates: {a['check_pass_rates']}")
    lines.append("")
    lines.append("## Error Summary")
    if report["errors"]:
        for e in report["errors"]:
            lines.append(f"- `{e['case_id']}` ({e['indicator']}): {e['error']}")
    else:
        lines.append("- none")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Aggregate a runner result JSON into an eval report (JSON + Markdown).",
    )
    parser.add_argument("--input", type=Path, required=True, help="runner {runner}_{ts}.json")
    args = parser.parse_args()

    cases, runner, dataset_path = load_cases_from_runner_json(args.input)
    report = build_report(cases, runner, dataset_path)

    stem = args.input.with_suffix("")
    json_out = Path(f"{stem}_report.json")
    md_out = Path(f"{stem}_report.md")
    json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md_out.write_text(render_markdown(report), encoding="utf-8")

    print(render_markdown(report))
    print(f"\n  report JSON: {json_out}")
    print(f"  report MD  : {md_out}")


if __name__ == "__main__":
    main()
