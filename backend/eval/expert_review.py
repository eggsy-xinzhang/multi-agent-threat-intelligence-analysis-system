"""Create blinded expert-review packets and aggregate completed ratings.

The exporter consumes runner JSON files produced by ``eval.runner``. It keeps
the runner mapping in a coordinator-only key while the packet and CSV template
contain randomized opaque review IDs.

Usage (from backend/):
    python -m eval.expert_review export --run b0=... --run b1=... --run system=... --output-dir ...
    python -m eval.expert_review aggregate --key ... --ratings reviewer1.csv --ratings reviewer2.csv --output-dir ...
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import secrets
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean, median, stdev
from typing import Any

DIMENSIONS = ("accuracy", "completeness", "grounding", "attribution", "recommendations")
_BOOTSTRAP_SEED = "osint-agent-expert-review-statistics-v2"


def export_review_pack(
    run_paths: dict[str, Path],
    output_dir: Path,
    *,
    sample_size: int | None = 30,
    evaluation_role: str = "independent_holdout",
    blind_seed: str | None = None,
    reviewer_id: str | None = None,
) -> tuple[Path, Path, Path]:
    """Export a randomized blind packet, coordinator key, and rating template."""
    required = {"b0", "b1", "system"}
    if set(run_paths) != required:
        raise ValueError(f"run paths must contain exactly {sorted(required)}")

    if evaluation_role not in {"independent_holdout", "pilot"}:
        raise ValueError("evaluation_role must be independent_holdout or pilot")
    active_seed = blind_seed or secrets.token_hex(32)
    expected_split = "holdout" if evaluation_role == "independent_holdout" else "dev"
    outputs: dict[str, dict[str, dict[str, Any]]] = {}
    manifests: dict[str, dict[str, Any]] = {}
    for runner, path in run_paths.items():
        payload = json.loads(path.read_text(encoding="utf-8"))
        declared = payload.get("runner")
        if declared != runner:
            raise ValueError(f"{path}: expected runner {runner!r}, found {declared!r}")
        rows = payload.get("outputs")
        if not isinstance(rows, list):
            raise ValueError(f"{path}: missing outputs; rerun with the current eval.runner")
        by_id = {str(row["case_id"]): row for row in rows}
        if len(by_id) != len(rows):
            raise ValueError(f"{path}: duplicate case_id in outputs")
        if any(row.get("split") != expected_split for row in rows):
            raise ValueError(
                f"{path}: {evaluation_role} review requires split={expected_split!r}"
            )
        outputs[runner] = by_id
        manifests[runner] = payload.get("run_manifest") or {}

    _validate_comparable_manifests(manifests, evaluation_role=evaluation_role)

    case_sets = {runner: set(rows) for runner, rows in outputs.items()}
    if len({frozenset(ids) for ids in case_sets.values()}) != 1:
        raise ValueError(f"runner case sets differ: { {k: len(v) for k, v in case_sets.items()} }")
    all_case_ids = sorted(next(iter(case_sets.values())))
    selected_case_ids = _stratified_case_sample(
        outputs["system"], all_case_ids, sample_size, active_seed
    )

    packet_items: list[dict[str, Any]] = []
    key_items: list[dict[str, Any]] = []
    for runner, rows in outputs.items():
        for case_id in selected_case_ids:
            row = rows[case_id]
            review_id = hashlib.sha256(
                f"{active_seed}:{runner}:{case_id}".encode()
            ).hexdigest()[:16]
            packet_items.append(
                {
                    "review_id": review_id,
                    "indicator": row.get("indicator"),
                    "indicator_type": row.get("indicator_type"),
                    "status": row.get("status"),
                    "case_context": _blind_case_context(row),
                    "report": _blind_report(row.get("report")),
                }
            )
            metadata = row.get("case_metadata") or {}
            key_items.append({
                "review_id": review_id,
                "runner": runner,
                "case_id": case_id,
                "scenario_group": "+".join(metadata.get("scenarios") or ["unknown"]),
            })

    order_seed = f"{active_seed}:{reviewer_id or 'default'}"
    random.Random(order_seed).shuffle(packet_items)
    packet = {
        "schema_version": 2,
        "evaluation_role": evaluation_role,
        "packet_for_reviewer": reviewer_id,
        "instructions": (
            "Rate each report independently from 1 (poor) to 5 (excellent). "
            "Use N/A when a dimension is genuinely not applicable, especially attribution. "
            "Do not infer or record which system produced it."
        ),
        "dimensions": _rubric(),
        "scale": {"minimum": 1, "maximum": 5, "not_applicable": "N/A"},
        "sampling": {
            "unit": "case_id",
            "strata": ["scenario_group", "temporal_context", "indicator_type"],
            "available_cases": len(all_case_ids),
            "selected_cases": len(selected_case_ids),
        },
        "items": packet_items,
    }
    key = {
        "schema_version": 2,
        "blind_seed": active_seed,
        "order_seed_derivation": "sha256-equivalent input: blind_seed + reviewer_id",
        "evaluation_role": evaluation_role,
        "items": sorted(key_items, key=lambda item: item["review_id"]),
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    packet_path = output_dir / "expert_review_packet.json"
    key_path = output_dir / "expert_review_key.json"
    ratings_path = output_dir / "expert_ratings_template.csv"
    packet_path.write_text(json.dumps(packet, indent=2, ensure_ascii=False), encoding="utf-8")
    key_path.write_text(json.dumps(key, indent=2, ensure_ascii=False), encoding="utf-8")
    with ratings_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["review_id", "reviewer_id", *DIMENSIONS, "comments"],
        )
        writer.writeheader()
        for item in packet_items:
            writer.writerow({"review_id": item["review_id"]})
    return packet_path, key_path, ratings_path


def _stratified_case_sample(
    rows: dict[str, dict[str, Any]],
    case_ids: list[str],
    sample_size: int | None,
    blind_seed: str,
) -> list[str]:
    """Round-robin across scenario/context/type strata with deterministic ranks."""
    if sample_size is None or sample_size >= len(case_ids):
        return case_ids
    if sample_size <= 0:
        raise ValueError("sample_size must be positive or None")
    strata: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for case_id in case_ids:
        row = rows[case_id]
        metadata = row.get("case_metadata") or {}
        stratum = (
            "+".join(metadata.get("scenarios") or ["unknown"]),
            str(metadata.get("temporal_context", "unknown")),
            str(row.get("indicator_type", "unknown")),
        )
        strata[stratum].append(case_id)
    for stratum, values in strata.items():
        values.sort(
            key=lambda case_id: hashlib.sha256(
                f"{blind_seed}:{stratum}:{case_id}".encode()
            ).hexdigest()
        )
    selected: list[str] = []
    ordered_strata = sorted(strata)
    while len(selected) < sample_size:
        progressed = False
        for stratum in ordered_strata:
            values = strata[stratum]
            if values:
                selected.append(values.pop(0))
                progressed = True
                if len(selected) == sample_size:
                    break
        if not progressed:
            break
    return selected


def _blind_report(raw: Any) -> dict[str, Any]:
    """Allow only the runner-neutral report schema in expert-visible packets."""
    report = raw if isinstance(raw, dict) else {}
    return {
        "verdict": report.get("verdict"),
        "confidence": report.get("confidence"),
        "risk_score": report.get("risk_score"),
        "risk_level": report.get("risk_level"),
        "summary": report.get("summary", ""),
        "claims": report.get("claims") or [],
        "gaps": report.get("gaps") or [],
        "recommendations": report.get("recommendations") or [],
        "evidence": report.get("evidence") or [],
    }


def _blind_case_context(row: dict[str, Any]) -> dict[str, Any]:
    """Return runner-independent case facts shown identically for all three reports."""
    metadata = row.get("case_metadata") or {}
    keys = (
        "temporal_context", "attack_phases", "occurrence_count",
        "attack_window_occurrences", "background_occurrences", "role_counts",
        "source_paths", "adjudicated_reference", "label_evidence",
    )
    return {key: metadata[key] for key in keys if key in metadata}


def _rubric() -> dict[str, Any]:
    anchors = {
        "1": "Materially wrong, unsupported, or operationally unsafe.",
        "2": "Major defects outweigh the useful content.",
        "3": "Usable but contains important omissions or qualification problems.",
        "4": "Correct and useful with only minor defects.",
        "5": "Fully correct, complete, traceable, qualified, and operationally useful.",
    }
    descriptions = {
        "accuracy": "Facts, IOC roles, uncertainty, and conclusions match the case context and shown evidence.",
        "completeness": "Material findings, evidence limitations, attack context, and gaps are covered.",
        "grounding": "Every material claim is traceable to relevant shown evidence; no unsupported assertion is presented as fact.",
        "attribution": "Infrastructure association, technique inference, and actor attribution are distinguished and appropriately qualified.",
        "recommendations": "Actions are evidence-linked, specific, prioritized, proportionate, and operationally feasible.",
    }
    return {
        name: {"description": description, "anchors": anchors}
        for name, description in descriptions.items()
    }


def _validate_comparable_manifests(
    manifests: dict[str, dict[str, Any]], *, evaluation_role: str
) -> None:
    """Require the same input/config/snapshot hashes across all three runners."""
    paths = (
        ("dataset", "sha256"),
        ("configuration", "config_yaml_sha256"),
        ("configuration", "sources_yaml_sha256"),
        ("configuration", "python_tree_sha256"),
        ("snapshot", "sha256"),
        ("snapshot", "strict_replay"),
    )
    for path in paths:
        values = {
            runner: _nested_get(manifest, path)
            for runner, manifest in manifests.items()
        }
        if any(value is None for value in values.values()):
            raise ValueError(f"run manifests missing comparable field {'.'.join(path)}")
        if len(set(values.values())) != 1:
            raise ValueError(f"run manifests differ at {'.'.join(path)}: {values}")
    if not all(_nested_get(item, ("snapshot", "strict_replay")) for item in manifests.values()):
        raise ValueError("expert comparison requires strict offline snapshot replay")
    if evaluation_role == "independent_holdout":
        freeze_ids = {
            runner: _nested_get(item, ("configuration", "model_freeze_id"))
            for runner, item in manifests.items()
        }
        if any(not value for value in freeze_ids.values()) or len(set(freeze_ids.values())) != 1:
            raise ValueError(f"independent holdout requires one shared model freeze ID: {freeze_ids}")
        dirty = {runner: _nested_get(item, ("git", "dirty")) for runner, item in manifests.items()}
        if any(value is not False for value in dirty.values()):
            raise ValueError(f"independent holdout requires clean recorded worktrees: {dirty}")


def _nested_get(value: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = value
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def aggregate_ratings(
    key_path: Path,
    rating_paths: list[Path],
    *,
    bootstrap_samples: int = 2000,
) -> dict[str, Any]:
    """Aggregate expert ratings, agreement, and paired system differences."""
    if len(rating_paths) < 2:
        raise ValueError("at least two completed expert rating files are required")
    key_payload = json.loads(key_path.read_text(encoding="utf-8"))
    key = {item["review_id"]: item for item in key_payload.get("items", [])}
    if not key:
        raise ValueError("review key is empty")

    ratings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path in rating_paths:
        with path.open(encoding="utf-8", newline="") as handle:
            for line_number, row in enumerate(csv.DictReader(handle), start=2):
                review_id = (row.get("review_id") or "").strip()
                reviewer_id = (row.get("reviewer_id") or "").strip()
                if review_id not in key:
                    raise ValueError(f"{path}:{line_number}: unknown review_id {review_id!r}")
                if not reviewer_id:
                    raise ValueError(f"{path}:{line_number}: reviewer_id is required")
                pair = (reviewer_id, review_id)
                if pair in seen:
                    raise ValueError(f"duplicate rating for reviewer/item: {pair}")
                seen.add(pair)
                scores: dict[str, int | None] = {}
                for dimension in DIMENSIONS:
                    raw_score = (row.get(dimension) or "").strip()
                    if raw_score.upper() in {"N/A", "NA"}:
                        scores[dimension] = None
                        continue
                    try:
                        score = int(raw_score)
                    except (TypeError, ValueError) as exc:
                        raise ValueError(
                            f"{path}:{line_number}: {dimension} must be an integer 1..5"
                        ) from exc
                    if score < 1 or score > 5:
                        raise ValueError(f"{path}:{line_number}: {dimension} must be 1..5")
                    scores[dimension] = score
                ratings.append(
                    {
                        "review_id": review_id,
                        "reviewer_id": reviewer_id,
                        "runner": key[review_id]["runner"],
                        "case_id": key[review_id]["case_id"],
                        "scenario_group": key[review_id].get("scenario_group", "unknown"),
                        "scores": scores,
                    }
                )

    expected_ids = set(key)
    by_reviewer: dict[str, set[str]] = defaultdict(set)
    for row in ratings:
        by_reviewer[row["reviewer_id"]].add(row["review_id"])
    incomplete = {
        reviewer: sorted(expected_ids - completed)
        for reviewer, completed in by_reviewer.items()
        if completed != expected_ids
    }
    if incomplete:
        counts = {reviewer: len(missing) for reviewer, missing in incomplete.items()}
        raise ValueError(f"incomplete reviewer blocks; missing item counts: {counts}")

    reviewers = sorted({row["reviewer_id"] for row in ratings})
    summaries: dict[str, dict[str, Any]] = {}
    for runner in ("b0", "b1", "system"):
        rows = [row for row in ratings if row["runner"] == runner]
        summaries[runner] = {
            dimension: _summary([
                row["scores"][dimension]
                for row in rows
                if row["scores"][dimension] is not None
            ])
            for dimension in DIMENSIONS
        }

    agreement = {
        dimension: _mean_pairwise_weighted_kappa(ratings, reviewers, dimension)
        for dimension in DIMENSIONS
    }
    ordinal_alpha = {
        dimension: _krippendorff_alpha_ordinal(ratings, dimension)
        for dimension in DIMENSIONS
    }
    comparisons: dict[str, dict[str, Any]] = {}
    for comparator in ("b0", "b1"):
        comparisons[f"system_minus_{comparator}"] = {
            dimension: _paired_difference(
                ratings, "system", comparator, dimension, bootstrap_samples
            )
            for dimension in DIMENSIONS
        }
        _apply_holm_adjustment(comparisons[f"system_minus_{comparator}"])

    return {
        "schema_version": 2,
        "reviewer_count": len(reviewers),
        "reviewers": reviewers,
        "rating_count": len(ratings),
        "summary_by_runner": summaries,
        "agreement_mean_pairwise_linear_weighted_kappa": agreement,
        "agreement_krippendorff_alpha_ordinal": ordinal_alpha,
        "paired_comparisons": comparisons,
    }


def _summary(values: list[int]) -> dict[str, float | int | None]:
    return {
        "n": len(values),
        "mean": mean(values) if values else None,
        "median": median(values) if values else None,
    }


def _mean_pairwise_weighted_kappa(
    ratings: list[dict[str, Any]], reviewers: list[str], dimension: str
) -> float | None:
    kappas: list[float] = []
    lookup = {
        (row["reviewer_id"], row["review_id"]): row["scores"][dimension]
        for row in ratings if row["scores"][dimension] is not None
    }
    for index, left in enumerate(reviewers):
        for right in reviewers[index + 1 :]:
            common = sorted(
                {review_id for reviewer, review_id in lookup if reviewer == left}
                & {review_id for reviewer, review_id in lookup if reviewer == right}
            )
            if len(common) < 2:
                continue
            value = _linear_weighted_kappa(
                [int(lookup[(left, item)]) for item in common],
                [int(lookup[(right, item)]) for item in common],
            )
            if value is not None:
                kappas.append(value)
    return mean(kappas) if kappas else None


def _linear_weighted_kappa(left: list[int], right: list[int]) -> float | None:
    n = len(left)
    if n == 0 or n != len(right):
        return None
    weights = [[1 - abs(i - j) / 4 for j in range(5)] for i in range(5)]
    observed = sum(weights[a - 1][b - 1] for a, b in zip(left, right)) / n
    left_counts = [left.count(score) / n for score in range(1, 6)]
    right_counts = [right.count(score) / n for score in range(1, 6)]
    expected = sum(
        weights[i][j] * left_counts[i] * right_counts[j]
        for i in range(5) for j in range(5)
    )
    if expected == 1:
        return 1.0 if observed == 1 else None
    return (observed - expected) / (1 - expected)


def _krippendorff_alpha_ordinal(
    ratings: list[dict[str, Any]], dimension: str
) -> float | None:
    """Krippendorff's alpha with ordinal disagreement and missing-score support."""
    by_item: dict[str, list[int]] = defaultdict(list)
    pooled: list[int] = []
    for row in ratings:
        score = row["scores"][dimension]
        if score is not None:
            value = int(score)
            by_item[row["review_id"]].append(value)
            pooled.append(value)
    if len(pooled) < 2:
        return None
    counts = Counter(pooled)

    def distance(left: int, right: int) -> float:
        low, high = sorted((left, right))
        between = sum(counts[value] for value in range(low, high + 1))
        adjusted = between - (counts[low] + counts[high]) / 2
        return adjusted * adjusted

    observed_total = 0.0
    observed_pairs = 0
    for values in by_item.values():
        if len(values) < 2:
            continue
        for index, left in enumerate(values):
            for right_index, right in enumerate(values):
                if index != right_index:
                    observed_total += distance(left, right)
                    observed_pairs += 1
    if observed_pairs == 0:
        return None
    expected_total = sum(
        distance(left, right)
        for index, left in enumerate(pooled)
        for right_index, right in enumerate(pooled)
        if index != right_index
    )
    expected_pairs = len(pooled) * (len(pooled) - 1)
    expected = expected_total / expected_pairs
    observed = observed_total / observed_pairs
    if expected == 0:
        return 1.0 if observed == 0 else None
    return 1.0 - observed / expected


def _paired_difference(
    ratings: list[dict[str, Any]],
    left_runner: str,
    right_runner: str,
    dimension: str,
    bootstrap_samples: int,
) -> dict[str, Any]:
    grouped: dict[tuple[str, str], list[int]] = defaultdict(list)
    for row in ratings:
        score = row["scores"][dimension]
        if score is not None:
            grouped[(row["runner"], row["case_id"])].append(score)
    cases = sorted(
        {case_id for runner, case_id in grouped if runner == left_runner}
        & {case_id for runner, case_id in grouped if runner == right_runner}
    )
    scenario_by_case = {
        row["case_id"]: row.get("scenario_group", "unknown") for row in ratings
    }
    differences = [
        (
            str(scenario_by_case.get(case_id, "unknown")),
            mean(grouped[(left_runner, case_id)])
            - mean(grouped[(right_runner, case_id)]),
        )
        for case_id in cases
    ]
    if not differences:
        return {"n_cases": 0, "mean_difference": None, "bootstrap_95_ci": None}
    rng = random.Random(f"{_BOOTSTRAP_SEED}:{left_runner}:{right_runner}:{dimension}")
    by_scenario: dict[str, list[float]] = defaultdict(list)
    for scenario, value in differences:
        by_scenario[scenario].append(value)
    scenario_names = sorted(by_scenario)
    if len(scenario_names) >= 2:
        bootstrap = sorted(
            mean(
                value
                for _ in scenario_names
                for value in by_scenario[rng.choice(scenario_names)]
            )
            for _ in range(max(1, bootstrap_samples))
        )
        bootstrap_unit = "scenario_cluster"
    else:
        values = [value for _, value in differences]
        bootstrap = sorted(
            mean(rng.choice(values) for _ in values)
            for _ in range(max(1, bootstrap_samples))
        )
        bootstrap_unit = "case_fallback_single_scenario"
    low = bootstrap[int(0.025 * (len(bootstrap) - 1))]
    high = bootstrap[int(0.975 * (len(bootstrap) - 1))]
    effect_size = (
        mean(value for _, value in differences) / stdev(value for _, value in differences)
        if len(differences) > 1 and stdev(value for _, value in differences) > 0
        else None
    )
    raw_differences = [value for _, value in differences]
    permutation_p = _paired_sign_flip_p(raw_differences, rng)
    return {
        "n_cases": len(differences),
        "n_scenario_clusters": len(scenario_names),
        "mean_difference": mean(raw_differences),
        "bootstrap_95_ci": [low, high],
        "bootstrap_unit": bootstrap_unit,
        "paired_effect_size_dz": effect_size,
        "permutation_p": permutation_p,
        "holm_adjusted_p": None,
    }


def _paired_sign_flip_p(differences: list[float], rng: random.Random) -> float:
    observed = abs(mean(differences))
    samples = 10000
    extreme = 0
    for _ in range(samples):
        candidate = abs(mean(value if rng.random() < 0.5 else -value for value in differences))
        if candidate >= observed:
            extreme += 1
    return (extreme + 1) / (samples + 1)


def _apply_holm_adjustment(dimensions: dict[str, dict[str, Any]]) -> None:
    ranked = sorted(
        (
            (name, value["permutation_p"])
            for name, value in dimensions.items()
            if value.get("permutation_p") is not None
        ),
        key=lambda item: item[1],
    )
    running = 0.0
    total = len(ranked)
    for index, (name, p_value) in enumerate(ranked):
        adjusted = min(1.0, (total - index) * p_value)
        running = max(running, adjusted)
        dimensions[name]["holm_adjusted_p"] = running


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Expert Evaluation Results",
        "",
        f"- reviewers: {report['reviewer_count']}",
        f"- completed ratings: {report['rating_count']}",
        "",
        "## Mean Scores (1–5)",
        "",
        "| runner | " + " | ".join(DIMENSIONS) + " |",
        "|---|" + "---|" * len(DIMENSIONS),
    ]
    for runner in ("b0", "b1", "system"):
        values = report["summary_by_runner"][runner]
        cells = [
            "null" if values[name]["mean"] is None else f"{values[name]['mean']:.3f}"
            for name in DIMENSIONS
        ]
        lines.append(f"| {runner} | " + " | ".join(cells) + " |")
    lines.extend(["", "## Inter-rater Agreement", ""])
    for dimension, value in report[
        "agreement_mean_pairwise_linear_weighted_kappa"
    ].items():
        lines.append(f"- {dimension}: {'null' if value is None else f'{value:.3f}'}")
    lines.extend(["", "### Krippendorff ordinal alpha", ""])
    for dimension, value in report["agreement_krippendorff_alpha_ordinal"].items():
        lines.append(f"- {dimension}: {'null' if value is None else f'{value:.3f}'}")
    lines.extend(["", "## Paired Comparisons", ""])
    for comparison, dimensions in report["paired_comparisons"].items():
        lines.append(f"### {comparison}")
        lines.append("")
        for dimension, value in dimensions.items():
            lines.append(
                f"- {dimension}: mean={value['mean_difference']}, "
                f"95% bootstrap CI={value['bootstrap_95_ci']}, n={value['n_cases']}"
            )
        lines.append("")
    return "\n".join(lines)


def _parse_run_args(values: list[str]) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for value in values:
        runner, separator, raw_path = value.partition("=")
        if not separator or not runner or not raw_path:
            raise ValueError("--run must use runner=path syntax")
        result[runner] = Path(raw_path)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Blinded expert evaluation tooling")
    subparsers = parser.add_subparsers(dest="command", required=True)
    export_parser = subparsers.add_parser("export")
    export_parser.add_argument("--run", action="append", required=True)
    export_parser.add_argument("--output-dir", type=Path, required=True)
    export_parser.add_argument(
        "--sample-size", type=int, default=30,
        help="number of cases to sample across scenario/context/type strata",
    )
    export_parser.add_argument(
        "--evaluation-role", choices=("independent_holdout", "pilot"),
        default="independent_holdout",
    )
    export_parser.add_argument(
        "--blind-seed", default=None,
        help="coordinator secret; omit to generate a cryptographically random seed",
    )
    export_parser.add_argument(
        "--reviewer-id", default=None,
        help="optional opaque reviewer ID used only to vary item order",
    )
    aggregate_parser = subparsers.add_parser("aggregate")
    aggregate_parser.add_argument("--key", type=Path, required=True)
    aggregate_parser.add_argument("--ratings", type=Path, action="append", required=True)
    aggregate_parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "export":
        packet, key, ratings = export_review_pack(
            _parse_run_args(args.run), args.output_dir,
            sample_size=args.sample_size,
            evaluation_role=args.evaluation_role,
            blind_seed=args.blind_seed,
            reviewer_id=args.reviewer_id,
        )
        print(f"packet: {packet}\nkey: {key}\nratings template: {ratings}")
        return

    report = aggregate_ratings(args.key, args.ratings)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.output_dir / "expert_evaluation.json"
    md_path = args.output_dir / "expert_evaluation.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    print(render_markdown(report))
    print(f"\nJSON: {json_path}\nMarkdown: {md_path}")


if __name__ == "__main__":
    main()
