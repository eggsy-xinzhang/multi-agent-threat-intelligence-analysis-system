from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from eval.expert_review import DIMENSIONS, aggregate_ratings, export_review_pack


def _runner_file(tmp_path: Path, runner: str) -> Path:
    outputs = []
    for case_id in ("h-001", "h-002"):
        outputs.append(
            {
                "case_id": case_id,
                "indicator": f"{case_id}.example",
                "indicator_type": "domain",
                "split": "holdout",
                "gold_label": "unknown",
                "runner": runner,
                "status": "completed",
                "error": None,
                "report": {"summary": f"blind report from {runner}"},
                "case_metadata": {
                    "scenarios": ["harrison" if case_id == "h-001" else "wardbeck"],
                    "temporal_context": "attack_window" if case_id == "h-001" else "background",
                    "attack_phases": ["network_scans"] if case_id == "h-001" else [],
                    "role_counts": {"source": 1},
                },
            }
        )
    path = tmp_path / f"{runner}.json"
    manifest = {
        "dataset": {"sha256": "dataset-hash"},
        "configuration": {
            "config_yaml_sha256": "config-hash",
            "sources_yaml_sha256": "sources-hash",
            "python_tree_sha256": "code-hash",
            "model_freeze_id": "model-freeze-v1",
        },
        "snapshot": {"sha256": "snapshot-hash", "strict_replay": True},
        "git": {"dirty": False},
    }
    path.write_text(
        json.dumps({"runner": runner, "outputs": outputs, "run_manifest": manifest}),
        encoding="utf-8",
    )
    return path


def _write_ratings(path: Path, review_ids: list[str], reviewer: str, score: int) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["review_id", "reviewer_id", *DIMENSIONS, "comments"]
        )
        writer.writeheader()
        for review_id in review_ids:
            row = {"review_id": review_id, "reviewer_id": reviewer, "comments": ""}
            row.update({dimension: score for dimension in DIMENSIONS})
            writer.writerow(row)


def test_export_is_blinded_and_has_three_outputs_per_case(tmp_path: Path) -> None:
    runs = {runner: _runner_file(tmp_path, runner) for runner in ("b0", "b1", "system")}
    packet_path, key_path, ratings_path = export_review_pack(
        runs, tmp_path / "review", blind_seed="test-secret"
    )
    packet = json.loads(packet_path.read_text(encoding="utf-8"))
    key = json.loads(key_path.read_text(encoding="utf-8"))
    assert len(packet["items"]) == 6
    assert len(key["items"]) == 6
    assert ratings_path.is_file()
    assert all("runner" not in item and "gold_label" not in item for item in packet["items"])
    assert packet["sampling"]["selected_cases"] == 2
    assert all("report_kind" not in item["report"] for item in packet["items"])
    assert all("case_context" in item for item in packet["items"])
    assert "anchors" in packet["dimensions"]["accuracy"]


def test_aggregate_reports_agreement_and_paired_differences(tmp_path: Path) -> None:
    runs = {runner: _runner_file(tmp_path, runner) for runner in ("b0", "b1", "system")}
    _, key_path, _ = export_review_pack(
        runs, tmp_path / "review", blind_seed="test-secret"
    )
    key = json.loads(key_path.read_text(encoding="utf-8"))
    review_ids = [item["review_id"] for item in key["items"]]
    first = tmp_path / "first.csv"
    second = tmp_path / "second.csv"
    _write_ratings(first, review_ids, "expert-a", 4)
    _write_ratings(second, review_ids, "expert-b", 4)
    report = aggregate_ratings(key_path, [first, second], bootstrap_samples=20)
    assert report["reviewer_count"] == 2
    assert report["rating_count"] == 12
    assert report["summary_by_runner"]["system"]["accuracy"]["mean"] == 4
    assert report["agreement_mean_pairwise_linear_weighted_kappa"]["accuracy"] == 1.0
    assert report["agreement_krippendorff_alpha_ordinal"]["accuracy"] == 1.0
    comparison = report["paired_comparisons"]["system_minus_b0"]["accuracy"]
    assert comparison["n_cases"] == 2
    assert comparison["mean_difference"] == pytest.approx(0.0)
