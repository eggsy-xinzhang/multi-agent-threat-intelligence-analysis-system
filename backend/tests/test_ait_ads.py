from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.ait_ads import (
    prepare_pilot_candidates,
    select_pilot_scenarios,
    validate_scenario_isolation,
)
from eval.dataset import load_dataset

_GENERATED_CANDIDATES = (
    Path(__file__).resolve().parent.parent / "eval" / "data" / "ait_ads_pilot_candidates.json"
)


def _write_fixture(root: Path) -> None:
    alerts = root / "ait_ads"
    alerts.mkdir()
    scenarios = (
        "fox", "harrison", "russellmitchell", "santos",
        "shaw", "wardbeck", "wheeler", "wilson",
    )
    rows = ["scenario,attack,start,end"]
    rows.extend(f"{scenario},network_scans,100.0,200.0" for scenario in scenarios)
    (root / "labels.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")

    for scenario in ("fox", "wilson"):
        wazuh = {
            "@timestamp": "1970-01-01T00:02:30+00:00",
            "data": {"srcip": "8.8.8.8", "host": f"{scenario}.example.org"},
        }
        aminer = {
            "LogData": {
                "Timestamps": [50.0],
                "RawLogData": [f"connection to 1.1.1.1 via {scenario}.example.net"],
            }
        }
        (alerts / f"{scenario}_wazuh.json").write_text(
            json.dumps(wazuh) + "\n", encoding="utf-8"
        )
        (alerts / f"{scenario}_aminer.json").write_text(
            json.dumps(aminer) + "\n", encoding="utf-8"
        )


def test_default_split_is_content_independent_and_stable() -> None:
    assert select_pilot_scenarios() == ("harrison", "wardbeck")


def test_prepare_candidates_keeps_temporal_labels_non_causal(tmp_path: Path) -> None:
    _write_fixture(tmp_path)
    cases, manifest = prepare_pilot_candidates(
        tmp_path, pilot_scenarios=("fox", "wilson"), limit=20
    )
    assert cases
    assert all(case["split"] == "dev" for case in cases)
    assert all(case["label"] == "unknown" for case in cases)
    assert all(case["requires_expert_label"] is True for case in cases)
    assert {case["temporal_context"] for case in cases} == {"attack_window", "background"}
    assert manifest["split_unit"] == "scenario"
    assert manifest["pilot_scenarios"] == ["fox", "wilson"]
    assert manifest["evaluation_role"] == "pilot"
    assert all(item["sha256"] for item in manifest["files"])
    assert all(case["source_paths"] for case in cases)
    assert all(case["occurrence_count"] >= 1 for case in cases)


def test_validate_scenario_isolation_rejects_cross_split_leakage() -> None:
    cases = [
        {"scenarios": ["fox"], "split": "dev"},
        {"scenarios": ["fox"], "split": "holdout"},
    ]
    with pytest.raises(ValueError, match="scenario leakage"):
        validate_scenario_isolation(cases)


def test_checked_in_pilot_candidates_load_only_with_explicit_opt_in() -> None:
    assert load_dataset(_GENERATED_CANDIDATES) == []
    cases = load_dataset(_GENERATED_CANDIDATES, splits={"dev"})
    assert len(cases) == 150
    assert all(case["label"] == "unknown" for case in cases)
    assert all(dict(case).get("evaluation_role") == "pilot" for case in cases)
