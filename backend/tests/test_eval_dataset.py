"""Tests for eval.dataset.load_dataset — originally written red in T1.5-3.

Specifies the API and validation contract before implementation.

API:
    from eval.dataset import DatasetCase, load_dataset

    def load_dataset(
        path: Path | str,
        splits: set[str] | None = None,  # None → {"smoke"} default
    ) -> list[DatasetCase]
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.dataset import load_dataset  # fails until T1.5-3 implementation

_SMOKE_JSON = Path(__file__).resolve().parent.parent / "eval" / "data" / "smoke.json"

_VALID_CASE: dict = {
    "id": "test-001",
    "indicator": "example.com",
    "type": "domain",
    "split": "smoke",
    "label": "benign",
    "pivot_required": True,
    "expected_sources": ["dns", "whois"],
    "notes": "",
}


def _write(tmp_path: Path, cases: list[dict]) -> Path:
    p = tmp_path / "dataset.json"
    p.write_text(json.dumps(cases), encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_load_returns_list(tmp_path: Path) -> None:
    result = load_dataset(_write(tmp_path, [_VALID_CASE]))
    assert isinstance(result, list)
    assert len(result) == 1


def test_loaded_case_fields_are_preserved(tmp_path: Path) -> None:
    case = load_dataset(_write(tmp_path, [_VALID_CASE]))[0]
    assert case["id"] == "test-001"
    assert case["indicator"] == "example.com"
    assert case["type"] == "domain"
    assert case["pivot_required"] is True
    assert case["expected_sources"] == ["dns", "whois"]


# ---------------------------------------------------------------------------
# Split filtering — anti-leakage contract
# ---------------------------------------------------------------------------


def test_default_splits_returns_only_smoke(tmp_path: Path) -> None:
    cases = [
        {**_VALID_CASE, "id": "s-001", "split": "smoke"},
        {**_VALID_CASE, "id": "d-001", "split": "dev"},
        {**_VALID_CASE, "id": "h-001", "split": "holdout"},
    ]
    result = load_dataset(_write(tmp_path, cases))
    assert [c["id"] for c in result] == ["s-001"]


def test_explicit_splits_includes_named_splits(tmp_path: Path) -> None:
    cases = [
        {**_VALID_CASE, "id": "s-001", "split": "smoke"},
        {**_VALID_CASE, "id": "d-001", "split": "dev"},
        {**_VALID_CASE, "id": "h-001", "split": "holdout"},
    ]
    result = load_dataset(_write(tmp_path, cases), splits={"smoke", "dev"})
    assert {c["id"] for c in result} == {"s-001", "d-001"}


def test_holdout_excluded_by_default(tmp_path: Path) -> None:
    cases = [{**_VALID_CASE, "id": "h-001", "split": "holdout"}]
    assert load_dataset(_write(tmp_path, cases)) == []


def test_empty_splits_set_returns_nothing(tmp_path: Path) -> None:
    assert load_dataset(_write(tmp_path, [_VALID_CASE]), splits=set()) == []


def test_unknown_split_name_in_splits_param_raises(tmp_path: Path) -> None:
    # Typo guard: "holduot" is not a valid split; loader must reject unknown names
    # so that a misspelled --splits arg fails loudly instead of silently returning nothing.
    with pytest.raises(ValueError, match="unknown split"):
        load_dataset(_write(tmp_path, [_VALID_CASE]), splits={"holduot"})


# ---------------------------------------------------------------------------
# Validation errors
# ---------------------------------------------------------------------------


def test_invalid_split_raises_value_error(tmp_path: Path) -> None:
    bad = {**_VALID_CASE, "split": "train"}
    with pytest.raises(ValueError, match="invalid split"):
        load_dataset(_write(tmp_path, [bad]))


def test_invalid_type_raises_value_error(tmp_path: Path) -> None:
    bad = {**_VALID_CASE, "type": "certificate"}
    with pytest.raises(ValueError, match="invalid type"):
        load_dataset(_write(tmp_path, [bad]))


def test_url_type_raises_value_error(tmp_path: Path) -> None:
    # run_fixed_pipeline / detect_and_validate only handles ip and domain;
    # url/hash/alert in the dataset would fail at runner time — reject at load time instead.
    bad = {**_VALID_CASE, "type": "url"}
    with pytest.raises(ValueError, match="invalid type"):
        load_dataset(_write(tmp_path, [bad]))


def test_invalid_label_raises_value_error(tmp_path: Path) -> None:
    bad = {**_VALID_CASE, "label": "critical"}
    with pytest.raises(ValueError, match="invalid label"):
        load_dataset(_write(tmp_path, [bad]))


def test_invalid_expected_source_raises_value_error(tmp_path: Path) -> None:
    bad = {**_VALID_CASE, "expected_sources": ["dns", "nonexistent_source"]}
    with pytest.raises(ValueError, match="unknown source"):
        load_dataset(_write(tmp_path, [bad]))


def test_duplicate_id_raises_value_error(tmp_path: Path) -> None:
    cases = [_VALID_CASE, {**_VALID_CASE, "indicator": "google.com"}]  # same id
    with pytest.raises(ValueError, match="Duplicate id"):
        load_dataset(_write(tmp_path, cases))


def test_missing_required_field_raises(tmp_path: Path) -> None:
    bad = {k: v for k, v in _VALID_CASE.items() if k != "pivot_required"}
    with pytest.raises(ValueError, match="missing fields"):
        load_dataset(_write(tmp_path, [bad]))


# ---------------------------------------------------------------------------
# Integration: smoke.json must pass all schema checks
# ---------------------------------------------------------------------------


def test_smoke_json_loads_without_error() -> None:
    cases = load_dataset(_SMOKE_JSON)
    assert len(cases) > 0


def test_smoke_json_has_at_least_ten_cases() -> None:
    cases = load_dataset(_SMOKE_JSON)
    assert len(cases) >= 10


def test_smoke_json_ids_are_unique() -> None:
    raw: list[dict] = json.loads(_SMOKE_JSON.read_text(encoding="utf-8"))
    ids = [c["id"] for c in raw]
    assert len(ids) == len(set(ids)), "smoke.json contains duplicate IDs"


def test_smoke_json_all_splits_are_smoke() -> None:
    raw: list[dict] = json.loads(_SMOKE_JSON.read_text(encoding="utf-8"))
    bad = [c["id"] for c in raw if c.get("split") != "smoke"]
    assert bad == [], f"non-smoke entries found: {bad}"


def test_smoke_json_types_and_labels_are_valid() -> None:
    # load_dataset validates on load; if it passes, types and labels are valid
    cases = load_dataset(_SMOKE_JSON)
    assert all("type" in c and "label" in c for c in cases)
