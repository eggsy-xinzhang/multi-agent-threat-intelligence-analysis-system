"""Dataset loader for the eval runner.

Reads a JSON file of DatasetCase objects, validates each entry, and returns
only the cases matching the requested splits.

Split anti-leakage contract:
  - Default splits=None → only "smoke" cases are returned.
  - Callers must explicitly opt in to "dev" or "holdout" splits; this prevents
    accidental holdout contamination during development and tuning.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, TypedDict, cast

from app.models import Source, Verdict

_VALID_SPLITS = frozenset({"smoke", "dev", "holdout"})
# Restricted to types supported by run_fixed_pipeline / detect_and_validate.
# url/hash/alert are valid IndicatorType values but not yet handled by the B1 pipeline.
_VALID_TYPES = frozenset({"ip", "domain"})
_VALID_LABELS = frozenset(v.value for v in Verdict)
_VALID_SOURCES = frozenset(s.value for s in Source)

_REQUIRED_FIELDS = frozenset(
    {"id", "indicator", "type", "split", "label", "pivot_required", "expected_sources", "notes"}
)


class DatasetCase(TypedDict):
    id: str
    indicator: str
    type: str              # IndicatorType.value
    split: str             # "smoke" | "dev" | "holdout"
    label: str             # Verdict.value — ground truth for L3+ accuracy
    pivot_required: bool
    expected_sources: list[str]  # Source.value list; annotation, not a metric input
    notes: str


def load_dataset(
    path: Path | str,
    splits: set[str] | None = None,
) -> list[DatasetCase]:
    """Load and validate dataset cases from a JSON array file.

    Args:
        path: Path to a JSON file containing an array of DatasetCase objects.
        splits: Which split names to include. Defaults to {"smoke"}.
                Pass {"smoke", "dev"} or {"smoke", "dev", "holdout"} explicitly
                to access other splits — this prevents accidental holdout use.

    Raises:
        ValueError: On schema violation, invalid enum values, or duplicate IDs.
    """
    if splits is None:
        splits = {"smoke"}

    unknown = splits - _VALID_SPLITS
    if unknown:
        raise ValueError(
            f"unknown split name(s): {sorted(unknown)}; "
            f"allowed: {sorted(_VALID_SPLITS)}"
        )

    raw: list[dict[str, Any]] = json.loads(Path(path).read_text(encoding="utf-8"))

    seen_ids: set[str] = set()
    cases: list[DatasetCase] = []

    for i, entry in enumerate(raw):
        _validate(entry, index=i)

        case_id: str = entry["id"]
        if case_id in seen_ids:
            raise ValueError(f"Duplicate id {case_id!r} at index {i}")
        seen_ids.add(case_id)

        if entry["split"] in splits:
            cases.append(cast(DatasetCase, entry))

    return cases


def _validate(entry: dict[str, Any], *, index: int) -> None:
    missing = _REQUIRED_FIELDS - entry.keys()
    if missing:
        raise ValueError(
            f"Case at index {index} missing fields: {sorted(missing)}"
        )

    label = entry.get("id", index)

    if entry["split"] not in _VALID_SPLITS:
        raise ValueError(
            f"Case {label!r}: invalid split {entry['split']!r}; "
            f"allowed: {sorted(_VALID_SPLITS)}"
        )

    if entry["type"] not in _VALID_TYPES:
        raise ValueError(
            f"Case {label!r}: invalid type {entry['type']!r}; "
            f"allowed: {sorted(_VALID_TYPES)}"
        )

    if entry["label"] not in _VALID_LABELS:
        raise ValueError(
            f"Case {label!r}: invalid label {entry['label']!r}; "
            f"allowed: {sorted(_VALID_LABELS)}"
        )

    for src in entry.get("expected_sources", []):
        if src not in _VALID_SOURCES:
            raise ValueError(
                f"Case {label!r}: unknown source {src!r} in expected_sources; "
                f"allowed: {sorted(_VALID_SOURCES)}"
            )
