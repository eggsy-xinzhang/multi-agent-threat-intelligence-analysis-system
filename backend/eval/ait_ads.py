"""Build a leakage-aware AIT-ADS pilot set for alert-derived IOC evaluation.

AIT-ADS labels are attack-phase time windows, not per-alert or per-IOC verdicts.
This module therefore never converts temporal overlap into a malicious label.

The two scenarios selected by the stable v1 seed have already been inspected while
the extraction policy was developed. They are consequently emitted as ``split=dev``
and ``evaluation_role=pilot``. A future independent holdout must come from scenarios
or a source corpus that was not used to tune this converter.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from app.input.parser import extract_iocs

# Keep the original content-independent selection so improving the converter does not
# consume previously reserved scenarios. The old seed name is provenance, not a claim
# that the already-inspected scenarios remain an independent holdout.
_SELECTION_SEED = "osint-agent-ait-ads-holdout-v1"
_ALL_SCENARIOS = (
    "fox",
    "harrison",
    "russellmitchell",
    "santos",
    "shaw",
    "wardbeck",
    "wheeler",
    "wilson",
)
_MAX_PROVENANCE_SAMPLES = 8


@dataclass(frozen=True)
class AttackWindow:
    scenario: str
    attack: str
    start: float
    end: float


@dataclass(frozen=True)
class Occurrence:
    scenario: str
    detector: str
    source_file: str
    line_number: int
    timestamp: float
    temporal_context: str
    attack_phase: str | None
    source_paths: tuple[str, ...]
    roles: tuple[str, ...]
    alert_sha256: str


@dataclass
class CandidateAggregate:
    indicator: str
    indicator_type: str
    scenarios: set[str] = field(default_factory=set)
    detectors: set[str] = field(default_factory=set)
    source_files: set[str] = field(default_factory=set)
    source_path_counts: Counter[str] = field(default_factory=Counter)
    role_counts: Counter[str] = field(default_factory=Counter)
    attack_phase_counts: Counter[str] = field(default_factory=Counter)
    occurrence_count: int = 0
    attack_window_occurrences: int = 0
    background_occurrences: int = 0
    provenance_samples: list[Occurrence] = field(default_factory=list)

    def add(self, occurrence: Occurrence) -> None:
        self.scenarios.add(occurrence.scenario)
        self.detectors.add(occurrence.detector)
        self.source_files.add(occurrence.source_file)
        self.source_path_counts.update(occurrence.source_paths)
        self.role_counts.update(occurrence.roles)
        self.occurrence_count += 1
        if occurrence.temporal_context == "attack_window":
            self.attack_window_occurrences += 1
            if occurrence.attack_phase:
                self.attack_phase_counts[occurrence.attack_phase] += 1
        else:
            self.background_occurrences += 1
        if len(self.provenance_samples) < _MAX_PROVENANCE_SAMPLES:
            self.provenance_samples.append(occurrence)

    @property
    def temporal_context(self) -> str:
        if self.attack_window_occurrences and self.background_occurrences:
            return "mixed"
        if self.attack_window_occurrences:
            return "attack_window"
        return "background"


def select_pilot_scenarios(
    scenarios: tuple[str, ...] = _ALL_SCENARIOS,
    count: int = 2,
) -> tuple[str, ...]:
    """Select complete pilot scenarios without inspecting alert content."""
    if count <= 0 or count >= len(scenarios):
        raise ValueError("pilot scenario count must be between 1 and len(scenarios)-1")
    ranked = sorted(
        scenarios,
        key=lambda name: hashlib.sha256(
            f"{_SELECTION_SEED}:{name}".encode()
        ).hexdigest(),
    )
    return tuple(ranked[:count])


def load_attack_windows(labels_path: Path) -> list[AttackWindow]:
    with labels_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    windows: list[AttackWindow] = []
    for index, row in enumerate(rows, start=2):
        try:
            window = AttackWindow(
                scenario=row["scenario"].strip(),
                attack=row["attack"].strip(),
                start=float(row["start"]),
                end=float(row["end"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid labels.csv row {index}: {exc}") from exc
        if window.end < window.start:
            raise ValueError(f"labels.csv row {index}: end precedes start")
        windows.append(window)
    return windows


def validate_scenario_isolation(cases: list[dict[str, Any]]) -> None:
    """Fail if one source scenario appears in more than one dataset split."""
    by_scenario: dict[str, set[str]] = {}
    for case in cases:
        split = case.get("split")
        scenarios = case.get("scenarios")
        if not isinstance(split, str) or not isinstance(scenarios, list):
            continue
        for scenario in scenarios:
            if isinstance(scenario, str):
                by_scenario.setdefault(scenario, set()).add(split)
    leaked = {name: splits for name, splits in by_scenario.items() if len(splits) > 1}
    if leaked:
        detail = ", ".join(
            f"{name}={sorted(splits)}" for name, splits in sorted(leaked.items())
        )
        raise ValueError(f"AIT-ADS scenario leakage across splits: {detail}")


def prepare_pilot_candidates(
    root: Path,
    *,
    pilot_scenarios: tuple[str, ...] | None = None,
    limit: int = 150,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Extract aggregated, field-aware public IOC candidates from pilot scenarios."""
    if limit <= 0:
        raise ValueError("limit must be positive")
    labels_path = root / "labels.csv"
    alerts_path = root / "ait_ads"
    windows = load_attack_windows(labels_path)
    known = sorted({window.scenario for window in windows})
    if tuple(known) != tuple(sorted(_ALL_SCENARIOS)):
        raise ValueError(f"unexpected AIT-ADS scenarios: {known}")

    selected = pilot_scenarios or select_pilot_scenarios()
    unknown = set(selected) - set(known)
    if unknown:
        raise ValueError(f"unknown pilot scenarios: {sorted(unknown)}")
    if len(set(selected)) != len(selected):
        raise ValueError("pilot scenarios must be unique")

    window_map: dict[str, list[AttackWindow]] = defaultdict(list)
    for window in windows:
        window_map[window.scenario].append(window)

    candidates: dict[tuple[str, str], CandidateAggregate] = {}
    files_used: list[dict[str, Any]] = []
    for scenario in selected:
        for detector in ("aminer", "wazuh"):
            path = alerts_path / f"{scenario}_{detector}.json"
            if not path.is_file():
                raise FileNotFoundError(f"missing AIT-ADS file: {path}")
            line_count = 0
            file_hasher = hashlib.sha256()
            with path.open(encoding="utf-8") as handle:
                for line_number, line in enumerate(handle, start=1):
                    line_count = line_number
                    encoded = line.encode("utf-8")
                    file_hasher.update(encoded)
                    try:
                        alert = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise ValueError(
                            f"invalid JSON at {path}:{line_number}: {exc}"
                        ) from exc
                    if not isinstance(alert, dict):
                        continue
                    timestamp = _alert_timestamp(alert, detector)
                    if timestamp is None:
                        continue
                    phase = _phase_at(window_map.get(scenario, []), timestamp)
                    for ioc in extract_iocs(alert):
                        if ioc.type.value not in {"ip", "domain"}:
                            continue
                        roles = tuple(sorted(ioc.roles))
                        occurrence = Occurrence(
                            scenario=scenario,
                            detector=detector,
                            source_file=path.name,
                            line_number=line_number,
                            timestamp=timestamp,
                            temporal_context="attack_window" if phase else "background",
                            attack_phase=phase,
                            source_paths=tuple(sorted(ioc.source_paths)),
                            roles=roles,
                            alert_sha256=hashlib.sha256(encoded).hexdigest(),
                        )
                        key = (ioc.type.value, ioc.value)
                        aggregate = candidates.setdefault(
                            key,
                            CandidateAggregate(
                                indicator=ioc.value,
                                indicator_type=ioc.type.value,
                            ),
                        )
                        aggregate.add(occurrence)
            files_used.append(
                {
                    "name": path.name,
                    "bytes": path.stat().st_size,
                    "lines": line_count,
                    "sha256": file_hasher.hexdigest(),
                }
            )

    selected_candidates = _balanced_sample(list(candidates.values()), limit)
    cases = [
        _candidate_to_case(index, candidate)
        for index, candidate in enumerate(selected_candidates, 1)
    ]
    validate_scenario_isolation(cases)
    canonical_cases = json.dumps(
        cases, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    manifest = {
        "schema_version": 2,
        "source_dataset": "AIT Alert Data Set (AIT-ADS)",
        "evaluation_role": "pilot",
        "dataset_split": "dev",
        "selection_seed": _SELECTION_SEED,
        "split_unit": "scenario",
        "pilot_scenarios": sorted(selected),
        "reserved_scenarios": sorted(set(known) - set(selected)),
        "labels_sha256": hashlib.sha256(labels_path.read_bytes()).hexdigest(),
        "converter_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "product_parser_sha256": hashlib.sha256(
            (Path(__file__).parents[1] / "app" / "input" / "parser.py").read_bytes()
        ).hexdigest(),
        "candidate_content_sha256": hashlib.sha256(canonical_cases).hexdigest(),
        "label_policy": (
            "AIT-ADS time windows are context only. All candidates remain unknown "
            "until independent expert adjudication; temporal overlap is never a verdict."
        ),
        "pilot_reason": (
            "These scenarios and candidates were inspected while the converter and "
            "evaluation protocol were developed; they are not an independent holdout."
        ),
        "sampling_policy": (
            "Deterministic round-robin over scenario-set, temporal context, and IOC type; "
            "all occurrences are aggregated before sampling."
        ),
        "candidate_count": len(cases),
        "available_unique_candidates": len(candidates),
        "requested_limit": limit,
        "files": files_used,
    }
    return cases, manifest


def _candidate_rank(candidate: CandidateAggregate) -> str:
    key = f"{_SELECTION_SEED}:{candidate.indicator_type}:{candidate.indicator}"
    return hashlib.sha256(key.encode()).hexdigest()


def _balanced_sample(
    candidates: list[CandidateAggregate], limit: int
) -> list[CandidateAggregate]:
    strata: dict[tuple[str, str, str], list[CandidateAggregate]] = defaultdict(list)
    for candidate in candidates:
        scenario_key = "+".join(sorted(candidate.scenarios))
        strata[(scenario_key, candidate.temporal_context, candidate.indicator_type)].append(
            candidate
        )
    for values in strata.values():
        values.sort(key=_candidate_rank)
    selected: list[CandidateAggregate] = []
    while len(selected) < min(limit, len(candidates)):
        progressed = False
        for stratum in sorted(strata):
            values = strata[stratum]
            if values:
                selected.append(values.pop(0))
                progressed = True
                if len(selected) == limit:
                    break
        if not progressed:
            break
    return selected


def _candidate_to_case(index: int, candidate: CandidateAggregate) -> dict[str, Any]:
    phases = sorted(candidate.attack_phase_counts)
    source_paths = [
        {"path": path, "count": count}
        for path, count in candidate.source_path_counts.most_common()
    ]
    provenance = [
        {
            "scenario": item.scenario,
            "detector": item.detector,
            "source_file": item.source_file,
            "line_number": item.line_number,
            "timestamp": item.timestamp,
            "temporal_context": item.temporal_context,
            "attack_phase": item.attack_phase,
            "source_paths": list(item.source_paths),
            "roles": list(item.roles),
            "alert_sha256": item.alert_sha256,
        }
        for item in candidate.provenance_samples
    ]
    return {
        "id": f"ait-pilot-{index:03d}",
        "indicator": candidate.indicator,
        "type": candidate.indicator_type,
        "split": "dev",
        "evaluation_role": "pilot",
        "label": "unknown",
        "pivot_required": candidate.indicator_type == "domain",
        "expected_sources": ["dns", "whois"],
        "notes": "AIT-ADS pilot candidate; independent expert adjudication required.",
        "scenarios": sorted(candidate.scenarios),
        "detectors": sorted(candidate.detectors),
        "source_files": sorted(candidate.source_files),
        "temporal_context": candidate.temporal_context,
        "attack_phases": phases,
        "occurrence_count": candidate.occurrence_count,
        "attack_window_occurrences": candidate.attack_window_occurrences,
        "background_occurrences": candidate.background_occurrences,
        "source_paths": source_paths,
        "role_counts": dict(sorted(candidate.role_counts.items())),
        "provenance_samples": provenance,
        "requires_expert_label": True,
    }


def _phase_at(windows: list[AttackWindow], timestamp: float) -> str | None:
    for window in windows:
        if window.start <= timestamp <= window.end:
            return window.attack
    return None


def _alert_timestamp(alert: dict[str, Any], detector: str) -> float | None:
    if detector == "wazuh":
        raw = alert.get("@timestamp")
        if not isinstance(raw, str):
            return None
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    log_data = alert.get("LogData")
    if not isinstance(log_data, dict):
        return None
    for key in ("Timestamps", "DetectionTimestamp"):
        values = log_data.get(key)
        if isinstance(values, list) and values:
            try:
                return float(values[0])
            except (TypeError, ValueError):
                continue
    return None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build an aggregated AIT-ADS pilot set requiring expert labels."
    )
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--dataset-out", type=Path, required=True)
    parser.add_argument("--manifest-out", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=150)
    parser.add_argument(
        "--pilot-scenarios",
        default="",
        help="comma-separated complete scenarios; empty uses the stable pilot selection",
    )
    args = parser.parse_args()
    selected = tuple(
        item.strip() for item in args.pilot_scenarios.split(",") if item.strip()
    ) or None
    cases, manifest = prepare_pilot_candidates(
        args.root, pilot_scenarios=selected, limit=args.limit
    )
    args.dataset_out.parent.mkdir(parents=True, exist_ok=True)
    args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
    args.dataset_out.write_text(
        json.dumps(cases, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    args.manifest_out.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
