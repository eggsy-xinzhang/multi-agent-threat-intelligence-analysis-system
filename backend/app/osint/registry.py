from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from app.models import IndicatorType, Source, SourcePlan

_DEFAULT_YAML = Path(__file__).parent / "sources.yaml"


@dataclass(frozen=True)
class SourceConfig:
    name: str
    tier: int
    supported_types: list[str]
    requires_key: bool
    enabled: bool
    timeout: int


class SourceRegistry:
    """Loads sources.yaml and produces ordered SourcePlans for a given indicator type.

    Does not perform any network calls or decide whether to query a source —
    that is the fixed pipeline's responsibility.
    """

    def __init__(self, path: Path | None = None) -> None:
        self._configs: dict[Source, SourceConfig] = {}
        self._ordered: list[Source] = []
        self._load(path or _DEFAULT_YAML)

    def _load(self, path: Path) -> None:
        try:
            raw: Any = yaml.safe_load(path.read_text())
        except FileNotFoundError:
            raise FileNotFoundError(f"sources.yaml not found at {path}")
        except yaml.YAMLError as exc:
            raise ValueError(f"Malformed sources.yaml: {exc}")

        if not isinstance(raw, dict) or "sources" not in raw:
            raise ValueError("sources.yaml must have a top-level 'sources' list")

        for entry in raw["sources"]:
            self._validate_entry(entry)
            try:
                source = Source(entry["name"])
            except ValueError:
                raise ValueError(
                    f"sources.yaml: name '{entry['name']}' has no matching Source enum value"
                )
            cfg = SourceConfig(
                name=entry["name"],
                tier=int(entry["tier"]),
                supported_types=[str(t) for t in entry["supported_types"]],
                requires_key=bool(entry["requires_key"]),
                enabled=bool(entry["enabled"]),
                timeout=int(entry["timeout"]),
            )
            self._configs[source] = cfg
            self._ordered.append(source)

    @staticmethod
    def _validate_entry(entry: Any) -> None:
        required = {"name", "tier", "supported_types", "requires_key", "enabled", "timeout"}
        missing = required - set(entry.keys())
        if missing:
            raise ValueError(f"sources.yaml entry missing fields: {missing} in {entry}")

    def plan_for(self, indicator_type: IndicatorType) -> SourcePlan:
        """Return an ordered SourcePlan for the given indicator type.

        The plan includes all sources whose supported_types contains this type,
        sorted by tier (ascending) then by yaml declaration order. Disabled sources
        are included so the pipeline can log them as skipped.
        """
        type_str = indicator_type.value
        matching = [
            s for s in self._ordered
            if type_str in self._configs[s].supported_types
        ]
        # Stable sort: primary key tier, secondary key preserves yaml order.
        matching.sort(key=lambda s: self._configs[s].tier)
        return SourcePlan(indicator="", type=indicator_type, sources=matching)

    def config_for(self, source: Source) -> SourceConfig:
        """Return the SourceConfig for a given source, or raise KeyError."""
        try:
            return self._configs[source]
        except KeyError:
            raise KeyError(f"Source '{source}' not found in registry")
