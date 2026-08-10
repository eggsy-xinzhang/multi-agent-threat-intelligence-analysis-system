from __future__ import annotations

import os
from dataclasses import dataclass, field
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
    api_key_env: str | None = None   # env-var name that holds the API key, if any
    cache_ttl_seconds: int = 3600
    stale_if_error_seconds: int = 86400
    request_version: str = "v1"

    def key_available(self) -> bool:
        """True when the source's API key env var is set and non-empty."""
        if not self.requires_key:
            return True
        return bool(self.api_key_env and os.getenv(self.api_key_env))

    def is_callable(self) -> bool:
        """True when the source can be called right now (enabled + key available)."""
        return self.enabled and (not self.requires_key or self.key_available())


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
                api_key_env=entry.get("api_key_env") or None,
                cache_ttl_seconds=int(entry.get("cache_ttl_seconds", 3600)),
                stale_if_error_seconds=int(entry.get("stale_if_error_seconds", 86400)),
                request_version=str(entry.get("request_version", "v1")),
            )
            self._configs[source] = cfg
            self._ordered.append(source)

    @staticmethod
    def _validate_entry(entry: Any) -> None:
        required = {"name", "tier", "supported_types", "requires_key", "enabled", "timeout"}
        missing = required - set(entry.keys())
        if missing:
            raise ValueError(f"sources.yaml entry missing fields: {missing} in {entry}")
        if int(entry["timeout"]) <= 0:
            raise ValueError("sources.yaml timeout must be > 0")
        for field_name in ("cache_ttl_seconds", "stale_if_error_seconds"):
            if int(entry.get(field_name, 0)) < 0:
                raise ValueError(f"sources.yaml {field_name} must be >= 0")
        if not str(entry.get("request_version", "v1")).strip():
            raise ValueError("sources.yaml request_version must be non-empty")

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

    @property
    def source_names(self) -> list[str]:
        """All source names in registry declaration order, enabled and disabled."""
        return [s.value for s in self._ordered]

    def config_for(self, source: Source) -> SourceConfig:
        """Return the SourceConfig for a given source, or raise KeyError."""
        try:
            return self._configs[source]
        except KeyError:
            raise KeyError(f"Source '{source}' not found in registry")
