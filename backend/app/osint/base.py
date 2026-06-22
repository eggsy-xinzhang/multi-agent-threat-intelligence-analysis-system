"""Fetcher protocol and stub implementation (Layer ③ interface).

All OSINT source modules must satisfy the Fetcher protocol.
StubFetcher returns deterministic Evidence for smoke-testing without real APIs.
"""

from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import uuid4

from ..models import Evidence, Indicator, Source, Verdict


@runtime_checkable
class Fetcher(Protocol):
    """Contract every OSINT source fetcher must satisfy.

    fetch(indicator) → Evidence
      - Always returns an Evidence object (never raises).
      - On API failure: set evidence.error, leave verdict=unknown, confidence=0.
    """

    def fetch(self, indicator: Indicator) -> Evidence:
        ...


class StubFetcher:
    """Deterministic stub — no network, fixed output. Used in B3 smoke tests."""

    source: Source = Source.dns

    def fetch(self, indicator: Indicator) -> Evidence:
        return Evidence(
            source=self.source,
            indicator_value=indicator.normalized_value,
            raw_data={"stub": True},
            normalized={"stub": True},
            verdict=Verdict.unknown,
            confidence=0.5,
            summary="Stub evidence — no real query performed.",
            fetched_at=datetime.utcnow(),
        )
