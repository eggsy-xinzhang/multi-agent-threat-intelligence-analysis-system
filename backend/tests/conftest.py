from __future__ import annotations

from pathlib import Path

import pytest

from app.models import Evidence, IndicatorType, Source, SourcePlan
from app.osint.registry import SourceConfig
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore


# ---------------------------------------------------------------------------
# Fake fetchers — offline, deterministic, no real network calls
# ---------------------------------------------------------------------------


class _FakeDns:
    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            normalized={"a_records": ["1.2.3.4"], "resolves": True},
        )


class _FakeWhois:
    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        return Evidence(
            investigation_id=investigation_id,
            source=Source.whois,
            normalized={"registrar": "Fake Registrar", "country": "US"},
        )


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def tmp_db_store(tmp_path: Path):
    session = make_session_factory(build_engine(f"sqlite:///{tmp_path}/t.db"))()
    try:
        yield SqliteStore(session)
    finally:
        session.close()


@pytest.fixture
def mock_fetchers(monkeypatch: pytest.MonkeyPatch):
    # CRITICAL: patch the dict the Executor imports at its module level.
    # app.service.FETCHERS and app.agents.executor.FETCHERS are two separate
    # references — patching only one leaves the other pointing at real network code.
    fake: dict[Source, object] = {Source.dns: _FakeDns(), Source.whois: _FakeWhois()}
    # raising=False: app.agents.executor does not exist until T4; once it does,
    # the patch applies normally. Tests that need executor must run after T4.
    monkeypatch.setattr("app.agents.executor.FETCHERS", fake, raising=False)
    monkeypatch.setattr("app.service.FETCHERS", fake)
    return fake


@pytest.fixture
def mock_registry():
    """Lightweight SourceRegistry substitute — no YAML, no network."""

    class _MockRegistry:
        def plan_for(self, indicator_type: IndicatorType) -> SourcePlan:
            return SourcePlan(
                indicator="",
                type=indicator_type,
                sources=[Source.dns, Source.whois],
            )

        def config_for(self, source: Source) -> SourceConfig:
            return SourceConfig(
                name=source.value,
                tier=1,
                supported_types=["domain", "ip"],
                requires_key=False,
                enabled=True,
                timeout=5,
            )

    return _MockRegistry()


@pytest.fixture
def no_default_db(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    sentinel = f"sqlite:///{tmp_path}/sentinel.db"
    monkeypatch.setattr("app.service.DEFAULT_DB_URL", sentinel)
    # raising=False: app.agents.graph does not exist until T6.
    monkeypatch.setattr("app.agents.graph.DEFAULT_DB_URL", sentinel, raising=False)
