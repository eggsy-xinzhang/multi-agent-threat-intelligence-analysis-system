from collections.abc import Generator
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.main import app
from app.api.routes import get_store
from app.models import Evidence, Source, SourceStatus, Verdict
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore


class _FakeFetcher:
    def __init__(self, source: Source, normalized: dict, error: str | None = None) -> None:
        self._source = source
        self._normalized = normalized
        self._error = error

    def fetch(self, indicator: str, inv_id: str) -> Evidence:
        return Evidence(
            investigation_id=inv_id,
            source=self._source,
            normalized=dict(self._normalized),
            error=self._error,
            verdict=Verdict.unknown,
        )


_MOCK_FETCHERS = {
    Source.dns: _FakeFetcher(
        Source.dns,
        normalized={"a_records": ["93.184.216.34"], "ptr": None, "resolves": True},
    ),
    Source.whois: _FakeFetcher(
        Source.whois,
        normalized={"registrar": "Test Registrar", "country": "US"},
    ),
}


@pytest.fixture
def client(tmp_path: Path) -> Generator[TestClient, None, None]:
    engine = build_engine(f"sqlite:///{tmp_path}/test.db")

    def _override() -> Generator[SqliteStore, None, None]:
        session = make_session_factory(engine)()
        try:
            yield SqliteStore(session)
        finally:
            session.close()

    app.dependency_overrides[get_store] = _override
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# /health
# ---------------------------------------------------------------------------


def test_health(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


# ---------------------------------------------------------------------------
# POST /api/v1/investigations
# ---------------------------------------------------------------------------


def test_post_investigation_returns_201(client: TestClient) -> None:
    with patch("app.agents.executor.FETCHERS", _MOCK_FETCHERS):
        resp = client.post("/api/v1/investigations", json={"indicator": "example.com"})

    assert resp.status_code == 201
    data = resp.json()
    assert data["indicator"] == "example.com"
    # L4 T8: dns/whois are context-only sources -> verdict="unknown" -> status is
    # correctly "uncertain" (no decisive verdict reached), not "completed".
    assert data["status"] == "uncertain"
    # system runner: dns+whois for domain + dns+whois for pivot IP = 4 evidence
    assert len(data["evidence"]) == 4
    sources = {ev["source"] for ev in data["evidence"]}
    assert "dns" in sources
    assert "whois" in sources
    # Logs contain both queried and skipped actions
    actions = {log["action"] for log in data["logs"]}
    assert SourceStatus.queried.value in actions
    assert SourceStatus.skipped.value in actions


def test_post_invalid_indicator_returns_422(client: TestClient) -> None:
    resp = client.post("/api/v1/investigations", json={"indicator": "not valid !!"})
    assert resp.status_code == 422


def test_post_missing_body_returns_422(client: TestClient) -> None:
    resp = client.post("/api/v1/investigations", json={})
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# GET /api/v1/investigations/{id}
# ---------------------------------------------------------------------------


def test_get_investigation_by_id(client: TestClient) -> None:
    with patch("app.agents.executor.FETCHERS", _MOCK_FETCHERS):
        post = client.post("/api/v1/investigations", json={"indicator": "example.com"})

    inv_id = post.json()["id"]
    resp = client.get(f"/api/v1/investigations/{inv_id}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == inv_id
    # L4 T8: dns/whois context-only -> verdict="unknown" -> "uncertain", not "completed".
    assert data["status"] == "uncertain"
    assert len(data["evidence"]) == 4


def test_get_investigation_not_found(client: TestClient) -> None:
    resp = client.get("/api/v1/investigations/no-such-id")
    assert resp.status_code == 404


@pytest.mark.usefixtures("no_default_db")
def test_post_investigation_has_new_fields(client: TestClient, mock_fetchers) -> None:
    resp = client.post("/api/v1/investigations", json={"indicator": "example.com"})
    assert resp.status_code == 201
    data = resp.json()
    assert "iterations" in data and "stop_reason" in data
    assert data["iterations"] >= 1
    assert data["stop_reason"] is not None


# ---------------------------------------------------------------------------
# T6 — verdict scalars + GET /report endpoint
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_default_db")
def test_post_investigation_has_verdict(client: TestClient, mock_fetchers) -> None:
    resp = client.post("/api/v1/investigations", json={"indicator": "example.com"})
    assert resp.status_code == 201
    data = resp.json()
    # L3 system runner always produces verdict + confidence (may be unknown/low for context-only)
    assert "verdict" in data
    assert "confidence" in data
    assert "risk_score" in data
    assert "risk_level" in data


@pytest.mark.usefixtures("no_default_db")
def test_get_report(client: TestClient, mock_fetchers) -> None:
    post = client.post("/api/v1/investigations", json={"indicator": "example.com"})
    assert post.status_code == 201
    inv_id = post.json()["id"]

    rep = client.get(f"/api/v1/investigations/{inv_id}/report")
    assert rep.status_code == 200
    body = rep.json()
    assert "evidence_claims" in body
    assert "verdict" in body
    assert "risk_score" in body
    assert "rationale" in body


def test_get_report_not_found(client: TestClient) -> None:
    resp = client.get("/api/v1/investigations/no-such-id/report")
    assert resp.status_code == 404
