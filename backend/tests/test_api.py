from collections.abc import Generator
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.main import app
from app.api.routes import get_store
from app.models import Evidence, Source, Verdict
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore


def _fake_dns(indicator: str, investigation_id: str) -> Evidence:
    return Evidence(
        investigation_id=investigation_id,
        source=Source.dns,
        raw_data={"type": "A", "records": ["93.184.216.34"]},
        normalized={"a_records": ["93.184.216.34"], "ptr": None, "resolves": True},
        verdict=Verdict.unknown,
    )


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
    with patch("app.service.DnsFetcher") as MockFetcher:
        MockFetcher.return_value.fetch.side_effect = _fake_dns
        resp = client.post("/api/v1/investigations", json={"indicator": "example.com"})

    assert resp.status_code == 201
    data = resp.json()
    assert data["indicator"] == "example.com"
    assert data["status"] == "completed"
    assert len(data["evidence"]) == 1
    assert data["evidence"][0]["source"] == "dns"
    assert len(data["logs"]) == 1
    assert data["logs"][0]["action"] == "queried"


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
    with patch("app.service.DnsFetcher") as MockFetcher:
        MockFetcher.return_value.fetch.side_effect = _fake_dns
        post = client.post("/api/v1/investigations", json={"indicator": "example.com"})

    inv_id = post.json()["id"]
    resp = client.get(f"/api/v1/investigations/{inv_id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == inv_id
    assert resp.json()["status"] == "completed"


def test_get_investigation_not_found(client: TestClient) -> None:
    resp = client.get("/api/v1/investigations/no-such-id")
    assert resp.status_code == 404
