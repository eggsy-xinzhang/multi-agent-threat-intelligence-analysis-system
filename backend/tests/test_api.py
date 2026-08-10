import dataclasses
from collections.abc import Generator
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.main import app
from app.api.routes import get_store
from app.core.config import ReasoningConfig, get_config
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


@pytest.fixture(autouse=True)
def deterministic_reasoning(monkeypatch: pytest.MonkeyPatch) -> None:
    """API contract tests must never depend on local LLM credentials or network access."""
    cfg = dataclasses.replace(get_config(), reasoning=ReasoningConfig(mode="rule"))
    for module in (
        "app.agents.graph",
        "app.agents.executor",
        "app.agents.orchestrator",
        "app.agents.reasoning",
    ):
        monkeypatch.setattr(f"{module}.get_config", lambda cfg=cfg: cfg)

    def unexpected_llm_call(*args: object, **kwargs: object) -> None:
        raise AssertionError("API contract tests must not call LiteLLM")

    monkeypatch.setattr("app.agents.orchestrator.complete_json", unexpected_llm_call)
    monkeypatch.setattr("app.agents.reasoning.complete_json", unexpected_llm_call)
    monkeypatch.setattr("app.agents.executor.FETCHERS", _MOCK_FETCHERS)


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


def test_post_complete_alert_with_no_ioc_returns_auditable_uncertain_result(
    client: TestClient,
) -> None:
    alert = {"agent": {"ip": "10.0.0.4"}, "message": "local authentication event"}
    resp = client.post("/api/v1/investigations", json={"alert": alert})
    assert resp.status_code == 201
    data = resp.json()
    assert data["type"] == "alert"
    assert data["raw_alert"] == alert
    assert data["extracted_iocs"] == []
    assert data["status"] == "uncertain"
    assert data["stop_reason"] == "no_actionable_ioc"


def test_post_alert_redacts_sensitive_fields_and_returns_safe_context(
    client: TestClient,
) -> None:
    alert = {
        "rule": {"id": "9001", "description": "External connection"},
        "dst_ip": "8.8.8.8",
        "authorization": "Bearer do-not-persist",
    }
    resp = client.post("/api/v1/investigations", json={"alert": alert})
    assert resp.status_code == 201
    data = resp.json()
    assert data["raw_alert"]["authorization"] == "[REDACTED]"
    assert data["alert_context"]["rule_id"] == "9001"
    assert data["alert_context"]["redacted_fields"] == 1


def test_post_rejects_indicator_and_alert_together(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/investigations",
        json={"indicator": "8.8.8.8", "alert": {"dst_ip": "8.8.8.8"}},
    )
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
    assert body["source_statuses"]
    assert {item["status"] for item in body["source_statuses"]} == {"records_found"}
    assert "evidence_limitations" in body


def test_get_report_not_found(client: TestClient) -> None:
    resp = client.get("/api/v1/investigations/no-such-id/report")
    assert resp.status_code == 404


@pytest.mark.usefixtures("no_default_db")
def test_get_formal_audit_report(client: TestClient, mock_fetchers) -> None:
    post = client.post("/api/v1/investigations", json={"indicator": "example.com"})
    assert post.status_code == 201
    inv_id = post.json()["id"]

    response = client.get(f"/api/v1/investigations/{inv_id}/audit")

    assert response.status_code == 200
    body = response.json()
    assert body["schema_version"] == "audit-v2"
    assert body["complete"] is True, [
        check for check in body["checks"] if not check["passed"]
    ]
    assert body["score"] == 1.0
    assert body["broken_links"] == []


def test_get_formal_audit_report_not_found(client: TestClient) -> None:
    response = client.get("/api/v1/investigations/no-such-id/audit")
    assert response.status_code == 404
