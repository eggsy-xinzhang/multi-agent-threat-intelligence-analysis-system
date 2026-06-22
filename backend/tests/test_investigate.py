from collections.abc import Generator
from pathlib import Path
from unittest.mock import patch

import pytest

from app.models import (
    Evidence,
    IndicatorType,
    InvestigationStatus,
    Source,
    Verdict,
)
from app.service import detect_and_validate, investigate
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def store(tmp_path: Path) -> Generator[SqliteStore, None, None]:
    engine = build_engine(f"sqlite:///{tmp_path}/test.db")
    session = make_session_factory(engine)()
    try:
        yield SqliteStore(session)
    finally:
        session.close()


def _fake_dns_evidence(indicator: str, investigation_id: str) -> Evidence:
    return Evidence(
        investigation_id=investigation_id,
        source=Source.dns,
        raw_data={"type": "A", "records": ["93.184.216.34"]},
        normalized={"a_records": ["93.184.216.34"], "ptr": None, "resolves": True},
        verdict=Verdict.unknown,
    )


# ---------------------------------------------------------------------------
# investigate()
# ---------------------------------------------------------------------------


def test_investigate_returns_completed_result(store: SqliteStore) -> None:
    with patch("app.service.DnsFetcher") as MockFetcher:
        MockFetcher.return_value.fetch.side_effect = _fake_dns_evidence
        result = investigate("example.com", store=store)

    assert result.indicator == "example.com"
    assert result.type == IndicatorType.domain
    assert result.status == InvestigationStatus.completed


def test_investigate_result_contains_evidence_and_log(store: SqliteStore) -> None:
    with patch("app.service.DnsFetcher") as MockFetcher:
        MockFetcher.return_value.fetch.side_effect = _fake_dns_evidence
        result = investigate("example.com", store=store)

    assert len(result.evidence) == 1
    assert result.evidence[0].source == Source.dns
    assert len(result.logs) == 1
    assert result.logs[0].component == "dns"
    assert result.logs[0].action == "queried"
    assert result.logs[0].step == 1


def test_investigate_persists_to_db(store: SqliteStore) -> None:
    with patch("app.service.DnsFetcher") as MockFetcher:
        MockFetcher.return_value.fetch.side_effect = _fake_dns_evidence
        result = investigate("example.com", store=store)

    from_db = store.get_investigation(result.id)
    assert from_db is not None
    assert from_db.status == InvestigationStatus.completed
    assert len(from_db.evidence) == 1
    assert len(from_db.logs) == 1


def test_investigate_ip_indicator(store: SqliteStore) -> None:
    def _fake_ptr(indicator: str, investigation_id: str) -> Evidence:
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            normalized={"a_records": [], "ptr": "one.one.one.one.", "resolves": True},
            verdict=Verdict.unknown,
        )

    with patch("app.service.DnsFetcher") as MockFetcher:
        MockFetcher.return_value.fetch.side_effect = _fake_ptr
        result = investigate("1.1.1.1", store=store)

    assert result.type == IndicatorType.ip
    assert result.status == InvestigationStatus.completed


def test_investigate_dns_failure_still_completes(store: SqliteStore) -> None:
    def _error_evidence(indicator: str, investigation_id: str) -> Evidence:
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            normalized={"a_records": [], "ptr": None, "resolves": False},
            verdict=Verdict.unknown,
            error="NXDOMAIN",
        )

    with patch("app.service.DnsFetcher") as MockFetcher:
        MockFetcher.return_value.fetch.side_effect = _error_evidence
        result = investigate("nonexistent.invalid", store=store)

    assert result.status == InvestigationStatus.completed
    assert result.evidence[0].error == "NXDOMAIN"


# ---------------------------------------------------------------------------
# detect_and_validate()
# ---------------------------------------------------------------------------


def test_detect_domain() -> None:
    assert detect_and_validate("example.com") == IndicatorType.domain


def test_detect_subdomain() -> None:
    assert detect_and_validate("sub.example.co.uk") == IndicatorType.domain


def test_detect_ipv4() -> None:
    assert detect_and_validate("93.184.216.34") == IndicatorType.ip


def test_detect_ipv6() -> None:
    assert detect_and_validate("2001:db8::1") == IndicatorType.ip


def test_detect_invalid_raises() -> None:
    with pytest.raises(ValueError):
        detect_and_validate("not valid !!")


def test_detect_empty_raises() -> None:
    with pytest.raises(ValueError):
        detect_and_validate("")
