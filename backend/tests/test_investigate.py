from collections.abc import Generator
from pathlib import Path
from unittest.mock import patch

import pytest

from app.models import (
    Evidence,
    IndicatorType,
    InvestigationStatus,
    Source,
    SourceStatus,
    Verdict,
)
from app.service import detect_and_validate, investigate
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def store(tmp_path: Path) -> Generator[SqliteStore, None, None]:
    engine = build_engine(f"sqlite:///{tmp_path}/test.db")
    session = make_session_factory(engine)()
    try:
        yield SqliteStore(session)
    finally:
        session.close()


class _FakeFetcher:
    """Minimal fetcher that returns a controlled Evidence."""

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


_DNS_WITH_A = _FakeFetcher(
    Source.dns,
    normalized={"a_records": ["93.184.216.34"], "ptr": None, "resolves": True},
)
_DNS_NO_A = _FakeFetcher(
    Source.dns,
    normalized={"a_records": [], "ptr": None, "resolves": False},
    error="NXDOMAIN",
)
_DNS_PTR = _FakeFetcher(
    Source.dns,
    normalized={"a_records": [], "ptr": "one.one.one.one.", "resolves": True},
)
_WHOIS_OK = _FakeFetcher(
    Source.whois,
    normalized={"registrar": "Test Registrar", "country": "US"},
)

_FETCHERS_DOMAIN = {Source.dns: _DNS_WITH_A, Source.whois: _WHOIS_OK}
_FETCHERS_IP = {Source.dns: _DNS_PTR, Source.whois: _WHOIS_OK}
_FETCHERS_DNS_FAIL = {Source.dns: _DNS_NO_A, Source.whois: _WHOIS_OK}


# ---------------------------------------------------------------------------
# investigate() — L1 multi-source behaviour
# ---------------------------------------------------------------------------


def test_investigate_returns_completed_result(store: SqliteStore) -> None:
    with patch("app.service.FETCHERS", _FETCHERS_DOMAIN):
        result = investigate("example.com", store=store)

    assert result.indicator == "example.com"
    assert result.type == IndicatorType.domain
    assert result.status == InvestigationStatus.completed


def test_investigate_result_contains_multi_source_evidence(store: SqliteStore) -> None:
    with patch("app.service.FETCHERS", _FETCHERS_DOMAIN):
        result = investigate("example.com", store=store)

    # L1: dns + whois for domain, dns + whois for pivot IP = 4 evidence entries
    assert len(result.evidence) == 4
    sources = {e.source for e in result.evidence}
    assert Source.dns in sources
    assert Source.whois in sources


def test_investigate_logs_contain_queried_and_skipped(store: SqliteStore) -> None:
    with patch("app.service.FETCHERS", _FETCHERS_DOMAIN):
        result = investigate("example.com", store=store)

    actions = {log.action for log in result.logs}
    assert SourceStatus.queried.value in actions
    assert SourceStatus.skipped.value in actions


def test_investigate_log_components_are_source_names(store: SqliteStore) -> None:
    valid_sources = {s.value for s in Source}
    with patch("app.service.FETCHERS", _FETCHERS_DOMAIN):
        result = investigate("example.com", store=store)

    for log in result.logs:
        assert log.component in valid_sources


def test_investigate_persists_to_db(store: SqliteStore) -> None:
    with patch("app.service.FETCHERS", _FETCHERS_DOMAIN):
        result = investigate("example.com", store=store)

    from_db = store.get_investigation(result.id)
    assert from_db is not None
    assert from_db.status == InvestigationStatus.completed
    assert len(from_db.evidence) == 4


def test_investigate_ip_indicator(store: SqliteStore) -> None:
    with patch("app.service.FETCHERS", _FETCHERS_IP):
        result = investigate("1.1.1.1", store=store)

    assert result.type == IndicatorType.ip
    assert result.status == InvestigationStatus.completed
    # IP: 2 evidence (dns + whois), no pivot
    assert len(result.evidence) == 2
    assert all(e.derived_from is None for e in result.evidence)


def test_investigate_dns_failure_still_completes(store: SqliteStore) -> None:
    with patch("app.service.FETCHERS", _FETCHERS_DNS_FAIL):
        result = investigate("nonexistent.invalid", store=store)

    assert result.status == InvestigationStatus.completed
    dns_evs = [e for e in result.evidence if e.source == Source.dns]
    assert len(dns_evs) == 2
    assert all(item.error == "NXDOMAIN" for item in dns_evs)
    assert any(log.action == "source_retry" for log in result.logs)


# ---------------------------------------------------------------------------
# detect_and_validate() — unchanged from L0
# ---------------------------------------------------------------------------


def test_detect_domain() -> None:
    assert detect_and_validate("example.com") == IndicatorType.domain


def test_detect_subdomain() -> None:
    assert detect_and_validate("sub.example.co.uk") == IndicatorType.domain


def test_detect_ipv4() -> None:
    assert detect_and_validate("93.184.216.34") == IndicatorType.ip


def test_detect_ipv6() -> None:
    assert detect_and_validate("2001:db8::1") == IndicatorType.ip


def test_detect_url() -> None:
    assert detect_and_validate(
        "https://4z0tdlyo.calvaryhospice.org/?ublib=f0a461af"
    ) == IndicatorType.url


def test_detect_http_url() -> None:
    assert detect_and_validate("http://example.com/path") == IndicatorType.url


def test_detect_bare_host_is_domain_not_url() -> None:
    # A host WITHOUT a scheme stays a domain — url is only for scheme://host strings.
    assert detect_and_validate("example.com") == IndicatorType.domain


def test_detect_non_http_scheme_raises() -> None:
    # Only http/https are URL indicators; ftp:// etc. are not supported.
    with pytest.raises(ValueError):
        detect_and_validate("ftp://example.com/file")


def test_detect_invalid_raises() -> None:
    with pytest.raises(ValueError):
        detect_and_validate("not valid !!")


def test_detect_empty_raises() -> None:
    with pytest.raises(ValueError):
        detect_and_validate("")
