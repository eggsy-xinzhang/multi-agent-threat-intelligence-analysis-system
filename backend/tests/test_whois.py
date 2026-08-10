from __future__ import annotations

from datetime import datetime
from unittest.mock import MagicMock, patch

from app.models import Source, Verdict
from app.osint.dispatch import FETCHERS
from app.osint.whois import WhoisFetcher


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SENTINEL = object()  # distinguish "not passed" from explicit None


def _domain_mock(
    registrar: str | None = "Example Registrar, LLC",
    creation_date: datetime | list[datetime] | None = _SENTINEL,  # type: ignore[assignment]
    expiration_date: datetime | list[datetime] | None = _SENTINEL,  # type: ignore[assignment]
    name_servers: list[str] | None = _SENTINEL,  # type: ignore[assignment]
    country: str | None = "US",
) -> MagicMock:
    m = MagicMock()
    m.registrar = registrar
    m.creation_date = datetime(2000, 1, 1) if creation_date is _SENTINEL else creation_date
    m.expiration_date = datetime(2030, 1, 1) if expiration_date is _SENTINEL else expiration_date
    m.name_servers = ["NS1.EXAMPLE.COM"] if name_servers is _SENTINEL else name_servers
    m.country = country
    return m


def _rdap_result(
    asn: str = "15133",
    org: str = "EDGECAST",
    cidr: str = "93.184.216.0/24",
    country: str = "US",
) -> dict:
    return {
        "asn": asn,
        "asn_description": org,
        "network": {"name": org, "cidr": cidr, "country": country},
    }


INV_ID = "inv-test-001"

# ---------------------------------------------------------------------------
# Domain WHOIS — success
# ---------------------------------------------------------------------------

def test_domain_whois_returns_normalized_evidence() -> None:
    fetcher = WhoisFetcher()
    with patch("app.osint.whois.whois.whois", return_value=_domain_mock()) as mock_w:
        ev = fetcher.fetch("example.com", INV_ID)

    mock_w.assert_called_once_with("example.com", timeout=10)
    assert ev.source == Source.whois
    assert ev.verdict == Verdict.unknown
    assert ev.error is None
    assert ev.normalized["registrar"] == "Example Registrar, LLC"
    assert ev.normalized["country"] == "US"
    assert isinstance(ev.normalized["name_servers"], list)
    assert "ns1.example.com" in ev.normalized["name_servers"]


def test_domain_whois_list_creation_date_uses_first() -> None:
    dates = [datetime(2000, 6, 1), datetime(2001, 1, 1)]
    fetcher = WhoisFetcher()
    with patch("app.osint.whois.whois.whois", return_value=_domain_mock(creation_date=dates)):
        ev = fetcher.fetch("example.com", INV_ID)

    assert "2000-06-01" in ev.normalized["creation_date"]


def test_domain_whois_none_fields_do_not_crash() -> None:
    fetcher = WhoisFetcher()
    mock = _domain_mock(registrar=None, creation_date=None, expiration_date=None,
                        name_servers=None, country=None)
    with patch("app.osint.whois.whois.whois", return_value=mock):
        ev = fetcher.fetch("example.com", INV_ID)

    assert ev.error is None
    assert ev.normalized["registrar"] is None
    assert ev.normalized["creation_date"] is None
    assert ev.normalized["name_servers"] == []


# ---------------------------------------------------------------------------
# Domain WHOIS — failure
# ---------------------------------------------------------------------------

def test_domain_whois_exception_returns_error_evidence() -> None:
    fetcher = WhoisFetcher()
    with patch("app.osint.whois.whois.whois", side_effect=ConnectionError("timeout")):
        ev = fetcher.fetch("example.com", INV_ID)

    assert ev.source == Source.whois
    assert ev.verdict == Verdict.unknown
    assert ev.error is not None
    assert "timeout" in ev.error


# ---------------------------------------------------------------------------
# IP WHOIS — success
# ---------------------------------------------------------------------------

def test_ip_whois_returns_normalized_evidence() -> None:
    fetcher = WhoisFetcher()
    mock_instance = MagicMock()
    mock_instance.lookup_rdap.return_value = _rdap_result()

    with patch("app.osint.whois.IPWhois", return_value=mock_instance) as mock_cls:
        ev = fetcher.fetch("93.184.216.34", INV_ID)

    mock_cls.assert_called_once_with("93.184.216.34", timeout=5)
    mock_instance.lookup_rdap.assert_called_once_with(
        depth=1, retry_count=0, rate_limit_timeout=5
    )
    assert ev.source == Source.whois
    assert ev.verdict == Verdict.unknown
    assert ev.error is None
    assert ev.normalized["asn"] == "15133"
    assert ev.normalized["netblock"] == "93.184.216.0/24"
    assert ev.normalized["country"] == "US"


def test_ip_whois_missing_network_key_does_not_crash() -> None:
    fetcher = WhoisFetcher()
    mock_instance = MagicMock()
    mock_instance.lookup_rdap.return_value = {"asn": "12345"}  # no "network" key

    with patch("app.osint.whois.IPWhois", return_value=mock_instance):
        ev = fetcher.fetch("1.2.3.4", INV_ID)

    assert ev.error is None
    assert ev.normalized["netblock"] is None
    assert ev.normalized["country"] is None


# ---------------------------------------------------------------------------
# IP WHOIS — failure
# ---------------------------------------------------------------------------

def test_ip_whois_exception_returns_error_evidence() -> None:
    fetcher = WhoisFetcher()
    mock_instance = MagicMock()
    mock_instance.lookup_rdap.side_effect = RuntimeError("RDAP unreachable")

    with patch("app.osint.whois.IPWhois", return_value=mock_instance):
        ev = fetcher.fetch("8.8.8.8", INV_ID)

    assert ev.source == Source.whois
    assert ev.error is not None
    assert "RDAP unreachable" in ev.error


# ---------------------------------------------------------------------------
# FETCHERS mapping
# ---------------------------------------------------------------------------

def test_fetchers_contains_dns_and_whois() -> None:
    # abuseipdb is now registered (T7, default-disabled); dns+whois remain present.
    assert Source.dns in FETCHERS
    assert Source.whois in FETCHERS


def test_fetchers_whois_is_whois_fetcher() -> None:
    assert isinstance(FETCHERS[Source.whois], WhoisFetcher)
