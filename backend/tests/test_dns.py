from unittest.mock import patch

import dns.exception
import dns.resolver
import pytest

from app.models import Source, Verdict
from app.osint.dns import DnsFetcher, _is_ip


class _RData:
    """Minimal stand-in for a dnspython RData object."""

    def __init__(self, value: str) -> None:
        self._value = value

    def __str__(self) -> str:
        return self._value


# ---------------------------------------------------------------------------
# _is_ip helper
# ---------------------------------------------------------------------------


def test_is_ip_v4() -> None:
    assert _is_ip("93.184.216.34") is True


def test_is_ip_v6() -> None:
    assert _is_ip("2001:db8::1") is True


def test_is_ip_domain() -> None:
    assert _is_ip("example.com") is False


# ---------------------------------------------------------------------------
# Domain → A records
# ---------------------------------------------------------------------------


def test_domain_returns_a_records() -> None:
    with patch("dns.resolver.resolve") as mock_resolve:
        mock_resolve.return_value = [_RData("93.184.216.34"), _RData("93.184.216.35")]
        ev = DnsFetcher().fetch("example.com", "inv-1")

    assert ev.source == Source.dns
    assert ev.verdict == Verdict.unknown
    assert ev.error is None
    assert ev.investigation_id == "inv-1"
    assert ev.normalized["resolves"] is True
    assert ev.normalized["a_records"] == ["93.184.216.34", "93.184.216.35"]
    assert ev.normalized["ptr"] is None
    assert ev.raw_data["records"] == ["93.184.216.34", "93.184.216.35"]


def test_domain_nxdomain_returns_no_records_evidence() -> None:
    with patch("dns.resolver.resolve") as mock_resolve:
        mock_resolve.side_effect = dns.resolver.NXDOMAIN()
        ev = DnsFetcher().fetch("nonexistent.invalid", "inv-1")

    assert ev.error is None
    assert ev.normalized["resolves"] is False
    assert ev.normalized["a_records"] == []
    assert ev.normalized["record_status"] == "no_records"
    assert ev.raw_data["records"] == []
    assert ev.verdict == Verdict.unknown


def test_domain_no_answer_returns_no_records_evidence() -> None:
    with patch("dns.resolver.resolve") as mock_resolve:
        mock_resolve.side_effect = dns.resolver.NoAnswer()
        ev = DnsFetcher().fetch("example.com", "inv-1")

    assert ev.error is None
    assert ev.normalized["resolves"] is False
    assert ev.normalized["record_status"] == "no_records"


# ---------------------------------------------------------------------------
# IP → PTR
# ---------------------------------------------------------------------------


def test_ip_returns_ptr() -> None:
    with patch("dns.reversename.from_address") as mock_rev, \
         patch("dns.resolver.resolve") as mock_resolve:
        mock_rev.return_value = "4.216.184.93.in-addr.arpa."
        mock_resolve.return_value = [_RData("a.iana-servers.net.")]
        ev = DnsFetcher().fetch("93.184.216.34", "inv-1")

    assert ev.error is None
    assert ev.normalized["resolves"] is True
    assert ev.normalized["ptr"] == "a.iana-servers.net."
    assert ev.normalized["a_records"] == []


def test_ip_ptr_nxdomain_returns_no_records_evidence() -> None:
    with patch("dns.reversename.from_address") as mock_rev, \
         patch("dns.resolver.resolve") as mock_resolve:
        mock_rev.return_value = "4.216.184.93.in-addr.arpa."
        mock_resolve.side_effect = dns.resolver.NXDOMAIN()
        ev = DnsFetcher().fetch("93.184.216.34", "inv-1")

    assert ev.error is None
    assert ev.normalized["resolves"] is False
    assert ev.normalized["ptr"] is None
    assert ev.normalized["record_status"] == "no_records"
