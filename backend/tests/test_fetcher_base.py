"""Tests for osint/base.py — B2."""

from app.models import Indicator, IndicatorType, Verdict
from app.osint.base import Fetcher, StubFetcher


def _ip_indicator() -> Indicator:
    return Indicator(
        value="185.220.101.47",
        type=IndicatorType.ip,
        normalized_value="185.220.101.47",
        is_valid=True,
    )


def test_stub_fetcher_satisfies_protocol():
    assert isinstance(StubFetcher(), Fetcher)


def test_stub_fetcher_returns_evidence():
    ev = StubFetcher().fetch(_ip_indicator())
    assert ev is not None
    assert ev.indicator_value == "185.220.101.47"


def test_stub_fetcher_verdict_and_confidence():
    ev = StubFetcher().fetch(_ip_indicator())
    assert ev.verdict == Verdict.unknown
    assert 0.0 <= ev.confidence <= 1.0


def test_stub_fetcher_no_error():
    ev = StubFetcher().fetch(_ip_indicator())
    assert ev.error is None


def test_stub_fetcher_has_source():
    ev = StubFetcher().fetch(_ip_indicator())
    assert ev.source is not None


def test_stub_fetcher_domain_indicator():
    ind = Indicator(
        value="example.com",
        type=IndicatorType.domain,
        normalized_value="example.com",
        is_valid=True,
    )
    ev = StubFetcher().fetch(ind)
    assert ev.indicator_value == "example.com"
