"""Tests for run_fixed_pipeline (B1 baseline).

All tests use a temporary SQLite db and mock FETCHERS — no real network calls.
Sources are resolved against the real sources.yaml so pipeline routing logic
(enabled/disabled, requires_key) matches production.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.models import Evidence, InvestigationStatus, Source, SourceStatus, Verdict
from app.osint.reliability import strict_replay
from app.service import investigate, run_fixed_pipeline
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def store(tmp_path: Path) -> SqliteStore:
    engine = build_engine(f"sqlite:///{tmp_path}/test.db")
    session = make_session_factory(engine)()
    return SqliteStore(session)


class _FixedFetcher:
    """Returns a pre-configured Evidence on every call (inv_id injected at call time)."""

    def __init__(
        self,
        source: Source,
        normalized: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        self._source = source
        self._normalized: dict[str, Any] = normalized or {}
        self._error = error

    def fetch(self, indicator: str, inv_id: str) -> Evidence:
        return Evidence(
            investigation_id=inv_id,
            source=self._source,
            normalized=dict(self._normalized),
            error=self._error,
        )


_DNS_OK = _FixedFetcher(
    Source.dns,
    normalized={"a_records": ["93.184.216.34"], "ptr": None, "resolves": True},
)
_DNS_FAIL = _FixedFetcher(Source.dns, error="timeout")
_WHOIS_OK = _FixedFetcher(
    Source.whois,
    normalized={"registrar": "Test Registrar", "country": "US"},
)
_WHOIS_FAIL = _FixedFetcher(Source.whois, error="RDAP unreachable")


def _fetchers(dns: _FixedFetcher = _DNS_OK, whois: _FixedFetcher = _WHOIS_OK) -> dict:
    return {Source.dns: dns, Source.whois: whois}


# ---------------------------------------------------------------------------
# Helper assertions
# ---------------------------------------------------------------------------


def _actions(logs: list) -> list[str]:
    return [log.action for log in logs]


def _evidence_for(result: Any, source: Source) -> list[Evidence]:
    return [e for e in result.evidence if e.source == source]


# ---------------------------------------------------------------------------
# Domain investigation with pivot
# ---------------------------------------------------------------------------


def test_domain_pipeline_produces_four_evidence_entries(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers())
    result = run_fixed_pipeline("example.com", store=store)

    # dns + whois for domain; dns + whois for pivot IP
    assert len(result.evidence) == 4
    assert result.status == InvestigationStatus.completed


def test_domain_pivot_derived_from_is_set(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers())
    result = run_fixed_pipeline("example.com", store=store)

    primary = [e for e in result.evidence if e.derived_from is None]
    pivot = [e for e in result.evidence if e.derived_from == "example.com"]

    # dns + whois on domain have derived_from=None; dns + whois on pivot IP have derived_from set
    assert len(primary) == 2
    assert len(pivot) == 2
    assert all(e.source in (Source.dns, Source.whois) for e in pivot)


def test_domain_pipeline_logs_queried_and_skipped(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers())
    result = run_fixed_pipeline("example.com", store=store)

    actions = _actions(result.logs)
    # 4 fetched sources → 4 queried logs
    assert actions.count(SourceStatus.queried.value) == 4
    # disabled sources → skipped logs
    assert SourceStatus.skipped.value in actions


def test_domain_pipeline_log_components_are_source_names(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers())
    result = run_fixed_pipeline("example.com", store=store)

    valid_sources = {s.value for s in Source}
    for log in result.logs:
        assert log.component in valid_sources, (
            f"component '{log.component}' is not a Source value — "
            "agent names must not appear in B1 logs"
        )


def test_domain_pipeline_verdict_always_unknown(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers())
    result = run_fixed_pipeline("example.com", store=store)

    for ev in result.evidence:
        assert ev.verdict == Verdict.unknown


# ---------------------------------------------------------------------------
# IP investigation — no pivot
# ---------------------------------------------------------------------------


def test_ip_pipeline_does_not_pivot(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers())
    result = run_fixed_pipeline("93.184.216.34", store=store)

    # dns + whois only; no pivot sources
    assert len(result.evidence) == 2
    assert all(e.derived_from is None for e in result.evidence)
    assert result.status == InvestigationStatus.completed


def test_ip_pipeline_has_skipped_logs_for_disabled_sources(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers())
    result = run_fixed_pipeline("93.184.216.34", store=store)

    skipped_components = {
        log.component for log in result.logs
        if log.action == SourceStatus.skipped.value
    }
    # abuseipdb, shodan etc. must appear as skipped
    assert "abuseipdb" in skipped_components
    assert "shodan" in skipped_components


# ---------------------------------------------------------------------------
# DNS failure — no pivot triggered
# ---------------------------------------------------------------------------


def test_no_pivot_when_dns_fails(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers(dns=_DNS_FAIL))
    result = run_fixed_pipeline("example.com", store=store)

    # Only domain sources; pivot must not fire (no a_records from failed DNS)
    assert all(e.derived_from is None for e in result.evidence)
    # DNS evidence has error
    dns_evs = _evidence_for(result, Source.dns)
    assert len(dns_evs) == 2
    assert all(item.error is not None for item in dns_evs)


def test_dns_failure_logs_as_failed_not_queried(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers(dns=_DNS_FAIL))
    result = run_fixed_pipeline("example.com", store=store)

    dns_logs = [log for log in result.logs if log.component == "dns"]
    assert [log.action for log in dns_logs] == [
        SourceStatus.failed.value,
        "source_retry",
        SourceStatus.failed.value,
    ]


# ---------------------------------------------------------------------------
# One fetcher fails mid-pipeline — pipeline continues
# ---------------------------------------------------------------------------


def test_failing_whois_does_not_crash_pipeline(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers(whois=_WHOIS_FAIL))
    result = run_fixed_pipeline("example.com", store=store)

    assert result.status == InvestigationStatus.completed
    # Both domain/IP WHOIS attempts retry once; DNS remains successful for both targets.
    assert len(result.evidence) == 6
    whois_evs = _evidence_for(result, Source.whois)
    assert all(ev.error is not None for ev in whois_evs)


# ---------------------------------------------------------------------------
# investigate() is a thin wrapper
# ---------------------------------------------------------------------------


def test_investigate_wrapper_returns_same_structure(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.service.FETCHERS", _fetchers())
    result = investigate("example.com", store=store)

    assert result.status == InvestigationStatus.completed
    assert len(result.evidence) == 4  # identical behaviour to run_fixed_pipeline


def test_strict_replay_uses_cache_without_live_fetch(
    store: SqliteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    cached = Evidence(
        investigation_id="snapshot-builder",
        source=Source.dns,
        normalized={"a_records": [], "ptr": None, "resolves": False},
    )
    store.save_cached_response(
        Source.dns,
        "example.com",
        cached,
        ttl_seconds=3600,
        request_version="dns-a-ptr-v1",
    )

    class _MustNotRun:
        def fetch(self, indicator: str, inv_id: str) -> Evidence:
            raise AssertionError("strict replay attempted a live fetch")

    monkeypatch.setattr("app.service.FETCHERS", {Source.dns: _MustNotRun()})
    with strict_replay():
        result = run_fixed_pipeline("example.com", store=store)

    dns = _evidence_for(result, Source.dns)
    assert len(dns) == 1
    assert dns[0].error is None
    assert dns[0].normalized["_reliability"]["from_cache"] is True
