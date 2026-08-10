from __future__ import annotations

import time

from app.models import Evidence, Source
from app.osint.registry import SourceConfig
from app.osint.reliability import (
    evidence_limitations,
    execute_source_query,
    reliability_of,
    summarize_source_statuses,
)
from app.reasoning.eligibility import is_decision_usable


def _config(**overrides: object) -> SourceConfig:
    values: dict[str, object] = {
        "name": "dns",
        "tier": 1,
        "supported_types": ["domain"],
        "requires_key": False,
        "enabled": True,
        "timeout": 1,
        "cache_ttl_seconds": 3600,
        "stale_if_error_seconds": 86400,
    }
    values.update(overrides)
    return SourceConfig(**values)  # type: ignore[arg-type]


class _SuccessFetcher:
    def __init__(self) -> None:
        self.calls = 0

    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        self.calls += 1
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            raw_data={"records": ["1.2.3.4"]},
            normalized={
                "a_records": ["1.2.3.4"],
                "record_status": "records_found",
            },
        )


class _FailureFetcher:
    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            error="network unavailable",
            error_kind="transient_network",
        )


def test_fresh_cache_avoids_second_external_call(tmp_db_store) -> None:
    fetcher = _SuccessFetcher()
    first = execute_source_query(
        fetcher, Source.dns, "example.com", "i1", _config(), tmp_db_store
    )
    second = execute_source_query(
        fetcher, Source.dns, "example.com", "i2", _config(), tmp_db_store
    )

    assert fetcher.calls == 1
    assert reliability_of(first)["from_cache"] is False
    assert reliability_of(second)["from_cache"] is True
    assert reliability_of(second)["cache_stale"] is False
    assert second.investigation_id == "i2"


def test_live_failure_uses_bounded_stale_cache(tmp_db_store) -> None:
    execute_source_query(
        _SuccessFetcher(),
        Source.dns,
        "example.com",
        "i1",
        _config(cache_ttl_seconds=0),
        tmp_db_store,
    )
    result = execute_source_query(
        _FailureFetcher(), Source.dns, "example.com", "i2", _config(), tmp_db_store
    )

    reliability = reliability_of(result)
    assert result.error is None
    assert reliability["availability"] == "degraded"
    assert reliability["cache_stale"] is True
    assert reliability["error_kind"] == "transient_network"
    assert is_decision_usable(
        {"error": result.error, "normalized": result.normalized}
    ) is False


def test_request_version_change_invalidates_cache(tmp_db_store) -> None:
    fetcher = _SuccessFetcher()
    execute_source_query(
        fetcher,
        Source.dns,
        "example.com",
        "i1",
        _config(request_version="dns-v1"),
        tmp_db_store,
    )
    result = execute_source_query(
        fetcher,
        Source.dns,
        "example.com",
        "i2",
        _config(request_version="dns-v2"),
        tmp_db_store,
    )

    assert fetcher.calls == 2
    assert reliability_of(result)["from_cache"] is False
    assert reliability_of(result)["request_version"] == "dns-v2"


def test_timeout_is_tool_unavailable_not_no_records(tmp_db_store) -> None:
    class _SlowFetcher:
        def fetch(self, indicator: str, investigation_id: str) -> Evidence:
            time.sleep(0.2)
            return Evidence(investigation_id=investigation_id, source=Source.dns)

    result = execute_source_query(
        _SlowFetcher(),
        Source.dns,
        "example.com",
        "i1",
        _config(timeout=0.01, stale_if_error_seconds=0),
        tmp_db_store,
    )

    assert result.error_kind == "timeout"
    assert reliability_of(result)["status"] == "tool_unavailable"


def test_report_status_separates_no_records_from_unavailable() -> None:
    summaries = [
        {
            "evidence_id": "e1",
            "source": "urlhaus",
            "entity_value": "example.com",
            "error": None,
            "error_kind": None,
            "normalized": {
                "_reliability": {
                    "status": "no_records",
                    "availability": "available",
                    "target": "example.com",
                    "from_cache": False,
                    "cache_stale": False,
                    "attempts": 1,
                    "error_kind": None,
                    "detail": None,
                }
            },
        },
        {
            "evidence_id": "e2",
            "source": "virustotal",
            "entity_value": "example.com",
            "error": "timeout",
            "error_kind": "timeout",
            "normalized": {},
        },
    ]

    statuses = summarize_source_statuses(summaries)
    assert [status.status.value for status in statuses] == [
        "no_records",
        "tool_unavailable",
    ]
    limitations = evidence_limitations(statuses, [])
    assert len(limitations) == 1
    assert "virustotal" in limitations[0]
    assert "absence of a record cannot be inferred" in limitations[0]
