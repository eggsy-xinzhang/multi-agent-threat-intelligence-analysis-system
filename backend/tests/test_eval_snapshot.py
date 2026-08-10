from __future__ import annotations

from app.models import Evidence, Source
from app.osint.registry import SourceConfig
from app.osint.reliability import execute_source_query, reliability_of, strict_replay
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore
from eval.snapshot import export_snapshot, import_snapshot


class _ForbiddenFetcher:
    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        raise AssertionError("strict replay must never call a live fetcher")


def _config() -> SourceConfig:
    return SourceConfig(
        name="dns",
        tier=1,
        supported_types=["domain"],
        requires_key=False,
        enabled=True,
        timeout=1,
        cache_ttl_seconds=3600,
        stale_if_error_seconds=0,
    )


def test_snapshot_round_trip_and_strict_replay(tmp_path) -> None:
    source_db = f"sqlite:///{tmp_path / 'source.db'}"
    source_session = make_session_factory(build_engine(source_db))()
    source_store = SqliteStore(source_session)
    evidence = Evidence(
        investigation_id="capture",
        source=Source.dns,
        raw_data={"records": ["1.2.3.4"]},
        normalized={"a_records": ["1.2.3.4"], "record_status": "records_found"},
    )
    source_store.save_cached_response(Source.dns, "example.com", evidence, 3600)
    source_session.close()

    snapshot = tmp_path / "snapshot.json"
    exported = export_snapshot(source_db, snapshot)
    replay_db = f"sqlite:///{tmp_path / 'replay.db'}"
    old_session = make_session_factory(build_engine(replay_db))()
    old_store = SqliteStore(old_session)
    old_store.save_cached_response(
        Source.dns,
        "missing.example",
        Evidence(investigation_id="old", source=Source.dns),
        3600,
    )
    old_session.close()
    imported = import_snapshot(replay_db, snapshot)
    assert exported["content_sha256"] == imported["content_sha256"]

    replay_session = make_session_factory(build_engine(replay_db))()
    try:
        with strict_replay():
            hit = execute_source_query(
                _ForbiddenFetcher(), Source.dns, "example.com", "replay", _config(),
                SqliteStore(replay_session),
            )
            miss = execute_source_query(
                _ForbiddenFetcher(), Source.dns, "missing.example", "replay", _config(),
                SqliteStore(replay_session),
            )
    finally:
        replay_session.close()
    assert reliability_of(hit)["from_cache"] is True
    assert miss.error_kind == "snapshot_miss"
    assert reliability_of(miss)["attempts"] == 0
