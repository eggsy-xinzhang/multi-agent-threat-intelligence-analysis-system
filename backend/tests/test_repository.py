from collections.abc import Generator
from pathlib import Path

import pytest

from pathlib import Path

from app.models import AgentLog, Evidence, IndicatorType, InvestigationStatus, Source
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore


@pytest.fixture
def store(tmp_path: Path) -> Generator[SqliteStore, None, None]:
    engine = build_engine(f"sqlite:///{tmp_path}/test.db")
    session = make_session_factory(engine)()
    try:
        yield SqliteStore(session)
    finally:
        session.close()


def test_create_and_get_investigation(store: SqliteStore) -> None:
    store.create_investigation(
        id="inv-1",
        indicator="example.com",
        type=IndicatorType.domain,
        status=InvestigationStatus.running,
    )
    result = store.get_investigation("inv-1")
    assert result is not None
    assert result.indicator == "example.com"
    assert result.type == IndicatorType.domain
    assert result.status == InvestigationStatus.running
    assert result.evidence == []
    assert result.logs == []


def test_add_and_get_evidence(store: SqliteStore) -> None:
    store.create_investigation(
        id="inv-1", indicator="example.com", type=IndicatorType.domain,
        status=InvestigationStatus.running,
    )
    e = Evidence(
        investigation_id="inv-1",
        source=Source.dns,
        raw_data={"a_records": ["93.184.216.34"]},
        normalized={"resolves": True},
    )
    store.add_evidence(e)

    rows = store.get_evidence("inv-1")
    assert len(rows) == 1
    assert rows[0].id == e.id
    assert rows[0].source == Source.dns
    assert rows[0].raw_data == {"a_records": ["93.184.216.34"]}
    assert rows[0].normalized == {"resolves": True}


def test_add_and_get_evidence_with_derived_from(store: SqliteStore) -> None:
    store.create_investigation(
        id="inv-1", indicator="example.com", type=IndicatorType.domain,
        status=InvestigationStatus.running,
    )
    e = Evidence(
        investigation_id="inv-1",
        source=Source.whois,
        normalized={"asn": "AS15133"},
        derived_from="example.com",
    )
    store.add_evidence(e)

    rows = store.get_evidence("inv-1")
    assert len(rows) == 1
    assert rows[0].derived_from == "example.com"


def test_add_and_get_log(store: SqliteStore) -> None:
    store.create_investigation(
        id="inv-1", indicator="example.com", type=IndicatorType.domain,
        status=InvestigationStatus.running,
    )
    log = AgentLog(
        investigation_id="inv-1",
        step=1,
        component="dns",
        action="queried",
        detail="example.com -> 93.184.216.34",
    )
    store.add_log(log)

    rows = store.get_logs("inv-1")
    assert len(rows) == 1
    assert rows[0].id == log.id
    assert rows[0].action == "queried"
    assert rows[0].step == 1


def test_update_status(store: SqliteStore) -> None:
    store.create_investigation(
        id="inv-1", indicator="example.com", type=IndicatorType.domain,
        status=InvestigationStatus.running,
    )
    store.update_status("inv-1", InvestigationStatus.completed)
    result = store.get_investigation("inv-1")
    assert result is not None
    assert result.status == InvestigationStatus.completed


def test_update_agent_result_roundtrip(tmp_path: Path) -> None:
    session = make_session_factory(build_engine(f"sqlite:///{tmp_path}/t.db"))()
    store = SqliteStore(session)
    try:
        store.create_investigation("i1", "1.2.3.4", IndicatorType.ip, InvestigationStatus.running)
        store.update_agent_result("i1", iterations=2, stop_reason="sufficient",
                                  status=InvestigationStatus.completed)
        result = store.get_investigation("i1")
        assert result is not None
        assert result.iterations == 2
        assert result.stop_reason == "sufficient"
        assert result.status == InvestigationStatus.completed
    finally:
        session.close()


def test_update_agent_result_stop_reason_none(tmp_path: Path) -> None:
    session = make_session_factory(build_engine(f"sqlite:///{tmp_path}/t.db"))()
    store = SqliteStore(session)
    try:
        store.create_investigation("i1", "example.com", IndicatorType.domain,
                                   InvestigationStatus.running)
        store.update_agent_result("i1", iterations=1, stop_reason=None,
                                  status=InvestigationStatus.uncertain)
        result = store.get_investigation("i1")
        assert result is not None
        assert result.stop_reason is None
        assert result.iterations == 1
    finally:
        session.close()


def test_get_investigation_includes_evidence_and_logs(store: SqliteStore) -> None:
    store.create_investigation(
        id="inv-1", indicator="1.1.1.1", type=IndicatorType.ip,
        status=InvestigationStatus.running,
    )
    store.add_evidence(Evidence(investigation_id="inv-1", source=Source.dns))
    store.add_log(AgentLog(
        investigation_id="inv-1", step=1, component="dns", action="queried", detail="ok",
    ))

    result = store.get_investigation("inv-1")
    assert result is not None
    assert len(result.evidence) == 1
    assert len(result.logs) == 1
