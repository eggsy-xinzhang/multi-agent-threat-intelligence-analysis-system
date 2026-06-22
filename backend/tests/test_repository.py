"""Tests for storage/repository.py — B1."""

from datetime import datetime
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.models import (
    BudgetState,
    Evidence,
    Indicator,
    IndicatorType,
    InvestigationState,
    InvestigationStatus,
    Source,
    Verdict,
)
from app.storage.db import Base
from app.storage.repository import Repository
from app.storage.schema import EvidenceORM


@pytest.fixture
def repo():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = Session(engine)
    yield Repository(session)
    session.close()


def _make_state(**kwargs) -> InvestigationState:
    defaults = dict(
        indicator=Indicator(
            value="1.2.3.4",
            type=IndicatorType.ip,
            normalized_value="1.2.3.4",
            is_valid=True,
        ),
        budget=BudgetState(max_iterations=5, max_api_calls=50, max_tokens=100_000),
    )
    defaults.update(kwargs)
    return InvestigationState(**defaults)


def _make_evidence(inv_id: str) -> Evidence:
    return Evidence(
        source=Source.dns,
        indicator_value="1.2.3.4",
        raw_data={"a": 1},
        normalized={"b": 2},
        verdict=Verdict.unknown,
        confidence=0.5,
        fetched_at=datetime.utcnow(),
    )


# --- Investigation ---

def test_save_and_get_investigation(repo):
    state = _make_state()
    repo.save_investigation(state)
    repo.session.flush()

    row = repo.get_investigation(str(state.investigation_id))
    assert row is not None
    assert row.indicator == "1.2.3.4"
    assert row.indicator_type == "ip"
    assert row.status == "pending"


def test_update_investigation_status(repo):
    state = _make_state()
    repo.save_investigation(state)
    repo.session.flush()

    state.status = InvestigationStatus.completed
    repo.save_investigation(state)
    repo.session.flush()

    row = repo.get_investigation(str(state.investigation_id))
    assert row.status == "completed"
    assert row.completed_at is not None


def test_get_investigation_not_found(repo):
    assert repo.get_investigation(str(uuid4())) is None


# --- Evidence ---

def test_save_and_get_evidence(repo):
    state = _make_state()
    repo.save_investigation(state)
    inv_id = str(state.investigation_id)

    ev = _make_evidence(inv_id)
    repo.save_evidence(ev, inv_id)
    repo.session.flush()

    rows = repo.get_evidence(inv_id)
    assert len(rows) == 1
    assert rows[0].source == "dns"
    assert rows[0].verdict == "unknown"
    assert rows[0].investigation_id == inv_id


def test_save_multiple_evidence(repo):
    state = _make_state()
    repo.save_investigation(state)
    inv_id = str(state.investigation_id)

    for _ in range(3):
        repo.save_evidence(_make_evidence(inv_id), inv_id)
    repo.session.flush()

    assert len(repo.get_evidence(inv_id)) == 3


def test_evidence_raw_data_serialised(repo):
    state = _make_state()
    repo.save_investigation(state)
    inv_id = str(state.investigation_id)

    ev = _make_evidence(inv_id)
    ev.raw_data = {"key": "value", "num": 42}
    repo.save_evidence(ev, inv_id)
    repo.session.flush()

    row = repo.get_evidence(inv_id)[0]
    import json
    assert json.loads(row.raw_data) == {"key": "value", "num": 42}
