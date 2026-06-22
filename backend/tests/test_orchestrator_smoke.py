"""Smoke test for core/orchestrator.py — B3.

Verifies the full linear pipeline (plan→execute→store→synthesize→report)
runs without error and produces a completed InvestigationState.
"""

import pytest

from app.core.orchestrator import run_investigation
from app.input_layer import detect_and_validate
from app.models import InvestigationStatus


def test_smoke_ip():
    indicator = detect_and_validate("185.220.101.47")
    assert indicator.is_valid

    state = run_investigation(indicator)

    assert state.status == InvestigationStatus.completed
    assert state.report is not None
    assert state.report.threat_summary != ""
    assert len(state.evidence) >= 1


def test_smoke_domain():
    indicator = detect_and_validate("example.com")
    assert indicator.is_valid

    state = run_investigation(indicator)

    assert state.status == InvestigationStatus.completed
    assert state.report is not None


def test_smoke_evidence_linked_to_investigation(tmp_path, monkeypatch):
    """Evidence items must carry the correct investigation_id."""
    indicator = detect_and_validate("8.8.8.8")
    state = run_investigation(indicator)

    for ev in state.evidence:
        assert ev.investigation_id == state.investigation_id


def test_smoke_stop_reason_set():
    indicator = detect_and_validate("1.1.1.1")
    state = run_investigation(indicator)
    assert state.stop_reason is not None


def test_smoke_report_has_recommendations():
    indicator = detect_and_validate("192.168.1.1")
    state = run_investigation(indicator)
    assert len(state.report.recommendations) > 0
