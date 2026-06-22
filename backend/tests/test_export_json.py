"""Tests for export/json_stix.py — B4."""

import json
import os
import tempfile

from app.export.json_stix import export_json, export_json_file
from app.models import ReportContent, RiskAssessment, RiskLevel


def _make_report() -> ReportContent:
    risk = RiskAssessment(
        score=42.0,
        level=RiskLevel.medium,
        breakdown=[],
        confidence=0.7,
        confidence_basis={"independent_sources": 2},
    )
    return ReportContent(
        threat_summary="Test threat summary.",
        risk=risk,
        recommendations=["Block IP.", "Review firewall."],
    )


def test_export_json_is_valid_json():
    result = export_json(_make_report())
    parsed = json.loads(result)
    assert isinstance(parsed, dict)


def test_export_json_contains_summary():
    result = export_json(_make_report())
    assert "Test threat summary." in result


def test_export_json_risk_fields():
    data = json.loads(export_json(_make_report()))
    assert data["risk"]["score"] == 42.0
    assert data["risk"]["level"] == "medium"
    assert data["risk"]["confidence"] == 0.7


def test_export_json_recommendations():
    data = json.loads(export_json(_make_report()))
    assert "Block IP." in data["recommendations"]


def test_export_json_file_writes_file():
    report = _make_report()
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        path = f.name
    try:
        export_json_file(report, path)
        assert os.path.exists(path)
        with open(path) as f:
            data = json.load(f)
        assert data["risk"]["score"] == 42.0
    finally:
        os.unlink(path)
