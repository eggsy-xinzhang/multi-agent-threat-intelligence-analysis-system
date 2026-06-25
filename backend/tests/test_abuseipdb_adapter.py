"""T7 — AbuseIPDB verdict-capable adapter tests.

All tests run offline against a recorded real response fixture (no live key).
This proves the D3a signal contract holds against a real payload shape, without
committing to network calls in CI.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.config import _load_scoring
from app.models import Source, SourceSignalVerdict
from app.osint.abuseipdb import abuseipdb_context, abuseipdb_to_signal
from app.osint.registry import SourceRegistry
from app.reasoning.scorer import compute_risk_score

_FIXTURE = Path(__file__).parent / "fixtures" / "abuseipdb_check.json"
_CFG = _load_scoring({})


def test_abuseipdb_maps_recorded_response_to_d3a_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = abuseipdb_to_signal(raw)

    # Required TI-half fields present
    assert "source_score" in sig
    assert "source_verdict" in sig
    assert "signal_time" in sig
    assert "categories" in sig

    # source_score is in [0, 1]
    assert isinstance(sig["source_score"], float)
    assert 0.0 <= sig["source_score"] <= 1.0

    # source_verdict is a valid SourceSignalVerdict value
    valid_verdicts = {v.value for v in SourceSignalVerdict}
    assert sig["source_verdict"] in valid_verdicts

    # AbuseIPDB never asserts benignness (🔴): score > 0 means malicious/suspicious
    assert sig["source_verdict"] not in ("benign", "harmless")

    # Directional contract: adverse verdict with source_score > 0
    if sig["source_verdict"] in ("malicious", "suspicious"):
        assert sig["source_score"] > 0.0


def test_abuseipdb_zero_score_is_unknown_not_harmless() -> None:
    # 🔴 fix: score 0 = "no abuse reports on file", NOT a benign assertion.
    sig = abuseipdb_to_signal({
        "data": {
            "abuseConfidenceScore": 0,
            "totalReports": 0,
            "lastReportedAt": None,
            "reports": [],
        }
    })
    assert sig["source_score"] == 0.0
    assert sig["source_verdict"] == "unknown"   # absence → unknown, never harmless/benign
    assert sig["signal_time"] is None           # no report → no threat signal time → recency 0


def test_abuseipdb_score_banding() -> None:
    # 87% → malicious (>= 50%)
    sig_mal = abuseipdb_to_signal({"data": {"abuseConfidenceScore": 87, "reports": []}})
    assert sig_mal["source_verdict"] == "malicious"
    assert sig_mal["source_score"] == pytest.approx(0.87)

    # 20% → suspicious (> 0, < 50%)
    sig_sus = abuseipdb_to_signal({"data": {"abuseConfidenceScore": 20, "reports": []}})
    assert sig_sus["source_verdict"] == "suspicious"
    assert sig_sus["source_score"] == pytest.approx(0.20)

    # 0% → unknown (no reports)
    sig_unk = abuseipdb_to_signal({"data": {"abuseConfidenceScore": 0, "reports": []}})
    assert sig_unk["source_verdict"] == "unknown"
    assert sig_unk["source_score"] == pytest.approx(0.0)


def test_abuseipdb_categories_mapped_from_reports() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = abuseipdb_to_signal(raw)
    # Fixture reports contain category codes 14 (port_scan), 18 (brute_force), 22 (ssh)
    assert isinstance(sig["categories"], list)
    assert "port_scan" in sig["categories"]
    assert "brute_force" in sig["categories"]
    assert "ssh" in sig["categories"]


def test_abuseipdb_context_carries_rich_fields_outside_signal() -> None:
    # Rich context lives as sibling keys (for the LLM narrative), NOT inside `signal`.
    raw = json.loads(_FIXTURE.read_text())
    ctx = abuseipdb_context(raw)
    assert ctx["total_reports"] == 42
    assert ctx["distinct_users"] == 15
    assert ctx["is_tor"] is False
    assert ctx["is_whitelisted"] is False
    assert ctx["usage_type"] == "Data Center/Web Hosting/Transit"
    assert ctx["isp"] == "Example ISP"
    assert ctx["domain"] == "example.net"
    assert ctx["country_code"] == "CN"
    # signal stays the frozen contract — rich fields must NOT leak into it
    sig = abuseipdb_to_signal(raw)
    assert set(sig) == {"source_score", "source_verdict", "signal_time", "categories"}


def test_abuseipdb_context_defensive_defaults_on_empty() -> None:
    ctx = abuseipdb_context({"data": {}})
    assert ctx["total_reports"] == 0 and ctx["distinct_users"] == 0
    assert ctx["is_tor"] is False and ctx["usage_type"] is None


def test_abuseipdb_is_key_gated() -> None:
    # abuseipdb is now enabled in sources.yaml (enablement phase), but it is verdict-capable
    # and KEY-GATED: without ABUSEIPDB_API_KEY it is not callable, so a keyless smoke plan is
    # still unaffected. The stable guard is key-gating, not the enabled flag.
    reg = SourceRegistry()
    cfg = reg.config_for(Source.abuseipdb)
    assert cfg.requires_key is True
    assert cfg.api_key_env == "ABUSEIPDB_API_KEY"


def test_scorer_runs_on_real_abuseipdb_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = abuseipdb_to_signal(raw)
    # Attach source name so scorer can look up reliability
    summary = {**sig, "source": "abuseipdb", "evidence_id": "t-1",
               "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
               "normalized": {}, "derived_from": None, "error": None}
    score, factors = compute_risk_score([summary], agreement=1.0, cfg=_CFG)

    assert isinstance(score, float)
    assert 0.0 <= score <= 1.0
    # Fixture has confidence=87 → malicious with reliability 0.8 → risk mass should be meaningful
    mal_factor = next(f for f in factors if f.name == "malicious_signal")
    assert mal_factor.value > 0.0
