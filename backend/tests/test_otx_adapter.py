"""AlienVault OTX verdict-capable adapter tests — offline against a recorded fixture."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.config import _load_scoring
from app.models import SourceSignalVerdict
from app.osint.otx import otx_context, otx_to_signal
from app.reasoning.scorer import compute_risk_score

_FIXTURE = Path(__file__).parent / "fixtures" / "otx_ip.json"
_CFG = _load_scoring({})


def test_otx_maps_to_d3a_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = otx_to_signal(raw)
    assert set(sig) == {"source_score", "source_verdict", "signal_time", "categories"}
    assert 0.0 <= sig["source_score"] <= 1.0
    assert sig["source_verdict"] in {v.value for v in SourceSignalVerdict}
    assert sig["source_verdict"] not in ("benign", "harmless")   # OTX never asserts benign


def test_otx_source_score_is_saturating_pulse_count() -> None:
    # fixture: pulse count 2, no false_positive → score = 2/10 = 0.2 → suspicious
    raw = json.loads(_FIXTURE.read_text())
    sig = otx_to_signal(raw)
    assert sig["source_score"] == pytest.approx(0.2)
    assert sig["source_verdict"] == "suspicious"
    assert sig["signal_time"] is not None
    # categories aggregate pulse tags
    assert "Scanner" in sig["categories"] or "Malicious-IP" in sig["categories"]


def test_otx_five_pulses_reach_malicious() -> None:
    sig = otx_to_signal({"pulse_info": {"count": 5, "pulses": [{"modified": "2026-01-01T00:00:00"}]}})
    assert sig["source_score"] == pytest.approx(0.5)
    assert sig["source_verdict"] == "malicious"


def test_otx_count_saturates_at_one() -> None:
    sig = otx_to_signal({"pulse_info": {"count": 50, "pulses": []}})
    assert sig["source_score"] == 1.0
    assert sig["source_verdict"] == "malicious"


def test_otx_zero_pulses_is_unknown() -> None:
    sig = otx_to_signal({"pulse_info": {"count": 0, "pulses": []}})
    assert sig["source_score"] == 0.0
    assert sig["source_verdict"] == "unknown"


def test_otx_known_false_positive_forces_unknown() -> None:
    # OTX flags a known FP / whitelist → never counted as adverse (but not benign either)
    sig = otx_to_signal({"pulse_info": {"count": 8, "pulses": [{"modified": "2026-01-01T00:00:00"}]},
                         "false_positive": [{"assessment": "false_positive"}]})
    assert sig["source_score"] == 0.0
    assert sig["source_verdict"] == "unknown"


def test_otx_context_carries_rich_fields() -> None:
    raw = json.loads(_FIXTURE.read_text())
    ctx = otx_context(raw)
    assert ctx["pulse_count"] == 2
    assert len(ctx["pulse_names"]) >= 1
    assert ctx["is_known_false_positive"] is False


def test_scorer_runs_on_real_otx_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = otx_to_signal(raw)
    summary = {**sig, "source": "otx", "evidence_id": "t-1",
               "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
               "normalized": {}, "derived_from": None, "error": None}
    score, factors = compute_risk_score([summary], agreement=1.0, cfg=_CFG)
    assert 0.0 <= score <= 1.0
    mal = next(f for f in factors if f.name == "malicious_signal")
    assert mal.value > 0.0
