"""VirusTotal verdict-capable adapter tests — offline against a recorded fixture."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.config import _load_scoring
from app.models import SourceSignalVerdict
from app.osint.virustotal import virustotal_context, virustotal_to_signal
from app.reasoning.scorer import compute_risk_score

_FIXTURE = Path(__file__).parent / "fixtures" / "virustotal_ip.json"
_CFG = _load_scoring({})


def test_vt_maps_to_d3a_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = virustotal_to_signal(raw)
    # signal is exactly the frozen 4-field contract
    assert set(sig) == {"source_score", "source_verdict", "signal_time", "categories"}
    assert isinstance(sig["source_score"], float)
    assert 0.0 <= sig["source_score"] <= 1.0
    assert sig["source_verdict"] in {v.value for v in SourceSignalVerdict}
    assert sig["source_verdict"] not in ("benign", "harmless")   # VT never asserts benign


def test_vt_source_score_weights_suspicious_at_half() -> None:
    # fixture stats: malicious 14, suspicious 3, undetected 29, harmless 45, timeout 0 → total 91
    raw = json.loads(_FIXTURE.read_text())
    sig = virustotal_to_signal(raw)
    assert sig["source_score"] == pytest.approx((14 + 0.5 * 3) / 91)  # susp at half weight (D-f)
    # ≈ 0.17 < 0.5 but malicious>0 → suspicious (conservative ratio banding)
    assert sig["source_verdict"] == "suspicious"
    assert sig["signal_time"] is not None       # last_analysis_date present → ISO


def test_vt_suspicious_only_is_nonzero_score_no_contract_break() -> None:
    # Regression: mal=0, susp>0 previously gave score=0.0 with verdict=suspicious,
    # which trips the D8 signal contract (§2). Score must now be positive.
    sig = virustotal_to_signal({"data": {"attributes": {"last_analysis_stats": {
        "malicious": 0, "suspicious": 4, "undetected": 80, "harmless": 16, "timeout": 0}}}})
    assert sig["source_verdict"] == "suspicious"
    assert sig["source_score"] == pytest.approx((0 + 0.5 * 4) / 100)
    assert sig["source_score"] > 0.0


def test_vt_zero_detections_is_unknown_not_benign() -> None:
    sig = virustotal_to_signal({"data": {"attributes": {"last_analysis_stats": {
        "malicious": 0, "suspicious": 0, "undetected": 80, "harmless": 10, "timeout": 0}}}})
    assert sig["source_score"] == 0.0
    assert sig["source_verdict"] == "unknown"


def test_vt_high_ratio_is_malicious() -> None:
    sig = virustotal_to_signal({"data": {"attributes": {"last_analysis_stats": {
        "malicious": 60, "suspicious": 0, "undetected": 20, "harmless": 20, "timeout": 0}}}})
    assert sig["source_score"] == pytest.approx(0.6)
    assert sig["source_verdict"] == "malicious"


def test_vt_context_carries_rich_fields_outside_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    ctx = virustotal_context(raw)
    assert ctx["malicious_engines"] == 14
    assert ctx["total_engines"] == 91
    assert ctx["reputation"] == -21
    assert ctx["as_owner"] is not None


def test_scorer_runs_on_real_vt_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = virustotal_to_signal(raw)
    summary = {**sig, "source": "virustotal", "evidence_id": "t-1",
               "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
               "normalized": {}, "derived_from": None, "error": None}
    score, factors = compute_risk_score([summary], agreement=1.0, cfg=_CFG)
    assert 0.0 <= score <= 1.0
    mal = next(f for f in factors if f.name == "malicious_signal")
    assert mal.value > 0.0
