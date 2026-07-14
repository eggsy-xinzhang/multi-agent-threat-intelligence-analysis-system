"""URLHaus verdict-capable adapter tests — offline against a recorded fixture.

URLHaus is built but ships disabled (sources.yaml enabled:false); these tests exercise
the pure mapping functions directly, independent of the enabled flag.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.config import _load_scoring
from app.models import Source, SourceSignalVerdict
from app.osint.urlhaus import (
    urlhaus_context,
    urlhaus_to_signal,
    urlhaus_url_context,
    urlhaus_url_to_signal,
)
from app.osint.registry import SourceRegistry
from app.reasoning.scorer import compute_risk_score

_FIXTURE = Path(__file__).parent / "fixtures" / "urlhaus_host.json"
_CFG = _load_scoring({})


def test_urlhaus_maps_to_d3a_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = urlhaus_to_signal(raw)
    assert set(sig) == {"source_score", "source_verdict", "signal_time", "categories"}
    assert sig["source_verdict"] in {v.value for v in SourceSignalVerdict}
    assert sig["source_verdict"] not in ("benign", "harmless")


def test_urlhaus_offline_only_is_suspicious() -> None:
    # fixture: query_status ok, urls all offline → suspicious @ 0.6
    raw = json.loads(_FIXTURE.read_text())
    sig = urlhaus_to_signal(raw)
    assert sig["source_score"] == pytest.approx(0.6)
    assert sig["source_verdict"] == "suspicious"
    assert sig["signal_time"] is not None
    # categories aggregate threat + tags (fixture has Mozi malware_download)
    assert any(c in sig["categories"] for c in ("malware_download", "Mozi"))


def test_urlhaus_online_is_malicious() -> None:
    sig = urlhaus_to_signal({"query_status": "ok", "urls": [
        {"url_status": "online", "threat": "malware_download", "tags": ["Mozi"],
         "date_added": "2026-06-24 10:00:00 UTC"}]})
    assert sig["source_score"] == 1.0
    assert sig["source_verdict"] == "malicious"


def test_urlhaus_no_results_is_unknown() -> None:
    sig = urlhaus_to_signal({"query_status": "no_results", "urls": []})
    assert sig["source_score"] == 0.0
    assert sig["source_verdict"] == "unknown"
    assert sig["signal_time"] is None


def test_urlhaus_context_carries_rich_fields() -> None:
    raw = json.loads(_FIXTURE.read_text())
    ctx = urlhaus_context(raw)
    assert ctx["url_count"] >= 1
    assert ctx["offline_count"] >= 1
    assert "malware_download" in ctx["threats"]


# ---------------------------------------------------------------------------
# /url/ endpoint (url indicator) — single-record banding
# ---------------------------------------------------------------------------

def test_urlhaus_url_online_is_malicious() -> None:
    sig = urlhaus_url_to_signal({
        "query_status": "ok", "url_status": "online", "threat": "malware_download",
        "tags": ["Mozi", "elf"], "date_added": "2026-06-24 10:00:00 UTC",
    })
    assert sig["source_score"] == 1.0
    assert sig["source_verdict"] == "malicious"
    assert sig["signal_time"] is not None
    assert "malware_download" in sig["categories"]


def test_urlhaus_url_offline_is_suspicious() -> None:
    sig = urlhaus_url_to_signal({
        "query_status": "ok", "url_status": "offline", "threat": "malware_download",
        "tags": [], "date_added": "2026-06-24 10:00:00 UTC",
    })
    assert sig["source_score"] == pytest.approx(0.6)
    assert sig["source_verdict"] == "suspicious"


def test_urlhaus_url_no_results_is_unknown() -> None:
    sig = urlhaus_url_to_signal({"query_status": "no_results"})
    assert sig["source_score"] == 0.0
    assert sig["source_verdict"] == "unknown"
    assert sig["signal_time"] is None


def test_urlhaus_url_context_carries_rich_fields() -> None:
    ctx = urlhaus_url_context({
        "query_status": "ok", "url_status": "online", "threat": "malware_download",
        "tags": ["Mozi"], "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
    })
    assert ctx["url_status"] == "online"
    assert ctx["threat"] == "malware_download"
    assert ctx["urlhaus_reference"]


def test_urlhaus_enabled_with_url_support() -> None:
    # URLHaus ships enabled and now supports the `url` indicator type (Plan B / C-18).
    reg = SourceRegistry()
    cfg = reg.config_for(Source.urlhaus)
    assert cfg.enabled is True
    assert cfg.requires_key is True
    assert cfg.api_key_env == "URLHAUS_API_KEY"
    assert "url" in cfg.supported_types


def test_scorer_runs_on_real_urlhaus_signal() -> None:
    raw = json.loads(_FIXTURE.read_text())
    sig = urlhaus_to_signal(raw)
    summary = {**sig, "source": "urlhaus", "evidence_id": "t-1",
               "entity_type": "ip", "entity_value": "1.2.3.4", "entity_role": "primary",
               "normalized": {}, "derived_from": None, "error": None}
    score, factors = compute_risk_score([summary], agreement=1.0, cfg=_CFG)
    assert 0.0 <= score <= 1.0
    mal = next(f for f in factors if f.name == "malicious_signal")
    assert mal.value > 0.0
