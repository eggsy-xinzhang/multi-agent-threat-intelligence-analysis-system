"""Tests for app/config.py — Settings and load_yaml."""

import pytest

from app.config import Settings, load_yaml


def test_settings_loads_without_env():
    """Settings must instantiate even when no env vars / .env file exist."""
    s = Settings()
    assert isinstance(s.max_iterations, int)
    assert isinstance(s.max_api_calls, int)
    assert isinstance(s.max_tokens, int)


def test_settings_keys_default_to_empty():
    """All API key fields default to empty string (sources skip gracefully)."""
    s = Settings()
    for field in ("abuseipdb_key", "vt_key", "otx_key", "shodan_key", "llm_api_key"):
        assert getattr(s, field) == "", f"{field} should default to empty string"


def test_load_sources_yaml():
    """sources.yaml must parse and contain expected top-level keys."""
    cfg = load_yaml("sources.yaml")
    assert "sources" in cfg
    assert "type_source_map" in cfg


def test_sources_yaml_all_source_fields():
    """Every source entry must have tier, module, and auth_env keys."""
    cfg = load_yaml("sources.yaml")
    for name, entry in cfg["sources"].items():
        assert "tier" in entry, f"{name}: missing tier"
        assert "module" in entry, f"{name}: missing module"
        assert "auth_env" in entry, f"{name}: missing auth_env"


def test_type_source_map_ip_and_domain():
    """ip and domain must be present in type_source_map."""
    cfg = load_yaml("sources.yaml")
    tsm = cfg["type_source_map"]
    assert "ip" in tsm and len(tsm["ip"]) > 0
    assert "domain" in tsm and len(tsm["domain"]) > 0


def test_load_scoring_yaml():
    """scoring.yaml must parse and contain factors and thresholds."""
    cfg = load_yaml("scoring.yaml")
    assert "factors" in cfg
    assert "thresholds" in cfg


def test_scoring_weights_sum_to_one():
    """Factor weights must sum to 1.0 (within floating-point tolerance)."""
    cfg = load_yaml("scoring.yaml")
    total = sum(f["weight"] for f in cfg["factors"].values())
    assert abs(total - 1.0) < 1e-9, f"weights sum to {total}, expected 1.0"


def test_scoring_thresholds_cover_full_range():
    """Risk level thresholds must cover 0–100 without gaps."""
    cfg = load_yaml("scoring.yaml")
    bands = sorted(cfg["thresholds"].values(), key=lambda b: b["min"])
    assert bands[0]["min"] == 0
    for i in range(len(bands) - 1):
        assert bands[i]["max"] == bands[i + 1]["min"], "threshold gap detected"
