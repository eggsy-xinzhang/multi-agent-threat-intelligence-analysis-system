"""L4 T10 — strategic pivot candidate extraction (OTX same_otx_pulse, VT passive_dns_recent).

Offline against recorded fixtures; network functions (fetch_pulse_indicators /
fetch_resolutions) are monkeypatched out in the extraction tests, and separately unit
tested for their own timeout/error -> None contract.
"""
from __future__ import annotations

import json
from pathlib import Path

from app.osint import otx as otx_mod
from app.osint import virustotal as vt_mod

_PULSE_DETAIL = json.loads(
    (Path(__file__).parent / "fixtures" / "otx_pulse_detail.json").read_text()
)
_VT_RESOLUTIONS = json.loads(
    (Path(__file__).parent / "fixtures" / "vt_resolutions.json").read_text()
)
_OTX_GENERAL = json.loads((Path(__file__).parent / "fixtures" / "otx_ip.json").read_text())


# ---------------------------------------------------------------------------
# OTX same_otx_pulse
# ---------------------------------------------------------------------------


def test_extract_pulse_candidates_excludes_origin_and_reports_group_size(monkeypatch):
    monkeypatch.setattr(otx_mod, "fetch_pulse_indicators", lambda pulse_id, **kw: _PULSE_DETAIL)
    candidates = otx_mod.extract_pulse_pivot_candidates(_OTX_GENERAL, "222.139.40.145")
    # _OTX_GENERAL has 2 pulses; both resolve (via the monkeypatch) to the same fixture
    # detail (6 indicators, none equal to the origin) -> 6 candidates per pulse.
    assert len(candidates) == 12
    assert all(c["relation"] == "same_otx_pulse" for c in candidates)
    assert all(c["candidate_value"] != "222.139.40.145" for c in candidates)
    assert all(c["group_size"] == 6 for c in candidates)
    # L4 T10 reviewer P1: "ipv4" normalized to the system's IndicatorType vocabulary "ip".
    assert {c["candidate_type"] for c in candidates} == {"url", "ip"}
    assert candidates[0]["source"] == "otx"
    assert candidates[0]["context"]["pulse_id"]


def test_otx_type_normalization_matches_system_indicator_type():
    from app.osint.otx import _normalize_otx_type

    assert _normalize_otx_type("IPv4") == "ip"
    assert _normalize_otx_type("IPv6") == "ip"
    assert _normalize_otx_type("hostname") == "domain"
    assert _normalize_otx_type("domain") == "domain"
    assert _normalize_otx_type("URL") == "url"
    # No system equivalent (e.g. file hashes) -> passes through lowercased, not crashed.
    assert _normalize_otx_type("FileHash-SHA256") == "filehash-sha256"


def test_extract_pulse_candidates_skips_timed_out_pulse(monkeypatch):
    # One pulse returns None (timeout/error) -> skipped entirely, no crash, no partial junk.
    monkeypatch.setattr(otx_mod, "fetch_pulse_indicators", lambda pulse_id, **kw: None)
    candidates = otx_mod.extract_pulse_pivot_candidates(_OTX_GENERAL, "222.139.40.145")
    assert candidates == []


def test_extract_pulse_candidates_caps_materialized_list_but_reports_true_group_size(
    monkeypatch
):
    monkeypatch.setattr(otx_mod, "fetch_pulse_indicators", lambda pulse_id, **kw: _PULSE_DETAIL)
    candidates = otx_mod.extract_pulse_pivot_candidates(
        _OTX_GENERAL, "222.139.40.145", max_candidates_per_pulse=2,
    )
    # 2 pulses * capped-at-2 = 4 materialized, but group_size still reports the true 6.
    assert len(candidates) == 4
    assert all(c["group_size"] == 6 for c in candidates)


def test_extract_pulse_candidates_no_pulses_is_empty():
    assert otx_mod.extract_pulse_pivot_candidates({"pulse_info": {"pulses": []}}, "x") == []


def test_fetch_pulse_indicators_returns_none_on_timeout(monkeypatch):
    def _boom(*a, **kw):
        raise TimeoutError("simulated")
    monkeypatch.setattr(otx_mod.urllib.request, "urlopen", _boom)
    assert otx_mod.fetch_pulse_indicators("some-id") is None


# ---------------------------------------------------------------------------
# VirusTotal passive_dns_recent
# ---------------------------------------------------------------------------


def test_extract_passive_dns_candidates_from_real_fixture(monkeypatch):
    monkeypatch.setattr(vt_mod, "fetch_resolutions", lambda indicator, **kw: _VT_RESOLUTIONS)
    candidates = vt_mod.extract_passive_dns_pivot_candidates("185.220.101.47")
    assert len(candidates) == 5
    assert all(c["relation"] == "passive_dns_recent" for c in candidates)
    assert all(c["candidate_type"] == "domain" for c in candidates)
    assert all(c["group_size"] == 5 for c in candidates)
    assert "torexit.net-137.ampr.org" in {c["candidate_value"] for c in candidates}
    assert candidates[0]["source"] == "virustotal"
    assert candidates[0]["context"]["host_name_last_analysis_stats"] is not None


def test_extract_passive_dns_candidates_excludes_origin(monkeypatch):
    raw = {"data": [{"attributes": {"host_name": "185.220.101.47", "date": 1}}]}
    monkeypatch.setattr(vt_mod, "fetch_resolutions", lambda indicator, **kw: raw)
    candidates = vt_mod.extract_passive_dns_pivot_candidates("185.220.101.47")
    assert candidates == []


def test_extract_passive_dns_candidates_domain_origin_yields_ip_candidates(monkeypatch):
    # L4 T10 reviewer P1 (the real bug): for a DOMAIN origin, each resolution row's
    # host_name IS the origin domain itself — the candidate must be ip_address, not
    # host_name. The old code unconditionally preferred host_name and silently dropped
    # every row via the self-match check, returning [] for this entire direction.
    raw = {"data": [
        {"attributes": {"host_name": "example.com", "ip_address": "1.2.3.4", "date": 1}},
        {"attributes": {"host_name": "example.com", "ip_address": "5.6.7.8", "date": 2}},
    ]}
    monkeypatch.setattr(vt_mod, "fetch_resolutions", lambda indicator, **kw: raw)
    candidates = vt_mod.extract_passive_dns_pivot_candidates("example.com")
    assert len(candidates) == 2
    assert {c["candidate_value"] for c in candidates} == {"1.2.3.4", "5.6.7.8"}
    assert all(c["candidate_type"] == "ip" for c in candidates)


def test_extract_passive_dns_group_size_uses_true_total_not_page_size(monkeypatch):
    # L4 T10 reviewer P1: VT's meta.count is the TRUE total relationship count,
    # independent of how many rows this page actually returned (limit/pagination). Using
    # len(rows) instead would cap group_size at `limit`, making T11's ">10 = noise"
    # exclusion structurally unreachable for VT (since `limit` IS
    # max_entities_per_attribute at the call site).
    raw = {
        "meta": {"count": 47},
        "data": [{"attributes": {"host_name": "x.example.com", "ip_address": "9.9.9.9"}}],
    }
    monkeypatch.setattr(vt_mod, "fetch_resolutions", lambda indicator, **kw: raw)
    candidates = vt_mod.extract_passive_dns_pivot_candidates("9.9.9.9")
    assert candidates[0]["group_size"] == 47


def test_extract_passive_dns_group_size_falls_back_to_row_count_without_meta(monkeypatch):
    raw = {"data": [{"attributes": {"host_name": "x.example.com", "ip_address": "9.9.9.9"}}]}
    monkeypatch.setattr(vt_mod, "fetch_resolutions", lambda indicator, **kw: raw)
    candidates = vt_mod.extract_passive_dns_pivot_candidates("9.9.9.9")
    assert candidates[0]["group_size"] == 1


def test_extract_passive_dns_candidates_none_response_is_empty(monkeypatch):
    monkeypatch.setattr(vt_mod, "fetch_resolutions", lambda indicator, **kw: None)
    assert vt_mod.extract_passive_dns_pivot_candidates("1.2.3.4") == []


def test_fetch_resolutions_returns_none_without_key(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    assert vt_mod.fetch_resolutions("1.2.3.4") is None


def test_fetch_resolutions_returns_none_on_timeout(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    def _boom(*a, **kw):
        raise TimeoutError("simulated")
    monkeypatch.setattr(vt_mod.urllib.request, "urlopen", _boom)
    assert vt_mod.fetch_resolutions("1.2.3.4") is None
