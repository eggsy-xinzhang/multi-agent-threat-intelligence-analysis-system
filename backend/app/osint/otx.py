"""AlienVault OTX verdict-capable adapter (general endpoint, IP + domain).

source_score = min(pulse_count / PULSE_SATURATION, 1.0)  (D-h v0, conservative).

Pulse count is a NOISY signal — a famous IP gets cloned into many feeds, so raw count
over-credits. v0 mitigations: (1) saturating map; (2) static OTX reliability 0.6 discounts
it in the scorer; (3) if OTX itself flags the indicator as a known false-positive / whitelist
(`false_positive` / `validation`), force `unknown` (never count a known-FP as adverse — but
also never assert benign, since OTX is not on the benign_capable allowlist, D5).
Filtering feed-dump pulses / dedup-by-author / recency weighting is L3.5/future work.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from app.models import Evidence, Source
from app.osint.errors import classify_error
from app.osint.transport import transport_timeout

_API_BASE = "https://otx.alienvault.com/api/v1/indicators"
_PULSE_DETAIL_BASE = "https://otx.alienvault.com/api/v1/pulses"
_KEY_ENV = "OTX_API_KEY"
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PULSE_SATURATION = 10.0   # v0; ~5 pulses → 0.5 (malicious cutoff). L3.5-calibratable.


def _latest_modified(pulses: list[dict[str, Any]]) -> str | None:
    times = [p.get("modified") or p.get("created") for p in pulses]
    times = [t for t in times if t]
    if not times:
        return None
    newest = max(times)
    try:
        dt = datetime.fromisoformat(newest)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except (TypeError, ValueError):
        return newest


def _collect_categories(pulses: list[dict[str, Any]]) -> list[str]:
    cats: set[str] = set()
    for p in pulses:
        for t in (p.get("tags") or []):
            if isinstance(t, str):
                cats.add(t)
        for m in (p.get("malware_families") or []):
            cats.add(m.get("display_name", "") if isinstance(m, dict) else str(m))
        for a in (p.get("attack_ids") or []):
            cats.add((a.get("id") or a.get("name") or "") if isinstance(a, dict) else str(a))
    return sorted(c for c in cats if c)


def _is_known_false_positive(raw: dict[str, Any]) -> bool:
    return bool(raw.get("false_positive")) or bool(raw.get("validation"))


def otx_to_signal(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw OTX general response to the D3a TI-half signal."""
    pi = raw.get("pulse_info", {}) or {}
    count = int(pi.get("count", 0) or 0)
    pulses = pi.get("pulses", []) or []

    if _is_known_false_positive(raw) or count == 0:
        # known-FP or no pulses → absence of adverse signal (NOT a benign assertion)
        return {"source_score": 0.0, "source_verdict": "unknown",
                "signal_time": None, "categories": []}

    source_score = min(count / _PULSE_SATURATION, 1.0)
    source_verdict = "malicious" if source_score >= 0.5 else "suspicious"
    return {
        "source_score": source_score,
        "source_verdict": source_verdict,
        "signal_time": _latest_modified(pulses),
        "categories": _collect_categories(pulses),
    }


def otx_context(raw: dict[str, Any]) -> dict[str, Any]:
    """Source-specific rich context for the Reasoning LLM narrative (not in `signal`)."""
    pi = raw.get("pulse_info", {}) or {}
    pulses = pi.get("pulses", []) or []
    return {
        "pulse_count": int(pi.get("count", 0) or 0),
        "pulse_names": [p.get("name") for p in pulses[:5] if p.get("name")],
        "adversaries": sorted({p["adversary"] for p in pulses if p.get("adversary")}),
        "reputation": raw.get("reputation"),
        "asn": raw.get("asn"),
        "country": raw.get("country_name"),
        "is_known_false_positive": _is_known_false_positive(raw),
    }


class OTXFetcher:
    """Live AlienVault OTX fetcher — requires OTX_API_KEY. Handles IP + domain (MVP)."""

    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        try:
            raw = self._call(indicator)
            sig = otx_to_signal(raw)
            ctx = otx_context(raw)
            return Evidence(
                investigation_id=investigation_id,
                source=Source.otx,
                raw_data=raw,
                normalized={
                    "signal": sig,
                    **ctx,
                    "record_status": (
                        "records_found" if ctx.get("pulse_count", 0) > 0 else "no_records"
                    ),
                },
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return Evidence(
                    investigation_id=investigation_id,
                    source=Source.otx,
                    raw_data={"query": indicator, "http_status": 404},
                    normalized={
                        "signal": {
                            "source_score": 0.0,
                            "source_verdict": "unknown",
                            "signal_time": None,
                            "categories": [],
                        },
                        "record_status": "no_records",
                    },
                )
            return Evidence(
                investigation_id=investigation_id,
                source=Source.otx,
                error=str(exc),
                error_kind=classify_error(exc),
            )
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.otx,
                error=str(exc),
                error_kind=classify_error(exc),
            )

    def _call(self, indicator: str) -> dict[str, Any]:
        key = os.getenv(_KEY_ENV, "")
        if not key:
            raise RuntimeError(f"Missing env var {_KEY_ENV}")
        if _IPV4_RE.match(indicator):
            section = f"IPv4/{indicator}/general"
        elif "." in indicator:
            section = f"domain/{indicator}/general"
        else:
            raise RuntimeError(f"OTX MVP supports IP/domain only, got {indicator!r}")
        req = urllib.request.Request(
            f"{_API_BASE}/{section}", headers={"X-OTX-API-KEY": key}
        )
        with urllib.request.urlopen(req, timeout=transport_timeout(15)) as resp:
            return json.loads(resp.read().decode())


# L4 T10 / reviewer P1: OTX's own `type` vocabulary ("IPv4", "IPv6", "hostname", ...) does
# NOT match the system's IndicatorType enum (ip/domain/url/hash/alert — see app/models.py).
# If T11 ever turns a candidate straight into a subgoal's target_type, an unnormalized
# "ipv4" would blow up IndicatorType("ipv4") or force Orchestrator to learn OTX-specific
# vocabulary (a boundary violation — Orchestrator doesn't know about individual sources).
# Normalize here, at the source, once. Types with no system equivalent (file hashes,
# CVEs, etc.) pass through lowercased — T11 decides whether to act on those at all.
_OTX_TYPE_MAP: dict[str, str] = {
    "ipv4": "ip",
    "ipv6": "ip",
    "hostname": "domain",
    "domain": "domain",
    "url": "url",
    "uri": "url",
}


def _normalize_otx_type(raw_type: Any) -> str:
    key = str(raw_type).lower()
    return _OTX_TYPE_MAP.get(key, key)


def fetch_pulse_indicators(pulse_id: str, *, timeout: int = 10) -> dict[str, Any] | None:
    """L4 T10 — fetch a pulse's full detail (public endpoint, no API key) to read its
    `indicators` list, for the same_otx_pulse pivot relation.

    Returns None on ANY failure (timeout, HTTP error) rather than raising. Probed: large
    bulk-feed pulses (hundreds+ of indicators) can be slow or hang outright — a `None`
    here means "skip this pulse", never a hard failure of the whole investigation.
    """
    req = urllib.request.Request(f"{_PULSE_DETAIL_BASE}/{pulse_id}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


def extract_pulse_pivot_candidates(
    general_raw: dict[str, Any],
    origin_indicator: str,
    *,
    fetch_timeout: int = 10,
    max_candidates_per_pulse: int = 20,
    max_pulses: int | None = None,
) -> list[dict[str, Any]]:
    """L4 T10 — same_otx_pulse pivot candidates: for each pulse this indicator belongs to
    (from the already-fetched general response), fetch the pulse's full indicator list and
    surface the OTHER indicators in it as candidates.

    Deterministic extraction only — selectivity filtering (max_entities_per_attribute) is
    T11's job, not this function's. `group_size` reports the TRUE count of other
    indicators in the pulse even when the materialized list is capped at
    `max_candidates_per_pulse`, so T11's exclusion decision uses the real number.
    """
    candidates: list[dict[str, Any]] = []
    pulses = (general_raw.get("pulse_info") or {}).get("pulses", []) or []
    eligible_pulses = [pulse for pulse in pulses if pulse.get("id")]
    if max_pulses is not None:
        eligible_pulses = eligible_pulses[:max(max_pulses, 0)]
    for pulse in eligible_pulses:
        pulse_id = pulse.get("id")
        if not pulse_id:
            continue
        detail = fetch_pulse_indicators(pulse_id, timeout=fetch_timeout)
        if detail is None:
            continue  # timeout/error — skip this pulse, don't fail the investigation
        others = [
            item for item in (detail.get("indicators") or [])
            if item.get("indicator") and item["indicator"] != origin_indicator
        ]
        group_size = len(others)
        for item in others[:max_candidates_per_pulse]:
            candidates.append({
                "relation": "same_otx_pulse",
                "candidate_value": item["indicator"],
                "candidate_type": _normalize_otx_type(item.get("type", "unknown")),
                "source": "otx",
                "group_size": group_size,
                "context": {"pulse_id": pulse_id, "pulse_name": pulse.get("name")},
            })
    return candidates
