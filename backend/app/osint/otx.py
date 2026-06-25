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

_API_BASE = "https://otx.alienvault.com/api/v1/indicators"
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
                normalized={"signal": sig, **ctx},
            )
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.otx,
                error=str(exc),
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
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
