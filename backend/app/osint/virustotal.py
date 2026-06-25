"""VirusTotal verdict-capable adapter (API v3, IP + domain).

Maps the VT v3 response to the D3a `signal` contract plus source-specific rich
context (for the Reasoning LLM narrative). The deterministic scorer/confidence bind
only to `signal`; the rich fields are narrative context.

source_score = malicious / total_engines  (D-f, conservative: most engines never flag
even a bad IP, so this is a low-but-honest mass; the verdict label is coarse — VT will
usually read "suspicious" rather than "malicious" because the malicious cutoff is a
ratio over ALL engines. That is fine: the real signal lives in source_score, and the
verdict label is only used as an adverse/benign/unknown flag downstream).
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

_API_BASE = "https://www.virustotal.com/api/v3"
_KEY_ENV = "VIRUSTOTAL_API_KEY"
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _epoch_to_iso(ts: Any) -> str | None:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return None


def virustotal_to_signal(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw VT v3 response to the D3a TI-half signal."""
    attrs = raw.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    mal = int(stats.get("malicious", 0))
    susp = int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values()) if stats else 0

    source_score = (mal / total) if total else 0.0      # D-f
    if source_score >= 0.5:
        source_verdict = "malicious"
    elif mal > 0 or susp > 0:
        source_verdict = "suspicious"
    else:
        source_verdict = "unknown"                       # 0 detections → absence, NOT benign

    signal_time = _epoch_to_iso(attrs.get("last_analysis_date"))

    # categories = distinct non-empty result labels from adverse engines
    cats: set[str] = set()
    for v in (attrs.get("last_analysis_results", {}) or {}).values():
        if v.get("category") in ("malicious", "suspicious"):
            label = v.get("result")
            if label:
                cats.add(str(label))

    return {
        "source_score": source_score,
        "source_verdict": source_verdict,
        "signal_time": signal_time,
        "categories": sorted(cats),
    }


def virustotal_context(raw: dict[str, Any]) -> dict[str, Any]:
    """Source-specific rich context for the Reasoning LLM narrative (not in `signal`)."""
    attrs = raw.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    return {
        "malicious_engines": int(stats.get("malicious", 0)),
        "suspicious_engines": int(stats.get("suspicious", 0)),
        "harmless_engines": int(stats.get("harmless", 0)),
        "total_engines": sum(int(v) for v in stats.values()) if stats else 0,
        "reputation": attrs.get("reputation"),
        "total_votes": attrs.get("total_votes"),
        "as_owner": attrs.get("as_owner"),
        "asn": attrs.get("asn"),
        "network": attrs.get("network"),
        "country": attrs.get("country"),
    }


class VirusTotalFetcher:
    """Live VirusTotal fetcher — requires VIRUSTOTAL_API_KEY. Handles IP + domain (MVP)."""

    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        try:
            raw = self._call(indicator)
            sig = virustotal_to_signal(raw)
            ctx = virustotal_context(raw)
            return Evidence(
                investigation_id=investigation_id,
                source=Source.virustotal,
                raw_data=raw,
                normalized={"signal": sig, **ctx},
            )
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.virustotal,
                error=str(exc),
            )

    def _call(self, indicator: str) -> dict[str, Any]:
        key = os.getenv(_KEY_ENV, "")
        if not key:
            raise RuntimeError(f"Missing env var {_KEY_ENV}")
        if _IPV4_RE.match(indicator):
            path = f"ip_addresses/{indicator}"
        elif "." in indicator:
            path = f"domains/{indicator}"
        else:
            raise RuntimeError(f"VirusTotal MVP supports IP/domain only, got {indicator!r}")
        req = urllib.request.Request(
            f"{_API_BASE}/{path}", headers={"x-apikey": key, "Accept": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
