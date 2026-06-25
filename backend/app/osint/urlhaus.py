"""URLHaus (abuse.ch) verdict-capable adapter — host endpoint, IP + domain.

URLHaus is a catalog of CONFIRMED malware-hosting URLs, so a hit is a high-confidence
adverse signal (binary-ish), not a graded reputation. D-g v0 banding:
  - any ONLINE malware URL on the host  → malicious   (source_score 1.0)
  - OFFLINE-only records (was hosting, now down, but confirmed) → suspicious (source_score 0.6)
  - query_status != "ok" / no urls      → unknown     (source_score 0.0; absence, NOT benign)

Built but NOT enabled by default (sources.yaml enabled:false) — flip when wanted.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from app.models import Evidence, Source

_API_URL = "https://urlhaus-api.abuse.ch/v1/host/"
_KEY_ENV = "URLHAUS_API_KEY"
_OFFLINE_SCORE = 0.6   # v0; confirmed-but-down malware hosting. L3.5-calibratable.


def _parse_dt(s: Any) -> str | None:
    if not s or not isinstance(s, str):
        return None
    try:
        dt = datetime.strptime(s.replace(" UTC", "").strip(), "%Y-%m-%d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return None


def urlhaus_to_signal(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw URLHaus host response to the D3a TI-half signal."""
    if raw.get("query_status") != "ok":
        return {"source_score": 0.0, "source_verdict": "unknown",
                "signal_time": None, "categories": []}

    urls = raw.get("urls", []) or []
    has_online = any(u.get("url_status") == "online" for u in urls)
    if has_online:
        source_score, source_verdict = 1.0, "malicious"
    elif urls:
        source_score, source_verdict = _OFFLINE_SCORE, "suspicious"
    else:
        return {"source_score": 0.0, "source_verdict": "unknown",
                "signal_time": None, "categories": []}

    # signal_time = most recent url date_added
    times = [t for t in (_parse_dt(u.get("date_added")) for u in urls) if t]
    signal_time = max(times) if times else None

    cats: set[str] = set()
    for u in urls:
        if u.get("threat"):
            cats.add(str(u["threat"]))
        for t in (u.get("tags") or []):
            if t:
                cats.add(str(t))

    return {
        "source_score": source_score,
        "source_verdict": source_verdict,
        "signal_time": signal_time,
        "categories": sorted(cats),
    }


def urlhaus_context(raw: dict[str, Any]) -> dict[str, Any]:
    """Source-specific rich context for the Reasoning LLM narrative (not in `signal`)."""
    urls = raw.get("urls", []) or []
    return {
        "query_status": raw.get("query_status"),
        "url_count": len(urls),
        "online_count": sum(1 for u in urls if u.get("url_status") == "online"),
        "offline_count": sum(1 for u in urls if u.get("url_status") == "offline"),
        "threats": sorted({str(u["threat"]) for u in urls if u.get("threat")}),
        "firstseen": raw.get("firstseen"),
        "blacklists": raw.get("blacklists"),
        "urlhaus_reference": raw.get("urlhaus_reference"),
    }


class URLHausFetcher:
    """Live URLHaus fetcher — requires URLHAUS_API_KEY (abuse.ch Auth-Key). IP + domain."""

    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        try:
            raw = self._call(indicator)
            sig = urlhaus_to_signal(raw)
            ctx = urlhaus_context(raw)
            return Evidence(
                investigation_id=investigation_id,
                source=Source.urlhaus,
                raw_data=raw,
                normalized={"signal": sig, **ctx},
            )
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.urlhaus,
                error=str(exc),
            )

    def _call(self, indicator: str) -> dict[str, Any]:
        key = os.getenv(_KEY_ENV, "")
        if not key:
            raise RuntimeError(f"Missing env var {_KEY_ENV}")
        data = urllib.parse.urlencode({"host": indicator}).encode()
        req = urllib.request.Request(_API_URL, data=data, headers={"Auth-Key": key})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode())
