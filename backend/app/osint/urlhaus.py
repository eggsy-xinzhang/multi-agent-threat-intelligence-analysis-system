"""URLHaus (abuse.ch) verdict-capable adapter — IP / domain (host endpoint) + URL (url endpoint).

URLHaus is a catalog of CONFIRMED malware-hosting URLs, so a hit is a high-confidence
adverse signal (binary-ish), not a graded reputation. D-g v0 banding (host aggregate):
  - any ONLINE malware URL on the host  → malicious   (source_score 1.0)
  - OFFLINE-only records (was hosting, now down, but confirmed) → suspicious (source_score 0.6)
  - query_status != "ok" / no urls      → unknown     (source_score 0.0; absence, NOT benign)

For a `url` indicator the /url/ endpoint is queried instead (exact URL match, more precise
than the host aggregate); the single-record banding mirrors the host one:
  - url_status "online"  → malicious 1.0 ; known-but-offline → suspicious 0.6 ; no_results → unknown 0.0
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
from app.osint.errors import classify_error
from app.osint.transport import transport_timeout

_API_URL = "https://urlhaus-api.abuse.ch/v1/host/"
_URL_API = "https://urlhaus-api.abuse.ch/v1/url/"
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


def urlhaus_url_to_signal(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw URLHaus /url/ (single-record) response to the D3a TI-half signal."""
    if raw.get("query_status") != "ok":
        return {"source_score": 0.0, "source_verdict": "unknown",
                "signal_time": None, "categories": []}

    if raw.get("url_status") == "online":
        source_score, source_verdict = 1.0, "malicious"
    else:
        # Known to URLHaus but not currently online — confirmed-but-down.
        source_score, source_verdict = _OFFLINE_SCORE, "suspicious"

    cats: set[str] = set()
    if raw.get("threat"):
        cats.add(str(raw["threat"]))
    for t in (raw.get("tags") or []):
        if t:
            cats.add(str(t))

    return {
        "source_score": source_score,
        "source_verdict": source_verdict,
        "signal_time": _parse_dt(raw.get("date_added")),
        "categories": sorted(cats),
    }


def urlhaus_url_context(raw: dict[str, Any]) -> dict[str, Any]:
    """Source-specific rich context for the /url/ response (not in `signal`)."""
    return {
        "query_status": raw.get("query_status"),
        "url_status": raw.get("url_status"),
        "threat": raw.get("threat"),
        "tags": raw.get("tags") or [],
        "date_added": raw.get("date_added"),
        "blacklists": raw.get("blacklists"),
        "urlhaus_reference": raw.get("urlhaus_reference"),
    }


def _is_url(indicator: str) -> bool:
    """URL indicators carry a scheme; host indicators (ip/domain) do not."""
    return "://" in indicator


class URLHausFetcher:
    """Live URLHaus fetcher — requires URLHAUS_API_KEY (abuse.ch Auth-Key).

    Dispatches on indicator shape: a URL (scheme://…) hits the /url/ endpoint (exact match);
    an ip/domain host hits the /host/ endpoint (aggregate over that host's URLs).
    """

    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        try:
            is_url = _is_url(indicator)
            raw = self._call(indicator, is_url)
            if is_url:
                sig, ctx = urlhaus_url_to_signal(raw), urlhaus_url_context(raw)
            else:
                sig, ctx = urlhaus_to_signal(raw), urlhaus_context(raw)
            return Evidence(
                investigation_id=investigation_id,
                source=Source.urlhaus,
                raw_data=raw,
                normalized={
                    "signal": sig,
                    **ctx,
                    "record_status": (
                        "records_found" if raw.get("query_status") == "ok" else "no_records"
                    ),
                },
            )
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.urlhaus,
                error=str(exc),
                error_kind=classify_error(exc),
            )

    def _call(self, indicator: str, is_url: bool) -> dict[str, Any]:
        key = os.getenv(_KEY_ENV, "")
        if not key:
            raise RuntimeError(f"Missing env var {_KEY_ENV}")
        api, field = (_URL_API, "url") if is_url else (_API_URL, "host")
        data = urllib.parse.urlencode({field: indicator}).encode()
        req = urllib.request.Request(api, data=data, headers={"Auth-Key": key})
        with urllib.request.urlopen(req, timeout=transport_timeout(10)) as resp:
            return json.loads(resp.read().decode())
