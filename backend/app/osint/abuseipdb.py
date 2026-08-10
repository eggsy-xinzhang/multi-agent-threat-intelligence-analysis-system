"""AbuseIPDB verdict-capable adapter — default-disabled (T7/decision A).

Validates the D3a signal contract against a real verdict-capable source payload.
Enabled only when `sources.yaml` has `enabled: true` AND ABUSEIPDB_API_KEY is set.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from app.models import Evidence, Source
from app.osint.errors import classify_error
from app.osint.transport import transport_timeout

# AbuseIPDB numeric category codes → human-readable names (subset used by the scorer).
_CATEGORY_MAP: dict[int, str] = {
    1: "dns_compromise",
    2: "dns_poisoning",
    3: "fraud_orders",
    4: "ddos_attack",
    5: "ftp_brute_force",
    6: "ping_of_death",
    7: "phishing",
    8: "fraud_voip",
    9: "open_proxy",
    10: "web_spam",
    11: "email_spam",
    12: "blog_spam",
    13: "vpn_ip",
    14: "port_scan",
    15: "hacking",
    16: "sql_injection",
    17: "spoofing",
    18: "brute_force",
    19: "bad_web_bot",
    20: "exploited_host",
    21: "web_app_attack",
    22: "ssh",
    23: "iot_targeted",
}

_API_URL = "https://api.abuseipdb.com/api/v2/check"
_KEY_ENV = "ABUSEIPDB_API_KEY"


def abuseipdb_to_signal(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw AbuseIPDB /check response dict to the D3a TI-half signal.

    Score banding (🔴 absence ≠ benign):
      score == 0.0 → "unknown"  (no abuse reports on file; NOT benign/harmless)
      score >  0.0 → "suspicious"
      score >= 0.5 → "malicious"
    AbuseIPDB only ever emits malicious/suspicious/unknown, never benign/harmless.
    """
    data = raw.get("data", {})
    confidence: int = data.get("abuseConfidenceScore", 0)
    source_score = confidence / 100.0

    if source_score >= 0.5:
        source_verdict = "malicious"
    elif source_score > 0.0:
        source_verdict = "suspicious"
    else:
        source_verdict = "unknown"

    signal_time: str | None = data.get("lastReportedAt") or None

    # Collect unique category codes from all reports in the response.
    category_codes: set[int] = set()
    for report in data.get("reports", []):
        for code in report.get("categories", []):
            try:
                category_codes.add(int(code))
            except (TypeError, ValueError):
                pass
    categories = [_CATEGORY_MAP.get(c, f"cat:{c}") for c in sorted(category_codes)]

    return {
        "source_score": source_score,
        "source_verdict": source_verdict,
        "signal_time": signal_time,
        "categories": categories,
    }


def abuseipdb_context(raw: dict[str, Any]) -> dict[str, Any]:
    """Source-specific rich context fields for the Reasoning LLM narrative.

    These are NOT part of the frozen cross-source `signal` contract (D3a); they live
    as sibling keys under `Evidence.normalized` so the LLM can reason about anonymity,
    hosting type, and within-source corroboration. The deterministic scorer/confidence
    bind only to `signal`; these fields are narrative context (and reserved inputs for a
    future confidence calibration — D-e/L3.5, not used by the formula yet).
    """
    data = raw.get("data", {})
    return {
        "total_reports": data.get("totalReports", 0),
        "distinct_users": data.get("numDistinctUsers", 0),
        "is_tor": data.get("isTor", False),
        "is_whitelisted": data.get("isWhitelisted", False),
        "usage_type": data.get("usageType") or None,
        "isp": data.get("isp") or None,
        "domain": data.get("domain") or None,
        "country_code": data.get("countryCode") or None,
        "hostnames": data.get("hostnames", []),
    }


class AbuseIPDBFetcher:
    """Live AbuseIPDB fetcher — requires ABUSEIPDB_API_KEY env var.

    Only called when the registry marks abuseipdb as enabled + callable.
    On any network/parse error, returns an error Evidence (never raises).
    """

    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        try:
            raw = self._call(indicator)
            sig = abuseipdb_to_signal(raw)
            ctx = abuseipdb_context(raw)
            return Evidence(
                investigation_id=investigation_id,
                source=Source.abuseipdb,
                raw_data=raw,
                normalized={"signal": sig, **ctx, "record_status": "records_found"},
            )
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.abuseipdb,
                error=str(exc),
                error_kind=classify_error(exc),
            )

    def _call(self, indicator: str) -> dict[str, Any]:
        api_key = os.getenv(_KEY_ENV, "")
        if not api_key:
            raise RuntimeError(f"Missing env var {_KEY_ENV}")
        url = f"{_API_URL}?ipAddress={indicator}&maxAgeInDays=90&verbose=true"
        req = urllib.request.Request(
            url,
            headers={"Key": api_key, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=transport_timeout(10)) as resp:
            return json.loads(resp.read().decode())
