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
from app.osint.errors import classify_error
from app.osint.transport import transport_timeout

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

    # D-f: suspicious engines contribute at half weight. A VT result with only
    # suspicious detections (mal=0, susp>0) must yield a nonzero score, else the
    # suspicious verdict below contradicts source_score=0.0 and trips the D8 signal
    # contract (executor _validate_signal §2) — the crash seen on 4 dev cases.
    source_score = ((mal + 0.5 * susp) / total) if total else 0.0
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
                normalized={"signal": sig, **ctx, "record_status": "records_found"},
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return Evidence(
                    investigation_id=investigation_id,
                    source=Source.virustotal,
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
                source=Source.virustotal,
                error=str(exc),
                error_kind=classify_error(exc),
            )
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.virustotal,
                error=str(exc),
                error_kind=classify_error(exc),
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
        with urllib.request.urlopen(req, timeout=transport_timeout(15)) as resp:
            return json.loads(resp.read().decode())


def fetch_resolutions(
    indicator: str, *, limit: int = 20, timeout: int = 10
) -> dict[str, Any] | None:
    """L4 T10 — VT relationships endpoint (passive DNS): domains that resolved to this IP,
    or IPs a domain resolved to. A different endpoint from the reputation one
    VirusTotalFetcher calls. Returns None on ANY failure (missing key, timeout, HTTP
    error) — the caller treats that as "no candidates from this source", never a hard
    failure of the investigation.
    """
    key = os.getenv(_KEY_ENV, "")
    if not key:
        return None
    path = f"ip_addresses/{indicator}" if _IPV4_RE.match(indicator) else f"domains/{indicator}"
    url = f"{_API_BASE}/{path}/resolutions?limit={limit}"
    try:
        req = urllib.request.Request(url, headers={"x-apikey": key})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


def extract_passive_dns_pivot_candidates(
    indicator: str, *, limit: int = 20, timeout: int = 10
) -> list[dict[str, Any]]:
    """L4 T10 — passive_dns_recent pivot candidates from VT's resolutions relationship.

    Each resolution row is a (host_name, ip_address) PAIR where one side is always the
    origin `indicator` itself — the candidate is the OTHER side, and which side that is
    depends on whether the origin is an IP or a domain:
      - IP origin   -> candidate = host_name  (a domain that resolved to this IP)
      - domain origin -> candidate = ip_address (an IP this domain resolved to)
    Reviewer P1: the old code unconditionally preferred host_name, so for a domain
    origin it picked up the origin domain itself (every row's host_name IS the queried
    domain) and then dropped every candidate via the self-match check below, silently
    returning [] for the entire domain->IP direction.

    Deterministic extraction only — selectivity filtering (max_entities_per_attribute) is
    T11's job. `group_size` prefers VT's `meta.count` (the TRUE total relationship count,
    independent of `limit`/pagination) over `len(rows)` — reviewer P1: using the
    page-capped row count would make T11's ">10 = noise" exclusion unreachable for VT,
    since `limit` is itself driven by `max_entities_per_attribute` at the call site.
    """
    raw = fetch_resolutions(indicator, limit=limit, timeout=timeout)
    if raw is None:
        return []
    rows = raw.get("data", []) or []
    group_size = int((raw.get("meta") or {}).get("count", len(rows)))
    is_ip_origin = bool(_IPV4_RE.match(indicator))
    candidates: list[dict[str, Any]] = []
    for row in rows:
        attrs = row.get("attributes", {}) or {}
        host_name = attrs.get("host_name")
        other_ip = attrs.get("ip_address")
        candidate_value = host_name if is_ip_origin else other_ip
        if not candidate_value or candidate_value == indicator:
            continue
        candidates.append({
            "relation": "passive_dns_recent",
            "candidate_value": candidate_value,
            "candidate_type": "domain" if is_ip_origin else "ip",
            "source": "virustotal",
            "group_size": group_size,
            "context": {
                "date": _epoch_to_iso(attrs.get("date")),
                "host_name_last_analysis_stats": attrs.get("host_name_last_analysis_stats"),
            },
        })
    return candidates
