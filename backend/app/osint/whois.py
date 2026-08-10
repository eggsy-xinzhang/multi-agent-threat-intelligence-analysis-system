from __future__ import annotations

import ipaddress
from typing import Any

import whois
from ipwhois import IPWhois

from app.models import Evidence, Source, Verdict
from app.osint.errors import classify_error
from app.osint.transport import transport_timeout

# python-whois and ipwhois ship no type stubs; cast to Any at the call site
# so pyright does not error on attribute access throughout this module.
from typing import cast


class WhoisFetcher:
    """WHOIS/RDAP fetcher.

    domain path: python-whois (registrar, dates, name_servers, country)
    IP path:     ipwhois RDAP  (org, asn, netblock, country)

    Any failure returns an error Evidence and never raises, matching DnsFetcher behaviour.
    """

    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        try:
            if _is_ip(indicator):
                return self._ip_whois(indicator, investigation_id)
            return self._domain_whois(indicator, investigation_id)
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.whois,
                verdict=Verdict.unknown,
                error=str(exc),
                error_kind=classify_error(exc),
            )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _domain_whois(self, indicator: str, investigation_id: str) -> Evidence:
        timeout = max(1, int(transport_timeout(10)))
        data: Any = cast(Any, whois.whois(indicator, timeout=timeout))

        creation = data.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        expiration = data.expiration_date
        if isinstance(expiration, list):
            expiration = expiration[0]
        name_servers = data.name_servers or []

        normalized: dict[str, Any] = {
            "registrar": data.registrar,
            "creation_date": str(creation) if creation is not None else None,
            "expiration_date": str(expiration) if expiration is not None else None,
            "name_servers": sorted({ns.lower() for ns in name_servers if ns}),
            "country": data.country,
        }
        normalized["record_status"] = (
            "records_found"
            if any(value for key, value in normalized.items() if key != "record_status")
            else "no_records"
        )
        return Evidence(
            investigation_id=investigation_id,
            source=Source.whois,
            raw_data={"query": indicator, "type": "domain_whois"},
            normalized=normalized,
            verdict=Verdict.unknown,
        )

    def _ip_whois(self, indicator: str, investigation_id: str) -> Evidence:
        timeout = max(1, int(transport_timeout(5)))
        result: dict[str, Any] = IPWhois(indicator, timeout=timeout).lookup_rdap(
            depth=1, retry_count=0, rate_limit_timeout=timeout
        )
        network: dict[str, Any] = result.get("network") or {}

        normalized: dict[str, Any] = {
            "org": network.get("name") or result.get("asn_description"),
            "asn": result.get("asn"),
            "netblock": network.get("cidr"),
            "country": network.get("country"),
        }
        normalized["record_status"] = (
            "records_found"
            if any(value for key, value in normalized.items() if key != "record_status")
            else "no_records"
        )
        return Evidence(
            investigation_id=investigation_id,
            source=Source.whois,
            raw_data={"query": indicator, "type": "ip_whois", "asn": result.get("asn")},
            normalized=normalized,
            verdict=Verdict.unknown,
        )


def _is_ip(indicator: str) -> bool:
    try:
        ipaddress.ip_address(indicator)
        return True
    except ValueError:
        return False
