from __future__ import annotations

import ipaddress

import dns.exception
import dns.resolver
import dns.reversename

from app.models import Evidence, Source, Verdict
from app.osint.errors import classify_error
from app.osint.transport import transport_timeout


class DnsFetcher:
    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        try:
            if _is_ip(indicator):
                return self._ptr(indicator, investigation_id)
            return self._a(indicator, investigation_id)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            # An authoritative negative answer is a valid lookup result, not a tool outage.
            return Evidence(
                investigation_id=investigation_id,
                source=Source.dns,
                raw_data={"query": indicator, "records": []},
                normalized={
                    "a_records": [],
                    "ptr": None,
                    "resolves": False,
                    "record_status": "no_records",
                },
                verdict=Verdict.unknown,
            )
        except Exception as exc:
            return Evidence(
                investigation_id=investigation_id,
                source=Source.dns,
                normalized={"a_records": [], "ptr": None, "resolves": False},
                verdict=Verdict.unknown,
                error=str(exc),
                error_kind=classify_error(exc),
            )

    def _a(self, indicator: str, investigation_id: str) -> Evidence:
        answers = dns.resolver.resolve(
            indicator, "A", lifetime=transport_timeout(5)
        )
        a_records = [str(r) for r in answers]
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            raw_data={"query": indicator, "type": "A", "records": a_records},
            normalized={
                "a_records": a_records,
                "ptr": None,
                "resolves": True,
                "record_status": "records_found" if a_records else "no_records",
            },
            verdict=Verdict.unknown,
        )

    def _ptr(self, indicator: str, investigation_id: str) -> Evidence:
        rev = dns.reversename.from_address(indicator)
        answers = dns.resolver.resolve(rev, "PTR", lifetime=transport_timeout(5))
        ptr_records = [str(r) for r in answers]
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            raw_data={"query": indicator, "type": "PTR", "records": ptr_records},
            normalized={
                "a_records": [],
                "ptr": ptr_records[0] if ptr_records else None,
                "resolves": True,
                "record_status": "records_found" if ptr_records else "no_records",
            },
            verdict=Verdict.unknown,
        )


def _is_ip(indicator: str) -> bool:
    try:
        ipaddress.ip_address(indicator)
        return True
    except ValueError:
        return False
