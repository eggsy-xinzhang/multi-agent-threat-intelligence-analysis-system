from __future__ import annotations

import ipaddress

import dns.exception
import dns.resolver
import dns.reversename

from app.models import Evidence, Source, Verdict
from app.osint.errors import classify_error


class DnsFetcher:
    def fetch(self, indicator: str, investigation_id: str) -> Evidence:
        try:
            if _is_ip(indicator):
                return self._ptr(indicator, investigation_id)
            return self._a(indicator, investigation_id)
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
        answers = dns.resolver.resolve(indicator, "A")
        a_records = [str(r) for r in answers]
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            raw_data={"query": indicator, "type": "A", "records": a_records},
            normalized={"a_records": a_records, "ptr": None, "resolves": True},
            verdict=Verdict.unknown,
        )

    def _ptr(self, indicator: str, investigation_id: str) -> Evidence:
        rev = dns.reversename.from_address(indicator)
        answers = dns.resolver.resolve(rev, "PTR")
        ptr_records = [str(r) for r in answers]
        return Evidence(
            investigation_id=investigation_id,
            source=Source.dns,
            raw_data={"query": indicator, "type": "PTR", "records": ptr_records},
            normalized={
                "a_records": [],
                "ptr": ptr_records[0] if ptr_records else None,
                "resolves": True,
            },
            verdict=Verdict.unknown,
        )


def _is_ip(indicator: str) -> bool:
    try:
        ipaddress.ip_address(indicator)
        return True
    except ValueError:
        return False
