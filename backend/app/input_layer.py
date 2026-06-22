"""Threat Input Layer (Layer 1): detect indicator type, validate, normalize.

Deterministic only (Harness) — no LLM. See docs/00 Layer 1 and docs/Step6.
Note: `alert` is NOT auto-detected in L0 (deferred per MVP scope).
"""

import ipaddress
import re

from .models import Indicator, IndicatorType

_HASH_LENGTHS = {32, 40, 64}  # md5 / sha1 / sha256
_HEX_RE = re.compile(r"^[A-Fa-f0-9]+$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"  # total length
    r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"  # first label
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"  # subsequent labels
)


def detect_and_validate(raw: str) -> Indicator:
    """Classify a raw string into an Indicator (ip / domain / url / hash)."""
    value = raw.strip()
    if not value:
        return Indicator(value=raw, is_valid=False, validation_error="empty input")

    # URL: has a scheme like http:// or https://
    if "://" in value:
        return Indicator(
            value=raw, type=IndicatorType.url, normalized_value=value, is_valid=True
        )

    # IP address (v4 or v6)
    try:
        ip = ipaddress.ip_address(value)
        return Indicator(
            value=raw, type=IndicatorType.ip, normalized_value=str(ip), is_valid=True
        )
    except ValueError:
        pass

    # File hash: hex string of a known length (no dots)
    if _HEX_RE.match(value) and len(value) in _HASH_LENGTHS:
        return Indicator(
            value=raw,
            type=IndicatorType.hash,
            normalized_value=value.lower(),
            is_valid=True,
        )

    # Domain — strip trailing dot first (valid FQDN notation, e.g. "example.com.")
    domain_candidate = value.rstrip(".")
    if _DOMAIN_RE.match(domain_candidate):
        return Indicator(
            value=raw,
            type=IndicatorType.domain,
            normalized_value=domain_candidate.lower(),
            is_valid=True,
        )

    return Indicator(
        value=raw, is_valid=False, validation_error="unrecognized indicator format"
    )
