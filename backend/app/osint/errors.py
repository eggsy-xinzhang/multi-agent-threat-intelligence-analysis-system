from __future__ import annotations

import socket
import urllib.error

# Permanent (never retry) HTTP status -> error_kind. 429 is handled separately (rate_limit,
# not permanent — D-e's third layer). 5xx is transient, also handled separately.
_PERMANENT_HTTP_CODES: dict[int, str] = {
    400: "bad_request",
    401: "invalid_api_key",
    403: "invalid_api_key",
}


def classify_error(exc: Exception) -> str:
    """L4 T4b — pure classification of a fetch-time exception into a structured
    `error_kind`, for D-e's three-layer retry scheme (T4c consumes this; no retry logic
    lives here — classification only).

    Returns one of: "timeout" | "rate_limit" | "invalid_api_key" | "bad_request" |
    "transient_network" | "unknown".
    """
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 429:
            return "rate_limit"
        if exc.code in _PERMANENT_HTTP_CODES:
            return _PERMANENT_HTTP_CODES[exc.code]
        if 500 <= exc.code < 600:
            return "transient_network"
        return "unknown"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, urllib.error.URLError):
        # DNS resolution failure, connection refused, etc. at the urllib transport layer.
        return "transient_network"
    # Library-specific exceptions (dnspython, python-whois, ipwhois, ...) don't share a
    # common base across fetchers — the one generically-worth-catching case is a
    # class name that says "timeout" (e.g. dns.exception.Timeout).
    if "timeout" in type(exc).__name__.lower():
        return "timeout"
    return "unknown"
