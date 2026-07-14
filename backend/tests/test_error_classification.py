"""L4 T4b — structured error_kind classification.

Pure classify_error() unit tests, plus one wiring test per fetcher proving the
exception->error_kind path is actually connected (not just the shared classifier itself).
"""
from __future__ import annotations

import socket
import urllib.error

import pytest

from app.osint.abuseipdb import AbuseIPDBFetcher
from app.osint.errors import classify_error
from app.osint.otx import OTXFetcher
from app.osint.urlhaus import URLHausFetcher
from app.osint.virustotal import VirusTotalFetcher

# ---------------------------------------------------------------------------
# classify_error() — pure function
# ---------------------------------------------------------------------------


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://example.test", code, "msg", {}, None)  # type: ignore[arg-type]


@pytest.mark.parametrize("code,expected", [
    (401, "invalid_api_key"),
    (403, "invalid_api_key"),
    (429, "rate_limit"),
    (400, "bad_request"),
    (500, "transient_network"),
    (502, "transient_network"),
    (503, "transient_network"),
    (404, "unknown"),
    (418, "unknown"),
])
def test_classify_http_error(code: int, expected: str) -> None:
    assert classify_error(_http_error(code)) == expected


def test_classify_timeout_error() -> None:
    assert classify_error(TimeoutError("simulated")) == "timeout"


def test_classify_socket_timeout() -> None:
    assert classify_error(socket.timeout("simulated")) == "timeout"


def test_classify_url_error_is_transient_network() -> None:
    assert classify_error(urllib.error.URLError("connection refused")) == "transient_network"


def test_classify_generic_exception_is_unknown() -> None:
    assert classify_error(RuntimeError("something else")) == "unknown"


def test_classify_falls_back_to_timeout_by_class_name() -> None:
    # Library-specific timeout exceptions (e.g. dns.exception.Timeout) don't share a
    # common base with TimeoutError/socket.timeout — name-based fallback catches them.
    class FakeLibraryTimeout(Exception):
        pass
    assert classify_error(FakeLibraryTimeout("simulated")) == "timeout"


# ---------------------------------------------------------------------------
# Wiring — each urllib-based fetcher actually sets Evidence.error_kind
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fetcher_cls,key_env,source_module", [
    (AbuseIPDBFetcher, "ABUSEIPDB_API_KEY", "app.osint.abuseipdb"),
    (VirusTotalFetcher, "VIRUSTOTAL_API_KEY", "app.osint.virustotal"),
    (OTXFetcher, "OTX_API_KEY", "app.osint.otx"),
    (URLHausFetcher, "URLHAUS_API_KEY", "app.osint.urlhaus"),
])
def test_fetcher_sets_error_kind_on_rate_limit(
    fetcher_cls, key_env, source_module, monkeypatch
):
    monkeypatch.setenv(key_env, "test-key")
    monkeypatch.setattr(
        f"{source_module}.urllib.request.urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(_http_error(429)),
    )
    ev = fetcher_cls().fetch("1.2.3.4", "inv-1")
    assert ev.error is not None
    assert ev.error_kind == "rate_limit"


def test_fetcher_sets_error_kind_invalid_api_key_on_real_401(monkeypatch) -> None:
    # Distinguishes a real 401 FROM THE API (wrong/revoked key -> invalid_api_key) from a
    # *missing* key, which never reaches the fetcher at all (Executor's no_key skip_reason
    # short-circuits before fetch() is ever called — see executor.py's _fetch_or_skip).
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "wrong-key")
    monkeypatch.setattr(
        "app.osint.abuseipdb.urllib.request.urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(_http_error(401)),
    )
    ev = AbuseIPDBFetcher().fetch("1.2.3.4", "inv-1")
    assert ev.error_kind == "invalid_api_key"
