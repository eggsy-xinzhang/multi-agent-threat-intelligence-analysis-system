"""Deterministic reliability harness for external OSINT fetchers.

The harness owns transport timeout enforcement, cross-investigation caching, stale-cache
fallback, and the source outcome contract.  Fetchers remain source-specific tools and the
Executor remains responsible for retry routing and alternative-source selection.
"""

from __future__ import annotations

import copy
import queue
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from app.models import (
    Evidence,
    Source,
    SourceQueryOutcome,
    SourceReliabilityStatus,
)
from app.osint.base import Fetcher
from app.osint.errors import classify_error
from app.osint.registry import SourceConfig
from app.osint.transport import transport_timeout_scope
from app.storage.repository import CachedSourceResponse, Store

_RELIABILITY_KEY = "_reliability"
_STRICT_REPLAY: ContextVar[bool] = ContextVar("osint_strict_replay", default=False)


@contextmanager
def strict_replay() -> Any:
    """Disable live OSINT calls and serve only previously imported cache entries."""
    token = _STRICT_REPLAY.set(True)
    try:
        yield
    finally:
        _STRICT_REPLAY.reset(token)


def strict_replay_enabled() -> bool:
    """Return whether the current execution context forbids live source calls."""
    return _STRICT_REPLAY.get()


def execute_source_query(
    fetcher: Fetcher,
    source: Source,
    target: str,
    investigation_id: str,
    config: SourceConfig,
    store: Store,
    *,
    attempt_number: int = 1,
    cache_target: str | None = None,
) -> Evidence:
    """Return a source Evidence with a complete reliability envelope.

    Fresh cache entries avoid an external call.  If a live call fails, an expired entry may
    be used only within ``stale_if_error_seconds`` and is marked degraded; otherwise the
    result is explicitly ``tool_unavailable``.  Failed responses are never cached.
    """
    cache_key_target = cache_target if cache_target is not None else target
    cached = store.get_cached_response(
        source, cache_key_target, config.request_version
    )
    now = _utc_now_naive()
    if _STRICT_REPLAY.get():
        if cached is not None:
            return _evidence_from_cache(
                cached, investigation_id, config, stale=False, live_error=None
            )
        evidence = Evidence(
            investigation_id=investigation_id,
            source=source,
            error=f"strict replay snapshot has no entry for {source.value}:{cache_key_target}",
            error_kind="snapshot_miss",
        )
        _attach_reliability(
            evidence,
            target=target,
            status=SourceQueryOutcome.tool_unavailable,
            availability="unavailable",
            from_cache=False,
            cache_stale=False,
            attempts=0,
            timeout_seconds=config.timeout,
            error_kind="snapshot_miss",
            detail=evidence.error,
            request_version=config.request_version,
        )
        return evidence
    if cached is not None and cached.expires_at > now:
        return _evidence_from_cache(
            cached, investigation_id, config, stale=False, live_error=None
        )

    started_at = time.perf_counter()
    evidence = _fetch_with_timeout(
        fetcher, source, target, investigation_id, config.timeout
    )
    latency_ms = round((time.perf_counter() - started_at) * 1000, 3)
    if evidence.error is None:
        _attach_reliability(
            evidence,
            target=target,
            status=_record_outcome(evidence),
            availability="available",
            from_cache=False,
            cache_stale=False,
            attempts=attempt_number,
            timeout_seconds=config.timeout,
            error_kind=None,
            detail=None,
            latency_ms=latency_ms,
            request_version=config.request_version,
        )
        store.save_cached_response(
            source,
            cache_key_target,
            evidence,
            config.cache_ttl_seconds,
            config.request_version,
        )
        return evidence

    if cached is not None and _within_stale_window(
        cached, now, config.stale_if_error_seconds
    ):
        return _evidence_from_cache(
            cached,
            investigation_id,
            config,
            stale=True,
            live_error=evidence,
            latency_ms=latency_ms,
        )

    if evidence.error_kind is None:
        evidence.error_kind = "unknown"
    _attach_reliability(
        evidence,
        target=target,
        status=SourceQueryOutcome.tool_unavailable,
        availability="unavailable",
        from_cache=False,
        cache_stale=False,
        attempts=attempt_number,
        timeout_seconds=config.timeout,
        error_kind=evidence.error_kind,
        detail=evidence.error,
        latency_ms=latency_ms,
        request_version=config.request_version,
    )
    return evidence


def reliability_of(evidence: Evidence) -> dict[str, Any]:
    value = evidence.normalized.get(_RELIABILITY_KEY)
    return value if isinstance(value, dict) else {}


def summarize_source_statuses(
    summaries: list[dict[str, Any]],
) -> list[SourceReliabilityStatus]:
    """Return the final status for each (source, target), preserving plan order."""
    latest: dict[tuple[str, str], SourceReliabilityStatus] = {}
    for summary in summaries:
        normalized = summary.get("normalized")
        reliability = (
            normalized.get(_RELIABILITY_KEY, {})
            if isinstance(normalized, dict)
            else {}
        )
        if not isinstance(reliability, dict):
            reliability = {}
        source = str(summary.get("source", "unknown"))
        target = str(
            reliability.get("target")
            or summary.get("entity_value")
            or "unknown"
        )
        raw_status = reliability.get("status")
        try:
            status = SourceQueryOutcome(str(raw_status))
        except ValueError:
            status = (
                SourceQueryOutcome.tool_unavailable
                if summary.get("error")
                else SourceQueryOutcome.records_found
            )
        availability = str(
            reliability.get("availability")
            or ("unavailable" if summary.get("error") else "available")
        )
        item = SourceReliabilityStatus(
            evidence_id=str(summary.get("evidence_id", "")),
            source=source,
            target=target,
            status=status,
            availability=availability,
            from_cache=bool(reliability.get("from_cache", False)),
            cache_stale=bool(reliability.get("cache_stale", False)),
            attempts=int(reliability.get("attempts", 1)),
            error_kind=(
                str(reliability.get("error_kind"))
                if reliability.get("error_kind") is not None
                else summary.get("error_kind")
            ),
            detail=(
                str(reliability.get("detail"))
                if reliability.get("detail") is not None
                else summary.get("error")
            ),
            latency_ms=(
                float(reliability["latency_ms"])
                if reliability.get("latency_ms") is not None
                else None
            ),
            request_version=str(reliability.get("request_version") or "legacy-v0"),
        )
        latest[(source, target)] = item
    return list(latest.values())


def evidence_limitations(
    statuses: list[SourceReliabilityStatus], missing_capabilities: list[str]
) -> list[str]:
    """Build deterministic report caveats without treating no-records as an outage."""
    limitations: list[str] = []
    unavailable_sources: set[str] = set()
    for item in statuses:
        if item.availability == "unavailable":
            unavailable_sources.add(item.source)
            reason = f" ({item.error_kind})" if item.error_kind else ""
            limitations.append(
                f"{item.source}: tool unavailable for {item.target}{reason}; "
                "absence of a record cannot be inferred."
            )
        elif item.availability == "degraded":
            reason = f" ({item.error_kind})" if item.error_kind else ""
            limitations.append(
                f"{item.source}: live lookup failed for {item.target}{reason}; "
                "a stale cached response was used."
            )
    for source in missing_capabilities:
        if source not in unavailable_sources:
            limitations.append(
                f"{source}: capability unavailable or retry budget exhausted; "
                "source coverage is incomplete."
            )
    # Stable de-duplication keeps persisted reports reproducible.
    return list(dict.fromkeys(limitations))


def _fetch_with_timeout(
    fetcher: Fetcher,
    source: Source,
    target: str,
    investigation_id: str,
    timeout_seconds: int,
) -> Evidence:
    """Enforce a wall-clock timeout even for libraries without a timeout argument.

    The worker is daemonized because some third-party WHOIS implementations cannot be
    cancelled.  Their late result is ignored and can never write state or DB data.
    """
    result_queue: queue.Queue[Evidence | Exception] = queue.Queue(maxsize=1)

    def invoke() -> None:
        try:
            with transport_timeout_scope(timeout_seconds):
                result_queue.put(fetcher.fetch(target, investigation_id))
        except Exception as exc:  # defensive boundary for non-conforming fetchers
            result_queue.put(exc)

    worker = threading.Thread(
        target=invoke,
        name=f"osint-{source.value}",
        daemon=True,
    )
    worker.start()
    worker.join(timeout_seconds)
    if worker.is_alive():
        exc = TimeoutError(
            f"{source.value} exceeded configured timeout of {timeout_seconds}s"
        )
        return Evidence(
            investigation_id=investigation_id,
            source=source,
            error=str(exc),
            error_kind=classify_error(exc),
        )

    result = result_queue.get_nowait()
    if isinstance(result, Exception):
        return Evidence(
            investigation_id=investigation_id,
            source=source,
            error=str(result),
            error_kind=classify_error(result),
        )
    return result


def _record_outcome(evidence: Evidence) -> SourceQueryOutcome:
    explicit = evidence.normalized.get("record_status")
    if explicit == SourceQueryOutcome.no_records.value:
        return SourceQueryOutcome.no_records
    if explicit == SourceQueryOutcome.records_found.value:
        return SourceQueryOutcome.records_found
    # Backward-compatible default for adapters not yet carrying the explicit marker.
    return (
        SourceQueryOutcome.records_found
        if evidence.raw_data or evidence.normalized
        else SourceQueryOutcome.no_records
    )


def _evidence_from_cache(
    cached: CachedSourceResponse,
    investigation_id: str,
    config: SourceConfig,
    *,
    stale: bool,
    live_error: Evidence | None,
    latency_ms: float | None = None,
) -> Evidence:
    evidence = Evidence(
        investigation_id=investigation_id,
        source=cached.source,
        raw_data=copy.deepcopy(cached.raw_data),
        normalized=copy.deepcopy(cached.normalized),
        verdict=cached.verdict,
        fetched_at=cached.fetched_at.replace(tzinfo=timezone.utc),
    )
    status = _record_outcome(evidence)
    error_kind = live_error.error_kind if live_error is not None else None
    detail = live_error.error if live_error is not None else None
    _attach_reliability(
        evidence,
        target=cached.target,
        status=status,
        availability="degraded" if stale else "available",
        from_cache=True,
        cache_stale=stale,
        attempts=1 if live_error is not None else 0,
        timeout_seconds=config.timeout,
        error_kind=error_kind,
        detail=detail,
        cache_fetched_at=cached.fetched_at,
        latency_ms=latency_ms,
        request_version=config.request_version,
    )
    return evidence


def _attach_reliability(
    evidence: Evidence,
    *,
    target: str,
    status: SourceQueryOutcome,
    availability: str,
    from_cache: bool,
    cache_stale: bool,
    attempts: int,
    timeout_seconds: int,
    error_kind: str | None,
    detail: str | None,
    cache_fetched_at: datetime | None = None,
    latency_ms: float | None = None,
    request_version: str = "v1",
) -> None:
    evidence.normalized[_RELIABILITY_KEY] = {
        "status": status.value,
        "availability": availability,
        "target": target,
        "from_cache": from_cache,
        "cache_stale": cache_stale,
        "attempts": attempts,
        "timeout_seconds": timeout_seconds,
        "request_version": request_version,
        "error_kind": error_kind,
        "detail": detail,
        "cache_fetched_at": (
            cache_fetched_at.replace(tzinfo=timezone.utc).isoformat()
            if cache_fetched_at is not None
            else None
        ),
        "latency_ms": latency_ms,
    }


def _within_stale_window(
    cached: CachedSourceResponse, now: datetime, stale_seconds: int
) -> bool:
    if stale_seconds <= 0:
        return False
    return 0 <= (now - cached.expires_at).total_seconds() <= stale_seconds


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
