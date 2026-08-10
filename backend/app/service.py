from __future__ import annotations

import re
import urllib.parse
import uuid

from app.models import (
    AgentLog,
    Evidence,
    IndicatorType,
    InvestigationResult,
    InvestigationStatus,
    Source,
    SourceStatus,
)
from app.input.parser import detect_and_validate as _detect_and_validate
from app.osint.dispatch import FETCHERS
from app.osint.reliability import (
    execute_source_query,
    reliability_of,
    strict_replay_enabled,
)
from app.osint.registry import SourceRegistry
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore, Store

DEFAULT_DB_URL = "sqlite:///./osint.db"

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

_registry = SourceRegistry()


def run_fixed_pipeline(
    indicator_str: str, store: Store | None = None
) -> InvestigationResult:
    """B1 fixed pipeline — deterministic multi-source OSINT investigation.

    Frozen after L1.5. No LLM, no agent decisions, no scoring.
    L1.5 eval runner calls this directly; L2a introduces run_supervisor_system().
    """
    owned_session = None
    active_store: Store

    if store is None:
        engine = build_engine(DEFAULT_DB_URL)
        owned_session = make_session_factory(engine)()
        active_store = SqliteStore(owned_session)
    else:
        active_store = store

    try:
        indicator_type = detect_and_validate(indicator_str)
        inv_id = str(uuid.uuid4())

        active_store.create_investigation(
            id=inv_id,
            indicator=indicator_str,
            type=indicator_type,
            status=InvestigationStatus.running,
        )

        step = 0
        queried: set[tuple[Source, str]] = set()
        plan = _registry.plan_for(indicator_type)

        for source in plan.sources:
            step += 1
            _run_or_skip(source, indicator_str, None, step, inv_id, queried, active_store)

        # Deterministic domain -> IP pivot: take the first resolved A-record (D3).
        # DNS PTR for the pivot IP is queried via plan_for(ip) — (dns, ip) ≠ (dns, domain)
        # so dedup does not block it.
        if indicator_type == IndicatorType.domain:
            pivot_ip = _extract_pivot_ip(active_store.get_evidence(inv_id))
            if pivot_ip:
                ip_plan = _registry.plan_for(IndicatorType.ip)
                for source in ip_plan.sources:
                    step += 1
                    _run_or_skip(
                        source, pivot_ip, indicator_str, step, inv_id, queried, active_store
                    )

        active_store.update_status(inv_id, InvestigationStatus.completed)

        result = active_store.get_investigation(inv_id)
        if result is None:
            raise RuntimeError(f"Investigation {inv_id} not found after creation")
        return result
    finally:
        if owned_session is not None:
            owned_session.close()


def investigate(indicator_str: str, store: Store | None = None) -> InvestigationResult:
    """Thin wrapper around run_fixed_pipeline kept for backwards compatibility.

    L1.5 eval runner calls run_fixed_pipeline() directly.
    L2a will introduce run_supervisor_system(); the API will switch to that.
    """
    return run_fixed_pipeline(indicator_str, store)


def detect_and_validate(indicator_str: str) -> IndicatorType:
    """Return the indicator type, or raise ValueError if unrecognised."""
    return _detect_and_validate(indicator_str)


def _is_http_url(value: str) -> bool:
    """True for an http(s) URL with a host. Checked AFTER ip/domain so a bare host is a
    domain, not a URL — only a scheme://host[/…] string is classified as `url`."""
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


# ---------------------------------------------------------------------------
# Internal helpers — not part of the public interface
# ---------------------------------------------------------------------------


def _run_or_skip(
    source: Source,
    value: str,
    derived_from: str | None,
    step: int,
    inv_id: str,
    queried: set[tuple[Source, str]],
    store: Store,
) -> None:
    """Fetch from one source or write a skipped log entry. Never raises.

    Decision order (fixed, no LLM):
      1. Already queried this (source, value) pair → skipped (dedup)
      2. Source disabled in sources.yaml → skipped
      3. Source requires an API key → skipped
      4. No fetcher registered for source → skipped
      5. Fetch; log queried or failed based on evidence.error
    """
    key = (source, value)

    if key in queried:
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=step,
            component=source.value,
            action=SourceStatus.skipped.value,
            detail=f"duplicate: {source.value} already queried for {value!r}",
        ))
        return

    cfg = _registry.config_for(source)

    if not cfg.enabled:
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=step,
            component=source.value,
            action=SourceStatus.skipped.value,
            detail="source disabled in sources.yaml",
        ))
        return

    if cfg.requires_key and not cfg.key_available() and not strict_replay_enabled():
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=step,
            component=source.value,
            action=SourceStatus.skipped.value,
            detail="requires API key (not configured)",
        ))
        return

    if source not in FETCHERS:
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=step,
            component=source.value,
            action=SourceStatus.skipped.value,
            detail="no fetcher registered",
        ))
        return

    queried.add(key)
    # Transport reliability policy is fixed and shared across experiment runners; it does
    # not add planning or dynamic source selection to B1.
    max_attempts = 2
    evidence: Evidence | None = None
    for attempt_number in range(1, max_attempts + 1):
        evidence = execute_source_query(
            FETCHERS[source], source, value, inv_id, cfg, store,
            attempt_number=attempt_number, cache_target=_normalize_cache_target(value),
        )
        reliability = reliability_of(evidence)
        live_error_kind = evidence.error_kind or reliability.get("error_kind")
        unavailable = evidence.error is not None or reliability.get("availability") == "degraded"
        retryable = live_error_kind in {"timeout", "transient_network", "unknown"}
        if not unavailable or not retryable or attempt_number == max_attempts:
            break
        evidence.derived_from = derived_from
        store.add_evidence(evidence)
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=step,
            component=source.value,
            action=SourceStatus.failed.value,
            detail=(
                f"{source.value} live lookup failed for {value!r}; "
                f"retrying after {live_error_kind}"
            ),
        ))
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=step,
            component=source.value,
            action="source_retry",
            detail=f"retrying {source.value} for {value!r} after {live_error_kind}",
        ))

    if evidence is None:  # range above is intentionally non-empty; keep type contract loud.
        raise RuntimeError("fixed pipeline did not execute a source attempt")

    evidence.derived_from = derived_from
    store.add_evidence(evidence)

    reliability = reliability_of(evidence)
    if reliability.get("from_cache"):
        store.add_log(AgentLog(
            investigation_id=inv_id,
            step=step,
            component=source.value,
            action="cache_fallback" if reliability.get("cache_stale") else "cache_hit",
            detail=f"{source.value} cache used for {value!r}",
        ))

    action = (
        SourceStatus.failed.value
        if evidence.error or reliability.get("availability") == "degraded"
        else SourceStatus.queried.value
    )
    store.add_log(AgentLog(
        investigation_id=inv_id,
        step=step,
        component=source.value,
        action=action,
        detail=f"{source.value} {'error' if action == SourceStatus.failed.value else 'ok'}: {value!r}",
    ))


def _normalize_cache_target(value: str) -> str:
    normalized = value.strip()
    if "://" not in normalized:
        return normalized.rstrip(".").lower()
    parsed = urllib.parse.urlsplit(normalized)
    return urllib.parse.urlunsplit(
        parsed._replace(scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower())
    )


def _extract_pivot_ip(evidences: list[Evidence]) -> str | None:
    """Return the first resolved IP from DNS A-record evidence, or None."""
    for ev in evidences:
        reliability = reliability_of(ev)
        if (
            ev.source == Source.dns
            and ev.error is None
            and reliability.get("availability") != "degraded"
        ):
            a_records = ev.normalized.get("a_records")
            if isinstance(a_records, list) and a_records:
                return str(a_records[0])
    return None
