"""Per-query transport policy shared by source adapters.

The reliability harness sets the current deadline before invoking a fetcher.  Adapters
read it when constructing their network client so the configured timeout is enforced by
the actual socket/library call, while the harness wall-clock guard remains a final safety
boundary for non-cooperative third-party code.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_TRANSPORT_TIMEOUT: ContextVar[float | None] = ContextVar(
    "osint_transport_timeout", default=None
)


@contextmanager
def transport_timeout_scope(seconds: float) -> Iterator[None]:
    token = _TRANSPORT_TIMEOUT.set(max(float(seconds), 0.001))
    try:
        yield
    finally:
        _TRANSPORT_TIMEOUT.reset(token)


def transport_timeout(default: float) -> float:
    configured = _TRANSPORT_TIMEOUT.get()
    return configured if configured is not None else float(default)
