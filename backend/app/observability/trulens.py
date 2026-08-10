from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from importlib import import_module
import sys
from typing import Any

from app.core.config import ObservabilityConfig


@contextmanager
def observe_langgraph(
    graph: Any,
    config: ObservabilityConfig,
    errors: list[str] | None = None,
) -> Iterator[Any]:
    """Record a LangGraph run in TruLens when the side-channel is enabled.

    The yielded object remains the original graph. TruLens only observes the invocation;
    it never writes to SupervisorState and cannot participate in routing or scoring.
    """
    if not config.trulens_enabled:
        yield graph
        return

    failures = errors if errors is not None else []
    try:
        module = import_module("trulens.apps.langgraph")
        tru_graph = getattr(module, "TruGraph")
        recorder = tru_graph(
            graph,
            app_name=config.app_name,
            app_version=config.app_version,
        )
        recorder.__enter__()
    except Exception as exc:
        message = f"TruLens setup failed: {type(exc).__name__}: {exc}"
        if config.failure_mode == "strict":
            raise RuntimeError(message) from exc
        failures.append(message)
        yield graph
        return

    try:
        yield graph
    except BaseException:
        try:
            recorder.__exit__(*sys.exc_info())
        except Exception as observer_exc:
            failures.append(
                f"TruLens shutdown failed while preserving run error: {observer_exc}"
            )
        raise
    else:
        try:
            recorder.__exit__(None, None, None)
        except Exception as exc:
            message = f"TruLens shutdown failed: {type(exc).__name__}: {exc}"
            if config.failure_mode == "strict":
                raise RuntimeError(message) from exc
            failures.append(message)
