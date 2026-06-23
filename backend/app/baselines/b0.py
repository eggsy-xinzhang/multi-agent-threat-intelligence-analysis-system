from __future__ import annotations

import json
import uuid
from typing import Any

from app.core.llm import LLMCallError, LLMOutputError, complete_json
from app.models import AgentLog, IndicatorType, InvestigationResult, InvestigationStatus
from app.service import DEFAULT_DB_URL, detect_and_validate
from app.storage.db import build_engine, make_session_factory
from app.storage.repository import SqliteStore, Store

# DEFAULT_DB_URL reused from app.service — no second product-DB path defined here.

_B0_ALLOWED = {"gaps", "recommended_next", "rationale"}


class B0OutputError(ValueError):
    """B0 LLM 输出不符合 allowlist schema。"""


def _require_str_list(data: dict[str, Any], key: str) -> list[str]:
    value = data.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise B0OutputError(f"B0 LLM output field {key!r} must be list[str]")
    return value


def _validate_b0_output(data: dict[str, Any]) -> dict[str, Any]:
    """Allowlist 验证：只接受 gaps / recommended_next / rationale，多余字段一律拒绝。"""
    extra = set(data) - _B0_ALLOWED
    if extra:
        raise B0OutputError(
            f"B0 LLM output contains unsupported fields: {sorted(extra)}"
        )
    gaps = _require_str_list(data, "gaps")
    recommended_next = _require_str_list(data, "recommended_next")
    rationale = data.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        raise B0OutputError("B0 LLM output field 'rationale' must be a non-empty string")
    return {"gaps": gaps, "recommended_next": recommended_next, "rationale": rationale}


def _messages(indicator: str, indicator_type: IndicatorType) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": (
                "You are a threat-intelligence assistant.\n"
                "Respond with a single JSON object and no other text. "
                "The object MUST have exactly these three keys:\n"
                '  "gaps":             array of strings (use [] if none)\n'
                '  "recommended_next": array of strings (use [] if none)\n'
                '  "rationale":        non-empty string\n'
                "Do NOT include any other keys such as risk_score, confidence, "
                "verdict, severity, or stop_signal.\n\n"
                "Example response format:\n"
                '{"gaps": ["WHOIS data unavailable"], '
                '"recommended_next": ["retry_whois"], '
                '"rationale": "DNS resolved but WHOIS lookup failed."}'
            ),
        },
        {
            "role": "user",
            "content": f"Indicator: {indicator}\nType: {indicator_type.value}",
        },
    ]


def run_single_llm_baseline(
    indicator_str: str,
    store: Store | None = None,
) -> InvestigationResult:
    """B0 单次 LLM baseline：仅凭原始 indicator 调用一次 LLM，不查询任何 OSINT 源。

    - LLM 调用失败（transport / schema）→ status=failed，写 b0/llm_error 日志，不抛出。
    - store=None 时使用 DEFAULT_DB_URL（仅限手动调试；eval runner 必须传入显式 store）。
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

        try:
            llm_result = complete_json(_messages(indicator_str, indicator_type))
            validated = _validate_b0_output(llm_result.data)
        except (LLMCallError, LLMOutputError, B0OutputError) as exc:
            active_store.add_log(AgentLog(
                investigation_id=inv_id,
                step=1,
                component="b0",
                action="llm_error",
                detail=json.dumps({"error": str(exc)}, ensure_ascii=False),
            ))
            active_store.update_status(inv_id, InvestigationStatus.failed)
            result = active_store.get_investigation(inv_id)
            if result is None:
                raise RuntimeError(f"Investigation {inv_id} not found after B0 failure")
            return result

        detail = {
            "mode": "llm",
            "model": llm_result.model,
            "latency_ms": llm_result.latency_ms,
            "prompt_tokens": llm_result.prompt_tokens,
            "completion_tokens": llm_result.completion_tokens,
            "output": validated,
        }
        active_store.add_log(AgentLog(
            investigation_id=inv_id,
            step=1,
            component="b0",
            action="llm_baseline",
            detail=json.dumps(detail, ensure_ascii=False),
        ))
        active_store.update_status(inv_id, InvestigationStatus.completed)

        result = active_store.get_investigation(inv_id)
        if result is None:
            raise RuntimeError(f"Investigation {inv_id} not found after B0 run")
        return result

    finally:
        if owned_session is not None:
            owned_session.close()
