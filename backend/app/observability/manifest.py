from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from app.core.config import AppConfig, ScoringConfig, _load_scoring

RUN_MANIFEST_SCHEMA_VERSION = "run-manifest-v1"


def build_run_manifest(
    config: AppConfig,
    *,
    investigation_id: str,
    max_iterations: int,
) -> dict[str, Any]:
    """Return the non-secret, immutable policy snapshot needed to replay a run."""

    policy = {
        "reasoning": _json_safe(asdict(config.reasoning)),
        "scoring": _json_safe(asdict(config.scoring)),
        "early_stop": _json_safe(asdict(config.early_stop)),
        "planner": _json_safe(asdict(config.planner)),
        "context_policy": _json_safe(asdict(config.context_policy)),
        "execution_budget": _json_safe(asdict(config.execution_budget)),
        "pivot": _json_safe(asdict(config.pivot)),
        "observability": _json_safe(asdict(config.observability)),
        "max_iterations": max_iterations,
        "llm": {
            "model": config.llm.model,
            "temperature": config.llm.temperature,
            "max_tokens": config.llm.max_tokens,
            "response_format": config.llm.response_format,
        },
    }
    return {
        "kind": "run_manifest",
        "schema_version": RUN_MANIFEST_SCHEMA_VERSION,
        "investigation_id": investigation_id,
        "policy": policy,
        "policy_sha256": _sha256_json(policy),
        "code_sha256": _code_fingerprint(),
    }


def scoring_config_from_manifest(payload: dict[str, Any]) -> ScoringConfig:
    """Rebuild the exact scoring config saved in a run manifest."""

    policy = payload.get("policy")
    if not isinstance(policy, dict) or not isinstance(policy.get("scoring"), dict):
        raise ValueError("run manifest does not contain a scoring policy snapshot")
    return _load_scoring({"scoring": policy["scoring"]})


def manifest_policy_hash_matches(payload: dict[str, Any]) -> bool:
    policy = payload.get("policy")
    expected = payload.get("policy_sha256")
    return isinstance(policy, dict) and isinstance(expected, str) and (
        _sha256_json(policy) == expected
    )


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in sorted(value.items())}
    if isinstance(value, (set, frozenset, tuple, list)):
        items = [_json_safe(item) for item in value]
        return sorted(items) if isinstance(value, (set, frozenset)) else items
    return value


def _sha256_json(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _code_fingerprint() -> str:
    """Fingerprint deterministic audit/scoring code without shelling out to git."""

    app_dir = Path(__file__).resolve().parents[1]
    paths = [
        Path(__file__),
        app_dir / "observability" / "audit.py",
        app_dir / "reasoning" / "scorer.py",
        app_dir / "reasoning" / "confidence.py",
        app_dir / "reasoning" / "correlation.py",
        app_dir / "reasoning" / "verdict.py",
    ]
    digest = hashlib.sha256()
    for path in paths:
        digest.update(str(path.relative_to(app_dir)).replace("\\", "/").encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()
