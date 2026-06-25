from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from dotenv import load_dotenv

ReasoningMode = Literal["rule", "llm"]

# The one factor decision B (D2) keeps inactive in L3: it never enters the active weight set.
_INACTIVE_FACTORS = frozenset({"infrastructure_context"})

_DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config.yaml"
_CACHE: AppConfig | None = None


@dataclass(frozen=True)
class LLMConfig:
    model: str                  # complete LiteLLM model id, e.g. "openai/qwen-plus"
    api_base: str
    api_key_env: str
    api_key: str | None
    temperature: float
    max_tokens: int
    timeout_seconds: int
    response_format: str | None  # e.g. "json_object"; None disables the passthrough


@dataclass(frozen=True)
class ReasoningConfig:
    mode: ReasoningMode


@dataclass(frozen=True)
class LoggingConfig:
    log_llm_metadata: bool


# ---------------------------------------------------------------------------
# Scoring config (L3 — D3/D4/D5/D3a). All numbers are runnable defaults calibrated at L3.5.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScoringThresholds:
    malicious: float
    suspicious: float


@dataclass(frozen=True)
class RiskLevelBands:
    medium: float
    high: float
    critical: float


@dataclass(frozen=True)
class ConfidenceParams:
    k: float
    floor: float


@dataclass(frozen=True)
class BenignGate:
    min_coverage: float
    min_vc_sources: int


@dataclass(frozen=True)
class SourceClass:
    verdict_capable: frozenset[str]
    context: frozenset[str]
    benign_capable: frozenset[str]   # subset of verdict_capable (D5/P2)


@dataclass(frozen=True)
class ScoringConfig:
    weights: dict[str, float]            # raw SEED weights (incl. inactive infrastructure_context)
    conflict_penalty: float              # subtractive (kept out of `weights`, D3)
    thresholds: ScoringThresholds
    risk_level: RiskLevelBands
    confidence: ConfidenceParams
    benign: BenignGate
    source_class: SourceClass
    source_reliability: dict[str, float]
    infrastructure_context: dict[str, float]  # reserved/inactive in L3 (decision B)

    @property
    def active_factors(self) -> frozenset[str]:
        """Factors that contribute to risk_score in L3 = all weighted factors minus the
        inactive `infrastructure_context` (decision B)."""
        return frozenset(self.weights) - _INACTIVE_FACTORS

    def effective_weight(self, factor: str) -> float:
        """Active weight actually used by the scorer: active weights renormalized to sum to
        1.0 so risk_score spans [0,1] (D3). An inactive factor returns 0."""
        if factor not in self.active_factors:
            return 0.0
        active_sum = sum(self.weights[f] for f in self.active_factors)
        return self.weights[factor] / active_sum if active_sum else 0.0

    def reliability(self, source: str) -> float:
        return self.source_reliability.get(source, 0.0)


@dataclass(frozen=True)
class AppConfig:
    llm: LLMConfig
    reasoning: ReasoningConfig
    logging: LoggingConfig
    # Defaults to runnable scoring config so call sites that build AppConfig directly (e.g. LLM
    # wrapper tests) need not specify it. load_config() always supplies the parsed one.
    scoring: ScoringConfig = field(default_factory=lambda: _load_scoring({}))


_DEFAULT_SCORING: dict[str, Any] = {
    "weights": {"malicious_signal": 0.55, "recency": 0.15, "infrastructure_context": 0.20},
    "conflict_penalty": 0.10,
    "thresholds": {"malicious": 0.70, "suspicious": 0.40},
    "risk_level": {"medium": 0.40, "high": 0.70, "critical": 0.90},
    "confidence": {"k": 0.7, "floor": 0.2},
    "benign": {"min_coverage": 1.0, "min_vc_sources": 2},
    "source_class": {
        "verdict_capable": ["abuseipdb", "virustotal", "otx", "urlhaus"],
        "context": ["dns", "whois", "shodan"],
        "benign_capable": [],
    },
    "source_reliability": {
        "abuseipdb": 0.8, "virustotal": 0.7, "otx": 0.6, "urlhaus": 0.8,
        "shodan": 0.0, "dns": 0.0, "whois": 0.0,
    },
    "infrastructure_context": {
        "benign_hosting": 0.0, "shared_hosting": 0.1, "suspicious_hosting": 0.5,
        "bulletproof_hosting": 0.8, "tor_exit": 0.6, "unknown": 0.0,
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge `override` into `base`. Dict-valued keys are merged; all others
    take the override value. Returns a new dict; neither argument is mutated."""
    result: dict[str, Any] = dict(base)
    for key, val in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(val, dict):
            result[key] = _deep_merge(result[key], val)
        else:
            result[key] = val
    return result


def _load_scoring(raw: dict[str, Any]) -> ScoringConfig:
    """Parse the `scoring:` block into a typed, validated ScoringConfig. Missing keys fall back
    to the runnable defaults so configs predating L3 still load. Nested overrides are merged
    recursively, so a partial block like `scoring.thresholds.malicious: 0.80` only overrides
    that key and inherits the rest from defaults."""
    s = _deep_merge(_DEFAULT_SCORING, raw.get("scoring") or {})

    weights = {str(k): float(v) for k, v in s["weights"].items()}
    if "infrastructure_context" not in weights:
        # The factor row must exist (inactive) so the breakdown shape stays stable (D3).
        weights["infrastructure_context"] = 0.0

    sc_raw = s["source_class"]
    verdict_capable = frozenset(str(x) for x in sc_raw.get("verdict_capable", []))
    context = frozenset(str(x) for x in sc_raw.get("context", []))
    benign_capable = frozenset(str(x) for x in sc_raw.get("benign_capable", []))

    # Internal invariants (P3/P2 — pure config, no registry needed here).
    overlap = verdict_capable & context
    if overlap:
        raise ValueError(f"scoring.source_class: sources in both verdict_capable and context: {sorted(overlap)}")
    not_subset = benign_capable - verdict_capable
    if not_subset:
        raise ValueError(f"scoring.source_class: benign_capable must be a subset of verdict_capable: {sorted(not_subset)}")

    th = s["thresholds"]
    rl = s["risk_level"]
    cf = s["confidence"]
    bn = s["benign"]
    return ScoringConfig(
        weights=weights,
        conflict_penalty=float(s["conflict_penalty"]),
        thresholds=ScoringThresholds(malicious=float(th["malicious"]), suspicious=float(th["suspicious"])),
        risk_level=RiskLevelBands(
            medium=float(rl["medium"]), high=float(rl["high"]), critical=float(rl["critical"])
        ),
        confidence=ConfidenceParams(k=float(cf["k"]), floor=float(cf["floor"])),
        benign=BenignGate(min_coverage=float(bn["min_coverage"]), min_vc_sources=int(bn["min_vc_sources"])),
        source_class=SourceClass(verdict_capable=verdict_capable, context=context, benign_capable=benign_capable),
        source_reliability={str(k): float(v) for k, v in s["source_reliability"].items()},
        infrastructure_context={str(k): float(v) for k, v in s["infrastructure_context"].items()},
    )


def validate_source_class_against_registry(cfg: ScoringConfig, enabled_sources: list[str]) -> None:
    """Startup cross-check (P3/D3a): every enabled source in the registry must be classified in
    exactly one of {verdict_capable, context}. Call this where the registry is available.
    A missing/double classification is a loud startup error, not a runtime surprise."""
    sc = cfg.source_class
    for name in enabled_sources:
        in_vc = name in sc.verdict_capable
        in_ctx = name in sc.context
        if in_vc == in_ctx:  # neither, or both
            raise ValueError(
                f"source {name!r} must be classified in exactly one of "
                f"scoring.source_class.{{verdict_capable, context}} (got verdict_capable={in_vc}, context={in_ctx})"
            )


def load_config(path: str | Path | None = None) -> AppConfig:
    load_dotenv()
    cfg_path = Path(path) if path is not None else Path(
        os.getenv("OSINT_CONFIG_PATH", str(_DEFAULT_CONFIG))
    )
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("config.yaml must contain a mapping")

    llm_raw = raw.get("llm", {})
    reasoning_raw = raw.get("reasoning", {})
    logging_raw = raw.get("logging", {})

    mode = str(reasoning_raw.get("mode", "rule"))
    if mode not in {"rule", "llm"}:
        raise ValueError(f"reasoning.mode must be 'rule' or 'llm', got {mode!r}")

    key_env = str(llm_raw.get("api_key_env", ""))
    response_format = llm_raw.get("response_format")

    return AppConfig(
        llm=LLMConfig(
            model=str(llm_raw["model"]),
            api_base=str(llm_raw["api_base"]),
            api_key_env=key_env,
            api_key=os.getenv(key_env) if key_env else None,
            temperature=float(llm_raw.get("temperature", 0.0)),
            max_tokens=int(llm_raw.get("max_tokens", 700)),
            timeout_seconds=int(llm_raw.get("timeout_seconds", 30)),
            response_format=str(response_format) if response_format else None,
        ),
        reasoning=ReasoningConfig(mode=mode),  # type: ignore[arg-type]
        logging=LoggingConfig(
            log_llm_metadata=bool(logging_raw.get("log_llm_metadata", True))
        ),
        scoring=_load_scoring(raw),
    )


def get_config(*, refresh: bool = False) -> AppConfig:
    global _CACHE
    if refresh or _CACHE is None:
        _CACHE = load_config()
    return _CACHE
