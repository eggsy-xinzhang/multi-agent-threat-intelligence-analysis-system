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


@dataclass(frozen=True)
class ObservabilityConfig:
    """Side-channel runtime recording; never participates in agent decisions."""

    trulens_enabled: bool = False
    app_name: str = "osint-agent"
    app_version: str = "audit-v2"
    failure_mode: Literal["fail_open", "strict"] = "fail_open"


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
    # L4 (2026-07-02): benign-by-corroboration is now COUNT-based only. The old
    # source_coverage>=1.0 requirement was dropped — the source_coverage metric is
    # unreliable (>1.0 after local pivot; denominator bug, see 待定决策清单) so it must
    # not gate a verdict. Benign now needs >=min_vc_sources successful VC sources and
    # (via has_benign_support) no adverse signal.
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
    # L4 (2026-07-02): local-pivot adverse discount. A locally-pivoted target's adverse
    # source_score contributes to the PRIMARY indicator's malicious_signal/recency at this
    # weight (<1) — "降权", so a shared hosting IP's reputation cannot fully drive the domain
    # verdict. Coupled with the has_primary_adverse verdict gate ("封顶": pivot alone cannot
    # convict). See docs/待定决策清单.md. L3.5-calibratable.
    pivot_adverse_discount: float = 0.5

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
class EarlyStopConfig:
    """L4 T1 — early-stop sufficiency thresholds. Deliberately NOT folded into ScoringConfig:
    early stop is a stop-condition gate (Orchestrator concern), scoring is report content (D3).

    `min_score` is a per-source `source_score` floor — NOT the same dimension as
    `ScoringConfig.thresholds` (those band the aggregate `risk_score`). It is coupled to the
    adapter-level verdict banding (D-f/g/h) instead: those decide where a single source's
    `source_verdict` flips to malicious/suspicious around this same value. Changing D-f/g/h
    without revisiting `min_score` (or vice versa) silently drifts the early-stop gate out of
    sync with what "one source agreeing" actually means — must be co-calibrated at L3.5.
    """

    min_agreeing: int
    min_score: float


@dataclass(frozen=True)
class PlannerConfig:
    """L4 T3 — Orchestrator-side planner knob. `max_actions_per_round=None` means
    "unbounded" (v0: take every next_action, no priority_hint-based top-K). Activating a
    finite K is an Orchestrator-only change (T5) gated on the L3.5 dev-set check documented
    in L4_任务拆解.md — see "priority_hint 激活条件"."""

    max_actions_per_round: int | None


@dataclass(frozen=True)
class ContextPolicy:
    """Deterministic limits for the evidence portion of every LLM context."""

    max_evidence_items: int = 96
    max_evidence_bytes: int = 60_000


@dataclass(frozen=True)
class ExecutionBudgetConfig:
    """Hard source-query budgets enforced by Executor, independent of the LLM."""

    max_tool_calls_per_round: int = 16
    max_total_tool_calls: int = 256


@dataclass(frozen=True)
class PivotConfig:
    """L4 T10/T11 — strategic pivot harness (Phase 3). Ships disabled (`enabled=False`
    v0), same "build but don't enable" pattern as URLHaus: candidate extraction (T10) and
    the filter/planning harness (T11) are fully built but never invoked by default.

    `allowed_relations` restricts WHICH relations T10 bothers extracting at all — it is
    the selectivity WHITELIST (only strong/medium relations that introduce a genuinely
    NEW indicator; see L4落地清单.md "strategic pivot harness v0").

    T13 dispatches a filtered target to Executor for one enrichment-only round, then
    routes the expanded evidence through Reasoning before another pivot can run. The
    transient state keeps pending and dispatched ledgers for audit, dedup, and budgets.

    max_entities_per_attribute: selectivity gate (D-b) — a candidate value whose
    group_size exceeds this is shared by too many entities to be a meaningful pivot
    (noise, not signal) and is dropped, gated by exclude_shared_infra.
    max_breadth: per-round cap on how many surviving candidates to plan for.
    max_total: hard cap on all investigation objects (primary + pending/dispatched pivots).
    max_depth: maximum derived depth. T13 implements a conservative depth-1 ceiling:
    strategic rounds cannot extract more candidates or run local pivot fan-out.
    """

    enabled: bool
    allowed_relations: frozenset[str]
    max_entities_per_attribute: int
    max_depth: int
    max_breadth: int
    max_total: int
    exclude_shared_infra: bool


@dataclass(frozen=True)
class AppConfig:
    llm: LLMConfig
    reasoning: ReasoningConfig
    logging: LoggingConfig
    observability: ObservabilityConfig = field(default_factory=ObservabilityConfig)
    # Defaults to runnable scoring config so call sites that build AppConfig directly (e.g. LLM
    # wrapper tests) need not specify it. load_config() always supplies the parsed one.
    scoring: ScoringConfig = field(default_factory=lambda: _load_scoring({}))
    early_stop: EarlyStopConfig = field(
        default_factory=lambda: EarlyStopConfig(min_agreeing=2, min_score=0.5)
    )
    planner: PlannerConfig = field(
        default_factory=lambda: PlannerConfig(max_actions_per_round=None)
    )
    context_policy: ContextPolicy = field(default_factory=ContextPolicy)
    execution_budget: ExecutionBudgetConfig = field(default_factory=ExecutionBudgetConfig)
    pivot: PivotConfig = field(
        default_factory=lambda: PivotConfig(
            enabled=False,
            allowed_relations=frozenset({"same_otx_pulse", "passive_dns_recent"}),
            max_entities_per_attribute=10,
            max_depth=1,
            max_breadth=3,
            max_total=5,
            exclude_shared_infra=True,
        )
    )


_DEFAULT_SCORING: dict[str, Any] = {
    "weights": {"malicious_signal": 0.55, "recency": 0.15, "infrastructure_context": 0.20},
    "conflict_penalty": 0.10,
    "pivot_adverse_discount": 0.5,
    "thresholds": {"malicious": 0.70, "suspicious": 0.40},
    "risk_level": {"medium": 0.40, "high": 0.70, "critical": 0.90},
    "confidence": {"k": 0.7, "floor": 0.2},
    "benign": {"min_vc_sources": 2},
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
        benign=BenignGate(min_vc_sources=int(bn["min_vc_sources"])),
        source_class=SourceClass(verdict_capable=verdict_capable, context=context, benign_capable=benign_capable),
        source_reliability={str(k): float(v) for k, v in s["source_reliability"].items()},
        infrastructure_context={str(k): float(v) for k, v in s["infrastructure_context"].items()},
        pivot_adverse_discount=float(s.get("pivot_adverse_discount", 0.5)),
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
    observability_raw = raw.get("observability", {})
    observability_failure_mode = str(
        observability_raw.get("failure_mode", "fail_open")
    )
    if observability_failure_mode not in {"fail_open", "strict"}:
        raise ValueError("observability.failure_mode must be 'fail_open' or 'strict'")

    mode = str(reasoning_raw.get("mode", "rule"))
    if mode not in {"rule", "llm"}:
        raise ValueError(f"reasoning.mode must be 'rule' or 'llm', got {mode!r}")

    key_env = str(llm_raw.get("api_key_env", ""))
    response_format = llm_raw.get("response_format")

    early_stop_raw = raw.get("early_stop", {})
    planner_raw = raw.get("planner", {})
    max_actions = planner_raw.get("max_actions_per_round")
    context_raw = raw.get("context", {})
    execution_budget_raw = raw.get("execution_budget", {})
    max_evidence_items = int(context_raw.get("max_evidence_items", 96))
    max_evidence_bytes = int(context_raw.get("max_evidence_bytes", 60_000))
    max_tool_calls_per_round = int(
        execution_budget_raw.get("max_tool_calls_per_round", 16)
    )
    max_total_tool_calls = int(execution_budget_raw.get("max_total_tool_calls", 256))
    for name, value in {
        "context.max_evidence_items": max_evidence_items,
        "context.max_evidence_bytes": max_evidence_bytes,
        "execution_budget.max_tool_calls_per_round": max_tool_calls_per_round,
        "execution_budget.max_total_tool_calls": max_total_tool_calls,
    }.items():
        if value <= 0:
            raise ValueError(f"{name} must be greater than zero")
    if max_tool_calls_per_round > max_total_tool_calls:
        raise ValueError(
            "execution_budget.max_tool_calls_per_round cannot exceed max_total_tool_calls"
        )
    pivot_raw = raw.get("pivot", {})
    pivot_default_relations = ["same_otx_pulse", "passive_dns_recent"]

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
        observability=ObservabilityConfig(
            trulens_enabled=bool(observability_raw.get("trulens_enabled", False)),
            app_name=str(observability_raw.get("app_name", "osint-agent")),
            app_version=str(observability_raw.get("app_version", "audit-v2")),
            failure_mode=observability_failure_mode,  # type: ignore[arg-type]
        ),
        scoring=_load_scoring(raw),
        early_stop=EarlyStopConfig(
            min_agreeing=int(early_stop_raw.get("min_agreeing", 2)),
            min_score=float(early_stop_raw.get("min_score", 0.5)),
        ),
        planner=PlannerConfig(
            max_actions_per_round=int(max_actions) if max_actions is not None else None,
        ),
        context_policy=ContextPolicy(
            max_evidence_items=max_evidence_items,
            max_evidence_bytes=max_evidence_bytes,
        ),
        execution_budget=ExecutionBudgetConfig(
            max_tool_calls_per_round=max_tool_calls_per_round,
            max_total_tool_calls=max_total_tool_calls,
        ),
        pivot=PivotConfig(
            enabled=bool(pivot_raw.get("enabled", False)),
            allowed_relations=frozenset(
                str(r) for r in pivot_raw.get("allowed_relations", pivot_default_relations)
            ),
            max_entities_per_attribute=int(pivot_raw.get("max_entities_per_attribute", 10)),
            max_depth=int(pivot_raw.get("max_depth", 1)),
            max_breadth=int(pivot_raw.get("max_breadth", 3)),
            max_total=int(pivot_raw.get("max_total", 5)),
            exclude_shared_infra=bool(pivot_raw.get("exclude_shared_infra", True)),
        ),
    )


def get_config(*, refresh: bool = False) -> AppConfig:
    global _CACHE
    if refresh or _CACHE is None:
        _CACHE = load_config()
    return _CACHE
