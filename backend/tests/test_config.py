from __future__ import annotations

from pathlib import Path

import pytest

from app.core.config import get_config, load_config


def _write_cfg(tmp_path: Path, content: str) -> Path:
    p = tmp_path / "config.yaml"
    p.write_text(content, encoding="utf-8")
    return p


_VALID_YAML = """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: TEST_LLM_KEY
  temperature: 0.1
  max_tokens: 123
  timeout_seconds: 9
  response_format: json_object
reasoning:
  mode: llm
logging:
  log_llm_metadata: true
"""


def test_load_config_reads_yaml_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.setenv("TEST_LLM_KEY", "secret")

    cfg = load_config(cfg_file)

    assert cfg.llm.model == "openai/qwen-plus"
    assert cfg.llm.api_key == "secret"
    assert cfg.llm.api_key_env == "TEST_LLM_KEY"
    assert cfg.llm.temperature == 0.1
    assert cfg.llm.max_tokens == 123
    assert cfg.llm.timeout_seconds == 9
    assert cfg.llm.response_format == "json_object"
    assert cfg.reasoning.mode == "llm"
    assert cfg.logging.log_llm_metadata is True


def test_observability_failure_mode_is_validated(tmp_path: Path) -> None:
    cfg = load_config(_write_cfg(
        tmp_path,
        _VALID_YAML + "\nobservability:\n  failure_mode: strict\n",
    ))
    assert cfg.observability.failure_mode == "strict"

    with pytest.raises(ValueError, match="observability.failure_mode"):
        load_config(_write_cfg(
            tmp_path,
            _VALID_YAML + "\nobservability:\n  failure_mode: ignore\n",
        ))


def test_load_config_missing_key_env_gives_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.delenv("TEST_LLM_KEY", raising=False)

    cfg = load_config(cfg_file)

    assert cfg.llm.api_key is None


def test_load_config_response_format_optional(tmp_path: Path) -> None:
    yaml_no_rf = """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: UNUSED
  temperature: 0.0
  max_tokens: 100
  timeout_seconds: 30
reasoning:
  mode: rule
logging:
  log_llm_metadata: false
"""
    cfg = load_config(_write_cfg(tmp_path, yaml_no_rf))
    assert cfg.llm.response_format is None


def test_load_config_rejects_unknown_reasoning_mode(tmp_path: Path) -> None:
    cfg_file = _write_cfg(tmp_path, """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: UNUSED
  temperature: 0
  max_tokens: 100
  timeout_seconds: 30
reasoning:
  mode: magic
logging:
  log_llm_metadata: true
""")
    with pytest.raises(ValueError, match="reasoning.mode"):
        load_config(cfg_file)


def test_load_config_defaults_reasoning_mode_to_rule(tmp_path: Path) -> None:
    cfg_file = _write_cfg(tmp_path, """
llm:
  model: openai/qwen-plus
  api_base: https://example.test/v1
  api_key_env: UNUSED
  temperature: 0
  max_tokens: 100
  timeout_seconds: 30
logging:
  log_llm_metadata: false
""")
    cfg = load_config(cfg_file)
    assert cfg.reasoning.mode == "rule"


def test_get_config_uses_osint_config_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.setenv("OSINT_CONFIG_PATH", str(cfg_file))
    monkeypatch.setenv("TEST_LLM_KEY", "env-secret")

    cfg = get_config(refresh=True)

    assert cfg.llm.api_key == "env-secret"
    assert cfg.llm.model == "openai/qwen-plus"


def test_get_config_caches_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.setenv("OSINT_CONFIG_PATH", str(cfg_file))
    monkeypatch.setenv("TEST_LLM_KEY", "x")

    a = get_config(refresh=True)
    b = get_config()           # should hit cache, not re-read
    assert a is b


def test_load_config_no_llm_call_made(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Loading config must never trigger a real LLM call.
    cfg_file = _write_cfg(tmp_path, _VALID_YAML)
    monkeypatch.setenv("TEST_LLM_KEY", "x")

    import app.core.config as mod
    assert not hasattr(mod, "litellm"), "config module must not import litellm"
    load_config(cfg_file)   # must not raise or call anything


# ---------------------------------------------------------------------------
# Scoring config (L3 / T0)
# ---------------------------------------------------------------------------


def test_scoring_defaults_when_absent(tmp_path: Path) -> None:
    # _VALID_YAML has no `scoring:` block -> typed defaults still load (B0/B1 configs unaffected).
    cfg = load_config(_write_cfg(tmp_path, _VALID_YAML))
    s = cfg.scoring
    assert s.thresholds.malicious == 0.70 and s.thresholds.suspicious == 0.40
    assert s.benign.min_vc_sources == 2
    assert s.confidence.k == 0.7 and s.confidence.floor == 0.2
    assert "abuseipdb" in s.source_class.verdict_capable
    assert "dns" in s.source_class.context
    assert s.source_class.benign_capable == frozenset()
    assert s.reliability("abuseipdb") == 0.8 and s.reliability("dns") == 0.0


# ---------------------------------------------------------------------------
# Early-stop config (L4 T1)
# ---------------------------------------------------------------------------


def test_early_stop_defaults_when_absent(tmp_path: Path) -> None:
    # _VALID_YAML has no `early_stop:` block -> typed v0 defaults still load.
    cfg = load_config(_write_cfg(tmp_path, _VALID_YAML))
    assert cfg.early_stop.min_agreeing == 2
    assert cfg.early_stop.min_score == 0.5


def test_early_stop_yaml_override(tmp_path: Path) -> None:
    yaml_with_override = _VALID_YAML + """
early_stop:
  min_agreeing: 3
  min_score: 0.65
"""
    cfg = load_config(_write_cfg(tmp_path, yaml_with_override))
    assert cfg.early_stop.min_agreeing == 3
    assert cfg.early_stop.min_score == 0.65


# ---------------------------------------------------------------------------
# Planner config (L4 T3)
# ---------------------------------------------------------------------------


def test_planner_defaults_when_absent(tmp_path: Path) -> None:
    # _VALID_YAML has no `planner:` block -> v0 default (unbounded) still loads.
    cfg = load_config(_write_cfg(tmp_path, _VALID_YAML))
    assert cfg.planner.max_actions_per_round is None


def test_planner_yaml_override(tmp_path: Path) -> None:
    # Guards against the YAML key silently becoming a "dead config" if load_config ever
    # stops reading it (it must round-trip through the typed loader, not just exist in YAML).
    yaml_with_override = _VALID_YAML + """
planner:
  max_actions_per_round: 3
"""
    cfg = load_config(_write_cfg(tmp_path, yaml_with_override))
    assert cfg.planner.max_actions_per_round == 3


def test_planner_yaml_explicit_null_stays_unbounded(tmp_path: Path) -> None:
    yaml_with_override = _VALID_YAML + """
planner:
  max_actions_per_round: null
"""
    cfg = load_config(_write_cfg(tmp_path, yaml_with_override))
    assert cfg.planner.max_actions_per_round is None


def test_context_and_execution_budget_defaults_and_overrides(tmp_path: Path) -> None:
    defaults = load_config(_write_cfg(tmp_path, _VALID_YAML))
    assert defaults.context_policy.max_evidence_items == 96
    assert defaults.context_policy.max_evidence_bytes == 60_000
    assert defaults.execution_budget.max_tool_calls_per_round == 16
    assert defaults.execution_budget.max_total_tool_calls == 256

    configured = load_config(_write_cfg(tmp_path, _VALID_YAML + """
context:
  max_evidence_items: 12
  max_evidence_bytes: 4096
execution_budget:
  max_tool_calls_per_round: 3
  max_total_tool_calls: 9
"""))
    assert configured.context_policy.max_evidence_items == 12
    assert configured.context_policy.max_evidence_bytes == 4096
    assert configured.execution_budget.max_tool_calls_per_round == 3
    assert configured.execution_budget.max_total_tool_calls == 9


def test_context_and_execution_budget_reject_invalid_limits(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="max_evidence_items"):
        load_config(_write_cfg(tmp_path, _VALID_YAML + """
context:
  max_evidence_items: 0
"""))
    with pytest.raises(ValueError, match="cannot exceed"):
        load_config(_write_cfg(tmp_path, _VALID_YAML + """
execution_budget:
  max_tool_calls_per_round: 10
  max_total_tool_calls: 2
"""))


# ---------------------------------------------------------------------------
# Pivot config (L4 T10)
# ---------------------------------------------------------------------------


def test_pivot_defaults_when_absent(tmp_path: Path) -> None:
    # _VALID_YAML has no `pivot:` block -> v0 default (disabled) still loads.
    cfg = load_config(_write_cfg(tmp_path, _VALID_YAML))
    assert cfg.pivot.enabled is False
    assert cfg.pivot.allowed_relations == frozenset({"same_otx_pulse", "passive_dns_recent"})
    assert cfg.pivot.max_entities_per_attribute == 10
    # L4 T11 defaults
    assert cfg.pivot.max_depth == 1
    assert cfg.pivot.max_breadth == 3
    assert cfg.pivot.max_total == 5
    assert cfg.pivot.exclude_shared_infra is True


def test_pivot_yaml_override(tmp_path: Path) -> None:
    yaml_with_override = _VALID_YAML + """
pivot:
  enabled: true
  allowed_relations: [same_otx_pulse]
  max_entities_per_attribute: 5
  max_depth: 2
  max_breadth: 7
  max_total: 9
  exclude_shared_infra: false
"""
    cfg = load_config(_write_cfg(tmp_path, yaml_with_override))
    assert cfg.pivot.enabled is True
    assert cfg.pivot.allowed_relations == frozenset({"same_otx_pulse"})
    assert cfg.pivot.max_entities_per_attribute == 5
    assert cfg.pivot.max_depth == 2
    assert cfg.pivot.max_breadth == 7
    assert cfg.pivot.max_total == 9
    assert cfg.pivot.exclude_shared_infra is False


def test_scoring_active_weights_renormalized_to_one(tmp_path: Path) -> None:
    # decision B: infra inactive -> active weights {malicious_signal, recency} renormalized to 1.0.
    s = load_config(_write_cfg(tmp_path, _VALID_YAML)).scoring
    assert s.active_factors == frozenset({"malicious_signal", "recency"})
    wmal = s.effective_weight("malicious_signal")
    wrec = s.effective_weight("recency")
    assert wmal + wrec == pytest.approx(1.0)
    assert wmal == pytest.approx(0.55 / 0.70, abs=1e-3)
    assert s.effective_weight("infrastructure_context") == 0.0   # inactive -> weight 0


def test_scoring_rejects_benign_capable_not_subset(tmp_path: Path) -> None:
    yaml_bad = _VALID_YAML + """
scoring:
  source_class:
    verdict_capable: [abuseipdb]
    context: [dns, whois]
    benign_capable: [dns]
"""
    with pytest.raises(ValueError, match="benign_capable"):
        load_config(_write_cfg(tmp_path, yaml_bad))


def test_scoring_rejects_class_overlap(tmp_path: Path) -> None:
    yaml_bad = _VALID_YAML + """
scoring:
  source_class:
    verdict_capable: [abuseipdb, dns]
    context: [dns, whois]
    benign_capable: []
"""
    with pytest.raises(ValueError, match="verdict_capable and context"):
        load_config(_write_cfg(tmp_path, yaml_bad))


def test_scoring_partial_nested_override_deep_merges(tmp_path: Path) -> None:
    # P3 fix: a partial nested block must not lose its sibling defaults.
    yaml_partial = _VALID_YAML + """
scoring:
  thresholds:
    malicious: 0.80
"""
    cfg = load_config(_write_cfg(tmp_path, yaml_partial))
    assert cfg.scoring.thresholds.malicious == pytest.approx(0.80)
    assert cfg.scoring.thresholds.suspicious == pytest.approx(0.40)   # default preserved


def test_validate_source_class_against_registry(tmp_path: Path) -> None:
    from app.core.config import validate_source_class_against_registry
    cfg = load_config(_write_cfg(tmp_path, _VALID_YAML)).scoring   # default classification
    validate_source_class_against_registry(cfg, ["dns", "whois"])   # both classified -> ok
    with pytest.raises(ValueError, match="exactly one"):
        validate_source_class_against_registry(cfg, ["mystery_source"])
