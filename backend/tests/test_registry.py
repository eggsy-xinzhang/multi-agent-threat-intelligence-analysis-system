from pathlib import Path

import pytest

from app.models import IndicatorType, Source
from app.osint.registry import SourceRegistry

# Minimal fixture yaml covering all fields and a mix of tier/types/enabled.
_FIXTURE_YAML = """\
sources:
  - name: dns
    tier: 1
    supported_types: [ip, domain]
    requires_key: false
    enabled: true
    timeout: 5
  - name: whois
    tier: 1
    supported_types: [ip, domain]
    requires_key: false
    enabled: true
    timeout: 10
  - name: abuseipdb
    tier: 1
    supported_types: [ip]
    requires_key: true
    enabled: false
    timeout: 10
  - name: urlhaus
    tier: 1
    supported_types: [domain, url]
    requires_key: true
    enabled: false
    timeout: 10
  - name: virustotal
    tier: 2
    supported_types: [ip, domain, url, hash]
    requires_key: true
    enabled: false
    timeout: 15
  - name: shodan
    tier: 2
    supported_types: [ip]
    requires_key: true
    enabled: false
    timeout: 10
"""


@pytest.fixture
def yaml_path(tmp_path: Path) -> Path:
    p = tmp_path / "sources.yaml"
    p.write_text(_FIXTURE_YAML)
    return p


@pytest.fixture
def registry(yaml_path: Path) -> SourceRegistry:
    return SourceRegistry(path=yaml_path)


def test_plan_for_domain_contains_dns_and_whois(registry: SourceRegistry) -> None:
    plan = registry.plan_for(IndicatorType.domain)
    assert Source.dns in plan.sources
    assert Source.whois in plan.sources


def test_plan_for_domain_excludes_ip_only_sources(registry: SourceRegistry) -> None:
    plan = registry.plan_for(IndicatorType.domain)
    assert Source.abuseipdb not in plan.sources
    assert Source.shodan not in plan.sources


def test_plan_for_ip_contains_dns_whois_and_ip_only_sources(registry: SourceRegistry) -> None:
    plan = registry.plan_for(IndicatorType.ip)
    assert Source.dns in plan.sources
    assert Source.whois in plan.sources
    assert Source.abuseipdb in plan.sources
    assert Source.shodan in plan.sources


def test_plan_tier_ordering(registry: SourceRegistry) -> None:
    """Tier-1 sources must appear before tier-2 sources."""
    plan = registry.plan_for(IndicatorType.ip)
    tier1 = {Source.dns, Source.whois, Source.abuseipdb}
    tier2 = {Source.virustotal, Source.shodan}
    last_tier1_idx = max(plan.sources.index(s) for s in plan.sources if s in tier1)
    first_tier2_idx = min(
        plan.sources.index(s) for s in plan.sources if s in tier2
    )
    assert last_tier1_idx < first_tier2_idx


def test_plan_includes_disabled_sources(registry: SourceRegistry) -> None:
    """Disabled sources must still appear in the plan (pipeline logs them as skipped)."""
    plan = registry.plan_for(IndicatorType.ip)
    assert Source.abuseipdb in plan.sources
    cfg = registry.config_for(Source.abuseipdb)
    assert cfg.enabled is False


def test_config_for_dns(registry: SourceRegistry) -> None:
    cfg = registry.config_for(Source.dns)
    assert cfg.tier == 1
    assert cfg.enabled is True
    assert cfg.requires_key is False
    assert "domain" in cfg.supported_types
    assert cfg.timeout == 5
    assert cfg.cache_ttl_seconds == 3600
    assert cfg.stale_if_error_seconds == 86400


def test_reliability_policy_fields_are_loaded(tmp_path: Path) -> None:
    path = tmp_path / "sources.yaml"
    path.write_text(
        _FIXTURE_YAML.replace(
            "    timeout: 5\n",
            "    timeout: 5\n"
            "    cache_ttl_seconds: 60\n"
            "    stale_if_error_seconds: 600\n",
            1,
        )
    )
    cfg = SourceRegistry(path=path).config_for(Source.dns)
    assert cfg.cache_ttl_seconds == 60
    assert cfg.stale_if_error_seconds == 600


def test_config_for_unknown_source_raises(registry: SourceRegistry) -> None:
    with pytest.raises(KeyError):
        registry.config_for(Source.otx)  # not in fixture yaml


def test_missing_field_raises_on_load(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("sources:\n  - name: dns\n    tier: 1\n")  # missing fields
    with pytest.raises(ValueError, match="missing fields"):
        SourceRegistry(path=bad)


def test_unknown_source_name_raises_on_load(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "sources:\n"
        "  - name: nonexistent\n"
        "    tier: 1\n"
        "    supported_types: [ip]\n"
        "    requires_key: false\n"
        "    enabled: true\n"
        "    timeout: 5\n"
    )
    with pytest.raises(ValueError, match="no matching Source enum"):
        SourceRegistry(path=bad)


def test_missing_yaml_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        SourceRegistry(path=tmp_path / "does_not_exist.yaml")
