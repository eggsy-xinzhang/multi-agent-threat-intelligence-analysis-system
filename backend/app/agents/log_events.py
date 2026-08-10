from __future__ import annotations

from typing import Any

from app.models import Claim, Evidence
from app.models import Source


def source_query_started_payload(
    source: Source,
    target: str,
    entity_type: str,
    derived_from: str | None,
    *,
    event_id: str,
    parent_event_id: str | None,
    tool_call_id: str,
    execution_id: str,
    decision_id: str | None,
) -> dict[str, Any]:
    """Compact, UI-facing event emitted immediately before a callable source fetch."""

    return dict(
        kind="source_query_started",
        trace_schema="trace-v2",
        event_id=event_id,
        parent_event_id=parent_event_id,
        tool_call_id=tool_call_id,
        execution_id=execution_id,
        decision_id=decision_id,
        source=source.value,
        target=target,
        title=_source_query_title(source),
        summary=_source_query_summary(source, target),
        entity_type=entity_type,
        entity_value=target,
        entity_role="pivot" if derived_from else "primary",
        derived_from=derived_from,
    )


def source_observed_payload(
    evidence: Evidence, *, event_id: str, parent_event_id: str
) -> dict[str, Any]:
    """Compact, UI-facing observation event for one persisted evidence row."""

    signal = evidence.normalized.get("signal")
    if not isinstance(signal, dict):
        signal = {}
    audit = evidence.normalized.get("_audit")
    if not isinstance(audit, dict):
        audit = {}

    return dict(
        kind="source_observed",
        trace_schema="trace-v2",
        event_id=event_id,
        parent_event_id=parent_event_id,
        tool_call_id=audit.get("tool_call_id"),
        execution_id=audit.get("execution_id"),
        decision_id=audit.get("decision_id"),
        source=evidence.source.value,
        evidence_id=evidence.id,
        title=_source_title(evidence),
        summary=_source_summary(evidence),
        source_verdict=signal.get("source_verdict", "unknown"),
        source_score=signal.get("source_score"),
        entity_value=signal.get("entity_value"),
        entity_type=signal.get("entity_type"),
        entity_role=signal.get("entity_role"),
    )


def grounded_claim_payload(claim: Claim) -> dict[str, Any]:
    """Compact log event linking a report claim back to evidence ids."""

    return dict(
        kind="claim_grounded",
        claim=claim.text,
        evidence_refs=claim.evidence_refs,
    )


def _source_title(evidence: Evidence) -> str:
    labels = {
        "dns": "DNS 观察",
        "whois": "WHOIS 信息",
        "abuseipdb": "AbuseIPDB 观察",
        "urlhaus": "URLhaus 观察",
        "virustotal": "VirusTotal 观察",
        "otx": "AlienVault OTX 观察",
        "shodan": "Shodan 观察",
    }
    return labels.get(evidence.source.value, f"{evidence.source.value} 观察")


def _source_query_title(source: Source) -> str:
    labels = {
        "dns": "DNS 代理",
        "whois": "WHOIS 代理",
        "abuseipdb": "AbuseIPDB 代理",
        "urlhaus": "URLhaus 代理",
        "virustotal": "VirusTotal 代理",
        "otx": "AlienVault OTX 代理",
        "shodan": "Shodan 代理",
    }
    return labels.get(source.value, f"{source.value} 代理")


def _source_query_summary(source: Source, target: str) -> str:
    summaries = {
        "dns": f"对 {target} 运行 DNS 记录和反向解析查询。",
        "whois": f"查询 {target} 的注册、ASN 与归属信息。",
        "abuseipdb": f"查询 {target} 的 AbuseIPDB 滥用举报与网络属性。",
        "urlhaus": f"查询 {target} 是否出现在 URLhaus 恶意 URL/主机记录中。",
        "virustotal": f"提交 {target} 至多引擎信誉 API。",
        "otx": f"查询 {target} 的 AlienVault OTX pulse 和威胁情报关联。",
        "shodan": f"查询 {target} 的开放端口、服务和主机暴露面。",
    }
    return summaries.get(source.value, f"查询 {target} 的 {source.value} 情报。")


def _source_summary(evidence: Evidence) -> str:
    normalized = evidence.normalized
    source = evidence.source.value

    if source == "dns":
        ptr = normalized.get("ptr")
        records = _string_list(normalized.get("a_records"))
        if ptr:
            return f"PTR 记录指向 {ptr}。"
        if records:
            return f"A 记录解析到 {', '.join(records[:3])}。"
        return "未返回 A/PTR 记录。"

    if source == "whois":
        org = normalized.get("org") or normalized.get("registrar")
        asn = normalized.get("asn")
        country = normalized.get("country")
        parts = [str(v) for v in (org, asn, country) if v]
        return "；".join(parts) if parts else "返回注册/归属信息。"

    if source == "virustotal":
        malicious = normalized.get("malicious_engines")
        total = normalized.get("total_engines")
        categories = _string_list(normalized.get("categories"))
        if isinstance(malicious, int) and isinstance(total, int) and total > 0:
            suffix = f"；类别：{', '.join(categories[:3])}" if categories else ""
            return f"{total} 个引擎中 {malicious} 个标记{suffix}。"
        return _signal_summary(evidence)

    if source == "abuseipdb":
        score = _source_score(evidence)
        reports = normalized.get("total_reports")
        usage = normalized.get("usage_type")
        parts = []
        if score is not None:
            parts.append(f"abuse confidence {round(score * 100)}%")
        if isinstance(reports, int):
            parts.append(f"{reports} 条报告")
        if usage:
            parts.append(str(usage))
        return "；".join(parts) if parts else _signal_summary(evidence)

    if source == "otx":
        pulse_count = normalized.get("pulse_count")
        if isinstance(pulse_count, int):
            return f"关联 {pulse_count} 个 OTX pulse。"
        return _signal_summary(evidence)

    if source == "urlhaus":
        threat = normalized.get("threat") or normalized.get("url_status")
        return str(threat) if threat else _signal_summary(evidence)

    return _signal_summary(evidence)


def _signal_summary(evidence: Evidence) -> str:
    signal = evidence.normalized.get("signal")
    if not isinstance(signal, dict):
        return "返回可用情报证据。"

    verdict = signal.get("source_verdict", "unknown")
    score = signal.get("source_score")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        return f"source_verdict={verdict}，source_score={score:.2f}。"
    return f"source_verdict={verdict}。"


def _source_score(evidence: Evidence) -> float | None:
    signal = evidence.normalized.get("signal")
    if not isinstance(signal, dict):
        return None

    score = signal.get("source_score")
    return float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None


def _string_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]
