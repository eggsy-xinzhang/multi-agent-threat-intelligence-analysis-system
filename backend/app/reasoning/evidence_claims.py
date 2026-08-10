from __future__ import annotations

from typing import Any

from app.models import Claim
from app.reasoning.eligibility import is_decision_usable


def build_source_claims(summaries: list[dict[str, Any]]) -> list[Claim]:
    """Build one readable, grounded claim for each successful source evidence."""

    # L4 T12 (reviewer P2-2): strategic-pivot evidence describes a DIFFERENT indicator
    # and must not appear as claims about the primary indicator in the final report.
    # Local pivot (pivot_scope=None / entity_role="pivot") still included — it describes
    # the primary domain/IP enrichment path, not a separate investigation target.
    claims: list[Claim] = []
    for summary in summaries:
        if not is_decision_usable(summary):
            continue
        if summary.get("pivot_scope") == "strategic":
            continue

        ev_id = summary.get("evidence_id")
        if not isinstance(ev_id, str) or not ev_id:
            continue

        claims.append(Claim(text=_claim_text(summary), evidence_refs=[ev_id]))

    return claims


def _claim_text(summary: dict[str, Any]) -> str:
    source = str(summary.get("source", "source"))
    normalized = summary.get("normalized")
    if not isinstance(normalized, dict):
        normalized = {}

    if source == "virustotal":
        return _virustotal_claim(summary, normalized)
    if source == "abuseipdb":
        return _abuseipdb_claim(summary, normalized)
    if source == "otx":
        return _otx_claim(summary, normalized)
    if source == "urlhaus":
        return _urlhaus_claim(summary, normalized)
    if source == "whois":
        return _whois_claim(summary, normalized)
    if source == "dns":
        return _dns_claim(summary, normalized)

    entity = summary.get("entity_value", "")
    verdict = summary.get("source_verdict", "unknown")
    return f"{source} 返回 {entity!r} 的情报信号，source_verdict={verdict}。"


def _virustotal_claim(summary: dict[str, Any], normalized: dict[str, Any]) -> str:
    malicious = normalized.get("malicious_engines")
    total = normalized.get("total_engines")
    categories = _categories(summary, normalized)

    if isinstance(malicious, int) and isinstance(total, int) and total > 0:
        text = f"VirusTotal 返回 {total} 个检测引擎中 {malicious} 个标记该指标"
        if categories:
            text += f"，类别包括 {_join_terms(categories[:3])}"
        return text + "。"

    return _signal_claim("VirusTotal", summary)


def _abuseipdb_claim(summary: dict[str, Any], normalized: dict[str, Any]) -> str:
    score = _source_score(summary, normalized)
    reports = normalized.get("total_reports")
    usage = normalized.get("usage_type")
    parts: list[str] = []

    if score is not None:
        parts.append(f"abuse confidence {round(score * 100)}%")
    if isinstance(reports, int):
        parts.append(f"{reports} 条举报")
    if usage:
        parts.append(f"网络类型为 {usage}")

    return "AbuseIPDB 返回" + ("，".join(parts) if parts else "可用滥用情报信号") + "。"


def _otx_claim(summary: dict[str, Any], normalized: dict[str, Any]) -> str:
    count = normalized.get("pulse_count")
    names = _string_list(normalized.get("pulse_names"))
    categories = _categories(summary, normalized)

    if isinstance(count, int):
        text = f"AlienVault OTX 发现该指标关联 {count} 个 pulse"
        if names:
            text += f"，包括 {_join_terms(names[:2])}"
        elif categories:
            text += f"，类别包括 {_join_terms(categories[:3])}"
        return text + "。"

    return _signal_claim("AlienVault OTX", summary)


def _urlhaus_claim(summary: dict[str, Any], normalized: dict[str, Any]) -> str:
    url_count = normalized.get("url_count")
    online_count = normalized.get("online_count")
    threats = _string_list(normalized.get("threats")) or _categories(summary, normalized)

    if isinstance(url_count, int):
        text = f"URLhaus 返回 {url_count} 条相关恶意 URL/主机记录"
        if isinstance(online_count, int):
            text += f"，其中 {online_count} 条仍在线"
        if threats:
            text += f"，威胁类型包括 {_join_terms(threats[:3])}"
        return text + "。"

    return _signal_claim("URLhaus", summary)


def _whois_claim(summary: dict[str, Any], normalized: dict[str, Any]) -> str:
    org = normalized.get("org") or normalized.get("registrar")
    asn = normalized.get("asn")
    country = normalized.get("country")
    parts = [str(item) for item in (org, asn, country) if item]

    if parts:
        return f"WHOIS 显示该指标归属 {' / '.join(parts)}。"

    entity = summary.get("entity_value", "")
    return f"WHOIS 返回 {entity!r} 的注册或归属信息。"


def _dns_claim(summary: dict[str, Any], normalized: dict[str, Any]) -> str:
    ptr = normalized.get("ptr")
    records = _string_list(normalized.get("a_records"))

    if ptr:
        return f"DNS 返回 PTR 记录 {ptr}。"
    if records:
        return f"DNS 返回 A 记录 {_join_terms(records[:3])}。"

    return "DNS 未返回 A/PTR 记录或主机名。"


def _signal_claim(source_label: str, summary: dict[str, Any]) -> str:
    verdict = summary.get("source_verdict", "unknown")
    score = summary.get("source_score")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        return f"{source_label} 返回 source_verdict={verdict}，source_score={score:.2f}。"
    return f"{source_label} 返回 source_verdict={verdict}。"


def _categories(summary: dict[str, Any], normalized: dict[str, Any]) -> list[str]:
    categories = _string_list(summary.get("categories"))
    if categories:
        return categories

    signal = normalized.get("signal")
    if isinstance(signal, dict):
        return _string_list(signal.get("categories"))

    return []


def _source_score(summary: dict[str, Any], normalized: dict[str, Any]) -> float | None:
    score = summary.get("source_score")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        return float(score)

    signal = normalized.get("signal")
    if isinstance(signal, dict):
        score = signal.get("source_score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            return float(score)

    return None


def _string_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _join_terms(terms: list[str]) -> str:
    if len(terms) <= 1:
        return terms[0] if terms else ""
    if len(terms) == 2:
        return " 和 ".join(terms)
    return "、".join(terms[:-1]) + f" 和 {terms[-1]}"
