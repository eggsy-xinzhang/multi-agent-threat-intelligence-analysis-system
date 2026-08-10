from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import urllib.parse
from collections import OrderedDict
from typing import Any, Iterator

from app.models import AlertContext, AlertEntity, ExtractedIOC, IndicatorType, ThreatInput

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_IP_RE = re.compile(r"(?<![A-Za-z0-9_:])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_.])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
_HASH_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
_DOMAIN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9_-])"
)

_STRUCTURED_HINTS = (
    "addr",
    "destination",
    "dest",
    "dns",
    "domain",
    "dst",
    "host",
    "hash",
    "indicator",
    "ioc",
    "ip",
    "query",
    "rrname",
    "source",
    "src",
    "uri",
    "url",
)
_RAW_TEXT_KEYS = frozenset({"full_log", "rawlogdata", "raw_log", "message"})
_NON_IOC_LEAVES = frozenset({"location", "logresources", "log_resource", "filepath", "filename"})
_SENSOR_METADATA_ROOTS = frozenset({"agent", "manager", "aminer"})
_MAX_ALERT_BYTES = 1_000_000
_MAX_EXTRACTED_IOCS = 32
_FILE_EXTENSION_TLDS = frozenset({
    "asp", "aspx", "bak", "cgi", "conf", "css", "csv", "dist", "dll", "exe",
    "gif", "htm", "html", "ini", "jpeg", "jpg", "js", "json", "log", "php",
    "pid", "png", "py", "rb", "sh", "shtml", "sock", "sql", "sqlite", "svg",
    "swp", "tmp", "txt", "xml", "yaml", "yml",
})
_SENSITIVE_KEY_PARTS = (
    "api_key", "apikey", "authorization", "cookie", "credential", "passwd",
    "password", "secret", "token",
)
_GENERIC_VALUE_KEYS = frozenset({"address", "host", "ip", "name", "value"})


def parse_threat_input(value: str | dict[str, Any]) -> ThreatInput:
    """Normalize either one IOC string or a complete JSON alert.

    Alert extraction is deterministic and intentionally limited to public, externally
    queryable IOCs. Sensor/manager metadata and private/reserved IP addresses are not sent
    to public OSINT services.
    """
    if isinstance(value, str):
        normalized = value.strip()
        indicator_type = detect_and_validate(normalized)
        ioc = ExtractedIOC(
            value=normalized,
            type=indicator_type,
            source_paths=["$"],
            roles=["primary"],
        )
        return ThreatInput(
            display_value=normalized,
            type=indicator_type,
            iocs=[ioc],
            raw_alert=None,
            alert_context=None,
        )

    if not isinstance(value, dict):
        raise ValueError("Threat input must be an indicator string or a JSON alert object")

    try:
        raw_canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Alert must be JSON serializable") from exc
    if len(raw_canonical.encode("utf-8")) > _MAX_ALERT_BYTES:
        raise ValueError(f"Alert exceeds the {_MAX_ALERT_BYTES}-byte input limit")

    redacted_alert, redacted_fields = _redact_alert(value)
    canonical = json.dumps(
        redacted_alert, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )

    iocs = extract_iocs(redacted_alert)
    if len(iocs) > _MAX_EXTRACTED_IOCS:
        raise ValueError(
            f"Alert contains {len(iocs)} public IOCs; the per-alert limit is "
            f"{_MAX_EXTRACTED_IOCS}"
        )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    alert_id = _alert_identifier(redacted_alert)
    display_value = f"alert:{alert_id or digest}"
    return ThreatInput(
        display_value=display_value,
        type=IndicatorType.alert,
        iocs=iocs,
        raw_alert=redacted_alert,
        alert_context=build_alert_context(redacted_alert, redacted_fields),
    )


def detect_and_validate(value: str) -> IndicatorType:
    """Return a supported IOC type or raise ``ValueError``."""
    normalized = value.strip()
    if not normalized:
        raise ValueError("Indicator must not be empty")
    try:
        ipaddress.ip_address(normalized)
        return IndicatorType.ip
    except ValueError:
        pass
    if _DOMAIN_RE.fullmatch(normalized.rstrip(".")):
        return IndicatorType.domain
    if _is_http_url(normalized):
        return IndicatorType.url
    if len(normalized) in {32, 40, 64} and all(c in "0123456789abcdefABCDEF" for c in normalized):
        return IndicatorType.hash
    raise ValueError(f"Unrecognised indicator type: {normalized!r}")


def extract_iocs(alert: dict[str, Any]) -> list[ExtractedIOC]:
    """Extract normalized, de-duplicated public IOCs in alert traversal order."""
    found: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
    for path, text in _walk_strings(alert):
        if _is_sensor_metadata_path(path) or not _is_candidate_path(path):
            continue
        candidate_fields = [(path, text)]
        leaf_key = next((part.lower() for part in reversed(path) if not part.isdigit()), "")
        if leaf_key in _RAW_TEXT_KEYS and text.lstrip().startswith(("{", "[")):
            try:
                embedded = json.loads(text)
            except (TypeError, json.JSONDecodeError):
                pass
            else:
                candidate_fields = list(_walk_strings(embedded, path))
        for candidate_path, candidate_text in candidate_fields:
            if _is_sensor_metadata_path(candidate_path) or not _is_candidate_path(candidate_path):
                continue
            for candidate_value, candidate_type in _candidates_from_text(candidate_text):
                key = (candidate_type.value, _canonical_ioc(candidate_value, candidate_type))
                item = found.get(key)
                json_path = _json_path(candidate_path)
                roles = _roles_for_path(candidate_path, candidate_type)
                if item is None:
                    found[key] = {
                        "value": key[1],
                        "type": candidate_type,
                        "source_paths": [json_path],
                        "roles": roles,
                        "queryable": True,
                    }
                else:
                    if json_path not in item["source_paths"]:
                        item["source_paths"].append(json_path)
                    for role in roles:
                        if role not in item["roles"]:
                            item["roles"].append(role)
    return [ExtractedIOC.model_validate(item) for item in found.values()]


def _walk_strings(value: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], str]]:
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _walk_strings(child, path + (str(key),))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk_strings(child, path + (str(index),))
    elif isinstance(value, str):
        yield path, value


def _is_sensor_metadata_path(path: tuple[str, ...]) -> bool:
    return any(part.lower() in _SENSOR_METADATA_ROOTS for part in path if not part.isdigit())


def _is_candidate_path(path: tuple[str, ...]) -> bool:
    keys = [part.lower() for part in path if not part.isdigit()]
    if not keys:
        return False
    leaf = keys[-1]
    if leaf in _NON_IOC_LEAVES:
        return False
    if leaf in _RAW_TEXT_KEYS or any(hint in leaf for hint in _STRUCTURED_HINTS):
        return True
    return leaf in _GENERIC_VALUE_KEYS and any(
        any(hint in key for hint in _STRUCTURED_HINTS) for key in keys[:-1]
    )


def _candidates_from_text(text: str) -> Iterator[tuple[str, IndicatorType]]:
    occupied: list[tuple[int, int]] = []
    for match in _URL_RE.finditer(text):
        value = match.group(0).rstrip(".,;:)]}")
        if _is_http_url(value):
            occupied.append(match.span())
            yield value, IndicatorType.url

    for regex, indicator_type in (
        (_IP_RE, IndicatorType.ip),
        (_IPV6_RE, IndicatorType.ip),
        (_HASH_RE, IndicatorType.hash),
        (_DOMAIN_TOKEN_RE, IndicatorType.domain),
    ):
        for match in regex.finditer(text):
            if any(start <= match.start() < end for start, end in occupied):
                continue
            candidate = match.group(0).rstrip(".")
            if indicator_type == IndicatorType.ip:
                try:
                    address = ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                if not address.is_global:
                    continue
            elif indicator_type == IndicatorType.domain:
                if not _DOMAIN_RE.fullmatch(candidate):
                    continue
                if candidate.rsplit(".", 1)[-1].lower() in _FILE_EXTENSION_TLDS:
                    continue
            yield candidate, indicator_type


def _canonical_ioc(value: str, indicator_type: IndicatorType) -> str:
    if indicator_type == IndicatorType.ip:
        return str(ipaddress.ip_address(value))
    if indicator_type == IndicatorType.domain:
        return value.rstrip(".").lower()
    if indicator_type == IndicatorType.hash:
        return value.lower()
    if indicator_type == IndicatorType.url:
        parsed = urllib.parse.urlsplit(value)
        return urllib.parse.urlunsplit(
            parsed._replace(scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower())
        )
    return value


def _roles_for_path(path: tuple[str, ...], indicator_type: IndicatorType) -> list[str]:
    keys = [part.lower() for part in path if not part.isdigit()]
    joined = ".".join(keys)
    roles: list[str] = []
    if any("ioc" in key or "indicator" in key for key in keys):
        roles.append("indicator")
    if any(key in _SENSOR_METADATA_ROOTS for key in keys):
        roles.append("sensor")
    if any(key in {"src", "source", "src_ip", "srcip", "source_ip"} for key in keys):
        roles.append("source")
    if any(
        key in {"dst", "dest", "destination", "dst_ip", "dstip", "dest_ip", "destination_ip"}
        for key in keys
    ):
        roles.append("destination")
    if "dns" in joined or any(key in {"query", "rrname"} for key in keys):
        roles.append("dns_query")
    if indicator_type == IndicatorType.url or any("url" in key or "uri" in key for key in keys):
        roles.append("url")
    if indicator_type == IndicatorType.hash or any("hash" in key for key in keys):
        roles.append("file_hash")
    if any("host" in key for key in keys) and "dns_query" not in roles:
        roles.append("host")
    return roles or ["observable"]


def build_alert_context(
    alert: dict[str, Any], redacted_fields: int | None = None
) -> AlertContext:
    """Build the safe, compact event context retained beside extracted IOCs.

    ``redacted_fields`` is optional so persisted sanitized alerts can be summarized again
    on the read path without adding a database column or migration.
    """
    return AlertContext(
        timestamp=_first_scalar(
            alert,
            ("@timestamp",),
            ("timestamp",),
            ("data", "timestamp"),
            ("LogData", "DetectionTimestamp"),
            ("LogData", "Timestamps"),
        ),
        rule_id=_first_scalar(
            alert,
            ("rule", "id"),
            ("data", "alert", "signature_id"),
            ("AnalysisComponent", "AnalysisComponentIdentifier"),
        ),
        rule_name=_first_scalar(
            alert,
            ("rule", "description"),
            ("data", "alert", "signature"),
            ("AnalysisComponent", "AnalysisComponentName"),
        ),
        severity=_first_scalar(
            alert,
            ("rule", "level"),
            ("data", "alert", "severity"),
        ),
        event_type=_first_scalar(
            alert,
            ("data", "event_type"),
            ("input", "type"),
            ("AnalysisComponent", "AnalysisComponentType"),
        ),
        internal_entities=_extract_context_entities(alert),
        redacted_fields=(
            redacted_fields if redacted_fields is not None else _count_redacted_fields(alert)
        ),
    )


def _extract_context_entities(alert: dict[str, Any]) -> list[AlertEntity]:
    found: OrderedDict[str, dict[str, Any]] = OrderedDict()
    for path, text in _walk_strings(alert):
        if not _is_candidate_path(path):
            continue
        fields = [(path, text)]
        leaf_key = next((part.lower() for part in reversed(path) if not part.isdigit()), "")
        if leaf_key in _RAW_TEXT_KEYS and text.lstrip().startswith(("{", "[")):
            try:
                embedded = json.loads(text)
            except (TypeError, json.JSONDecodeError):
                pass
            else:
                fields = list(_walk_strings(embedded, path))
        for entity_path, entity_text in fields:
            if not _is_candidate_path(entity_path):
                continue
            for regex in (_IP_RE, _IPV6_RE):
                for match in regex.finditer(entity_text):
                    try:
                        address = ipaddress.ip_address(match.group(0))
                    except ValueError:
                        continue
                    if address.is_global and not _is_sensor_metadata_path(entity_path):
                        continue
                    value = str(address)
                    json_path = _json_path(entity_path)
                    roles = _roles_for_path(entity_path, IndicatorType.ip)
                    item = found.get(value)
                    if item is None:
                        found[value] = {
                            "value": value,
                            "type": "ip",
                            "source_paths": [json_path],
                            "roles": roles,
                            "queryable": False,
                        }
                    else:
                        if json_path not in item["source_paths"]:
                            item["source_paths"].append(json_path)
                        for role in roles:
                            if role not in item["roles"]:
                                item["roles"].append(role)
    return [AlertEntity.model_validate(item) for item in found.values()]


def _first_scalar(alert: dict[str, Any], *paths: tuple[str, ...]) -> str | None:
    for path in paths:
        current: Any = alert
        for part in path:
            if not isinstance(current, dict) or part not in current:
                current = None
                break
            current = current[part]
        while isinstance(current, list) and current:
            current = current[0]
        if isinstance(current, (str, int, float)) and not isinstance(current, bool):
            value = str(current).strip()
            if value:
                return value
    return None


def _redact_alert(alert: dict[str, Any]) -> tuple[dict[str, Any], int]:
    redacted_fields = 0

    def redact(value: Any) -> Any:
        nonlocal redacted_fields
        if isinstance(value, dict):
            result: dict[str, Any] = {}
            for key, child in value.items():
                normalized_key = str(key).lower().replace("-", "_")
                if _is_sensitive_key(normalized_key):
                    result[str(key)] = "[REDACTED]"
                    redacted_fields += 1
                else:
                    result[str(key)] = redact(child)
            return result
        if isinstance(value, list):
            return [redact(item) for item in value]
        return value

    sanitized = redact(alert)
    assert isinstance(sanitized, dict)
    return sanitized, redacted_fields


def _is_sensitive_key(normalized_key: str) -> bool:
    if normalized_key.endswith(("_count", "_length", "_size")):
        return False
    return any(part in normalized_key for part in _SENSITIVE_KEY_PARTS)


def _count_redacted_fields(value: Any) -> int:
    if isinstance(value, dict):
        return sum(_count_redacted_fields(child) for child in value.values())
    if isinstance(value, list):
        return sum(_count_redacted_fields(child) for child in value)
    return int(value == "[REDACTED]")


def _is_http_url(value: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return False
    return parts.scheme.lower() in {"http", "https"} and bool(parts.hostname)


def _alert_identifier(alert: dict[str, Any]) -> str | None:
    for key in ("id", "alert_id", "event_id", "uuid"):
        value = alert.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            compact = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(value).strip())
            return compact[:80]
    return None


def _json_path(path: tuple[str, ...]) -> str:
    parts = [f"[{part}]" if part.isdigit() else f".{part}" for part in path]
    return "$" + "".join(parts)
