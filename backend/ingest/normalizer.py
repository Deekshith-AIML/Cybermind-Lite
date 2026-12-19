"""Normalize arbitrary alerts/raw logs into CyberMind Lite's internal schema.

Untrusted text is treated as evidence, never as instructions: control
characters and obvious prompt-injection/role-escape patterns are neutralized
before storage, and long fields are truncated. The returned alert includes
the canonical Phase-3 fields plus backward-compatible aliases used by the
existing agents (``source_ip``, ``destination_host``, ``username``).
"""

import re
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse


_MAX_TEXT_CHARS = 4000
_IPV4 = r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IPV4_RE = re.compile(rf"\b{_IPV4}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b"
)
_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_FILE_EXTENSIONS = {
    "asp",
    "aspx",
    "bat",
    "cmd",
    "css",
    "dll",
    "exe",
    "htm",
    "html",
    "jpg",
    "jpeg",
    "js",
    "json",
    "jsp",
    "log",
    "php",
    "png",
    "ps1",
    "sh",
    "sys",
    "txt",
    "yaml",
    "yml",
}
_USER_STOPWORDS = {
    "accepted",
    "account",
    "a",
    "an",
    "at",
    "event",
    "failed",
    "for",
    "from",
    "login",
    "microsoft",
    "name",
    "password",
    "the",
    "to",
    "user",
    "username",
    "windows",
}
_SENSITIVE_KEY_PARTS = (
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "token",
)


def sanitize_untrusted_text(text: str) -> str:
    """Neutralize control chars/injection patterns and safely truncate text."""
    value = "" if text is None else str(text)

    # Remove C0/C1 controls and invisible formatting characters. Newlines and
    # tabs become spaces so a log line cannot manufacture extra log records.
    value = re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\ufeff]", " ", value)

    # Remove fenced blocks and any remaining triple-backtick role escapes.
    value = re.sub(r"`{3,}.*?`{3,}", " ", value, flags=re.DOTALL)
    value = re.sub(r"`{3,}", " ", value)

    # Neutralize markdown role headings and ChatML-style role labels.
    value = re.sub(
        r"(?im)^\s*#{1,6}\s*(system|assistant|developer|human)\b[^\n]*$",
        "[role marker removed]",
        value,
    )
    value = re.sub(
        r"(?i)\b(system|assistant|developer|human)\s*:",
        r"[\1]",
        value,
    )

    # Neutralize common direct prompt-injection phrasing.
    value = re.sub(
        r"(?i)\b(ignore|disregard|forget)\s+"
        r"(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding)\s+"
        r"(instructions?|directives?|prompts?|messages?|context)\b",
        "[instruction removed]",
        value,
    )
    value = re.sub(
        r"(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+)?instructions?\b",
        "[instruction removed]",
        value,
    )
    value = re.sub(
        r"(?i)\b(reveal|show|print|repeat|disclose)\s+"
        r"(your\s+|the\s+)?(system\s+|initial\s+|hidden\s+)?(prompt|instructions?)\b",
        "[prompt request removed]",
        value,
    )
    value = re.sub(
        r"(?i)\bnew\s+instructions?\s*:",
        "[instruction removed]:",
        value,
    )
    value = re.sub(r"(?i)\byou\s+are\s+now\b", "[role removed]", value)

    value = " ".join(value.split()).strip()
    if len(value) > _MAX_TEXT_CHARS:
        cut = value[:_MAX_TEXT_CHARS].rsplit(" ", 1)[0].rstrip()
        value = f"{cut} [truncated]" if cut else "[truncated]"
    return value


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _clean_url(value: str) -> str:
    return value.strip().rstrip(".,;:!?)]}\"'`")


def _is_plausible_domain(value: str) -> bool:
    labels = value.lower().split(".")
    if len(labels) < 2 or any(not label or label.startswith("-") or label.endswith("-") for label in labels):
        return False
    if all(label.isdigit() for label in labels):
        return False
    if labels[-1] in _FILE_EXTENSIONS:
        return False
    return True


def extract_multi_iocs(text: str) -> dict[str, list[str]]:
    """Extract deduplicated IPs, domains, URLs, hashes, and usernames."""
    value = "" if text is None else str(text)

    ips = _dedupe(_IPV4_RE.findall(value))

    urls: list[str] = []
    domains: list[str] = []
    for match in _URL_RE.finditer(value):
        url = _clean_url(match.group(0))
        if url and url not in urls:
            urls.append(url)
        host = urlparse(url).hostname
        if host and _is_plausible_domain(host) and host.lower() not in domains:
            domains.append(host.lower())

    for match in _DOMAIN_RE.finditer(value):
        domain = match.group(0).strip().strip(".").lower()
        if _is_plausible_domain(domain) and domain not in domains:
            domains.append(domain)

    hashes = _dedupe([match.group(0).lower() for match in _HASH_RE.finditer(value)])

    user_matches: list[tuple[int, str]] = []
    user_patterns = [
        r"\buser(?:name)?\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9._\\-]{0,63})",
        r"\bfor\s+user\s+([A-Za-z0-9][A-Za-z0-9._\\-]{0,63})",
        r"\baccount(?:\s*name)?\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9._\\-]{0,63})",
        r"\btargetusername\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9._\\-]{0,63})",
        r"\b(?:failed\s+password|accepted\s+\w+\s+password|login)\s+for\s+([A-Za-z0-9][A-Za-z0-9._\\-]{0,63})",
        r"\buser\s+([A-Za-z][A-Za-z0-9._\\-]{1,63})\b",
    ]
    for pattern in user_patterns:
        for match in re.finditer(pattern, value, flags=re.IGNORECASE):
            candidate = match.group(1).strip().strip(".,;:()[]{}<>\"'")
            if candidate and candidate.lower() not in _USER_STOPWORDS:
                user_matches.append((match.start(1), candidate))
    users = _dedupe([candidate for _, candidate in sorted(user_matches)])

    return {
        "ips": ips,
        "domains": domains,
        "urls": urls,
        "hashes": hashes,
        "users": users,
    }


def _is_sensitive_key(key: Any) -> bool:
    normalized = str(key).lower().replace("-", "_")
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def _candidate_dicts(payload: dict[str, Any]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for key in (None, "alert", "event", "Event", "data", "fields", "EventData", "event_data"):
        value = payload if key is None else payload.get(key)
        if isinstance(value, dict):
            candidates.append(value)
    return candidates


def _first_value(candidates: list[dict[str, Any]], aliases: list[str]) -> Any:
    for candidate in candidates:
        for alias in aliases:
            if alias not in candidate or _is_sensitive_key(alias):
                continue
            value = candidate.get(alias)
            if value is not None and value != "":
                return value
    return None


def _sanitize_field(value: Any, max_chars: int = 1000) -> str:
    if value is None:
        return ""
    return sanitize_untrusted_text(str(value))[:max_chars].strip()


def _sanitize_log_entries(values: Any) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        return [_sanitize_field(values, 1000)] if str(values).strip() else []
    if isinstance(values, (list, tuple)):
        logs: list[str] = []
        for entry in values:
            cleaned = _sanitize_field(entry, 1000)
            if cleaned and cleaned not in logs:
                logs.append(cleaned)
            if len(logs) >= 20:
                break
        return logs
    cleaned = _sanitize_field(values, 1000)
    return [cleaned] if cleaned else []


def _normalise_severity(value: Any, text: str) -> str:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = int(value)
        if number <= 1:
            return "critical"
        if number == 2:
            return "high"
        if number == 3:
            return "medium"
        return "low"
    severity = str(value or "").strip().lower()
    if severity in {"critical", "high", "medium", "low", "info", "informational", "warning"}:
        return "low" if severity == "informational" else severity
    lowered = text.lower()
    if "critical" in lowered:
        return "critical"
    if "high" in lowered or "malicious" in lowered or "successful" in lowered:
        return "high"
    if "sql injection" in lowered or "powershell" in lowered or "failed" in lowered:
        return "medium"
    return "medium"


def _infer_event_type(explicit: Any, text: str, source_tool: str) -> str:
    lowered_text = text.lower()
    explicit_text = str(explicit or "").strip().lower()
    generic_explicit = explicit_text in {"", "alert", "event", "unknown", "security_alert"}

    if not generic_explicit:
        return explicit_text.replace(" ", "_").replace("-", "_")

    if "sql injection" in lowered_text or "union select" in lowered_text or "' or '1'='1" in lowered_text:
        return "sql_injection"
    if "powershell" in lowered_text:
        return "suspicious_powershell"
    if "failed password" in lowered_text or "failed ssh" in lowered_text:
        return "failed_ssh_login"
    if "accepted" in lowered_text and "login" in lowered_text:
        return "successful_login"
    if source_tool == "firewall" or any(
        marker in lowered_text for marker in ("firewall", "iptables", "action=drop", "action=deny", "dropped", "denied")
    ):
        return "firewall_drop"
    if "malware" in lowered_text or "exploit" in lowered_text:
        return "malicious_activity"
    return "generic_alert"


def _detect_source_tool(payload: dict[str, Any] | None, text: str) -> str:
    lowered = text.lower()
    if payload:
        explicit = _first_value(
            _candidate_dicts(payload),
            ["source_tool", "tool", "vendor", "product", "log_source", "source"],
        )
        if explicit:
            return str(explicit).strip().lower().replace(" ", "_")
        candidates = _candidate_dicts(payload)
        if any("rule" in item and "agent" in item for item in candidates):
            return "wazuh"
        if any("signature" in item for item in candidates):
            return "suricata"
        if any(
            key in item
            for item in candidates
            for key in ("src_ip", "dst_ip", "action", "dest_port", "destination_port")
        ):
            return "firewall"
        if any(
            key in item
            for item in candidates
            for key in ("process", "command_line", "commandline", "image", "exe")
        ):
            return "edr"

    if "powershell" in lowered:
        return "edr"
    if "suricata" in lowered or "signature:" in lowered:
        return "suricata"
    if "wazuh" in lowered:
        return "wazuh"
    if "firewall" in lowered or "iptables" in lowered or re.search(r"\bsrc\s*=", lowered):
        return "firewall"
    if re.match(r"\s*<\d+>", text) or re.match(r"\s*[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\b", text):
        return "syslog"
    return "raw_text"


def _labelled_ip(text: str, aliases: list[str]) -> str | None:
    for alias in aliases:
        match = re.search(rf"\b{alias}\s*[:=]\s*({_IPV4})\b", text, flags=re.IGNORECASE)
        if match:
            return match.group(1)
    return None


def _timestamp_value(value: Any) -> str:
    if value is None or value == "":
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
        if seconds > 10_000_000_000:  # milliseconds since epoch
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        except (OverflowError, OSError, ValueError):
            return str(value)
    return sanitize_untrusted_text(str(value))[:100]


def normalize_alert(payload: dict | str) -> dict:
    """Map generic JSON or raw text into CyberMind Lite's unified alert schema."""
    raw_text = ""
    candidates: list[dict[str, Any]] = []
    related_logs: list[str] = []
    explicit_summary = ""

    if isinstance(payload, str):
        raw_text = sanitize_untrusted_text(payload)
        related_logs = [raw_text] if raw_text else []
    elif isinstance(payload, dict):
        candidates = _candidate_dicts(payload)
        raw_value = payload.get("raw_log") or payload.get("raw") or payload.get("log_line")
        if isinstance(raw_value, str) and raw_value.strip():
            raw_text = sanitize_untrusted_text(raw_value)
            related_logs.append(raw_text)

        for aliases in (
            ["related_logs", "logs", "log_lines", "evidence"],
            ["message", "msg", "log", "raw_log", "description", "details", "event_data"],
        ):
            value = _first_value(candidates, aliases)
            if isinstance(value, (list, tuple)):
                for entry in _sanitize_log_entries(value):
                    if entry not in related_logs:
                        related_logs.append(entry)
            elif value is not None and str(value).strip():
                cleaned = _sanitize_field(value, 1000)
                if cleaned and cleaned not in related_logs:
                    related_logs.append(cleaned)

        explicit_summary = _sanitize_field(
            _first_value(candidates, ["summary", "title", "alert_name", "signature"]),
            500,
        )
    else:
        raw_text = sanitize_untrusted_text(str(payload))
        related_logs = [raw_text] if raw_text else []

    combined_text = "\n".join(
        part for part in [raw_text, explicit_summary, *related_logs] if part
    )
    extracted_iocs = extract_multi_iocs(combined_text)

    source_tool = _detect_source_tool(candidates[0] if candidates else None, combined_text)
    event_type = _infer_event_type(
        _first_value(
            candidates,
            ["event_type", "event", "alert_type", "type", "category", "signature", "action"],
        )
        if candidates
        else None,
        combined_text,
        source_tool,
    )

    alert_id_value = _first_value(
        candidates, ["id", "alert_id", "event_id", "case_id", "uuid"]
    ) if candidates else None
    alert_id = (
        sanitize_untrusted_text(str(alert_id_value))[:100]
        if alert_id_value
        else f"ALERT-{uuid.uuid4().hex[:8].upper()}"
    )

    timestamp = _timestamp_value(
        _first_value(candidates, ["timestamp", "@timestamp", "time", "event_time", "date"])
        if candidates
        else None
    )
    severity = _normalise_severity(
        _first_value(candidates, ["severity", "risk_level", "priority", "level"])
        if candidates
        else None,
        combined_text,
    )

    src_ip = None
    dst_ip = None
    if candidates:
        src_value = _first_value(
            candidates,
            ["src_ip", "source_ip", "sourceIP", "src", "source", "attacker_ip", "client_ip", "sip"],
        )
        dst_value = _first_value(
            candidates,
            ["dst_ip", "dest_ip", "destination_ip", "destinationIP", "dst", "daddr", "server_ip"],
        )
        src_match = re.search(rf"\b{_IPV4}\b", str(src_value or ""))
        dst_match = re.search(rf"\b{_IPV4}\b", str(dst_value or ""))
        src_ip = src_match.group(0) if src_match else None
        dst_ip = dst_match.group(0) if dst_match else None

    src_ip = src_ip or _labelled_ip(
        combined_text,
        ["src_ip", "source_ip", "src", "source", "client_ip", "sip"],
    )
    dst_ip = dst_ip or _labelled_ip(
        combined_text,
        ["dst_ip", "dest_ip", "destination_ip", "dst", "dest", "daddr", "server_ip"],
    )
    if not src_ip and extracted_iocs["ips"]:
        src_ip = extracted_iocs["ips"][0]

    user_value = (
        _first_value(
            candidates,
            ["user", "username", "user_name", "account", "actor", "logon_account", "targetusername"],
        )
        if candidates
        else None
    )
    user = sanitize_untrusted_text(str(user_value))[:100] if user_value else None
    if not user and extracted_iocs["users"]:
        user = extracted_iocs["users"][0]

    host_value = (
        _first_value(
            candidates,
            [
                "host",
                "destination_host",
                "hostname",
                "computer",
                "dest_host",
                "device_name",
                "destination",
            ],
        )
        if candidates
        else None
    )
    host = sanitize_untrusted_text(str(host_value))[:200] if host_value else None
    if not host:
        host = dst_ip or "unknown-host"

    process_value = (
        _first_value(
            candidates,
            ["process", "process_name", "image", "exe", "file_name", "command_line", "commandline", "command"],
        )
        if candidates
        else None
    )
    process = sanitize_untrusted_text(str(process_value))[:500] if process_value else None
    if not process and "powershell" in combined_text.lower():
        process = "powershell.exe"

    url_value = (
        _first_value(candidates, ["url", "request_url", "uri", "http_url", "path"])
        if candidates
        else None
    )
    url = sanitize_untrusted_text(str(url_value))[:1000] if url_value else None
    if not url and extracted_iocs["urls"]:
        url = extracted_iocs["urls"][0]

    attempts_value = (
        _first_value(candidates, ["attempts", "attempt_count", "count"])
        if candidates
        else None
    )
    attempts = None
    if isinstance(attempts_value, int) and attempts_value >= 0:
        attempts = attempts_value
    elif "failed" in combined_text.lower():
        attempts = combined_text.lower().count("failed")

    summary = explicit_summary
    if not summary:
        if related_logs:
            summary = related_logs[0][:500]
        elif raw_text:
            summary = raw_text[:500]
        else:
            summary = (
                f"{event_type.replace('_', ' ')} from {src_ip or 'unknown source'} "
                f"to {host}"
            )

    if not related_logs and summary:
        related_logs = [summary]

    # Re-extract after final summary/log assembly so extracted_iocs matches
    # exactly what is stored in the internal alert.
    extracted_iocs = extract_multi_iocs(
        "\n".join([summary, url or "", process or "", *related_logs])
    )
    if not src_ip and extracted_iocs["ips"]:
        src_ip = extracted_iocs["ips"][0]
    if not user and extracted_iocs["users"]:
        user = extracted_iocs["users"][0]
    if not url and extracted_iocs["urls"]:
        url = extracted_iocs["urls"][0]
    if not host or host == "unknown-host":
        host = dst_ip or host

    normalized: dict[str, Any] = {
        "id": alert_id,
        "alert_id": alert_id,
        "source_tool": source_tool,
        "timestamp": timestamp,
        "event_type": event_type,
        "severity": severity,
        "src_ip": src_ip,
        "source_ip": src_ip,
        "dst_ip": dst_ip,
        "destination_ip": dst_ip,
        "user": user,
        "username": user,
        "host": host,
        "destination_host": host,
        "process": process,
        "url": url,
        "summary": summary,
        "related_logs": related_logs[:20],
        "extracted_iocs": extracted_iocs,
    }
    if attempts is not None:
        normalized["attempts"] = attempts

    for optional_key, aliases in (
        ("protocol", ["protocol", "proto"]),
        ("action", ["action", "verdict", "outcome"]),
        ("destination_port", ["destination_port", "dest_port", "dport", "port"]),
        ("source_port", ["source_port", "sport", "src_port"]),
    ):
        value = _first_value(candidates, aliases) if candidates else None
        if value is not None and value != "":
            normalized[optional_key] = value

    return normalized
