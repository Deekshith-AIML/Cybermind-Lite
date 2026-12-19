"""Offline-friendly, pure-Python investigation tools for CyberMind Lite."""

import ipaddress
import json
import os
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


BACKEND_DIR = Path(__file__).resolve().parents[1]
CHECKPOINT_DB_PATH = BACKEND_DIR / "db" / "checkpoints.db"

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

_OFFLINE_PROFILES: dict[str, dict] = {
    "185.220.101.4": {
        "abuse_score": 95,
        "category": "Tor exit node",
        "verdict": "malicious",
        "description": "Known Tor exit node associated with SSH brute-force activity.",
    },
    "91.199.212.52": {
        "abuse_score": 88,
        "category": "C2 server",
        "verdict": "malicious",
        "description": "Known command-and-control server used for outbound communication.",
    },
    "103.21.244.0": {
        "abuse_score": 72,
        "category": "suspicious scanner",
        "verdict": "suspicious",
        "description": "Known web scanner associated with SQL injection probing.",
    },
    "10.0.0.15": {
        "abuse_score": 0,
        "category": "internal private IP",
        "verdict": "benign",
        "description": "Private internal source used by an approved administrative script.",
    },
    "203.0.113.45": {
        "abuse_score": 5,
        "category": "corporate_vpn_exit",
        "verdict": "benign",
        "description": "Corporate VPN exit address used for employee remote access.",
    },
}


def search_related_logs(alert: dict, target_ioc: str) -> list[str]:
    """Return related-log lines from ``alert`` that mention ``target_ioc``."""
    matches: list[str] = []
    for entry in alert.get("related_logs", []) or []:
        text = entry if isinstance(entry, str) else str(entry)
        if target_ioc in text:
            matches.append(text)
    return matches


def extract_iocs(text: str) -> list[str]:
    """Extract unique valid IPv4 addresses from text in first-seen order.

    Delegates to ``ingest.normalizer.extract_multi_iocs`` when available so
    callers keep the original list-of-IPs contract while sharing one
    extraction implementation. Falls back to the local IPv4 regex if the
    ingest package cannot be imported in a particular runtime layout.
    """
    try:
        from ingest.normalizer import extract_multi_iocs

        return list(extract_multi_iocs(text)["ips"])
    except Exception:
        return list(dict.fromkeys(_IPV4_RE.findall(text)))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _cache_connection() -> sqlite3.Connection:
    """Open the shared CyberMind Lite SQLite DB and ensure the cache exists."""
    CHECKPOINT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(CHECKPOINT_DB_PATH, check_same_thread=False)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS threat_intel_cache (
            ip TEXT PRIMARY KEY,
            abuse_score INTEGER NOT NULL,
            category TEXT NOT NULL,
            verdict TEXT NOT NULL,
            description TEXT NOT NULL,
            source TEXT NOT NULL,
            result_json TEXT NOT NULL,
            checked_at TEXT NOT NULL
        )
        """
    )
    connection.commit()
    return connection


def _cached_result(ip: str) -> dict | None:
    with closing(_cache_connection()) as connection:
        row = connection.execute(
            "SELECT result_json FROM threat_intel_cache WHERE ip = ?", (ip,)
        ).fetchone()
    if row is None:
        return None
    result = json.loads(row[0])
    result["source"] = "sqlite_cache"
    return result


def _store_result(ip: str, result: dict) -> None:
    with closing(_cache_connection()) as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO threat_intel_cache (
                ip, abuse_score, category, verdict, description, source, result_json, checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ip,
                int(result["abuse_score"]),
                str(result["category"]),
                str(result["verdict"]),
                str(result["description"]),
                str(result["source"]),
                json.dumps(result, sort_keys=True),
                str(result["checked_at"]),
            ),
        )
        connection.commit()


def _result(ip: str, profile: dict, source: str) -> dict:
    return {
        "ip": ip,
        "abuse_score": int(profile["abuse_score"]),
        "category": str(profile["category"]),
        "verdict": str(profile["verdict"]),
        "description": str(profile["description"]),
        "source": source,
        "checked_at": _utc_now(),
    }


def _default_result(ip: str) -> dict:
    return _result(
        ip,
        {
            "abuse_score": 10,
            "category": "unknown",
            "verdict": "unknown",
            "description": "No offline profile is available for this IP.",
        },
        "default_unknown",
    )


def _abuseipdb_result(ip: str, api_key: str) -> dict | None:
    """Call AbuseIPDB v2 once; return None so callers can use a safe default."""
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    request = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?{query}",
        headers={
            "Key": api_key,
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, urllib.error.URLError):
        return None

    data = payload.get("data") or {}
    abuse_score = int(data.get("abuseConfidenceScore", 10))
    if abuse_score >= 75:
        verdict = "malicious"
    elif abuse_score >= 50:
        verdict = "suspicious"
    else:
        verdict = "low risk"
    return _result(
        ip,
        {
            "abuse_score": abuse_score,
            "category": "AbuseIPDB report",
            "verdict": verdict,
            "description": f"AbuseIPDB abuse confidence score for {ip}.",
        },
        "abuseipdb",
    )


def check_ip_reputation(ip: str) -> dict:
    """Return a cached or freshly computed reputation profile for ``ip``.

    Lookup order is SQLite cache, offline demo profiles, AbuseIPDB when an
    API key is configured, then a safe unknown default. Every new result is
    cached so repeated investigations do not repeat the same lookup.
    """
    ip = ip.strip()
    cached = _cached_result(ip)
    if cached is not None:
        return cached

    profile = _OFFLINE_PROFILES.get(ip)
    if profile is not None:
        result = _result(ip, profile, "offline_profile")
        _store_result(ip, result)
        return result

    try:
        is_private = ipaddress.ip_address(ip).is_private
    except ValueError:
        is_private = False
    if is_private:
        result = _result(
            ip,
            {
                "abuse_score": 0,
                "category": "internal private IP",
                "verdict": "benign",
                "description": "Private internal IP address.",
            },
            "offline_profile",
        )
        _store_result(ip, result)
        return result

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if api_key:
        result = _abuseipdb_result(ip, api_key) or _default_result(ip)
    else:
        result = _default_result(ip)

    _store_result(ip, result)
    return result
