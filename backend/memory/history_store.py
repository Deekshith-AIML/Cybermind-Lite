"""Dual-backend historical incident + entity trust store for CyberMind Lite.

Local seed cases are inserted once when the table is empty. Completed graph
investigations can then be persisted with ``save_completed_incident`` for
future similarity searches. Search uses lightweight token-overlap cosine
similarity plus an exact event-type boost; no external service is required.

Backend selection (Step C):

* ``POSTGRES_URL`` set and reachable -> rows live in PostgreSQL
  (``historical_incidents`` + ``entity_trust``), auto-created and seeded
  with the 3 initial incidents when empty.
* otherwise -> the original local SQLite behavior, unchanged, so every
  local/offline test and demo keeps working with zero extra services.
"""

import json
import math
import re
import sqlite3
import threading
import uuid
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:  # Package import when backend is imported as a package.
    from ..storage_config import (
        mark_postgres_unreachable,
        postgres_active,
        postgres_url,
    )
except ImportError:  # Script import with backend/ on sys.path.
    from storage_config import (
        mark_postgres_unreachable,
        postgres_active,
        postgres_url,
    )


BACKEND_DIR = Path(__file__).resolve().parents[1]
DB_PATH = BACKEND_DIR / "db" / "checkpoints.db"

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "for",
    "from",
    "in",
    "into",
    "is",
    "it",
    "of",
    "on",
    "or",
    "that",
    "the",
    "this",
    "to",
    "with",
}

_SEED_INCIDENTS: list[dict[str, str]] = [
    {
        "title": "Corporate VPN unfamiliar login confirmed legitimate",
        "event_type": "unfamiliar_login_success",
        "summary": (
            "A successful login for alice from an unfamiliar corporate VPN exit IP was "
            "initially treated as possible account compromise. VPN gateway records showed a "
            "matching VPN session for alice at the login time, and the account owner confirmed "
            "the remote work session."
        ),
        "outcome": "CLOSED_FALSE_POSITIVE",
        "resolving_check": "matching VPN session",
        "source_ip": "203.0.113.45",
        "destination_host": "corp-portal-01",
    },
    {
        "title": "SSH brute force from Tor exit node contained",
        "event_type": "failed_ssh_login",
        "summary": (
            "Repeated failed SSH logins from a Tor exit node were followed by a successful "
            "root login and outbound communication. The host was isolated, the Tor exit IP was "
            "blocked, and compromised credentials and SSH keys were rotated."
        ),
        "outcome": "CLOSED_RESOLVED",
        "resolving_check": "blocked Tor exit IP and rotated credentials",
        "source_ip": "185.220.101.4",
        "destination_host": "prod-linux-01",
    },
    {
        "title": "SQL injection probing from suspicious scanner blocked",
        "event_type": "sql_injection",
        "summary": (
            "A suspicious scanner repeatedly sent SQL injection payloads to a web search "
            "endpoint. The WAF blocked the payloads, the scanner IP was blocked, and responders "
            "reviewed WAF and application logs for successful exploitation."
        ),
        "outcome": "CLOSED_RESOLVED",
        "resolving_check": "blocked scanner IP and reviewed WAF logs",
        "source_ip": "103.21.244.0",
        "destination_host": "web-app-01",
    },
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _tokens(text: str) -> list[str]:
    return [
        token
        for token in _TOKEN_RE.findall(text.lower())
        if len(token) > 1 and token not in _STOPWORDS
    ]


def _cosine(left: Counter[str], right: Counter[str]) -> float:
    if not left or not right:
        return 0.0
    dot = sum(count * right.get(token, 0) for token, count in left.items())
    left_norm = math.sqrt(sum(count * count for count in left.values()))
    right_norm = math.sqrt(sum(count * count for count in right.values()))
    if left_norm == 0.0 or right_norm == 0.0:
        return 0.0
    return dot / (left_norm * right_norm)


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS historical_incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            event_type TEXT NOT NULL,
            summary TEXT NOT NULL,
            outcome TEXT NOT NULL,
            resolving_check TEXT NOT NULL,
            source_ip TEXT,
            destination_host TEXT,
            investigation_id TEXT UNIQUE,
            created_at TEXT NOT NULL
        )
        """
    )

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS entity_trust (
            entity_type TEXT NOT NULL CHECK(entity_type IN ('ip', 'domain', 'hash', 'user')),
            entity_value TEXT NOT NULL,
            trust_status TEXT NOT NULL CHECK(trust_status IN ('trusted', 'malicious', 'watch')),
            reason TEXT NOT NULL DEFAULT '',
            source_thread_id TEXT,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (entity_type, entity_value)
        )
        """
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_entity_trust_status ON entity_trust(trust_status)"
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS ingested_alerts (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            src_ip TEXT,
            dst_host TEXT,
            event_type TEXT NOT NULL,
            user_name TEXT,
            url TEXT,
            raw_log TEXT NOT NULL DEFAULT '',
            source_tool TEXT,
            timestamp TEXT,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    columns = {
        str(row[1]) for row in connection.execute("PRAGMA table_info(historical_incidents)")
    }
    if "investigation_id" not in columns:
        connection.execute(
            "ALTER TABLE historical_incidents ADD COLUMN investigation_id TEXT UNIQUE"
        )
    if "source_ip" not in columns:
        connection.execute("ALTER TABLE historical_incidents ADD COLUMN source_ip TEXT")
    if "destination_host" not in columns:
        connection.execute(
            "ALTER TABLE historical_incidents ADD COLUMN destination_host TEXT"
        )

    count = connection.execute("SELECT COUNT(*) FROM historical_incidents").fetchone()[0]
    if count == 0:
        now = _utc_now()
        connection.executemany(
            """
            INSERT INTO historical_incidents (
                title, event_type, summary, outcome, resolving_check,
                source_ip, destination_host, investigation_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            [
                (
                    row["title"],
                    row["event_type"],
                    row["summary"],
                    row["outcome"],
                    row["resolving_check"],
                    row["source_ip"],
                    row["destination_host"],
                    now,
                )
                for row in _SEED_INCIDENTS
            ],
        )

    connection.commit()
    return connection


def _ensure_store() -> None:
    with closing(_connect()):
        pass


# --- PostgreSQL backend (Step C) -------------------------------------------
# Active only when POSTGRES_URL is set and reachable; every failure below
# calls mark_postgres_unreachable() and falls through to the SQLite path.

_pg_store_ready = False
_pg_store_lock = threading.Lock()

_PG_HISTORICAL_DDL = """
CREATE TABLE IF NOT EXISTS historical_incidents (
    id SERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    outcome TEXT NOT NULL,
    resolving_check TEXT NOT NULL,
    source_ip TEXT,
    destination_host TEXT,
    investigation_id TEXT UNIQUE,
    created_at TEXT NOT NULL
)
"""

_PG_TRUST_DDL = """
CREATE TABLE IF NOT EXISTS entity_trust (
    entity_type TEXT NOT NULL CHECK(entity_type IN ('ip', 'domain', 'hash', 'user')),
    entity_value TEXT NOT NULL,
    trust_status TEXT NOT NULL CHECK(trust_status IN ('trusted', 'malicious', 'watch')),
    reason TEXT NOT NULL DEFAULT '',
    source_thread_id TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (entity_type, entity_value)
)
"""

_PG_INGESTED_DDL = """
CREATE TABLE IF NOT EXISTS ingested_alerts (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT,
    dst_host TEXT,
    event_type TEXT NOT NULL,
    user_name TEXT,
    url TEXT,
    raw_log TEXT NOT NULL DEFAULT '',
    source_tool TEXT,
    timestamp TEXT,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""


def _pg_connect():
    """Open one autocommit psycopg connection to the configured database."""
    import psycopg
    from psycopg.rows import dict_row

    return psycopg.connect(
        postgres_url(),
        autocommit=True,
        row_factory=dict_row,
        connect_timeout=5,
    )


def ensure_postgres_store() -> None:
    """Create the PostgreSQL tables and seed the 3 incidents when empty.

    No-op when POSTGRES_URL is unset or unreachable, so callers (including
    the FastAPI lifespan) can invoke it unconditionally.
    """
    global _pg_store_ready
    if _pg_store_ready or not postgres_active():
        return
    with _pg_store_lock:
        if _pg_store_ready:
            return
        with _pg_connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(_PG_HISTORICAL_DDL)
                cursor.execute(_PG_TRUST_DDL)
                cursor.execute(_PG_INGESTED_DDL)
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_entity_trust_status "
                    "ON entity_trust(trust_status)"
                )
                count_row = cursor.execute(
                    "SELECT COUNT(*) AS n FROM historical_incidents"
                ).fetchone()
                if int(count_row["n"]) == 0:
                    now = _utc_now()
                    cursor.executemany(
                        """
                        INSERT INTO historical_incidents (
                            title, event_type, summary, outcome, resolving_check,
                            source_ip, destination_host, investigation_id, created_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, NULL, %s)
                        """,
                        [
                            (
                                row["title"],
                                row["event_type"],
                                row["summary"],
                                row["outcome"],
                                row["resolving_check"],
                                row["source_ip"],
                                row["destination_host"],
                                now,
                            )
                            for row in _SEED_INCIDENTS
                        ],
                    )
        _pg_store_ready = True


def memory_backend() -> str:
    """Active history backend name for ``GET /api/health``."""
    return "postgresql" if postgres_active() else "sqlite"


_ENTITY_TYPE_ALIASES = {
    "ip": "ip",
    "ips": "ip",
    "domain": "domain",
    "domains": "domain",
    "url": "domain",
    "urls": "domain",
    "hash": "hash",
    "hashes": "hash",
    "user": "user",
    "users": "user",
    "username": "user",
}
_TRUST_STATUSES = {"trusted", "malicious", "watch"}


def _normalise_entity_type(entity_type: str) -> str:
    normalized = _ENTITY_TYPE_ALIASES.get(str(entity_type or "").strip().lower())
    if normalized is None:
        raise ValueError("entity_type must be one of: ip, domain, hash, user")
    return normalized


def _normalise_entity_value(entity_type: str, entity_value: Any) -> str:
    value = str(entity_value or "").strip()
    if entity_type == "domain":
        # URLs are stored/looked up by registrable host for trust purposes.
        if "://" in value:
            from urllib.parse import urlparse

            value = urlparse(value).hostname or value
        value = value.lower().strip(".")
    elif entity_type == "hash":
        value = value.lower()
    elif entity_type == "ip":
        value = value.strip().strip("[]")
    return value[:500]


def record_entity_feedback(
    entity_type: str,
    entity_value: str,
    trust_status: str,
    reason: str,
    thread_id: str | None = None,
) -> None:
    """Record or update an analyst verdict for one entity."""
    normalized_type = _normalise_entity_type(entity_type)
    normalized_status = str(trust_status or "").strip().lower()
    if normalized_status not in _TRUST_STATUSES:
        raise ValueError("trust_status must be one of: trusted, malicious, watch")

    value = _normalise_entity_value(normalized_type, entity_value)
    if not value:
        return

    note = " ".join(str(reason or "").split())[:500]
    if postgres_active():
        try:
            ensure_postgres_store()
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT INTO entity_trust (
                            entity_type, entity_value, trust_status, reason,
                            source_thread_id, updated_at
                        ) VALUES (%s, %s, %s, %s, %s, %s)
                        ON CONFLICT(entity_type, entity_value) DO UPDATE SET
                            trust_status = excluded.trust_status,
                            reason = excluded.reason,
                            source_thread_id = excluded.source_thread_id,
                            updated_at = excluded.updated_at
                        """,
                        (
                            normalized_type,
                            value,
                            normalized_status,
                            note,
                            str(thread_id) if thread_id else None,
                            _utc_now(),
                        ),
                    )
            return
        except Exception:
            mark_postgres_unreachable()
    with closing(_connect()) as connection:
        connection.execute(
            """
            INSERT INTO entity_trust (
                entity_type, entity_value, trust_status, reason, source_thread_id, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(entity_type, entity_value) DO UPDATE SET
                trust_status = excluded.trust_status,
                reason = excluded.reason,
                source_thread_id = excluded.source_thread_id,
                updated_at = excluded.updated_at
            """,
            (
                normalized_type,
                value,
                normalized_status,
                note,
                str(thread_id) if thread_id else None,
                _utc_now(),
            ),
        )
        connection.commit()


def lookup_entity_trust(entities: dict[str, list[str]]) -> list[dict]:
    """Return learned trust records matching any supplied extracted IOCs."""
    if not isinstance(entities, dict) or not entities:
        return []

    candidates: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_type in ("ips", "ip", "domains", "domain", "urls", "url", "hashes", "hash", "users", "user", "username"):
        values = entities.get(raw_type) or []
        if isinstance(values, str):
            values = [values]
        try:
            entity_type = _normalise_entity_type(raw_type)
        except ValueError:
            continue
        for value in values:
            normalized = _normalise_entity_value(entity_type, value)
            key = (entity_type, normalized)
            if normalized and key not in seen:
                seen.add(key)
                candidates.append(key)

    if not candidates:
        return []

    if postgres_active():
        try:
            ensure_postgres_store()
            pg_placeholders = ",".join("(%s, %s)" for _ in candidates)
            pg_params: list[str] = []
            for entity_type, value in candidates:
                pg_params.extend([entity_type, value])
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    pg_rows = cursor.execute(
                        f"""
                        SELECT entity_type, entity_value, trust_status, reason,
                               source_thread_id, updated_at
                        FROM entity_trust
                        WHERE (entity_type, entity_value) IN (VALUES {pg_placeholders})
                        ORDER BY entity_type ASC, entity_value ASC
                        """,
                        pg_params,
                    ).fetchall()
            pg_by_key = {
                (str(row["entity_type"]), str(row["entity_value"])): dict(row)
                for row in pg_rows
            }
            return [pg_by_key[key] for key in candidates if key in pg_by_key]
        except Exception:
            mark_postgres_unreachable()

    placeholders = ",".join("(?, ?)" for _ in candidates)
    params: list[str] = []
    for entity_type, value in candidates:
        params.extend([entity_type, value])

    with closing(_connect()) as connection:
        rows = connection.execute(
            f"""
            SELECT entity_type, entity_value, trust_status, reason, source_thread_id, updated_at
            FROM entity_trust
            WHERE (entity_type, entity_value) IN (VALUES {placeholders})
            ORDER BY entity_type ASC, entity_value ASC
            """,
            params,
        ).fetchall()

    by_key = {
        (str(row["entity_type"]), str(row["entity_value"])): {
            "entity_type": row["entity_type"],
            "entity_value": row["entity_value"],
            "trust_status": row["trust_status"],
            "reason": row["reason"],
            "source_thread_id": row["source_thread_id"],
            "updated_at": row["updated_at"],
        }
        for row in rows
    }
    return [by_key[key] for key in candidates if key in by_key]


def list_entity_trust() -> list[dict]:
    """Return all learned entity trust entries, most recently updated first."""
    if postgres_active():
        try:
            ensure_postgres_store()
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    rows = cursor.execute(
                        """
                        SELECT entity_type, entity_value, trust_status, reason,
                               source_thread_id, updated_at
                        FROM entity_trust
                        ORDER BY updated_at DESC, entity_type ASC, entity_value ASC
                        """
                    ).fetchall()
            return [dict(row) for row in rows]
        except Exception:
            mark_postgres_unreachable()
    with closing(_connect()) as connection:
        rows = connection.execute(
            """
            SELECT entity_type, entity_value, trust_status, reason, source_thread_id, updated_at
            FROM entity_trust
            ORDER BY updated_at DESC, entity_type ASC, entity_value ASC
            """
        ).fetchall()
    return [
        {
            "entity_type": row["entity_type"],
            "entity_value": row["entity_value"],
            "trust_status": row["trust_status"],
            "reason": row["reason"],
            "source_thread_id": row["source_thread_id"],
            "updated_at": row["updated_at"],
        }
        for row in rows
    ]


def _score_incident_rows(
    rows: Any, event_type: str, query_tokens: Counter[str]
) -> list[dict[str, Any]]:
    """Score fetched incident rows identically for SQLite and PostgreSQL.

    Rows only need ``row[key]`` access, which both ``sqlite3.Row`` and
    psycopg ``dict_row`` provide, so ranking is byte-identical across backends.
    """
    scored: list[tuple[float, int, dict[str, Any]]] = []
    for row in rows:
        document_text = " ".join(
            str(row[key] or "")
            for key in (
                "title",
                "event_type",
                "summary",
                "outcome",
                "resolving_check",
                "source_ip",
                "destination_host",
            )
        )
        score = _cosine(query_tokens, Counter(_tokens(document_text)))
        if str(row["event_type"]) == str(event_type):
            score += 5.0
        if score > 0:
            scored.append(
                (
                    score,
                    int(row["id"]),
                    {
                        "id": f"H{int(row['id'])}",
                        "title": row["title"],
                        "outcome": row["outcome"],
                        "resolving_check": row["resolving_check"],
                        "summary": row["summary"],
                    },
                )
            )

    scored.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in scored]


def search_similar_incidents(
    event_type: str, summary: str, top_k: int = 1
) -> list[dict]:
    """Return the most similar historical incidents for an event/summary."""
    if top_k <= 0:
        return []

    query_text = f"{event_type} {summary}"
    query_tokens = Counter(_tokens(query_text))
    if not query_tokens:
        return []

    if postgres_active():
        try:
            ensure_postgres_store()
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    rows = cursor.execute(
                        """
                        SELECT id, title, event_type, summary, outcome, resolving_check,
                               source_ip, destination_host
                        FROM historical_incidents
                        ORDER BY id ASC
                        """
                    ).fetchall()
            return _score_incident_rows(rows, event_type, query_tokens)[:top_k]
        except Exception:
            mark_postgres_unreachable()

    with closing(_connect()) as connection:
        rows = connection.execute(
            """
            SELECT id, title, event_type, summary, outcome, resolving_check,
                   source_ip, destination_host
            FROM historical_incidents
            ORDER BY id ASC
            """
        ).fetchall()

    scored = _score_incident_rows(rows, event_type, query_tokens)
    return scored[:top_k]


def save_completed_incident(state: dict) -> None:
    """Persist a terminal investigation once per ``investigation_id``."""
    status = str(state.get("status") or "")
    if status not in {"CLOSED_RESOLVED", "CLOSED_FALSE_POSITIVE"}:
        return

    alert = state.get("alert") or {}
    event_type = str(alert.get("event_type") or "unknown_event")
    destination = str(alert.get("destination_host") or "unknown destination")
    source_ip = str(alert.get("source_ip") or "")
    final_report = str(state.get("final_report") or "").strip()
    if final_report:
        summary = " ".join(final_report.split())[:700]
    else:
        summary = (
            f"{event_type.replace('_', ' ')} from {source_ip or 'unknown source'} to "
            f"{destination} completed with status {status}."
        )

    completed_checks = [str(item) for item in (state.get("completed_checks") or [])]
    recommendations = [
        str(item) for item in (state.get("recommendations") or []) if str(item).strip()
    ]
    if any(check.startswith("vpn_session:") for check in completed_checks):
        resolving_check = "matching VPN session confirmed"
    elif recommendations:
        resolving_check = "; ".join(recommendations[:2])[:240]
    elif completed_checks:
        resolving_check = "Completed checks: " + ", ".join(completed_checks)
    else:
        resolving_check = status

    investigation_id = state.get("investigation_id")
    if postgres_active():
        try:
            ensure_postgres_store()
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT INTO historical_incidents (
                            title, event_type, summary, outcome, resolving_check,
                            source_ip, destination_host, investigation_id, created_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (investigation_id) DO NOTHING
                        """,
                        (
                            f"{event_type.replace('_', ' ')} on {destination}",
                            event_type,
                            summary,
                            status,
                            resolving_check,
                            source_ip or None,
                            destination,
                            str(investigation_id) if investigation_id else None,
                            _utc_now(),
                        ),
                    )
            return
        except Exception:
            mark_postgres_unreachable()
    with closing(_connect()) as connection:
        if investigation_id:
            existing = connection.execute(
                "SELECT id FROM historical_incidents WHERE investigation_id = ?",
                (str(investigation_id),),
            ).fetchone()
            if existing is not None:
                return

        connection.execute(
            """
            INSERT OR IGNORE INTO historical_incidents (
                title, event_type, summary, outcome, resolving_check,
                source_ip, destination_host, investigation_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"{event_type.replace('_', ' ')} on {destination}",
                event_type,
                summary,
                status,
                resolving_check,
                source_ip or None,
                destination,
                str(investigation_id) if investigation_id else None,
                _utc_now(),
            ),
        )
        connection.commit()


# --- Live ingested alerts (target_app -> POST /api/ingest) -------------------
# Persisted normalized alerts so the frontend sidebar can list them next to
# the built-in samples and re-investigate them on click. Same dual-backend
# rule as above: PostgreSQL when reachable, SQLite otherwise.

_INGESTED_COLUMNS = (
    "id, title, severity, src_ip, dst_host, event_type, user_name, url, "
    "raw_log, source_tool, timestamp, payload_json, created_at"
)


def _ingested_row_from_alert(
    alert_data: dict, raw_log: str | None, dst_host_hint: str | None = None
) -> dict:
    event_type = str(alert_data.get("event_type") or "generic_alert")
    dst_candidates = [
        alert_data.get("destination_host"),
        alert_data.get("destination_ip"),
        alert_data.get("host"),
        dst_host_hint,
    ]
    dst_host = next(
        (str(c) for c in dst_candidates if c and str(c) != "unknown-host"),
        "unknown-host",
    )
    summary = str(alert_data.get("summary") or "").strip()
    title = summary[:120] if summary else f"{event_type.replace('_', ' ')} on {dst_host}"
    log_text = raw_log or "\n".join(str(x) for x in (alert_data.get("related_logs") or []))
    alert_id = str(alert_data.get("id") or f"ALERT-{uuid.uuid4().hex[:8].upper()}")
    return {
        "id": alert_id,
        "title": title,
        "severity": str(alert_data.get("severity") or "unknown"),
        "src_ip": str(alert_data.get("source_ip") or "") or None,
        "dst_host": dst_host,
        "event_type": event_type,
        "user_name": str(alert_data.get("username") or alert_data.get("user") or "") or None,
        "url": str(alert_data.get("url") or "") or None,
        "raw_log": str(log_text)[:2000],
        "source_tool": str(alert_data.get("source_tool") or "") or None,
        "timestamp": str(alert_data.get("timestamp") or "") or None,
        "payload_json": json.dumps(alert_data, default=str),
        "created_at": _utc_now(),
    }


def _ingested_public_row(row: dict) -> dict:
    payload: dict | None = None
    try:
        parsed = json.loads(row.get("payload_json") or "")
        if isinstance(parsed, dict):
            payload = parsed
    except (TypeError, ValueError):
        payload = None
    return {
        "id": row.get("id"),
        "title": row.get("title"),
        "severity": row.get("severity"),
        "src_ip": row.get("src_ip"),
        "dst_host": row.get("dst_host"),
        "event_type": row.get("event_type"),
        "user": row.get("user_name"),
        "url": row.get("url"),
        "raw_log": row.get("raw_log"),
        "source_tool": row.get("source_tool"),
        "timestamp": row.get("timestamp"),
        "payload": payload,
    }


def save_ingested_alert(
    alert_data: dict, raw_log: str | None = None, dst_host_hint: str | None = None
) -> str:
    """Persist one normalized ingested alert; returns its alert id."""
    row = _ingested_row_from_alert(alert_data, raw_log, dst_host_hint)
    if postgres_active():
        try:
            ensure_postgres_store()
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"""
                        INSERT INTO ingested_alerts ({_INGESTED_COLUMNS})
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (id) DO NOTHING
                        """,
                        (
                            row["id"], row["title"], row["severity"], row["src_ip"],
                            row["dst_host"], row["event_type"], row["user_name"],
                            row["url"], row["raw_log"], row["source_tool"],
                            row["timestamp"], row["payload_json"], row["created_at"],
                        ),
                    )
            return row["id"]
        except Exception:
            mark_postgres_unreachable()
    with closing(_connect()) as connection:
        connection.execute(
            f"""
            INSERT OR IGNORE INTO ingested_alerts ({_INGESTED_COLUMNS})
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row["id"], row["title"], row["severity"], row["src_ip"],
                row["dst_host"], row["event_type"], row["user_name"],
                row["url"], row["raw_log"], row["source_tool"],
                row["timestamp"], row["payload_json"], row["created_at"],
            ),
        )
        connection.commit()
    return row["id"]


def list_ingested_alerts(limit: int = 50) -> list[dict]:
    """Live ingested alerts, newest first (public row shape)."""
    if postgres_active():
        try:
            ensure_postgres_store()
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT {_INGESTED_COLUMNS} FROM ingested_alerts "
                        "ORDER BY created_at DESC, id DESC LIMIT %s",
                        (limit,),
                    )
                    rows = cursor.fetchall()
            return [_ingested_public_row(dict(r)) for r in rows]
        except Exception:
            mark_postgres_unreachable()
    with closing(_connect()) as connection:
        rows = connection.execute(
            f"SELECT {_INGESTED_COLUMNS} FROM ingested_alerts "
            "ORDER BY created_at DESC, id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_ingested_public_row(dict(r)) for r in rows]


def get_ingested_alert_payload(alert_id: str) -> dict | None:
    """Return the stored normalized alert payload for re-investigation."""
    if postgres_active():
        try:
            ensure_postgres_store()
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    row = cursor.execute(
                        "SELECT payload_json FROM ingested_alerts WHERE id = %s",
                        (alert_id,),
                    ).fetchone()
            if row is None:
                return None
            parsed = json.loads(row["payload_json"])
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            mark_postgres_unreachable()
    with closing(_connect()) as connection:
        row = connection.execute(
            "SELECT payload_json FROM ingested_alerts WHERE id = ?", (alert_id,)
        ).fetchone()
    if row is None:
        return None
    try:
        parsed = json.loads(row["payload_json"] if isinstance(row, dict) else row[0])
    except (TypeError, ValueError, KeyError, IndexError):
        return None
    return parsed if isinstance(parsed, dict) else None


def clear_ingested_alerts() -> int:
    """Delete all live ingested alerts; returns how many were removed."""
    if postgres_active():
        try:
            ensure_postgres_store()
            with _pg_connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute("DELETE FROM ingested_alerts")
                    return int(cursor.rowcount or 0)
        except Exception:
            mark_postgres_unreachable()
    with closing(_connect()) as connection:
        cursor = connection.execute("DELETE FROM ingested_alerts")
        connection.commit()
        return int(cursor.rowcount or 0)


try:
    if not postgres_url():
        # With PostgreSQL configured, SQLite is initialized lazily on first
        # use instead (its _connect() self-heals per call).
        _ensure_store()
except Exception:
    # Initialization is retried lazily by search/save so importing this module
    # during graph construction cannot fail solely because the DB is locked.
    pass
