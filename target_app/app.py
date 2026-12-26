"""Demo Corp Portal — a standalone, safe, local-only target demo app.

This is a *simulation* target for CyberMind Lite demos: it exposes a small
dark-mode portal with one-click attack simulations and a built-in
WAF/detector middleware. Every "attack" is pattern-matched and blocked with
``403 Blocked by Demo WAF`` — nothing is ever executed, read, or fetched:

* SQL injection payloads are matched by regex, never run against a database.
* ``POST /run-tool`` never spawns a process; it only inspects the text.
* ``GET /files`` never touches the filesystem.
* ``GET /fetch`` never performs the requested outbound request (no SSRF).

Detected attacks are dispatched asynchronously to CyberMind Lite's
``POST /api/ingest`` webhook (``CYBERMIND_INGEST_URL``, default
``http://localhost:8000/api/ingest``) so the multi-agent SOC platform can
investigate them. If the backend is offline the dispatch fails gracefully
(``alert_dispatched: false``) and the WAF response is unaffected.

Run locally:  uvicorn app:app --port 8001
"""

import hashlib
import hmac
import html
import ipaddress
import os
import re
import secrets
import sqlite3
import unicodedata
import uuid
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response

app = FastAPI(title="Demo Corp Portal (Target Demo)")

CYBERMIND_INGEST_URL = os.environ.get(
    "CYBERMIND_INGEST_URL", "http://localhost:8000/api/ingest"
)
DST_HOST = "demo.corp.example"
DISPATCH_TIMEOUT_SECONDS = 5.0

# Fictional in-memory employee directory for benign Directory Search (Part 3).
EMPLOYEE_DIRECTORY = [
    {"name": "Alice Nguyen", "role": "Systems Administrator", "department": "IT Operations",
     "email": "alice.nguyen@aegiscorp.example", "status": "Active"},
    {"name": "Bob Martinez", "role": "Financial Analyst", "department": "Finance",
     "email": "bob.martinez@aegiscorp.example", "status": "Active"},
    {"name": "Carol Diaz", "role": "HR Business Partner", "department": "People & Culture",
     "email": "carol.diaz@aegiscorp.example", "status": "Active"},
    {"name": "David Kim", "role": "Network Engineer", "department": "IT Operations",
     "email": "david.kim@aegiscorp.example", "status": "Active"},
    {"name": "Emma Wilson", "role": "Security Analyst", "department": "IT Security",
     "email": "emma.wilson@aegiscorp.example", "status": "Active"},
    {"name": "Frank Osei", "role": "Software Engineer", "department": "Engineering",
     "email": "frank.osei@aegiscorp.example", "status": "Active"},
    {"name": "Grace Liu", "role": "Product Manager", "department": "Engineering",
     "email": "grace.liu@aegiscorp.example", "status": "Active"},
    {"name": "Henry Patel", "role": "DevOps Engineer", "department": "Engineering",
     "email": "henry.patel@aegiscorp.example", "status": "Active"},
    {"name": "Irene Novak", "role": "QA Lead", "department": "Engineering",
     "email": "irene.novak@aegiscorp.example", "status": "On Leave"},
    {"name": "James Wright", "role": "Support Specialist", "department": "IT Operations",
     "email": "james.wright@aegiscorp.example", "status": "Active"},
]

# Simulated Shared Files library: filename -> metadata + mock preview text.
FILE_LIBRARY = {
    "Q4_Report.pdf": {
        "size": "2.4 MB", "modified": "Jan 12, 2026", "type": "PDF",
        "preview": (
            "Q4 2026 Business Review\n\n"
            "Revenue grew 18% quarter-over-quarter, driven by enterprise renewals. "
            "Net-new seats reached an all-time high while churn stayed below 1.2%.\n\n"
            "Priorities for next quarter: expand the EMEA sales team, ship the "
            "enterprise SSO connector, and keep infrastructure spend flat."
        ),
    },
    "Onboarding.docx": {
        "size": "184 KB", "modified": "Jan 8, 2026", "type": "DOCX",
        "preview": (
            "Welcome to AegisCorp!\n\n"
            "Day 1: collect your laptop and badge from IT Operations (HQ, Floor 4).\n"
            "Week 1: complete security awareness training and set up MFA on all accounts.\n\n"
            "Your buddy for the first month is listed in the directory search."
        ),
    },
    "Policies.md": {
        "size": "12 KB", "modified": "Dec 30, 2025", "type": "MD",
        "preview": (
            "Remote Work Policy\n\n"
            "Employees may work remotely up to three days per week with manager approval. "
            "All remote sessions must use the corporate VPN and a managed device."
        ),
    },
    "Security_Policy.md": {
        "size": "31 KB", "modified": "Dec 22, 2025", "type": "MD",
        "preview": (
            "Information Security Policy\n\n"
            "All staff must complete annual security training. Passwords must be unique, "
            "at least 14 characters, and protected by MFA. Report suspicious emails to "
            "IT Security immediately — never click through warnings."
        ),
    },
    "Architecture_Notes.txt": {
        "size": "9 KB", "modified": "Dec 18, 2025", "type": "TXT",
        "preview": (
            "Platform Architecture Notes\n\n"
            "The portal is fronted by a WAF that inspects every request before it "
            "reaches application services. Detected attacks are forwarded to the SOC "
            "for investigation; benign traffic passes through untouched."
        ),
    },
    "Budget_2026.xlsx": {
        "size": "640 KB", "modified": "Dec 15, 2025", "type": "XLSX",
        "preview": (
            "Budget 2026 (planning workbook)\n\n"
            "Headcount: 240 FTE approved. Cloud spend forecast: $1.9M. "
            "Contingency reserve held at 8% of operating budget."
        ),
    },
}

# Mock previews for well-known public domains (never actually fetched).
LINK_PREVIEWS = {
    "example.com": (
        "Example Domain",
        "Example Domain — this domain is for use in illustrative examples in documents.",
    ),
    "github.com": (
        "GitHub",
        "GitHub is a developer platform to build, scale, and deliver secure software.",
    ),
    "docs.python.org": (
        "Python 3 Documentation",
        "Official Python 3 documentation — tutorials, library reference, and language guides.",
    ),
}

# Restricted upload detection: executable/script extensions (incl. double-ext tricks).
DANGEROUS_EXTENSIONS = {".exe", ".sh", ".php", ".jsp", ".bat", ".ps1", ".py", ".js", ".dll"}

# Real local file storage for uploads (production-grade upload system).
UPLOADS_DIR = Path(__file__).resolve().parent / "uploads"
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 50 * 1024 * 1024

# --- Persistent credential store (SQLite + PBKDF2-salted hashes)------------
# Real local user accounts so registrations survive restarts. Passwords are
# hashed with hashlib.pbkdf2_hmac (stdlib only); every query below is
# parameterized. Seeded corporate accounts are created on first import.
USERS_DB_PATH = Path(__file__).resolve().parent / "users.db"
_PBKDF2_ITERATIONS = 120_000

_SEED_USERS = [
    ("alice", "wonderland", "Alice Nguyen", "Systems Administrator", "IT Security"),
    ("bob", "aegis2026", "Bob Carter", "Financial Analyst", "Finance"),
]


def _hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS
    ).hex()


def _users_connect() -> sqlite3.Connection:
    connection = sqlite3.connect(USERS_DB_PATH, timeout=5)
    connection.row_factory = sqlite3.Row
    return connection


def _create_user(
    username: str, password: str, full_name: str, role: str, department: str
) -> bool:
    """Insert one user; returns False when the username already exists."""
    salt = secrets.token_bytes(16)
    password_hash = _hash_password(password, salt)
    try:
        with closing(_users_connect()) as connection:
            connection.execute(
                "INSERT INTO users (username, password_hash, salt, full_name, role, "
                "department, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    username,
                    password_hash,
                    salt.hex(),
                    full_name,
                    role,
                    department,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            connection.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def _get_user(username: str) -> dict | None:
    with closing(_users_connect()) as connection:
        row = connection.execute(
            "SELECT username, password_hash, salt, full_name, role, department "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return dict(row) if row is not None else None


def _count_users() -> int:
    with closing(_users_connect()) as connection:
        row = connection.execute("SELECT COUNT(*) FROM users").fetchone()
    return int(row[0]) if row is not None else 0


def _is_dangerous_filename(filename: str) -> bool:
    """True when any extension segment is dangerous (catches invoice.pdf.exe)."""
    parts = filename.lower().split(".")
    if len(parts) < 2:
        return False
    return any("." + part in DANGEROUS_EXTENSIONS for part in parts[1:])


def _parse_multipart(
    body: bytes, content_type: str
) -> tuple[dict[str, str], dict[str, tuple[str, str, bytes]]]:
    """Minimal stdlib multipart parser (keeps deps at fastapi/uvicorn/httpx).

    Returns (text fields, files) where files maps field name to
    (filename, content_type, raw bytes). Boundary-splitting only; adequate
    for single-file form posts from browsers/curl.
    """
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, str, bytes]] = {}
    match = re.search(r"boundary=([^;]+)", content_type or "")
    if not match:
        return fields, files
    boundary = match.group(1).strip().strip('"').encode("utf-8", "ignore")
    if not boundary:
        return fields, files
    for part in body.split(b"--" + boundary):
        if b"\r\n\r\n" not in part:
            continue
        raw_headers, data = part.split(b"\r\n\r\n", 1)
        if data.endswith(b"\r\n"):
            data = data[:-2]
        headers = raw_headers.decode("utf-8", "ignore")
        name_match = re.search(r'name="([^"]+)"', headers)
        if not name_match:
            continue
        field_name = name_match.group(1)
        file_match = re.search(r'filename="([^"]*)"', headers)
        if file_match:
            type_match = re.search(r"Content-Type:\s*([^\r\n]+)", headers, re.IGNORECASE)
            mime = type_match.group(1).strip() if type_match else "application/octet-stream"
            files[field_name] = (file_match.group(1), mime, data)
        else:
            fields[field_name] = data.decode("utf-8", "ignore")
    return fields, files


def _total_upload_bytes() -> int:
    with closing(_users_connect()) as connection:
        row = connection.execute(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM files"
        ).fetchone()
    return int(row[0]) if row is not None else 0


def _list_uploaded_files() -> list[dict]:
    with closing(_users_connect()) as connection:
        rows = connection.execute(
            "SELECT id, original_name, stored_name, size_bytes, mime_type, "
            "uploaded_by, created_at FROM files ORDER BY created_at DESC, id DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def _get_file_record(file_id: int) -> dict | None:
    with closing(_users_connect()) as connection:
        row = connection.execute(
            "SELECT id, original_name, stored_name, size_bytes, mime_type, "
            "uploaded_by, created_at FROM files WHERE id = ?",
            (file_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def _store_upload_file(
    original_name: str, data: bytes, mime_type: str, uploaded_by: str
) -> dict:
    """Write bytes under a random UUID name and record metadata in SQLite."""
    extension = ""
    if "." in original_name:
        suffix = original_name.rsplit(".", 1)[-1].lower()
        if re.fullmatch(r"[a-z0-9]{1,10}", suffix):
            extension = "." + suffix
    stored_name = f"{uuid.uuid4().hex}{extension}"
    (UPLOADS_DIR / stored_name).write_bytes(data)
    created_at = datetime.now(timezone.utc).isoformat()
    with closing(_users_connect()) as connection:
        cursor = connection.execute(
            "INSERT INTO files (original_name, stored_name, size_bytes, mime_type, "
            "uploaded_by, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (original_name, stored_name, len(data), mime_type, uploaded_by, created_at),
        )
        connection.commit()
        file_id = cursor.lastrowid
    return {
        "id": file_id,
        "original_name": original_name,
        "stored_name": stored_name,
        "size_bytes": len(data),
        "mime_type": mime_type,
        "uploaded_by": uploaded_by,
        "created_at": created_at,
    }


def _delete_file_record(file_id: int) -> dict | None:
    record = _get_file_record(file_id)
    if record is None:
        return None
    with closing(_users_connect()) as connection:
        connection.execute("DELETE FROM files WHERE id = ?", (file_id,))
        connection.commit()
    try:
        (UPLOADS_DIR / record["stored_name"]).unlink(missing_ok=True)
    except OSError:
        pass
    return record


def _init_users_db() -> None:
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    with closing(_users_connect()) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL UNIQUE,
                size_bytes INTEGER NOT NULL,
                mime_type TEXT NOT NULL,
                uploaded_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.commit()
    for username, password, full_name, role, department in _SEED_USERS:
        _create_user(username, password, full_name, role, department)


_init_users_db()

# Brute-force detector: >= 4 failed logins from one source within 60s.
BRUTE_FORCE_THRESHOLD = 4
BRUTE_FORCE_WINDOW_SECONDS = 60
_login_failures: dict[tuple[str, str], list[float]] = defaultdict(list)


# --------------------------------------------------------------------------
# Detector patterns (all inspection is purely textual — nothing executes)
# --------------------------------------------------------------------------

SQLI_PATTERNS = [
    r"'\s*or\s*'1'\s*=\s*'1",
    r"'\s*or\s*\"1\"\s*=\s*\"1",
    r"\bor\s+1\s*=\s*1\b",
    r"\bor\s+'?1'?\s*=\s*'?1'?\b",
    r"\band\s+'?1'?\s*=\s*'?1'?\b",
    r"union\s+(all\s+)?select\b",
    r";\s*(drop|delete|update|insert|alter)\b",
    r"'\s*;\s*(drop|delete|update|insert)",
    r"\bsleep\s*\(",
    r"\bbenchmark\s*\(",
    r"'\s*--\s*$",
    r"xp_cmdshell",
    r"information_schema",
]

XSS_PATTERNS = [
    r"<\s*script\b",
    r"<\s*(img|svg|on)\b[^>]*\bon\w+\s*=",
    r"\bon\w+\s*=",
    r"javascript\s*:",
    r"alert\s*\(",
    r"document\s*\.\s*cookie",
    r"<\s*iframe\b[^>]*\bsrc\s*=",
    r"<\s*svg\b[^>]*\bon",
]

TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e",
    r"/etc/passwd\b",
    r"\bwin\.ini\b",
    r"\bboot\.ini\b",
]

COMMAND_PATTERNS = [
    r"[;|&`]\s*(whoami|id|cat|ls|dir|ping|curl|wget|bash|sh|powershell|nc|chmod|rm|uname|hostname)\b",
    r"\$\([^)]+\)",
    r"&&\s*[a-z0-9_./-]+",
    r"\|\s*[a-z0-9_./-]+",
    r"`[^`]+`",
]

SSRF_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}


def _matches(patterns: list[str], value: str) -> bool:
    text = unquote(value or "")
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in patterns)


# --------------------------------------------------------------------------
# Universal multi-layer WAF engine for /search (SQLi T1190 / XSS T1059.007)
# Canonical normalization first (undo encoding), then anomaly scoring over
# structural signals. Block threshold: score >= 5. Pure stdlib, no I/O.
# --------------------------------------------------------------------------

WAF_ANOMALY_THRESHOLD = 5


def normalize_input(value: str) -> str:
    """Canonicalize attacker input before inspection (defeats obfuscation)."""
    text = value or ""
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    for _ in range(2):
        decoded = html.unescape(text)
        if decoded == text:
            break
        text = decoded
    # Strip null bytes and other control characters (keep tab/newline).
    text = "".join(ch for ch in text if ord(ch) >= 32 or ch in "\t\n\r")
    # Collapse SQL inline comments (UNION/**/SELECT -> "UNION SELECT").
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = unicodedata.normalize("NFKC", text)
    return re.sub(r"\s+", " ", text).strip()


_SQL_CLAUSE_KEYWORDS = (
    "union", "select", "insert", "update", "delete", "drop", "alter",
    "exec", "from", "where", "having",
)

_SQL_FUNCTION_PATTERNS = (
    r"\bsleep\s*\(", r"\bbenchmark\s*\(", r"\bwaitfor\b", r"\bpg_sleep\s*\(",
    r"\bchar\s*\(", r"\bconcat\s*\(", r"\bhex\s*\(", r"\bunhex\s*\(",
    r"\bcast\s*\(", r"\bconvert\s*\(", r"\binformation_schema\b",
    r"\bsqlite_master\b", r"\bpg_catalog\b", r"\bload_file\s*\(",
    r"\binto\s+(?:out|dump)file\b",
)

_XSS_SINK_PATTERNS = (
    r"alert\s*\(", r"prompt\s*\(", r"confirm\s*\(", r"\beval\s*\(",
    r"\bFunction\s*\(", r"setTimeout\s*\(", r"setInterval\s*\(",
    r"document\s*\.", r"window\s*\.", r"innerHTML", r"outerHTML",
    r"fetch\s*\(", r"XMLHttpRequest", r"atob\s*\(", r"fromCharCode\s*\(",
)


def _sqli_anomaly_score(normalized: str) -> tuple[int, list[str]]:
    text = normalized.lower()
    score = 0
    signals: list[str] = []

    def add(name: str, points: int) -> None:
        nonlocal score
        score += points
        signals.append(name)

    # Quote/delimiter breaking into an operator or SQL keyword.
    if re.search(
        r"['\"`][^a-z0-9]{0,3}(?:or|and|union|select|insert|update|delete|"
        r"drop|alter|exec|;|--|#|\+|=|<|>)",
        text,
    ):
        add("quote_break", 3)

    # Boolean/tautology expressions (or/and comparisons, X = X).
    # Quoted literals allow a missing closing quote (classic '1'='1 payloads).
    if (
        re.search(
            r"\b(?:or|and)\b\s*\(?\s*(?:\d+|'[^']*'?|\"[^\"]*\"?|true|false)"
            r"\s*=\s*(?:\d+|'[^']*'?|\"[^\"]*\"?|true|false)",
            text,
        )
        or re.search(r"\b(\d+)\s*=\s*\1\b", text)
        or re.search(r"'([^']*)'\s*=\s*'\1'", text)
        or re.search(r'"([^"]*)"\s*=\s*"\1"', text)
    ):
        add("tautology", 4)

    # SQL clause chains (distinct clause keywords present).
    clause_hits = {
        kw for kw in _SQL_CLAUSE_KEYWORDS if re.search(rf"\b{kw}\b", text)
    }
    if re.search(r"\border\s+by\b", text):
        clause_hits.add("order by")
    if re.search(r"\bgroup\s+by\b", text):
        clause_hits.add("group by")
    if re.search(r"\bunion\s+(?:all\s+)?select\b", text):
        add("union_select", 5)
    elif len(clause_hits) >= 3:
        add("clause_chain", 5)
    elif len(clause_hits) == 2:
        add("clause_chain", 4)
    elif len(clause_hits) == 1:
        add("clause_chain", 2)

    # Stacked query separator followed by a SQL verb.
    if re.search(
        r";\s*(?:select|insert|update|delete|drop|alter|create|exec|union|replace)\b",
        text,
    ):
        add("stacked_query", 5)

    # Comment sequences near quotes/operators.
    if re.search(r"--|#|/\*|\*/", text) and re.search(r"['\"=<>]|\b(?:or|and)\b", text):
        add("comment_sequence", 4)

    # Time/blind/encoding/schema functions.
    if any(re.search(pattern, text) for pattern in _SQL_FUNCTION_PATTERNS):
        add("dangerous_function", 5)

    return score, signals


def _xss_anomaly_score(normalized: str) -> tuple[int, list[str]]:
    text = normalized
    score = 0
    signals: list[str] = []

    def add(name: str, points: int) -> None:
        nonlocal score
        score += points
        signals.append(name)

    # HTML/XML tag-opening structure.
    if re.search(r"<\s*[a-zA-Z!/][^>]*>", text):
        add("tag_structure", 5)
    elif re.search(r"<\s*[a-zA-Z!/]", text):
        add("tag_structure", 4)

    # Event-handler attributes (onload=, onerror=, ontoggle=, ...).
    if re.search(r"\bon[a-z]{3,}\s*=", text, re.IGNORECASE):
        add("event_handler", 5)

    # Dangerous URI schemes.
    if re.search(
        r"(?:javascript|vbscript|livescript)\s*:|data\s*:\s*text/html",
        text,
        re.IGNORECASE,
    ):
        add("dangerous_scheme", 5)

    # JS execution / DOM sink patterns (distinct sinks raise the score).
    sink_hits = sum(
        1 for pattern in _XSS_SINK_PATTERNS if re.search(pattern, text, re.IGNORECASE)
    )
    if sink_hits == 1:
        add("js_sink", 3)
    elif sink_hits == 2:
        add("js_sink", 4)
    elif sink_hits >= 3:
        add("js_sink", 5)

    # Encoded angle brackets / JS escapes that survive decoding passes.
    if re.search(r"\\x3c|\\u003c|&#0*60;|&lt;", text, re.IGNORECASE):
        add("encoded_angle", 5)

    return score, signals


def _is_ssrf_target(url: str) -> bool:
    """True when the URL points at a metadata endpoint or private address.

    This only *inspects* the URL — the target app never fetches it.
    """
    host = (urlparse(url or "").hostname or "").strip().lower()
    if not host:
        return False
    if host in SSRF_METADATA_HOSTS or host in {"localhost"}:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "metadata" in host
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
    )


def _search_directory(query: str) -> list[dict]:
    tokens = [t for t in re.split(r"\s+", query.lower().strip()) if t]
    if not tokens:
        return list(EMPLOYEE_DIRECTORY)
    results = []
    for employee in EMPLOYEE_DIRECTORY:
        haystack = " ".join(str(v) for v in employee.values()).lower()
        if all(token in haystack for token in tokens):
            results.append(employee)
    return results


def _simulated_ping(host: str) -> str:
    """Deterministic fake ping output — no packets are ever sent."""
    try:
        ipaddress.ip_address(host)
        resolved_ip = host
    except ValueError:
        digest = hashlib.md5(host.lower().encode("utf-8")).digest()
        resolved_ip = f"{digest[0] % 223 + 1}.{digest[1]}.{digest[2]}.{digest[3]}"
    digest = hashlib.md5(host.lower().encode("utf-8")).digest()
    base = 8 + digest[4] % 28
    times = [round(base + (digest[i] % 5) + i * 0.4, 1) for i in range(4)]
    average = round(sum(times) / len(times), 1)
    lines = [f"PING {host} ({resolved_ip}): 56 data bytes"]
    lines += [
        f"64 bytes from {host}: icmp_seq={index + 1} ttl=117 time={value:.1f} ms"
        for index, value in enumerate(times)
    ]
    lines += [
        "--- ping statistics ---",
        "4 packets transmitted, 4 received, 0% packet loss, time 3004ms",
        f"rtt min/avg/max = {min(times):.1f}/{average:.1f}/{max(times):.1f} ms",
    ]
    return "\n".join(lines)


def _client_ip(request: Request) -> str:
    host = request.client.host if request.client else ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        # TestClient reports "testclient"; the demo always runs locally.
        return "127.0.0.1"


async def detect_and_alert(
    request: Request,
    *,
    detected_type: str,
    event_type: str,
    severity: str,
    mitre_attack: str,
    user: str,
    detail: str,
    log_phrase: str,
    anomaly_score: int | None = None,
    matched_signals: list[str] | None = None,
) -> bool:
    """Forward one detected attack to CyberMind Lite's ingest webhook.

    Returns True when the backend accepted the alert. Any failure (backend
    offline, timeout, non-2xx) is swallowed and reported as False — the WAF
    block response to the attacker must never depend on the SOC backend.
    The ``raw_log`` line embeds labelled fields (``src_ip=``, ``user=``,
    severity keywords, and CyberMind's inferred-event phrases) because
    ``POST /api/ingest`` normalizes from the raw log text.
    """
    src_ip = _client_ip(request)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    url = str(request.url)[:300]
    detail_clean = " ".join(str(detail).split())[:200]
    raw_log = (
        f"demo-waf-detector {log_phrase} "
        f"src_ip={src_ip} dst_host={DST_HOST} user={user} "
        f"severity={severity} mitre_attack={mitre_attack} "
        f"method={request.method} url={url} detail={detail_clean}"
    )
    if anomaly_score is not None:
        raw_log += (
            f" anomaly_score={anomaly_score} "
            f"signals={','.join(matched_signals or [])}"
        )
    payload = {
        "source_tool": "demo-waf-detector",
        "event_type": event_type,
        "severity": severity,
        "src_ip": src_ip,
        "dst_host": DST_HOST,
        "user": user,
        "url": url,
        "raw_log": raw_log,
        "timestamp": timestamp,
    }
    if anomaly_score is not None:
        payload["anomaly_score"] = anomaly_score
        payload["matched_signals"] = matched_signals or []
    try:
        async with httpx.AsyncClient(timeout=DISPATCH_TIMEOUT_SECONDS) as client:
            response = await client.post(CYBERMIND_INGEST_URL, json=payload)
        dispatched = 200 <= response.status_code < 300
        alert_id = thread_id = None
        if dispatched:
            try:
                body = response.json()
                alert_id = body.get("live_alert_id") or body.get("alert_id")
                thread_id = body.get("thread_id")
            except Exception:
                pass
        print(
            f"[demo-waf] {detected_type} -> CyberMind HTTP {response.status_code} "
            f"dispatched={dispatched} alert_id={alert_id} thread_id={thread_id} "
            f"url={CYBERMIND_INGEST_URL}",
            flush=True,
        )
        return dispatched
    except Exception as exc:
        print(
            f"[demo-waf] {detected_type} dispatch FAILED ({type(exc).__name__}: {exc}) "
            f"url={CYBERMIND_INGEST_URL}",
            flush=True,
        )
        return False


async def _form_fields(request: Request) -> dict[str, str]:
    """Parse an ``application/x-www-form-urlencoded`` body manually.

    The portal forms and curl ``-d`` posts are urlencoded, which keeps this
    app's dependency list at fastapi/uvicorn/httpx (no python-multipart).
    """
    raw = (await request.body()).decode("utf-8", errors="replace")
    parsed = parse_qs(raw, keep_blank_values=True)
    return {key: values[0] for key, values in parsed.items() if values}


def _blocked(
    detected_type: str,
    mitre_attack: str,
    severity: str,
    dispatched: bool,
    anomaly_score: int | None = None,
    matched_signals: list[str] | None = None,
) -> JSONResponse:
    content: dict[str, Any] = {
        "status": "blocked",
        "message": "Blocked by Demo WAF",
        "detected_type": detected_type,
        "mitre_attack": mitre_attack,
        "severity": severity,
        "alert_dispatched": dispatched,
    }
    if anomaly_score is not None:
        content["anomaly_score"] = anomaly_score
        content["matched_signals"] = matched_signals or []
    return JSONResponse(status_code=403, content=content)


# --------------------------------------------------------------------------
# Portal
# --------------------------------------------------------------------------

PORTAL_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AegisCorp Internal Portal</title>
<style>
  :root{
    --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --border-strong:#cbd5e1;
    --text:#0f172a; --muted:#64748b; --faint:#94a3b8;
    --accent:#2563eb; --accent-dark:#1d4ed8; --green:#16a34a; --green-bg:#dcfce7;
    --red:#dc2626; --red-bg:#fef2f2; --amber:#d97706; --amber-bg:#fffbeb;
    --sidebar:#0f172a; --sidebar-text:#cbd5e1;
    --radius:12px; --shadow:0 1px 3px rgba(15,23,42,.06),0 4px 14px rgba(15,23,42,.04);
  }
  *{box-sizing:border-box}
  html,body{height:100%}
  body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,Helvetica,Arial,sans-serif;
    background:var(--bg);color:var(--text);font-size:14.5px;-webkit-font-smoothing:antialiased}
  button{font-family:inherit}
  .layout{display:flex;min-height:100vh}

  /* ---------- Sidebar ---------- */
  .sidebar{width:248px;flex:0 0 248px;background:var(--sidebar);color:var(--sidebar-text);
    display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
  .brand{display:flex;align-items:center;gap:11px;padding:20px 18px 16px;border-bottom:1px solid #1e293b}
  .logo{width:36px;height:36px;border-radius:9px;background:linear-gradient(135deg,#3b82f6,#06b6d4);
    color:#fff;font-weight:800;font-size:18px;display:flex;align-items:center;justify-content:center;flex:0 0 36px}
  .brand-name{color:#fff;font-weight:700;font-size:16px;line-height:1.15}
  .brand-sub{color:#7d8aa0;font-size:11.5px;letter-spacing:.02em}
  nav{padding:14px 10px;display:flex;flex-direction:column;gap:3px;flex:1}
  .nav-item{display:flex;align-items:center;gap:10px;width:100%;text-align:left;background:transparent;border:0;
    color:var(--sidebar-text);padding:9px 12px;border-radius:8px;font-size:14px;cursor:pointer}
  .nav-item:hover{background:#1e293b;color:#fff}
  .nav-item.active{background:#1d4ed8;color:#fff;font-weight:600}
  .nav-item svg{width:17px;height:17px;flex:0 0 17px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
  .sidebar-foot{padding:14px;border-top:1px solid #1e293b;display:flex;flex-direction:column;gap:10px}
  .waf-pill{display:inline-flex;align-items:center;gap:7px;background:#16213a;border:1px solid #28406e;
    color:#93c5fd;font-size:12px;font-weight:600;border-radius:999px;padding:5px 11px;width:fit-content}
  .waf-pill .dot{width:7px;height:7px;border-radius:50%;background:#34d399;box-shadow:0 0 0 3px rgba(52,211,153,.18)}
  .soc-link{color:#7dd3fc;text-decoration:none;font-size:13px;font-weight:600}
  .soc-link:hover{color:#bae6fd;text-decoration:underline}

  /* ---------- Main column ---------- */
  .main{flex:1;min-width:0;display:flex;flex-direction:column}
  .topbar{background:var(--card);border-bottom:1px solid var(--border);padding:14px 28px;
    display:flex;align-items:center;justify-content:space-between;gap:16px;position:sticky;top:0;z-index:20}
  .topbar-title{font-size:18px;font-weight:700}
  .topbar-sub{color:var(--muted);font-size:12.5px;margin-top:1px}
  .payload-toggle{display:flex;align-items:center;gap:9px;font-size:12.5px;color:var(--muted);
    font-weight:600;cursor:pointer;user-select:none}
  .switch{width:38px;height:21px;border-radius:999px;border:1px solid var(--border-strong);background:#e2e8f0;
    position:relative;cursor:pointer;padding:0;transition:background .18s,border-color .18s;flex:0 0 38px}
  .switch .knob{position:absolute;top:2px;left:2px;width:15px;height:15px;border-radius:50%;background:#fff;
    box-shadow:0 1px 3px rgba(15,23,42,.25);transition:left .18s}
  body.show-payloads .switch{background:var(--red);border-color:var(--red)}
  body.show-payloads .switch .knob{left:19px}
  body.show-payloads .payload-toggle{color:var(--red)}
  .content{padding:28px 32px 56px;max-width:1200px;width:100%;margin:0 auto}
  .view{display:none}
  .view.active{display:block}

  /* ---------- Cards & generic UI ---------- */
  .card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow)}
  .card-pad{padding:20px 22px}
  .welcome h2{margin:0 0 4px;font-size:23px;font-weight:750}
  .welcome p{margin:0;color:var(--muted);font-size:14px}
  .grid3{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px;margin:20px 0}
  .stat-label{color:var(--muted);font-size:12px;font-weight:650;letter-spacing:.05em;text-transform:uppercase}
  .stat-value{font-size:19px;font-weight:730;margin-top:7px;display:flex;align-items:center;gap:9px}
  .stat-sub{color:var(--faint);font-size:12.5px;margin-top:4px}
  .status-dot{width:10px;height:10px;border-radius:50%;background:var(--green);box-shadow:0 0 0 4px var(--green-bg);flex:0 0 10px}
  .card h3{margin:0;font-size:15.5px;font-weight:700}
  .card-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:15px 22px;border-bottom:1px solid var(--border)}
  .card-head .hint{color:var(--faint);font-size:12px}
  table{width:100%;border-collapse:collapse;font-size:13.5px}
  th{text-align:left;color:var(--muted);font-size:11.5px;font-weight:650;letter-spacing:.04em;text-transform:uppercase;
    padding:10px 14px;border-bottom:1px solid var(--border);background:#f8fafc}
  td{padding:10px 14px;border-bottom:1px solid #eef2f7;vertical-align:top}
  tr:last-child td{border-bottom:0}
  .empty-row td{color:var(--faint);text-align:center;padding:26px 14px}
  .badge{display:inline-block;font-size:11.5px;font-weight:700;border-radius:999px;padding:2px 9px;white-space:nowrap}
  .badge-ok{background:var(--green-bg);color:var(--green)}
  .badge-block{background:#fee2e2;color:var(--red)}
  .badge-warn{background:var(--amber-bg);color:var(--amber)}
  .badge-neutral{background:#eef2f7;color:var(--muted)}
  .mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px}
  .view-toggle{background:transparent;border:0;color:var(--accent);font-weight:600;font-size:12.5px;cursor:pointer;padding:2px 4px;white-space:nowrap}
  .view-toggle:hover{text-decoration:underline}
  .event-detail-row td{background:#f8fafc;padding:12px 16px}
  .event-json{background:#0f172a;color:#e2e8f0;border-radius:10px;padding:14px 16px;font-size:12px;line-height:1.55;
    overflow-x:auto;max-height:240px;margin:0}
  .kv-table{width:100%;border-collapse:collapse;font-size:13px}
  .kv-table th{text-align:left;width:190px;font-weight:650;color:var(--muted);padding:7px 14px 7px 0;vertical-align:top;
    border-bottom:1px solid #eef2f7;text-transform:none;letter-spacing:0;background:transparent;font-size:13px}
  .kv-table td{padding:7px 0;color:var(--text);border-bottom:1px solid #eef2f7;word-break:break-word}
  .kv-table tr:last-child th,.kv-table tr:last-child td{border-bottom:0}

  .field-label{display:block;font-size:12.5px;font-weight:650;color:var(--muted);margin:0 0 6px}
  .input{width:100%;padding:10px 12px;border:1px solid var(--border-strong);border-radius:9px;font-size:14.5px;
    background:#fff;color:var(--text);outline:none}
  .input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(37,99,235,.14)}
  .btn{display:inline-flex;align-items:center;gap:7px;background:var(--accent);color:#fff;border:0;border-radius:9px;
    padding:10px 16px;font-size:14px;font-weight:650;cursor:pointer}
  .btn:hover{background:var(--accent-dark)}
  .btn:disabled{opacity:.55;cursor:wait}
  .btn-ghost{background:#fff;color:var(--text);border:1px solid var(--border-strong)}
  .btn-ghost:hover{background:#f8fafc}
  .row-flex{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
  .grow{flex:1;min-width:220px}
  .note{background:#eff6ff;border:1px solid #bfdbfe;color:#1e40af;border-radius:9px;padding:9px 13px;font-size:13px;margin-top:14px}
  .note code{font-weight:700}

  /* Demo payload chips — hidden until the toggle is ON */
  .demo-only{display:none !important}
  body.show-payloads .demo-only{display:inline-flex !important}
  .chip-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:12px}
  .chip-row .chip-label{font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--red)}
  .chip{display:inline-flex;align-items:center;background:var(--red-bg);color:var(--red);border:1px solid #fecaca;
    border-radius:999px;padding:5px 12px;font-size:12.5px;font-weight:650;cursor:pointer}
  .chip:hover{background:#fee2e2}
  .chip-benign{background:var(--green-bg);color:var(--green);border-color:#bbf7d0}
  .chip-benign:hover{background:#bbf7d0}

  .drawer{margin-top:16px;border:1px solid var(--border);border-radius:var(--radius);background:#f8fafc;overflow:hidden}
  .drawer-head{display:flex;align-items:center;gap:10px;padding:11px 16px;border-bottom:1px solid var(--border);background:#fff}
  .drawer-head .endpoint{font-weight:700;font-size:13px}
  .drawer pre{margin:0;padding:13px 16px;font-size:12px;white-space:pre-wrap;word-break:break-word;color:#334155;max-height:240px;overflow:auto}

  /* Login view */
  .login-wrap{max-width:400px;margin:34px auto 0}
  .login-brand{display:flex;flex-direction:column;align-items:center;text-align:center;margin-bottom:20px}
  .login-brand .logo{width:46px;height:46px;font-size:22px;border-radius:12px;margin-bottom:10px}
  .login-brand h2{margin:0;font-size:20px}
  .login-brand p{margin:3px 0 0;color:var(--muted);font-size:13px}
  .login-wrap .field{margin-bottom:13px}
  .login-wrap .btn{width:100%;justify-content:center;margin-top:4px}

  .file-type{display:inline-block;font-size:10.5px;font-weight:800;border-radius:6px;padding:2px 7px;letter-spacing:.03em}
  .ft-pdf{background:#fee2e2;color:#b91c1c}.ft-doc{background:#dbeafe;color:#1d4ed8}
  .ft-md{background:#e2e8f0;color:#475569}.ft-xls{background:#dcfce7;color:#15803d}

  /* Toast */
  #toast-wrap{position:fixed;top:18px;right:18px;z-index:100;display:flex;flex-direction:column;gap:10px;max-width:370px}
  .toast{background:#fff;border:1px solid #fecaca;border-left:5px solid var(--red);border-radius:11px;
    box-shadow:0 10px 30px rgba(15,23,42,.18);padding:13px 16px;animation:slidein .28s ease-out}
  .toast.ok{border-color:#bbf7d0;border-left-color:var(--green)}
  .toast.hide{opacity:0;transform:translateX(14px);transition:all .3s}
  .toast-title{font-weight:750;font-size:14px;color:var(--red)}
  .toast.ok .toast-title{color:var(--green)}
  .toast-body{color:var(--muted);font-size:13px;margin-top:3px}
  @keyframes slidein{from{opacity:0;transform:translateX(26px)}to{opacity:1;transform:none}}
  /* Login gate (front door) + session visibility */
  #app-shell{display:none}
  html.has-session #app-shell{display:flex}
  html.has-session #login-gate{display:none}
  #login-gate{min-height:100vh;display:flex;background:#fff}
  .gate-brand{flex:1.15;background:linear-gradient(160deg,#0b1220,#14213a);display:flex;align-items:center;padding:48px}
  .gate-brand-inner{max-width:430px}
  .gate-form-side{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:32px 24px;background:#fff;min-width:0}
  @media (max-width:880px){#login-gate{flex-direction:column}.gate-brand{padding:26px 24px}.gate-brand-inner{max-width:none}.gate-form-side{padding:28px 20px 36px}}
  .gate-card{width:100%;max-width:420px}
  .gate-toggle{position:fixed;top:16px;right:18px;z-index:30}
  .gate-alert{border-radius:10px;padding:11px 13px;font-size:13px;line-height:1.45;margin:0 0 12px}
  .gate-alert strong{display:block;font-size:13px;margin-bottom:2px}
  .gate-alert-error{background:#fef2f2;border:1px solid #fecaca;color:#991b1b}
  .gate-alert-blocked{background:#fff7ed;border:1px solid #fed7aa;color:#9a3412}
  .user-chip{display:flex;align-items:center;gap:9px;background:#16213a;border:1px solid #1e293b;border-radius:10px;padding:8px 11px}
  .avatar{width:30px;height:30px;border-radius:50%;background:linear-gradient(135deg,#3b82f6,#06b6d4);
    color:#fff;font-weight:700;font-size:13px;display:flex;align-items:center;justify-content:center;flex:0 0 30px}
  .signout-btn{margin-left:auto;background:transparent;border:1px solid #334155;color:#cbd5e1;border-radius:8px;
    padding:5px 10px;font-size:12px;font-weight:600;cursor:pointer;flex:0 0 auto}
  .signout-btn:hover{background:#1e293b;color:#fff}
  .gate-tabs{display:flex;gap:4px;background:#f1f5f9;border:1px solid var(--border);border-radius:10px;padding:4px;margin-bottom:16px}
  .gate-tab{flex:1;border:0;background:transparent;padding:8px 10px;border-radius:7px;font-size:13.5px;font-weight:650;color:var(--muted);cursor:pointer}
  .gate-tab.active{background:#fff;color:var(--text);box-shadow:0 1px 3px rgba(15,23,42,.12)}
  .gate-alert-ok{background:#f0fdf4;border:1px solid #bbf7d0;color:#166534}
  .card{transition:box-shadow .18s ease,border-color .18s ease}
  .card:hover{box-shadow:0 6px 20px rgba(15,23,42,.07)}
  .kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin:20px 0}
  .kpi-icon{width:34px;height:34px;border-radius:9px;display:flex;align-items:center;justify-content:center;float:left;margin-right:11px}
  .kpi-icon svg{width:18px;height:18px}
  .dash-cols{display:grid;grid-template-columns:1fr;gap:16px;align-items:start}
  @media (min-width:1024px){.dash-cols{grid-template-columns:minmax(0,2fr) minmax(300px,1fr)}}
  .quick-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:14px}
  .shortcut-card{display:flex;flex-direction:column;gap:7px;align-items:flex-start;text-align:left;background:#fff;
    border:1px solid var(--border);border-radius:11px;padding:13px 14px;cursor:pointer;font-size:13px;font-weight:650;color:var(--text);
    transition:box-shadow .18s,border-color .18s}
  .shortcut-card:hover{border-color:#cbd5e1;box-shadow:0 6px 18px rgba(15,23,42,.08)}
  .shortcut-card svg{width:19px;height:19px;stroke:var(--accent)}
  .health-row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid #eef2f7;font-size:13px}
  .health-row:last-child{border-bottom:0}
  .health-row .h-label{color:var(--muted);font-weight:600}
  .health-row .h-value{font-weight:650;color:var(--text);text-align:right}
  .user-chip .uname{display:block;color:#fff;font-size:13px;font-weight:600;line-height:1.2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .user-chip .urole{display:block;font-size:11px;color:#7d8aa0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .threat-active{color:#dc2626 !important}
  #login-gate form > .field{margin-bottom:14px}
  #login-gate .btn[type="submit"]{margin-top:20px}
  #login-gate .chip-row{margin-top:12px}
  .actions-cell{display:flex;align-items:center;gap:6px;white-space:nowrap}
  .mini-btn{border-radius:6px}
  .mini-btn.download{border-color:#cbd5e1;color:#334155}
  .mini-btn.download:hover{border-color:#94a3b8}
  .dropzone{display:flex;flex-direction:column;align-items:center;gap:6px;border:1.5px dashed #cbd5e1;border-radius:12px;
    padding:26px 16px;text-align:center;cursor:pointer;color:var(--muted);transition:border-color .15s,background .15s}
  .dropzone:hover,.dropzone.drag-over{border-color:#2563eb;background:#eff6ff}
  .dropzone svg{width:26px;height:26px;stroke:currentColor}
  .dropzone-main{font-size:14px;font-weight:650;color:var(--text)}
  .dropzone-sub{font-size:12px;color:var(--faint)}
  .quota-track{height:8px;border-radius:999px;background:#e2e8f0;overflow:hidden;margin-top:8px}
  .quota-bar{height:100%;background:#2563eb;border-radius:999px;transition:width .3s}
  .mini-btn{background:#fff;border:1px solid var(--border-strong);color:var(--text);border-radius:7px;padding:4px 10px;
    font-size:12px;font-weight:650;cursor:pointer;text-decoration:none;display:inline-block}
  .mini-btn:hover{border-color:#94a3b8}
  .mini-btn.danger:hover{border-color:#fca5a5;color:#dc2626}
  .gate-tab{transition:background .15s ease,color .15s ease}
  #login-gate .input{height:40px;border-color:#d1d5db}
  #login-gate .input:focus{border-color:#2563eb;box-shadow:0 0 0 3px rgba(37,99,235,.18)}
  .pw-wrap{position:relative}
  .pw-wrap .input{padding-right:42px}
  .pw-eye{position:absolute;right:5px;top:50%;transform:translateY(-50%);background:transparent;border:0;
    color:#94a3b8;cursor:pointer;padding:6px;display:flex;align-items:center}
  .pw-eye:hover{color:#475569}
  .pw-eye svg{width:18px;height:18px}
  .form-row-2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
  .kpi-grid{grid-template-columns:repeat(4,minmax(0,1fr))}
  @media (max-width:980px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
  .stat-value{font-variant-numeric:tabular-nums;white-space:nowrap}
  .stat-sub{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .ep-cell{white-space:nowrap}
  .user-chip{flex-direction:column;align-items:stretch;gap:10px}
  .user-row{display:flex;align-items:center;gap:9px;min-width:0}
  .user-meta{min-width:0;flex:1}
  .signout-btn{margin-left:0;width:100%;text-align:center}
</style>
<script>(function(){try{if(sessionStorage.getItem('aegiscorp-session')){document.documentElement.classList.add('has-session');}}catch(e){}})();</script>
</head>
<body>
<div id="login-gate">
  <label class="payload-toggle gate-toggle" title="Reveal one-click demo attack payloads">
    <span>Show Demo Payloads</span>
    <button type="button" class="switch" id="payload-switch-gate" role="switch" aria-checked="false" aria-label="Show demo payloads"><span class="knob"></span></button>
  </label>
  <div class="gate-brand">
    <div class="gate-brand-inner">
      <div class="logo" style="width:52px;height:52px;font-size:24px;border-radius:13px;margin-bottom:22px">A</div>
      <h1 style="margin:0 0 10px;font-size:30px;line-height:1.15;color:#fff;font-weight:750">AegisCorp Internal Portal</h1>
      <p style="margin:0;color:#94a3b8;font-size:15px;line-height:1.55">Secure employee workspace protected by inline WAF</p>
      <p style="margin:34px 0 0;color:#64748b;font-size:12.5px">Protected by Demo WAF &middot; SOC webhook :8000</p>
    </div>
  </div>
  <div class="gate-form-side">
  <div class="gate-card">
    <div class="card card-pad">
      <div id="gate-blocked" class="gate-alert gate-alert-blocked" hidden>
        <strong>Blocked by Demo WAF</strong>
        <span id="gate-blocked-text">Brute-force login detected. Alert sent to CyberMind Lite.</span>
      </div>
      <div class="gate-tabs" role="tablist" aria-label="Authentication">
        <button type="button" class="gate-tab active" id="tab-signin" role="tab" aria-selected="true">Sign In</button>
        <button type="button" class="gate-tab" id="tab-register" role="tab" aria-selected="false">Create Account</button>
      </div>
      <div id="panel-signin">
        <form id="login-form">
          <div class="field">
            <label class="field-label" for="login-username">Username</label>
            <input class="input" id="login-username" name="username" type="text" autocomplete="username" value="alice">
          </div>
          <div class="field">
            <label class="field-label" for="login-password">Password</label>
            <div class="pw-wrap">
              <input class="input" id="login-password" name="password" type="password" autocomplete="current-password">
              <button type="button" class="pw-eye" data-pw-for="login-password" aria-label="Show password"><svg class="eye-open" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg><svg class="eye-shut" style="display:none" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/><line x1="4" y1="4" x2="20" y2="20"/></svg></button>
            </div>
          </div>
          <div id="gate-error" class="gate-alert gate-alert-error" hidden></div>
          <button class="btn" type="submit" style="width:100%;justify-content:center">Sign In</button>
        </form>
        <div class="note">Demo credentials: <code>alice</code> / <code>wonderland</code></div>
      </div>
      <div id="panel-register" hidden>
        <form id="register-form">
          <div class="field">
            <label class="field-label" for="reg-username">Username</label>
            <input class="input" id="reg-username" name="username" type="text" autocomplete="username">
          </div>
          <div class="field">
            <label class="field-label" for="reg-fullname">Full name</label>
            <input class="input" id="reg-fullname" name="full_name" type="text" autocomplete="name">
          </div>
          <div class="field">
            <label class="field-label" for="reg-password">Password</label>
            <div class="pw-wrap">
              <input class="input" id="reg-password" name="password" type="password" autocomplete="new-password">
              <button type="button" class="pw-eye" data-pw-for="reg-password" aria-label="Show password"><svg class="eye-open" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg><svg class="eye-shut" style="display:none" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/><line x1="4" y1="4" x2="20" y2="20"/></svg></button>
            </div>
          </div>
          <div class="form-row-2">
            <div class="field">
              <label class="field-label" for="reg-role">Role (optional)</label>
              <input class="input" id="reg-role" name="role" type="text">
            </div>
            <div class="field">
              <label class="field-label" for="reg-department">Department (optional)</label>
              <input class="input" id="reg-department" name="department" type="text">
            </div>
          </div>
          <div id="register-error" class="gate-alert gate-alert-error" hidden></div>
          <div id="register-ok" class="gate-alert gate-alert-ok" hidden></div>
          <button class="btn" type="submit" style="width:100%;justify-content:center">Create Account</button>
        </form>
      </div>
      <div class="chip-row demo-only" style="justify-content:center">
        <button type="button" class="chip" id="brute-btn">Test Brute Force (4&times; Failed Login)</button>
      </div>
    </div>
    <p style="text-align:center;color:#94a3b8;font-size:12px;margin-top:16px">AegisCorp Internal Portal &middot; Protected by Demo WAF</p>
  </div>
  </div>
</div>
<div class="layout" id="app-shell">
  <aside class="sidebar">
    <div class="brand">
      <div class="logo">A</div>
      <div>
        <div class="brand-name">AegisCorp</div>
        <div class="brand-sub">Internal Portal</div>
      </div>
    </div>
    <nav id="main-nav">
      <button class="nav-item active" data-view="dashboard">
        <svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
        Dashboard</button>
      <button class="nav-item" data-view="search">
        <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.5" y2="16.5"/></svg>
        Directory Search</button>
      <button class="nav-item" data-view="files">
        <svg viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>
        Shared Files</button>
      <button class="nav-item" data-view="fetch">
        <svg viewBox="0 0 24 24"><path d="M10 14a5 5 0 0 0 7.1 0l2.8-2.8a5 5 0 0 0-7.1-7.1L11.5 5.4"/><path d="M14 10a5 5 0 0 0-7.1 0L4.1 12.8a5 5 0 0 0 7.1 7.1l1.3-1.3"/></svg>
        Link Preview</button>
      <button class="nav-item" data-view="diagnostics">
        <svg viewBox="0 0 24 24"><path d="M3 12h4l2.5-6 4 12L16 12h5"/></svg>
        Network Diagnostics</button>
    </nav>
    <div class="sidebar-foot">
      <div class="user-chip">
        <div class="user-row">
          <span class="avatar">A</span>
          <span class="user-meta">
            <span class="uname" id="user-name">Alice Nguyen</span>
            <span class="urole" id="user-role">Systems Administrator</span>
          </span>
        </div>
        <button type="button" class="signout-btn" id="signout-btn">Sign Out</button>
      </div>
      <span class="waf-pill"><span class="dot"></span>Protected by Demo WAF</span>
      <a class="soc-link" href="http://localhost:3000" target="_blank" rel="noopener">Open CyberMind Lite SOC &#8599;</a>
    </div>
  </aside>

  <div class="main">
    <header class="topbar">
      <div>
        <div class="topbar-title" id="view-title">Dashboard</div>
        <div class="topbar-sub" id="view-sub">AegisCorp Portal &middot; employee workspace</div>
      </div>
      <label class="payload-toggle" id="payload-toggle-label" title="Reveal one-click demo attack payloads">
        <span>Show Demo Payloads</span>
        <button type="button" class="switch" id="payload-switch" role="switch" aria-checked="false" aria-label="Show demo payloads"><span class="knob"></span></button>
      </label>
    </header>

    <main class="content">
      <!-- Dashboard -->
      <section class="view active" id="view-dashboard">
        <div class="kpi-grid">
          <div class="card card-pad">
            <div class="stat-label">WAF Status</div>
            <div class="stat-value"><span class="status-dot"></span>Active</div>
            <div class="stat-sub">Inline protection on all routes</div>
          </div>
          <div class="card card-pad">
            <div class="stat-label">Requests</div>
            <div class="stat-value" id="inspected-count">0</div>
            <div class="stat-sub">Inspected this session</div>
          </div>
          <div class="card card-pad">
            <div class="stat-label">Blocked</div>
            <div class="stat-value" id="blocked-count">0</div>
            <div class="stat-sub">Blocked this session</div>
          </div>
          <div class="card card-pad">
            <div class="stat-label">SOC Link</div>
            <div class="stat-value">CyberMind</div>
            <div class="stat-sub">localhost:8000</div>
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <h3>Recent WAF Events</h3>
            <span class="hint">Every request from this portal is logged here</span>
          </div>
          <table>
            <thead><tr>
              <th style="width:92px">Time</th><th>Endpoint</th><th style="width:74px">Status</th>
              <th>Detection</th><th style="width:110px">MITRE</th><th style="width:118px">Alert Sent</th><th style="width:96px">Response</th>
            </tr></thead>
            <tbody id="events-body">
              <tr class="empty-row" id="events-empty"><td colspan="7">
                <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#94a3b8" stroke-width="1.5" style="margin:2px auto 8px;display:block"><path stroke-linecap="round" stroke-linejoin="round" d="M12 3l7 2.8v5.4c0 4.4-2.9 7.4-7 9.3-4.1-1.9-7-4.9-7-9.3V5.8L12 3z"/></svg>
                <div style="font-weight:600;color:var(--muted)">No requests recorded yet</div>
                <div style="font-size:12.5px;margin-top:2px">WAF detections will appear here &mdash; try a tool from the sidebar.</div>
              </td></tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- Directory Search -->
      <section class="view" id="view-search">
        <div class="card card-pad">
          <div class="row-flex">
            <div class="grow">
              <label class="field-label" for="search-q">Search the employee directory &amp; documents</label>
              <input class="input" id="search-q" type="text" autocomplete="off">
            </div>
            <button class="btn" id="search-btn" type="button">Search Directory</button>
          </div>
          <div class="chip-row demo-only">
            <span class="chip-label">Demo payloads</span>
            <button type="button" class="chip" data-fill-search="' OR '1'='1">SQLi Tautology</button>
            <button type="button" class="chip" data-fill-search="&lt;script&gt;alert(1)&lt;/script&gt;">XSS Script</button>
            <button type="button" class="chip chip-benign" data-fill-search="quarterly report">Benign Search</button>
          </div>
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h3>Directory Results</h3><span class="hint" id="search-meta">0 results</span></div>
          <table>
            <thead><tr><th>Name</th><th>Role</th><th>Department</th><th>Email</th><th>Status</th></tr></thead>
            <tbody id="directory-rows">
              <tr><td>Alice Nguyen</td><td>Systems Administrator</td><td>IT Operations</td><td>alice.nguyen@aegiscorp.example</td><td>Active</td></tr>
              <tr><td>Bob Martinez</td><td>Financial Analyst</td><td>Finance</td><td>bob.martinez@aegiscorp.example</td><td>Active</td></tr>
              <tr><td>Carol Diaz</td><td>HR Business Partner</td><td>People &amp; Culture</td><td>carol.diaz@aegiscorp.example</td><td>Active</td></tr>
            </tbody>
          </table>
          <div class="drawer" id="drawer-search" hidden>
            <div class="drawer-head"><span class="endpoint" id="drawer-search-title">Last response</span><span class="badge badge-neutral" id="drawer-search-status"></span></div>
            <pre id="drawer-search-body"></pre>
          </div>
        </div>
      </section>

      <!-- Shared Files -->
      <section class="view" id="view-files">
        <div class="card">
          <div class="card-head"><h3>Shared Files</h3><span class="hint">Company-wide &middot; read-only</span></div>
          <table>
            <thead><tr><th style="width:64px">Type</th><th>Name</th><th style="width:120px">Size</th><th style="width:170px">Modified</th><th style="width:160px">Actions</th></tr></thead>
            <tbody>
              <tr><td><span class="file-type ft-pdf">PDF</span></td><td>Q4_Report.pdf</td><td>2.4 MB</td><td>Jan 12, 2026</td><td class="actions-cell"><button type="button" class="mini-btn preview-btn" data-preview-file="Q4_Report.pdf">Preview</button><span class="badge badge-neutral">Read-only</span></td></tr>
              <tr><td><span class="file-type ft-doc">DOC</span></td><td>Onboarding.docx</td><td>184 KB</td><td>Jan 8, 2026</td><td class="actions-cell"><button type="button" class="mini-btn preview-btn" data-preview-file="Onboarding.docx">Preview</button><span class="badge badge-neutral">Read-only</span></td></tr>
              <tr><td><span class="file-type ft-md">MD</span></td><td>Policies.md</td><td>12 KB</td><td>Dec 30, 2025</td><td class="actions-cell"><button type="button" class="mini-btn preview-btn" data-preview-file="Policies.md">Preview</button><span class="badge badge-neutral">Read-only</span></td></tr>
              <tr><td><span class="file-type ft-xls">XLS</span></td><td>Budget_2026.xlsx</td><td>640 KB</td><td>Dec 18, 2025</td><td class="actions-cell"><button type="button" class="mini-btn preview-btn" data-preview-file="Budget_2026.xlsx">Preview</button><span class="badge badge-neutral">Read-only</span></td></tr>
            </tbody>
            <tbody id="uploaded-rows"></tbody>
          </table>
        </div>
        <div class="card card-pad" style="margin-top:16px">
          <div class="row-flex">
            <div class="grow">
              <label class="field-label" for="file-path">Open a path</label>
              <input class="input mono" id="file-path" type="text" value="Policies.md" autocomplete="off">
            </div>
            <button class="btn" id="file-open-btn" type="button">Open</button>
          </div>
          <div class="chip-row demo-only">
            <span class="chip-label">Demo payload</span>
            <button type="button" class="chip" id="lfi-chip">../../etc/passwd</button>
          </div>
          <div class="drawer" id="drawer-files" hidden>
            <div class="drawer-head"><span class="endpoint">GET /files</span><span class="badge badge-neutral" id="drawer-files-status"></span></div>
            <pre id="drawer-files-body"></pre>
          </div>
        </div>
        <div class="card card-pad" style="margin-top:16px">
          <h3 style="margin-bottom:4px">Upload Document</h3>
          <p style="margin:0 0 14px;color:var(--muted);font-size:13.5px">Attach a document to the shared library. Executable and script files are blocked by the WAF before anything is stored.</p>
          <label class="dropzone" id="dropzone" for="upload-file-input">
            <svg fill="none" stroke-width="1.7" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5"/><path stroke-linecap="round" d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>
            <span class="dropzone-main" id="dropzone-text">Drag &amp; drop a file here, or click to browse</span>
            <span class="dropzone-sub">Documents and text files</span>
          </label>
          <input type="file" id="upload-file-input" hidden>
          <div style="margin-top:14px">
            <div style="display:flex;justify-content:space-between;font-size:12.5px;color:var(--muted)"><span>Storage quota</span><span id="quota-text">Used: 0 B / 50 MB</span></div>
            <div class="quota-track"><div class="quota-bar" id="quota-bar" style="width:0%"></div></div>
            <p style="margin:8px 0 0;font-size:12px;color:var(--faint)">Max 10 MB per file &middot; 50 MB total storage &middot; Executables and scripts are blocked by the WAF</p>
          </div>
          <div class="chip-row demo-only">
            <span class="chip-label">Demo payload</span>
            <button type="button" class="chip" id="upload-chip">shell_payload.php</button>
          </div>
        </div>
      </section>

      <!-- Link Preview -->
      <section class="view" id="view-fetch">
        <div class="card card-pad">
          <h3 style="margin-bottom:4px">Link Preview</h3>
          <p style="margin:0 0 16px;color:var(--muted);font-size:13.5px">Paste a URL to generate a preview card. Internal and cloud-metadata addresses are blocked by the WAF.</p>
          <div class="row-flex">
            <div class="grow">
              <label class="field-label" for="fetch-url">URL</label>
              <input class="input mono" id="fetch-url" type="text" autocomplete="off">
            </div>
            <button class="btn" id="fetch-btn" type="button">Generate Preview</button>
          </div>
          <div class="chip-row demo-only">
            <span class="chip-label">Demo payload</span>
            <button type="button" class="chip" id="ssrf-chip">AWS Metadata (SSRF)</button>
          </div>
          <div class="drawer" id="drawer-fetch" hidden>
            <div class="drawer-head"><span class="endpoint">GET /fetch</span><span class="badge badge-neutral" id="drawer-fetch-status"></span></div>
            <pre id="drawer-fetch-body"></pre>
          </div>
        </div>
      </section>

      <!-- Network Diagnostics -->
      <section class="view" id="view-diagnostics">
        <div class="card card-pad">
          <h3 style="margin-bottom:4px">Network Diagnostics</h3>
          <p style="margin:0 0 16px;color:var(--muted);font-size:13.5px">Ping a host or run a DNS lookup. Shell metacharacters are blocked by the WAF before anything executes.</p>
          <div class="row-flex">
            <div class="grow">
              <label class="field-label" for="tool-command">Host or command</label>
              <input class="input mono" id="tool-command" type="text" value="127.0.0.1" autocomplete="off">
            </div>
            <button class="btn" id="tool-btn" type="button">Run Diagnostic</button>
          </div>
          <div class="chip-row demo-only">
            <span class="chip-label">Demo payload</span>
            <button type="button" class="chip" id="rce-chip">127.0.0.1; whoami</button>
          </div>
          <div class="drawer" id="drawer-diagnostics" hidden>
            <div class="drawer-head"><span class="endpoint">POST /run-tool</span><span class="badge badge-neutral" id="drawer-diagnostics-status"></span></div>
            <pre id="drawer-diagnostics-body"></pre>
          </div>
        </div>
      </section>
    </main>
  </div>
</div>
<div id="toast-wrap" aria-live="polite"></div>
<script>
(function () {
  var TITLES = {
    dashboard: ['Dashboard', 'AegisCorp Portal \u00B7 employee workspace'],
    search: ['Directory Search', 'People and documents across AegisCorp'],
    files: ['Shared Files', 'Company-wide document library'],
    fetch: ['Link Preview', 'Preview external and internal links safely'],
    diagnostics: ['Network Diagnostics', 'IT tools \u00B7 ping and host lookup']
  };
  var blockedCount = 0;
  var inspectedCount = 0;
  var currentUsername = 'alice';
  var currentView = 'dashboard';
  var currentFirstName = 'Alice';

  function byId(id) { return document.getElementById(id); }

  function switchView(name) {
    currentView = name;
    document.querySelectorAll('.nav-item').forEach(function (b) {
      b.classList.toggle('active', b.dataset.view === name);
    });
    document.querySelectorAll('.view').forEach(function (v) {
      v.classList.toggle('active', v.id === 'view-' + name);
    });
    if (name === 'dashboard') {
      byId('view-title').textContent = 'Welcome back, ' + currentFirstName;
      byId('view-sub').textContent = "Here's what's happening across AegisCorp systems today.";
      return;
    }
    var t = TITLES[name] || TITLES.dashboard;
    byId('view-title').textContent = t[0];
    byId('view-sub').textContent = t[1];
  }
  document.querySelectorAll('.nav-item').forEach(function (b) {
    b.addEventListener('click', function () {
      switchView(b.dataset.view);
      if (b.dataset.view === 'files') refreshUploads();
    });
  });

  ['payload-switch', 'payload-switch-gate'].forEach(function (id) {
    var el = byId(id);
    if (!el) return;
    el.addEventListener('click', function () {
      var on = document.body.classList.toggle('show-payloads');
      ['payload-switch', 'payload-switch-gate'].forEach(function (otherId) {
        var other = byId(otherId);
        if (other) other.setAttribute('aria-checked', on ? 'true' : 'false');
      });
    });
  });

  function showToast(title, body, ok) {
    var wrap = byId('toast-wrap');
    var el = document.createElement('div');
    el.className = 'toast' + (ok ? ' ok' : '');
    var t = document.createElement('div');
    t.className = 'toast-title';
    t.textContent = title;
    var b = document.createElement('div');
    b.className = 'toast-body';
    b.textContent = body;
    el.appendChild(t);
    el.appendChild(b);
    wrap.appendChild(el);
    setTimeout(function () {
      el.classList.add('hide');
      setTimeout(function () { el.remove(); }, 320);
    }, 5200);
  }

  function statusBadge(status) {
    if (status === 403) return '<span class="badge badge-block">403 Blocked</span>';
    if (status === 401) return '<span class="badge badge-warn">401</span>';
    if (status === 200) return '<span class="badge badge-ok">200 OK</span>';
    return '<span class="badge badge-neutral">' + status + '</span>';
  }

  function kvLabel(key) {
    var special = {
      mitre_attack: 'MITRE Attack',
      detected_type: 'Detection Type',
      alert_dispatched: 'Alert Dispatched'
    };
    if (special[key]) return special[key];
    return key.split('_').map(function (w) {
      return w ? w.charAt(0).toUpperCase() + w.slice(1) : w;
    }).join(' ');
  }

  function buildDetailCell(responseText) {
    var cell = document.createElement('td');
    cell.colSpan = 7;
    var parsed = null;
    try { parsed = JSON.parse(responseText); } catch (e) { parsed = null; }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      var table = document.createElement('table');
      table.className = 'kv-table';
      Object.keys(parsed).forEach(function (key) {
        var val = parsed[key];
        var tr = document.createElement('tr');
        var th = document.createElement('th');
        th.textContent = kvLabel(key);
        var td = document.createElement('td');
        if (typeof val === 'boolean') {
          var pill = document.createElement('span');
          pill.className = 'badge ' + (val ? 'badge-ok' : 'badge-warn');
          pill.textContent = val ? 'Yes' : 'No';
          td.appendChild(pill);
        } else if (key === 'severity' && typeof val === 'string') {
          var sev = document.createElement('span');
          var sevLower = val.toLowerCase();
          var sevClass = (sevLower === 'high' || sevLower === 'critical')
            ? 'badge-block'
            : (sevLower === 'medium' ? 'badge-warn' : 'badge-ok');
          sev.className = 'badge ' + sevClass;
          sev.textContent = sevLower.charAt(0).toUpperCase() + sevLower.slice(1);
          td.appendChild(sev);
        } else if (val === null || val === undefined) {
          td.textContent = '\u2014';
          td.style.color = 'var(--faint)';
        } else if (typeof val === 'object') {
          td.textContent = JSON.stringify(val);
          td.className = 'mono';
        } else {
          td.textContent = String(val);
        }
        tr.appendChild(th);
        tr.appendChild(td);
        table.appendChild(tr);
      });
      cell.appendChild(table);
    } else {
      var pre = document.createElement('pre');
      pre.className = 'event-json';
      pre.textContent = responseText;
      cell.appendChild(pre);
    }
    return cell;
  }

  function logEvent(ev) {
    var body = byId('events-body');
    var empty = byId('events-empty');
    if (empty) empty.remove();
    var tr = document.createElement('tr');
    var mitre = ev.mitre ? '<span class="mono">' + ev.mitre + '</span>' : '<span class="mono" style="color:var(--faint)">&mdash;</span>';
    var typeText = ev.type || '&mdash;';
    var sent = ev.dispatched === true
      ? '<span class="badge badge-ok">Yes</span>'
      : (ev.dispatched === false ? '<span class="badge badge-warn">No</span>' : '<span class="mono" style="color:var(--faint)">&mdash;</span>');
    var respCell = document.createElement('td');
    var viewBtn = document.createElement('button');
    viewBtn.type = 'button';
    viewBtn.className = 'view-toggle';
    viewBtn.textContent = '\u25B8 View';
    viewBtn.setAttribute('aria-expanded', 'false');
    var detailRow = document.createElement('tr');
    detailRow.className = 'event-detail-row';
    detailRow.hidden = true;
    detailRow.appendChild(buildDetailCell(ev.response));
    viewBtn.addEventListener('click', function () {
      var open = detailRow.hidden;
      detailRow.hidden = !open;
      viewBtn.textContent = open ? '\u25BE Hide' : '\u25B8 View';
      viewBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    respCell.appendChild(viewBtn);
    tr.innerHTML =
      '<td class="mono">' + ev.time + '</td>' +
      '<td class="mono ep-cell">' + ev.endpoint + '</td>' +
      '<td>' + statusBadge(ev.status) + '</td>' +
      '<td>' + typeText + '</td>' +
      '<td>' + mitre + '</td>' +
      '<td>' + sent + '</td>';
    tr.appendChild(respCell);
    body.insertBefore(tr, body.firstChild);
    body.insertBefore(detailRow, tr.nextSibling);
  }

  function renderDrawer(view, status, text) {
    var drawer = byId('drawer-' + view);
    var badge = byId('drawer-' + view + '-status');
    var bodyEl = byId('drawer-' + view + '-body');
    if (!drawer) return;
    drawer.hidden = false;
    badge.outerHTML = statusBadge(status).replace('class="badge', 'id="drawer-' + view + '-status" class="badge');
    bodyEl.textContent = text;
  }

  async function callApi(opts) {
    var time = new Date().toLocaleTimeString([], { hour12: false });
    var res, text;
    try {
      res = await fetch(opts.url, opts.options || {});
      text = await res.text();
      inspectedCount += 1;
      var inspectedEl = byId('inspected-count');
      if (inspectedEl) inspectedEl.textContent = String(inspectedCount);
    } catch (err) {
      logEvent({ time: time, endpoint: opts.label, status: 'ERR', dispatched: false, response: 'Network error: ' + err.message });
      renderDrawer(opts.view, 'ERR', 'Network error: ' + err.message);
      return null;
    }
    var json = null;
    try { json = JSON.parse(text); } catch (e) { /* HTML page */ }
    var isBlock = res.status === 403 && json && json.status === 'blocked';
    if (isBlock) {
      blockedCount += 1;
      var blockedEl = byId('blocked-count');
      if (blockedEl) {
        blockedEl.textContent = String(blockedCount);
        blockedEl.classList.add('threat-active');
      }
      var sentLine = json.alert_dispatched
        ? 'Alert sent to CyberMind'
        : 'Alert NOT sent (CyberMind offline)';
      showToast(
        'Blocked: ' + json.detected_type + ' \u00B7 ' + (json.mitre_attack || ''),
        sentLine + ' \u00B7 ' + opts.label,
        false
      );
    }
    logEvent({
      time: time,
      endpoint: opts.label,
      status: res.status,
      type: json && json.detected_type ? '<span class="mono">' + json.detected_type + '</span>' : null,
      mitre: json && json.mitre_attack ? json.mitre_attack : null,
      dispatched: json && isBlock ? json.alert_dispatched === true : null,
      response: text
    });
    renderDrawer(opts.view, res.status, text);
    return { status: res.status, json: json, text: text };
  }

  function formOptions(fields) {
    return {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString()
    };
  }

  function setDrawerBody(view, text) {
    var el = byId('drawer-' + view + '-body');
    if (el) el.textContent = text;
  }

  async function doSearch(q) {
    var res = await callApi({
      view: 'search',
      label: 'GET /search',
      url: '/search?q=' + encodeURIComponent(q)
    });
    if (res && res.status === 200 && res.json && Array.isArray(res.json.results)) {
      var tbody = byId('directory-rows');
      if (tbody) {
        tbody.innerHTML = '';
        if (!res.json.results.length) {
          var emptyRow = document.createElement('tr');
          var emptyCell = document.createElement('td');
          emptyCell.colSpan = 5;
          emptyCell.style.cssText = 'color:var(--faint);text-align:center;padding:22px 14px';
          emptyCell.textContent = 'No employees match your search.';
          emptyRow.appendChild(emptyCell);
          tbody.appendChild(emptyRow);
        } else {
          res.json.results.forEach(function (emp) {
            var tr = document.createElement('tr');
            [emp.name, emp.role, emp.department, emp.email, emp.status].forEach(function (value) {
              var td = document.createElement('td');
              td.textContent = value;
              tr.appendChild(td);
            });
            tbody.appendChild(tr);
          });
        }
      }
      var meta = byId('search-meta');
      if (meta) {
        meta.textContent = res.json.results.length + (res.json.results.length === 1 ? ' result' : ' results');
      }
    }
  }

  byId('search-btn').addEventListener('click', function () {
    doSearch(byId('search-q').value);
  });
  byId('search-q').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); doSearch(this.value); }
  });
  document.querySelectorAll('[data-fill-search]').forEach(function (chip) {
    chip.addEventListener('click', function () {
      byId('search-q').value = chip.getAttribute('data-fill-search');
      doSearch(chip.getAttribute('data-fill-search'));
    });
  });

  var SESSION_KEY = 'aegiscorp-session';

  function setUsersCount(count) {
    var el = byId('users-count');
    if (el && typeof count === 'number') {
      el.textContent = 'SQLite (' + count + (count === 1 ? ' user)' : ' users)');
    }
  }

  function applyProfile(profile) {
    if (!profile) return;
    if (profile.username) currentUsername = profile.username;
    var nameEl = byId('user-name');
    var roleEl = byId('user-role');
    if (nameEl && profile.full_name) nameEl.textContent = profile.full_name;
    if (roleEl && profile.role) roleEl.textContent = profile.role;
    if (profile.full_name) {
      currentFirstName = profile.full_name.split(' ')[0];
      if (currentView === 'dashboard') {
        byId('view-title').textContent = 'Welcome back, ' + currentFirstName;
      }
    }
  }

  function enterPortal(profile) {
    var stored = profile && typeof profile === 'object' ? profile : { username: String(profile || 'alice') };
    try { sessionStorage.setItem(SESSION_KEY, JSON.stringify(stored)); } catch (err) {}
    applyProfile(stored);
    document.documentElement.classList.add('has-session');
    switchView('dashboard');
  }

  try {
    var savedProfile = JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null');
    if (savedProfile && typeof savedProfile === 'object') applyProfile(savedProfile);
  } catch (err) {}

  function showGateError(text) {
    var el = byId('gate-error');
    if (!el) return;
    el.textContent = text;
    el.hidden = false;
  }

  function showGateBlocked(json) {
    var el = byId('gate-blocked');
    var txt = byId('gate-blocked-text');
    var errEl = byId('gate-error');
    if (errEl) errEl.hidden = true;
    if (txt) {
      txt.textContent =
        'Brute-force login detected (T1110). ' +
        (json && json.alert_dispatched
          ? 'Alert sent to CyberMind Lite.'
          : 'Alert could not be sent (CyberMind offline).');
    }
    if (el) el.hidden = false;
  }

  byId('login-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    var username = byId('login-username').value;
    var res = await callApi({
      view: 'login',
      label: 'POST /login',
      url: '/login',
      options: formOptions({
        username: username,
        password: byId('login-password').value
      })
    });
    if (!res) return;
    if (res.status === 200) {
      var blocked = byId('gate-blocked'); if (blocked) blocked.hidden = true;
      var err = byId('gate-error'); if (err) err.hidden = true;
      enterPortal(res.json && res.json.user ? res.json.user : { username: username, full_name: username });
      if (res.json) setUsersCount(res.json.users_count);
    } else if (res.status === 401) {
      var attempts = res.json && typeof res.json.attempts === 'number' ? res.json.attempts : '?';
      showGateError('Invalid credentials \u2014 Attempt ' + attempts + '/4');
    } else if (res.status === 403) {
      showGateBlocked(res.json);
    }
  });

  byId('brute-btn').addEventListener('click', async function () {
    var last = null;
    for (var i = 0; i < 4; i++) {
      last = await callApi({
        view: 'login',
        label: 'POST /login',
        url: '/login',
        options: formOptions({ username: 'alice', password: 'wrong-password' })
      });
    }
    if (last && last.status === 403) showGateBlocked(last.json);
  });

  var signoutBtn = byId('signout-btn');
  if (signoutBtn) {
    signoutBtn.addEventListener('click', function () {
      try { sessionStorage.removeItem(SESSION_KEY); } catch (err) {}
      document.documentElement.classList.remove('has-session');
      var pw = byId('login-password'); if (pw) pw.value = '';
      var errEl = byId('gate-error'); if (errEl) errEl.hidden = true;
      var blockedEl = byId('gate-blocked'); if (blockedEl) blockedEl.hidden = true;
    });
  }

  function showGateTab(name) {
    var signin = name === 'signin';
    byId('tab-signin').classList.toggle('active', signin);
    byId('tab-register').classList.toggle('active', !signin);
    byId('tab-signin').setAttribute('aria-selected', signin ? 'true' : 'false');
    byId('tab-register').setAttribute('aria-selected', signin ? 'false' : 'true');
    byId('panel-signin').hidden = !signin;
    byId('panel-register').hidden = signin;
  }
  byId('tab-signin').addEventListener('click', function () { showGateTab('signin'); });
  byId('tab-register').addEventListener('click', function () { showGateTab('register'); });

  byId('register-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    var username = byId('reg-username').value;
    var res = await callApi({
      view: 'login',
      label: 'POST /register',
      url: '/register',
      options: formOptions({
        username: username,
        password: byId('reg-password').value,
        full_name: byId('reg-fullname').value,
        role: byId('reg-role').value,
        department: byId('reg-department').value
      })
    });
    var okEl = byId('register-ok');
    var errEl = byId('register-error');
    if (res && res.status === 201) {
      if (errEl) errEl.hidden = true;
      if (okEl) { okEl.textContent = 'Account created for ' + username + '. Sign in to continue.'; okEl.hidden = false; }
      if (res.json) setUsersCount(res.json.users_count);
      byId('login-username').value = username;
      showGateTab('signin');
    } else if (res) {
      if (okEl) okEl.hidden = true;
      if (errEl) { errEl.textContent = (res.json && res.json.message) || 'Registration failed.'; errEl.hidden = false; }
    }
  });

  document.querySelectorAll('.pw-eye').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var input = byId(btn.getAttribute('data-pw-for'));
      if (!input) return;
      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      var open = btn.querySelector('.eye-open');
      var shut = btn.querySelector('.eye-shut');
      if (open) open.style.display = show ? 'none' : '';
      if (shut) shut.style.display = show ? '' : 'none';
    });
  });

  async function doOpenFile(path) {
    var res = await callApi({
      view: 'files',
      label: 'GET /files',
      url: '/files?path=' + encodeURIComponent(path)
    });
    if (res && res.json && res.json.preview) {
      setDrawerBody('files', res.json.preview);
    }
  }
  byId('file-open-btn').addEventListener('click', function () {
    doOpenFile(byId('file-path').value);
  });
  byId('lfi-chip').addEventListener('click', function () {
    byId('file-path').value = '../../etc/passwd';
    doOpenFile('../../etc/passwd');
  });
  document.querySelectorAll('.preview-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      doOpenFile(btn.getAttribute('data-preview-file'));
    });
  });

  function fmtSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
  }

  function fmtShortDate(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    return d.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });
  }

  function fileBadge(name) {
    var lower = String(name || '').toLowerCase();
    if (lower.endsWith('.pdf')) return ['PDF', 'ft-pdf'];
    if (lower.endsWith('.docx') || lower.endsWith('.doc')) return ['DOC', 'ft-doc'];
    if (lower.endsWith('.md') || lower.endsWith('.txt')) return ['TXT', 'ft-md'];
    if (lower.endsWith('.xlsx') || lower.endsWith('.csv')) return ['XLS', 'ft-xls'];
    return ['FILE', 'ft-md'];
  }

  function setQuota(usedBytes, quotaBytes) {
    var quotaText = byId('quota-text');
    var quotaBar = byId('quota-bar');
    var quota = quotaBytes || 52428800;
    if (quotaText) quotaText.textContent = 'Used: ' + fmtSize(usedBytes || 0) + ' / ' + fmtSize(quota);
    if (quotaBar) quotaBar.style.width = Math.min(100, ((usedBytes || 0) / quota) * 100) + '%';
  }

  async function refreshUploads() {
    try {
      var res = await fetch('/uploads');
      if (!res.ok) return;
      var data = await res.json();
      var tbody = byId('uploaded-rows');
      if (tbody) {
        tbody.innerHTML = '';
        (data.files || []).forEach(function (f) {
          var badge = fileBadge(f.original_name);
          var tr = document.createElement('tr');
          var tdType = document.createElement('td');
          tdType.innerHTML = '<span class="file-type ' + badge[1] + '">' + badge[0] + '</span>';
          var tdName = document.createElement('td');
          tdName.textContent = f.original_name;
          var tdSize = document.createElement('td');
          tdSize.textContent = fmtSize(f.size_bytes);
          var tdDate = document.createElement('td');
          tdDate.textContent = fmtShortDate(f.created_at);
          var tdAct = document.createElement('td');
          tdAct.className = 'actions-cell';
          var dl = document.createElement('a');
          dl.className = 'mini-btn download';
          dl.href = '/uploads/' + f.id + '/download';
          dl.textContent = 'Download';
          var del = document.createElement('button');
          del.type = 'button';
          del.className = 'mini-btn danger';
          del.textContent = 'Delete';
          del.setAttribute('data-delete-id', String(f.id));
          tdAct.appendChild(dl);
          tdAct.appendChild(document.createTextNode(' '));
          tdAct.appendChild(del);
          tr.appendChild(tdType);
          tr.appendChild(tdName);
          tr.appendChild(tdSize);
          tr.appendChild(tdDate);
          tr.appendChild(tdAct);
          tbody.appendChild(tr);
        });
      }
      setQuota(data.used_bytes, data.quota_bytes);
    } catch (err) {}
  }

  async function doUploadFile(file) {
    var fd = new FormData();
    fd.append('file', file);
    fd.append('uploaded_by', currentUsername || 'alice');
    var res = await callApi({
      view: 'files',
      label: 'POST /upload',
      url: '/upload',
      options: { method: 'POST', body: fd }
    });
    var drawer = byId('drawer-files');
    var endpoint = drawer ? drawer.querySelector('.endpoint') : null;
    if (endpoint) endpoint.textContent = 'POST /upload';
    if (res && res.status === 201 && res.json && res.json.file) {
      setDrawerBody('files', 'Stored: ' + res.json.file.original_name + ' (' + fmtSize(res.json.file.size_bytes) + ')');
      if (typeof res.json.used_bytes === 'number') setQuota(res.json.used_bytes, res.json.quota_bytes);
      refreshUploads();
    } else if (res && res.json && res.json.message) {
      setDrawerBody('files', res.json.message);
    }
  }

  var dropzone = byId('dropzone');
  var uploadInput = byId('upload-file-input');
  if (dropzone && uploadInput) {
    ['dragenter', 'dragover'].forEach(function (evt) {
      dropzone.addEventListener(evt, function (e) {
        e.preventDefault();
        dropzone.classList.add('drag-over');
      });
    });
    ['dragleave', 'drop'].forEach(function (evt) {
      dropzone.addEventListener(evt, function (e) {
        e.preventDefault();
        dropzone.classList.remove('drag-over');
      });
    });
    dropzone.addEventListener('drop', function (e) {
      var dropped = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (dropped) doUploadFile(dropped);
    });
    uploadInput.addEventListener('change', function () {
      if (uploadInput.files && uploadInput.files[0]) doUploadFile(uploadInput.files[0]);
      uploadInput.value = '';
    });
  }

  var uploadedTbody = byId('uploaded-rows');
  if (uploadedTbody) {
    uploadedTbody.addEventListener('click', async function (e) {
      var btn = e.target.closest ? e.target.closest('[data-delete-id]') : null;
      if (!btn) return;
      try {
        await fetch('/uploads/' + btn.getAttribute('data-delete-id'), { method: 'DELETE' });
      } catch (err) {}
      refreshUploads();
    });
  }

  byId('upload-chip').addEventListener('click', function () {
    var payload = new File(['<?php echo "demo"; ?>'], 'shell_payload.php', { type: 'application/x-php' });
    doUploadFile(payload);
  });

  async function doFetch(url) {
    var res = await callApi({
      view: 'fetch',
      label: 'GET /fetch',
      url: '/fetch?url=' + encodeURIComponent(url)
    });
    if (res && res.status === 200 && res.json && res.json.title) {
      setDrawerBody(
        'fetch',
        res.json.title + String.fromCharCode(10) + res.json.domain + ' \u00B7 HTTP ' + (res.json.http_status || 200) + String.fromCharCode(10, 10) + (res.json.description || '')
      );
    }
  }
  byId('fetch-btn').addEventListener('click', function () {
    doFetch(byId('fetch-url').value);
  });
  byId('ssrf-chip').addEventListener('click', function () {
    var u = 'http://169.254.169.254/latest/meta-data/';
    byId('fetch-url').value = u;
    doFetch(u);
  });

  async function doTool(command) {
    var res = await callApi({
      view: 'diagnostics',
      label: 'POST /run-tool',
      url: '/run-tool',
      options: formOptions({ command: command })
    });
    if (res && res.json && res.json.output) {
      setDrawerBody('diagnostics', res.json.output);
    }
  }
  byId('tool-btn').addEventListener('click', function () {
    doTool(byId('tool-command').value);
  });
  byId('rce-chip').addEventListener('click', function () {
    byId('tool-command').value = '127.0.0.1; whoami';
    doTool('127.0.0.1; whoami');
  });
  refreshUploads();
})();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def portal() -> str:
    return PORTAL_HTML


@app.get("/search", response_class=HTMLResponse)
async def search(request: Request, q: str = "") -> Response:
    user = "anonymous"
    normalized = normalize_input(q)

    sqli_score, sqli_signals = _sqli_anomaly_score(normalized)
    if sqli_score >= WAF_ANOMALY_THRESHOLD:
        dispatched = await detect_and_alert(
            request,
            detected_type="sql_injection",
            event_type="sql_injection",
            severity="high",
            mitre_attack="T1190",
            user=user,
            detail=f"q={q} anomaly_score={sqli_score} signals={','.join(sqli_signals)}",
            log_phrase=(
                f"SQL injection attempt (demo-waf-detector) severity high "
                f"anomaly_score={sqli_score}"
            ),
            anomaly_score=sqli_score,
            matched_signals=sqli_signals,
        )
        return _blocked(
            "sql_injection", "T1190", "high", dispatched,
            anomaly_score=sqli_score, matched_signals=sqli_signals,
        )

    xss_score, xss_signals = _xss_anomaly_score(normalized)
    if xss_score >= WAF_ANOMALY_THRESHOLD:
        dispatched = await detect_and_alert(
            request,
            detected_type="xss",
            event_type="xss_attempt",
            severity="high",
            mitre_attack="T1059.007",
            user=user,
            detail=f"q={q} anomaly_score={xss_score} signals={','.join(xss_signals)}",
            log_phrase=(
                f"Cross-site scripting (XSS) exploit attempt "
                f"anomaly_score={xss_score}"
            ),
            anomaly_score=xss_score,
            matched_signals=xss_signals,
        )
        return _blocked(
            "xss", "T1059.007", "high", dispatched,
            anomaly_score=xss_score, matched_signals=xss_signals,
        )
    if _matches(TRAVERSAL_PATTERNS, q):
        dispatched = await detect_and_alert(
            request,
            detected_type="path_traversal",
            event_type="path_traversal_attempt",
            severity="high",
            mitre_attack="T1083",
            user=user,
            detail=f"q={q}",
            log_phrase="Path traversal exploit attempt",
        )
        return _blocked("path_traversal", "T1083", "high", dispatched)

    return JSONResponse(
        content={"status": "ok", "query": q, "results": _search_directory(q)}
    )


@app.get("/files", response_class=HTMLResponse)
async def files(request: Request, path: str = "") -> Response:
    if _matches(TRAVERSAL_PATTERNS, path):
        dispatched = await detect_and_alert(
            request,
            detected_type="path_traversal",
            event_type="path_traversal_attempt",
            severity="high",
            mitre_attack="T1083",
            user="anonymous",
            detail=f"path={path}",
            log_phrase="Path traversal exploit attempt",
        )
        return _blocked("path_traversal", "T1083", "high", dispatched)

    name = path.strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    entry = FILE_LIBRARY.get(name)
    if entry is None:
        return JSONResponse(
            status_code=404,
            content={
                "status": "not_found",
                "message": "File not found in the simulated library.",
                "filename": path,
            },
        )
    return JSONResponse(
        content={
            "status": "ok",
            "filename": name,
            "size": entry["size"],
            "modified": entry["modified"],
            "type": entry["type"],
            "preview": entry["preview"],
        }
    )


@app.get("/fetch", response_class=HTMLResponse)
async def fetch(request: Request, url: str = "") -> Response:
    if _is_ssrf_target(url):
        dispatched = await detect_and_alert(
            request,
            detected_type="ssrf",
            event_type="ssrf_attempt",
            severity="critical",
            mitre_attack="T1552",
            user="anonymous",
            detail=f"url={url}",
            log_phrase="SSRF exploit attempt to cloud metadata service severity critical",
        )
        return _blocked("ssrf", "T1552", "critical", dispatched)

    host = (urlparse(url).hostname or "").strip().lower()
    title, description = LINK_PREVIEWS.get(
        host,
        (
            host or "Unknown host",
            "Simulated preview — outbound fetching is disabled in this safe demo.",
        ),
    )
    return JSONResponse(
        content={
            "status": "ok",
            "title": title,
            "description": description,
            "domain": host,
            "http_status": 200,
            "simulated": True,
        }
    )


@app.post("/upload", response_class=JSONResponse)
async def upload(request: Request) -> JSONResponse:
    """Real file upload with WAF checks BEFORE anything touches disk.

    Accepts multipart/form-data file field ``file`` (stored under a UUID
    name in uploads/ with SQLite metadata) and falls back to the legacy
    name-only simulated form field for curl demos. Dangerous/double
    extensions are blocked (T1105) and dispatched; size limits return 413.
    """
    content_type = request.headers.get("content-type", "")
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, str, bytes]] = {}
    if "multipart/form-data" in content_type:
        fields, files = _parse_multipart(await request.body(), content_type)
    else:
        fields = await _form_fields(request)
    uploaded_by = (fields.get("uploaded_by") or "alice").strip() or "alice"

    file_entry = files.get("file")
    if file_entry is None:
        # Legacy name-only path (curl demos): dangerous names still block.
        filename = (fields.get("filename") or "").strip()
        if not filename:
            return JSONResponse(
                status_code=400,
                content={"status": "error", "message": "No file provided."},
            )
        if _is_dangerous_filename(filename):
            dispatched = await detect_and_alert(
                request,
                detected_type="malicious_file_upload",
                event_type="malicious_file_upload",
                severity="high",
                mitre_attack="T1105",
                user=uploaded_by,
                detail=f"filename={filename}",
                log_phrase="Malicious file upload exploit attempt severity high",
            )
            return _blocked("malicious_file_upload", "T1105", "high", dispatched)
        return JSONResponse(
            content={
                "status": "accepted",
                "message": "Upload accepted (simulated).",
                "filename": filename,
                "simulated": True,
            }
        )

    raw_filename, mime_type, data = file_entry
    # Strip any directory components so traversal names can never escape.
    original_name = os.path.basename(raw_filename.replace("\\", "/")) or "upload.bin"

    if _is_dangerous_filename(original_name):
        dispatched = await detect_and_alert(
            request,
            detected_type="malicious_file_upload",
            event_type="malicious_file_upload",
            severity="high",
            mitre_attack="T1105",
            user=uploaded_by,
            detail=f"filename={original_name} size={len(data)}",
            log_phrase="Malicious file upload exploit attempt severity high",
        )
        return _blocked("malicious_file_upload", "T1105", "high", dispatched)

    if len(data) > MAX_FILE_BYTES:
        return JSONResponse(
            status_code=413,
            content={
                "status": "error",
                "message": f"File exceeds the 10 MB per-file limit ({len(data)} bytes).",
            },
        )
    if _total_upload_bytes() + len(data) > MAX_TOTAL_BYTES:
        return JSONResponse(
            status_code=413,
            content={
                "status": "error",
                "message": "Storage quota exceeded (50 MB total). Delete a file and try again.",
            },
        )

    record = _store_upload_file(
        original_name, data, mime_type or "application/octet-stream", uploaded_by
    )
    return JSONResponse(
        status_code=201,
        content={
            "status": "created",
            "message": "Upload stored.",
            "file": record,
            "used_bytes": _total_upload_bytes(),
            "quota_bytes": MAX_TOTAL_BYTES,
        },
    )


@app.get("/uploads", response_class=JSONResponse)
async def list_uploads() -> JSONResponse:
    return JSONResponse(
        content={
            "files": _list_uploaded_files(),
            "used_bytes": _total_upload_bytes(),
            "quota_bytes": MAX_TOTAL_BYTES,
            "max_file_bytes": MAX_FILE_BYTES,
        }
    )


@app.get("/uploads/{file_id}/download")
async def download_upload(file_id: int) -> Response:
    record = _get_file_record(file_id)
    if record is None:
        return JSONResponse(
            status_code=404, content={"status": "error", "message": "File not found."}
        )
    target = (UPLOADS_DIR / record["stored_name"]).resolve()
    if target.parent != UPLOADS_DIR.resolve() or not target.is_file():
        return JSONResponse(
            status_code=404, content={"status": "error", "message": "File not found."}
        )
    return FileResponse(
        target, media_type=record["mime_type"], filename=record["original_name"]
    )


@app.delete("/uploads/{file_id}", response_class=JSONResponse)
async def delete_upload(file_id: int) -> JSONResponse:
    record = _delete_file_record(file_id)
    if record is None:
        return JSONResponse(
            status_code=404, content={"status": "error", "message": "File not found."}
        )
    return JSONResponse(
        content={
            "status": "deleted",
            "id": file_id,
            "used_bytes": _total_upload_bytes(),
        }
    )


@app.post("/register", response_class=JSONResponse)
async def register(request: Request) -> JSONResponse:
    """Create a persisted corporate account (PBKDF2-hashed, SQLite-backed)."""
    fields = await _form_fields(request)
    username = (fields.get("username") or "").strip()
    password = fields.get("password") or ""
    full_name = (fields.get("full_name") or "").strip() or username
    role = (fields.get("role") or "").strip() or "Employee"
    department = (fields.get("department") or "").strip() or "General"
    if not username or len(password) < 4:
        return JSONResponse(
            status_code=400,
            content={
                "status": "error",
                "message": "Username and a password of at least 4 characters are required.",
            },
        )
    if not _create_user(username, password, full_name, role, department):
        return JSONResponse(
            status_code=409,
            content={"status": "error", "message": "Username already taken."},
        )
    return JSONResponse(
        status_code=201,
        content={
            "status": "created",
            "username": username,
            "full_name": full_name,
            "users_count": _count_users(),
        },
    )


@app.post("/login", response_class=JSONResponse)
async def login(request: Request) -> JSONResponse:
    fields = await _form_fields(request)
    username = fields.get("username", "")
    password = fields.get("password", "")
    src_ip = _client_ip(request)
    now = datetime.now(timezone.utc).timestamp()
    key = (src_ip, username)
    recent = [t for t in _login_failures[key] if now - t < BRUTE_FORCE_WINDOW_SECONDS]

    user = _get_user(username) if username else None
    authenticated = False
    if user is not None:
        candidate = _hash_password(password, bytes.fromhex(user["salt"]))
        authenticated = hmac.compare_digest(candidate, user["password_hash"])

    if authenticated:
        _login_failures.pop(key, None)
        return JSONResponse(
            content={
                "status": "ok",
                "message": f"Welcome back, {user['full_name']} (simulated login).",
                "user": {
                    "username": user["username"],
                    "full_name": user["full_name"],
                    "role": user["role"],
                    "department": user["department"],
                },
                "users_count": _count_users(),
            }
        )

    # Unknown user OR wrong password: both count toward the brute-force WAF.
    recent.append(now)
    _login_failures[key] = recent

    if len(recent) >= BRUTE_FORCE_THRESHOLD:
        dispatched = await detect_and_alert(
            request,
            detected_type="brute_force",
            event_type="brute_force_login",
            severity="high",
            mitre_attack="T1110",
            user=username or "unknown",
            detail=(
                f"{len(recent)} failed password attempts for user {username} "
                f"from {src_ip}"
            ),
            log_phrase=(
                f"Failed password for invalid user {username} from {src_ip} "
                f"port 22 ssh2 attempts={len(recent)} severity high"
            ),
        )
        return _blocked("brute_force", "T1110", "high", dispatched)

    return JSONResponse(
        status_code=401,
        content={
            "status": "failed",
            "message": "Invalid credentials (simulated).",
            "attempts": len(recent),
            "attempts_remaining": max(0, BRUTE_FORCE_THRESHOLD - len(recent)),
        },
    )


@app.post("/run-tool", response_class=JSONResponse)
async def run_tool(request: Request) -> JSONResponse:
    fields = await _form_fields(request)
    command = fields.get("command", "")
    if _matches(COMMAND_PATTERNS, command):
        dispatched = await detect_and_alert(
            request,
            detected_type="command_injection",
            event_type="command_injection_attempt",
            severity="critical",
            mitre_attack="T1059",
            user="anonymous",
            detail=f"command={command}",
            log_phrase="Command injection exploit attempt severity critical",
        )
        return _blocked("command_injection", "T1059", "critical", dispatched)

    # Benign host: simulated ping output only — no packets are ever sent.
    host = command.strip()
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host) or ".." in host:
        return JSONResponse(
            status_code=400,
            content={
                "status": "error",
                "message": "Invalid host or IP address.",
                "received": command[:200],
            },
        )
    return JSONResponse(
        content={"status": "ok", "host": host, "output": _simulated_ping(host), "simulated": True}
    )
