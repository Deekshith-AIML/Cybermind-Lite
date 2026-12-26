# Demo Corp Portal — Target Demo App (`target_app/`)

A standalone, **safe, local-only** demo web app that acts as CyberMind Lite's
attack target. It exposes a dark-mode portal with one-click attack simulations
and a built-in **WAF / detector** that blocks each attack and forwards it to
CyberMind Lite's webhook (`POST /api/ingest`) for multi-agent investigation.

Everything lives in this directory — `backend/`, `frontend/`, and their tests
are untouched.

## Safety model (simulation only)

This app **never** executes OS commands, runs SQL, reads files, or performs
outbound fetches:

| Endpoint | Simulated behaviour |
| --- | --- |
| `GET /search` | Regex-inspects `q`; benign queries get a harmless echo page (HTML-escaped). No database exists. |
| `GET /files` | Traversal patterns blocked; benign paths return a static fake listing. Filesystem is never touched. |
| `GET /fetch` | Metadata/private targets blocked; other URLs are **not fetched** (no outbound requests). |
| `POST /login` | Compares against one hardcoded demo account (`alice` / `wonderland`); failures counted in memory only. |
| `POST /run-tool` | Command-chaining patterns blocked; benign input returns a "simulated, not executed" response. No shell is spawned. |

## Attacks & MITRE mapping

Clicking a portal button (or curling the endpoint) triggers the detector.
Each detection is dispatched asynchronously via `httpx` (5s timeout) to
`CYBERMIND_INGEST_URL` (default `http://localhost:8000/api/ingest`) with
`source_tool: "demo-waf-detector"`, `event_type`, `severity`, `src_ip`,
`dst_host`, `user`, `url`, `raw_log`, and `timestamp`.

| Attack | Trigger | MITRE ATT&CK | `detected_type` |
| --- | --- | --- | --- |
| SQL Injection | `GET /search?q=' OR '1'='1` | T1190 | `sql_injection` |
| XSS | `GET /search?q=<script>alert(1)</script>` | T1059.007 | `xss` |
| Brute Force Login | 4 rapid failed `POST /login` | T1110 | `brute_force` |
| Path Traversal / LFI | `GET /files?path=../../etc/passwd` | T1083 | `path_traversal` |
| SSRF (cloud metadata) | `GET /fetch?url=http://169.254.169.254/latest/meta-data/` | T1552 | `ssrf` |
| Command Injection / RCE | `POST /run-tool` with `127.0.0.1; whoami` | T1059 | `command_injection` |

Blocked requests always return:

```http
HTTP 403
{"status":"blocked","message":"Blocked by Demo WAF","detected_type":"sql_injection",
 "mitre_attack":"T1190","severity":"high","alert_dispatched":true}
```

`alert_dispatched` is `false` when CyberMind Lite is offline — the block
still happens and nothing errors.

## Run it

Prereqs: Python 3.10+ and CyberMind Lite's backend on `http://localhost:8000`
(run that first — see the repo root `README.md`).

```bash
cd target_app
pip install -r requirements.txt
uvicorn app:app --port 8001
```

Then open <http://localhost:8001> and click any **Simulate** button.

Optional: point the webhook elsewhere (default `http://localhost:8000/api/ingest`):

```bash
# PowerShell
$env:CYBERMIND_INGEST_URL = "http://localhost:8000/api/ingest"
uvicorn app:app --port 8001
```

## Try it with curl

```bash
curl "http://localhost:8001/search?q=' OR '1'='1"
curl "http://localhost:8001/search?q=<script>alert(1)</script>"
curl "http://localhost:8001/files?path=../../etc/passwd"
curl "http://localhost:8001/fetch?url=http://169.254.169.254/latest/meta-data/"
curl -X POST -d "command=127.0.0.1; whoami" http://localhost:8001/run-tool
# Brute force: repeat 4x (the portal button does this in one click)
curl -X POST -d "username=alice&password=wrong" http://localhost:8001/login
```

Each blocked request creates a real investigation in CyberMind Lite — open
the frontend (<http://localhost:3000>) or `GET /api/investigations` on the
backend to see it.
