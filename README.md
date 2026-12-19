# CyberMind Lite

A local-first, zero-cost **adaptive multi-agent SOC incident investigation** platform built as a final-year B.Tech project. An alert goes in; a transparent, hypothesis-driven investigation comes out — streamed live, cited against a local MITRE ATT&CK knowledge base, gated by human approval, and remembered across shifts.

- **Backend:** Python · FastAPI · LangGraph · SQLite · local TF-IDF RAG
- **Frontend:** Next.js 16 (App Router) · Tailwind · Obsidian Dark SOC UI
- **Cost:** ₹0 — no API keys, no external vector DB, no paid APIs required

## Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│  Next.js 4-Tab UI  (localhost:3000)                                      │
│  Overview & Triage · Adaptive State · Knowledge & Memory · Final Report  │
└────────────────────────┬──────────────────────────────▲──────────────────┘
                         │ POST /api/investigate/stream  │ SSE: event: node
                         │ (fetch + ReadableStream)      │      event: complete
                         ▼                              │
┌────────────────────────┬──────────────────────────────┴──────────────────┐
│  FastAPI + SSE  (localhost:8000)                                         │
│  /api/ingest · /api/investigate · /api/investigations/{id}/decision      │
│  /api/memory/trust · dry-run response connectors                         │
└────────────────────────┬─────────────────────────────────────────────────┘
                         │ graph.stream(stream_mode="updates")
                         ▼
┌────────────────────────┴─────────────────────────────────────────────────┐
│  6-Agent LangGraph                                                       │
│  planner → (log_agent ‖ threat_intel_agent) → correlator                 │
│    → [loop < 3 | close_false_positive | response_agent → reporter        │
│       → human_approval (interrupt gate)]                                 │
└────────────────────────┬─────────────────────────────────────────────────┘
                         ▼
┌──────────────────────────────────────────────────────────────────────────┐
│  SQLite + TF-IDF RAG + Entity Trust                                      │
│  SqliteSaver checkpoints · 12-playbook MITRE KB · entity_trust memory    │
│  historical incidents · shift handoff                                    │
└──────────────────────────────────────────────────────────────────────────┘
```

## Key Features

- **Universal `/api/investigate` + `/api/ingest`** — normalize any alert JSON/log, multi-IOC extraction (IPs, domains, users, hosts), prompt-injection sanitization.
- **Live SSE Investigation Trace** — `POST /api/investigate/stream` emits each agent execution (`event: node`) as it happens; the UI shows running/done agent chips, live confidence, checks, MITRE mapping, then one `event: complete` with the full report payload.
- **12-playbook MITRE ATT&CK knowledge base** — TF-IDF retriever over `backend/data/knowledge_base/*.md` (brute force, SQLi, XSS, SSRF, RCE, LFI, privesc, C2 beaconing, scanning, exfiltration, VPN triage, false-positive triage) with source-diverse top-k.
- **Closed-loop `entity_trust` memory** — analyst verdicts (trusted / malicious + notes) persist in SQLite and boost/weaken confidence on future investigations; surfaced in the Learned Trust panel.
- **Governed dry-run response connectors** — `firewall_block`, `identity_containment`, `edr_isolate` drafts (`mode: dry_run`, nothing executed). `APPROVED` → `executed_dry_run`, `REJECTED` → `skipped`.
- **Shift handoff** — LangGraph checkpoints in SQLite; paused investigations resume without repeating completed checks.

## Quick Start

### A) Docker Compose (recommended)

```bash
cp .env.example .env        # optional — defaults run offline with zero keys
docker compose up --build
```

- Frontend → **http://localhost:3000**
- Backend → **http://localhost:8000** (health: `/api/health`)
- SQLite state persists in the `backend_db` volume across restarts.
- Default `LLM_PROVIDER=offline` gives instant deterministic runs. To use a local Ollama model from the container, set `LLM_PROVIDER=ollama` in `.env` (the compose file points `OLLAMA_BASE_URL` at `http://host.docker.internal:11434`).

### B) Local development (Windows / macOS / Linux)

**Backend:**

```powershell
# Windows (PowerShell)
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
$env:LLM_PROVIDER='offline'          # or 'ollama' with a running Ollama app
uvicorn main:app --host 127.0.0.1 --port 8000
```

```bash
# macOS / Linux
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
LLM_PROVIDER=offline uvicorn main:app --host 127.0.0.1 --port 8000
```

**Frontend** (new terminal):

```bash
cd frontend
npm ci
npm run dev          # http://localhost:3000
```

## Tests & Benchmark

All backend suites run offline (`LLM_PROVIDER=offline`) — no keys, no network:

```powershell
# Windows (PowerShell) — from the repo root
$env:LLM_PROVIDER='offline'
backend\venv\Scripts\python.exe backend\test_graph.py            # 4 sample scenarios
backend\venv\Scripts\python.exe backend\test_step3_trust.py      # closed-loop entity trust
backend\venv\Scripts\python.exe backend\test_step4_actions.py    # dry-run response connectors
backend\venv\Scripts\python.exe backend\test_stepA_stream.py     # SSE stream + KB retrieval
```

```bash
# macOS / Linux — from the repo root
export LLM_PROVIDER=offline
backend/venv/bin/python backend/test_graph.py
backend/venv/bin/python backend/test_step3_trust.py
backend/venv/bin/python backend/test_step4_actions.py
backend/venv/bin/python backend/test_stepA_stream.py
```

**Frontend:**

```bash
cd frontend
npm run lint          # zero errors
npm run build         # zero TypeScript/ESLint errors
```

**Benchmark** (writes `backend/eval/results.json`):

```powershell
$env:LLM_PROVIDER='offline'; backend\venv\Scripts\python.exe backend\eval\benchmark.py
```

### Measured results — naive baseline vs CyberMind Lite

| Metric | Baseline | CyberMind Lite |
|---|---|---|
| Repeated checks (4 alerts) | 9 | **0** |
| Duplicate IOC lookups | 9 | **0** |
| Evidence citation support | 0% | **100%** |
| Citation accuracy | 0% | **100%** |
| False positive auto-handled | No | **Yes** (auto-closed < 0.30) |
| VPN hypothesis adaptation | No | **Yes** (pivoted to session check) |
| Avg latency per alert | ~26 ms | ~18.8 s (LLM-assisted graph) |

The baseline performs redundant per-occurrence lookups, tracks no hypotheses, and emits uncited summaries. CyberMind Lite performs each check once, tracks hypotheses with `[E#]` evidence, and cites every report claim against `[KB#]` / `[H#]` context.

## Repository Layout

```
cybermindlite/
├── docker-compose.yml          # backend + frontend + persistent SQLite volume
├── .env.example                # all supported env vars (no real keys)
├── backend/
│   ├── Dockerfile              # python:3.10-slim, uvicorn main:app
│   ├── main.py                 # FastAPI: investigate, stream (SSE), ingest, decisions
│   ├── graph.py                # LangGraph wiring + SqliteSaver checkpoints
│   ├── agents/                 # planner, log_agent, threat_intel, correlator, ...
│   ├── connectors/             # governed dry-run response playbook
│   ├── rag/retriever.py        # local TF-IDF RAG over knowledge_base/*.md
│   ├── data/knowledge_base/    # 12 MITRE playbooks (dynamically loaded)
│   ├── eval/benchmark.py       # baseline vs CyberMind Lite benchmark
│   └── test_*.py               # regression suites
└── frontend/
    ├── Dockerfile              # node:20-alpine multi-stage → port 3000
    └── src/
        ├── app/page.tsx        # SSE stream reader (fetch + ReadableStream)
        └── components/         # 4-tab workspace, live trace, sidebar panels
```

## Safety & Privacy

- **Nothing is ever executed** — response connectors produce audit payloads only (`mode: dry_run`).
- **No secrets in logs or responses** — SSE `event: error` exposes only an exception class name; API keys live only in request memory, never on disk.
- **Local-first** — all state (checkpoints, incident history, trust memory) lives in one SQLite file you control.
