"""FastAPI server for CyberMind Lite.

The API starts LangGraph investigations from sample or custom alerts and
resumes checkpointed investigations after an analyst decision. API keys are
passed only to the in-memory graph invocation and are never logged, printed,
returned, or written to disk by this module.
"""

import ipaddress
import json
import sqlite3
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, Literal, Optional

from fastapi import Body, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

try:  # Package import when backend is imported as a package.
    from .connectors import draft_response_actions
    from .graph import build_graph, checkpoint_backend
    from .ingest.normalizer import extract_multi_iocs, normalize_alert, sanitize_untrusted_text
    from .memory.history_store import (
        clear_ingested_alerts,
        ensure_postgres_store,
        get_ingested_alert_payload,
        list_entity_trust,
        list_ingested_alerts,
        memory_backend,
        record_entity_feedback,
        save_ingested_alert,
    )
    from .rag.retriever import rag_backend
    from .state import create_initial_state
    from .storage_config import mark_postgres_unreachable, postgres_url
except ImportError:  # Script import with backend/ on sys.path (uvicorn main:app).
    from connectors import draft_response_actions
    from graph import build_graph, checkpoint_backend
    from ingest.normalizer import extract_multi_iocs, normalize_alert, sanitize_untrusted_text
    from memory.history_store import (
        clear_ingested_alerts,
        ensure_postgres_store,
        get_ingested_alert_payload,
        list_entity_trust,
        list_ingested_alerts,
        memory_backend,
        record_entity_feedback,
        save_ingested_alert,
    )
    from rag.retriever import rag_backend
    from state import create_initial_state
    from storage_config import mark_postgres_unreachable, postgres_url


BACKEND_DIR = Path(__file__).resolve().parent
SAMPLE_ALERTS_DIR = BACKEND_DIR / "data" / "sample_alerts"
CHECKPOINT_DB_PATH = BACKEND_DIR / "db" / "checkpoints.db"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Warm the active storage stack at startup (Step C).

    Best-effort only: ``ensure_postgres_store`` no-ops when POSTGRES_URL is
    unset/unreachable, and TestClient usage without ``with`` skips lifespan
    entirely, so offline tests are unaffected. Qdrant indexing stays lazy
    (first knowledge query).
    """
    try:
        ensure_postgres_store()
    except Exception:
        pass
    yield


app = FastAPI(title="CyberMind Lite API", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_default_graph = None


class InvestigateRequest(BaseModel):
    """Request body for starting an investigation."""

    sample_name: Optional[str] = None
    alert: Optional[Dict[str, Any]] = None
    provider: Optional[str] = None
    api_key: Optional[str] = None

    def __repr__(self) -> str:
        api_key_text = "<redacted>" if self.api_key else None
        alert_text = "<present>" if self.alert else None
        return (
            f"InvestigateRequest(sample_name={self.sample_name!r}, alert={alert_text}, "
            f"provider={self.provider!r}, api_key={api_key_text})"
        )

    __str__ = __repr__


class DecisionRequest(BaseModel):
    """Analyst decision for an investigation paused before human approval."""

    decision: Literal["APPROVED", "REJECTED"]
    analyst_note: Optional[str] = None
    mark_entity_trusted: bool = False


def _get_graph(provider: Optional[str] = None, api_key: Optional[str] = None):
    """Return the shared default graph, or a request-scoped provider graph."""

    global _default_graph
    if provider is None and api_key is None:
        if _default_graph is None:
            _default_graph = build_graph()
        return _default_graph
    return build_graph(provider=provider, api_key=api_key)


def _config(thread_id: str) -> Dict[str, Any]:
    return {"configurable": {"thread_id": thread_id}}


def _load_sample_alert(sample_name: str) -> Dict[str, Any]:
    cleaned = sample_name.strip()
    if cleaned.startswith("live:"):
        # Live alert ingested via POST /api/ingest (e.g. target_app WAF).
        live_id = cleaned[len("live:") :].strip()
        payload = get_ingested_alert_payload(live_id) if live_id else None
        if payload is None:
            raise HTTPException(status_code=404, detail=f"Live alert not found: {live_id}")
        return payload
    filename = Path(cleaned).name
    if not filename:
        raise HTTPException(status_code=400, detail="Invalid sample_name.")
    if not filename.lower().endswith(".json"):
        filename += ".json"

    path = SAMPLE_ALERTS_DIR / filename
    if not path.is_file():
        raise HTTPException(status_code=400, detail=f"Sample alert not found: {filename}")

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Sample alert is not valid JSON.") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Sample alert must be a JSON object.")
    return data


def _resolve_alert(req: InvestigateRequest) -> Dict[str, Any]:
    if req.sample_name and req.sample_name.strip():
        return _load_sample_alert(req.sample_name)
    if req.alert:
        return dict(req.alert)
    raise HTTPException(
        status_code=400,
        detail="Provide a valid sample_name or a non-empty alert object.",
    )


def _adaptive_fields(values: Dict[str, Any]) -> Dict[str, Any]:
    """Return Phase 1/2 adaptive-state fields with safe empty defaults."""
    return {
        "hypotheses": values.get("hypotheses") or [],
        "completed_checks": values.get("completed_checks") or [],
        "decision_history": values.get("decision_history") or [],
        "open_questions": values.get("open_questions") or [],
        "kb_references": values.get("kb_references") or [],
        "historical_incidents": values.get("historical_incidents") or [],
        "entity_trust_matches": values.get("entity_trust_matches") or [],
    }


def _primary_trust_entities(
    values: Dict[str, Any], *, malicious_only: bool = False
) -> list[tuple[str, str]]:
    alert = values.get("alert") or {}
    extracted = alert.get("extracted_iocs")
    if not isinstance(extracted, dict):
        text = "\n".join(
            str(part)
            for part in [
                alert.get("summary"),
                *(alert.get("related_logs") or []),
            ]
            if part
        )
        extracted = extract_multi_iocs(text)

    destination_ip = str(alert.get("destination_ip") or alert.get("dst_ip") or "")
    ips: list[str] = []

    def add_ip(value: Any) -> None:
        ip = str(value or "").strip()
        if not ip or ip == destination_ip or ip in ips:
            return
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            # checked_iocs may contain hostnames; they belong to domain trust.
            return
        ips.append(ip)

    add_ip(alert.get("source_ip") or alert.get("src_ip"))
    for ip in values.get("checked_iocs") or []:
        add_ip(ip)
    for ip in extracted.get("ips") or []:
        add_ip(ip)

    if malicious_only:
        if ips:
            return [("ip", ips[0])]
        if extracted.get("domains"):
            return [("domain", str(extracted["domains"][0]))]
        if extracted.get("hashes"):
            return [("hash", str(extracted["hashes"][0]))]
        return []

    entities: list[tuple[str, str]] = [("ip", ip) for ip in ips]
    if extracted.get("domains"):
        entities.append(("domain", str(extracted["domains"][0])))
    if extracted.get("hashes"):
        entities.append(("hash", str(extracted["hashes"][0])))
    if extracted.get("users"):
        entities.append(("user", str(extracted["users"][0])))
    return entities


def _record_decision_trust(
    values: Dict[str, Any], req: DecisionRequest, thread_id: str
) -> list[Dict[str, Any]]:
    note = sanitize_untrusted_text(req.analyst_note or "")[:500]

    if req.decision == "REJECTED" or req.mark_entity_trusted:
        trust_status = "trusted"
        entities = _primary_trust_entities(values)
        reason = note or (
            "Analyst rejected this investigation as a false positive."
            if req.decision == "REJECTED"
            else "Analyst marked entity trusted."
        )
    elif req.decision == "APPROVED" and note:
        trust_status = "malicious"
        entities = _primary_trust_entities(values, malicious_only=True)
        reason = note
    else:
        return []

    recorded: list[Dict[str, Any]] = []
    for entity_type, entity_value in entities:
        try:
            record_entity_feedback(
                entity_type=entity_type,
                entity_value=entity_value,
                trust_status=trust_status,
                reason=reason,
                thread_id=thread_id,
            )
            recorded.append(
                {
                    "entity_type": entity_type,
                    "entity_value": entity_value,
                    "trust_status": trust_status,
                    "reason": reason,
                    "source_thread_id": thread_id,
                }
            )
        except Exception:
            continue
    return recorded


def _investigation_response(values: Dict[str, Any], snapshot, thread_id: str) -> Dict[str, Any]:
    """Build the shared investigate/ingest response shape."""
    adaptive_fields = _adaptive_fields(values)
    return {
        "thread_id": thread_id,
        "status": values.get("status"),
        "confidence_score": values.get("confidence_score", 0.0),
        "loop_count": values.get("loop_count", 0),
        "checked_iocs": values.get("checked_iocs", []),
        "new_iocs": values.get("new_iocs", []),
        "logs_evidence": values.get("logs_evidence", []),
        "threat_intel_evidence": values.get("threat_intel_evidence", []),
        "event_log": values.get("event_log", []),
        "hypotheses": adaptive_fields["hypotheses"],
        "completed_checks": adaptive_fields["completed_checks"],
        "decision_history": adaptive_fields["decision_history"],
        "open_questions": adaptive_fields["open_questions"],
        "kb_references": adaptive_fields["kb_references"],
        "historical_incidents": adaptive_fields["historical_incidents"],
        "entity_trust_matches": adaptive_fields["entity_trust_matches"],
        "mitre_techniques": values.get("mitre_techniques") or [],
        "proposed_actions": draft_response_actions(values),
        "recommendations": values.get("recommendations", []),
        "final_report": values.get("final_report"),
        "needs_approval": "human_approval" in (snapshot.next or ()),
    }


def _snapshot_or_404(compiled_graph, thread_id: str):
    snapshot = compiled_graph.get_state(_config(thread_id))
    if not snapshot.values:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return snapshot


def _sample_summary(alert: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "alert_id": alert.get("alert_id"),
        "event_type": alert.get("event_type"),
        "severity": alert.get("severity"),
        "source_ip": alert.get("source_ip"),
        "destination_host": alert.get("destination_host"),
        "timestamp": alert.get("timestamp"),
        "attempts": alert.get("attempts"),
    }


def _saved_thread_ids(limit: int = 50) -> list[str]:
    """Return distinct checkpoint thread IDs, most recently updated first."""
    _get_graph()  # Ensures the checkpointer tables/file exist.
    if checkpoint_backend() == "postgresql":
        # uuid6 checkpoint IDs sort chronologically as text, so MAX() gives
        # the same "most recently updated first" order as the SQLite path.
        url = postgres_url()
        if not url:
            return []
        try:
            import psycopg

            with psycopg.connect(url, connect_timeout=5) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT thread_id
                        FROM checkpoints
                        WHERE checkpoint_ns = ''
                        GROUP BY thread_id
                        ORDER BY MAX(checkpoint_id) DESC
                        LIMIT %s
                        """,
                        (limit,),
                    )
                    rows = cursor.fetchall()
            return [str(row[0]) for row in rows]
        except Exception:
            mark_postgres_unreachable()
            return []
    if not CHECKPOINT_DB_PATH.is_file():
        return []

    connection = sqlite3.connect(
        f"file:{CHECKPOINT_DB_PATH.as_posix()}?mode=ro",
        uri=True,
        check_same_thread=False,
    )
    try:
        rows = connection.execute(
            """
            SELECT thread_id
            FROM checkpoints
            WHERE checkpoint_ns = ''
            GROUP BY thread_id
            ORDER BY MAX(rowid) DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        connection.close()
    return [str(row[0]) for row in rows]


def _saved_case_summary(thread_id: str, values: Dict[str, Any], needs_approval: bool) -> Dict[str, Any]:
    alert = values.get("alert") or {}
    event_type = str(alert.get("event_type") or "unknown_event")
    destination = str(alert.get("destination_host") or alert.get("destination_ip") or "unknown destination")
    alert_title = str(
        alert.get("alert_id")
        or f"{event_type.replace('_', ' ')} on {destination}"
    )
    return {
        "thread_id": thread_id,
        "alert_title": alert_title,
        "event_type": event_type,
        "status": values.get("status"),
        "confidence_score": values.get("confidence_score", 0.0),
        "loop_count": values.get("loop_count", 0),
        "needs_approval": needs_approval,
        "completed_checks_count": len(values.get("completed_checks") or []),
    }


@app.get("/api/health")
def health() -> Dict[str, str]:
    # Probes are cached in storage_config, so repeated health checks are cheap.
    return {
        "status": "ok",
        "memory_backend": memory_backend(),
        "rag_backend": rag_backend(),
        "checkpoint_backend": checkpoint_backend(),
    }


@app.get("/api/alerts")
def list_alerts() -> list[Dict[str, Any]]:
    items: list[Dict[str, Any]] = []
    for path in sorted(SAMPLE_ALERTS_DIR.glob("*.json")):
        try:
            alert = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            items.append({"filename": path.name, "source": "sample", "error": "Invalid JSON"})
            continue
        if not isinstance(alert, dict):
            items.append(
                {"filename": path.name, "source": "sample", "error": "Alert JSON must be an object"}
            )
            continue
        items.append(
            {
                "filename": path.name,
                "source": "sample",
                "alert": alert,
                "summary": _sample_summary(alert),
            }
        )
    # Live alerts ingested via POST /api/ingest (newest first, after samples).
    for row in list_ingested_alerts():
        payload = row.get("payload") or {}
        items.append(
            {
                "filename": f"live:{row.get('id')}",
                "source": "live",
                "id": row.get("id"),
                "title": row.get("title"),
                "severity": row.get("severity"),
                "src_ip": row.get("src_ip"),
                "dst_host": row.get("dst_host"),
                "event_type": row.get("event_type"),
                "user": row.get("user"),
                "url": row.get("url"),
                "raw_log": row.get("raw_log"),
                "source_tool": row.get("source_tool"),
                "timestamp": row.get("timestamp"),
                "alert": payload,
                "summary": _sample_summary(payload) if payload else {},
            }
        )
    return items


@app.delete("/api/alerts/live")
def clear_live_alerts() -> Dict[str, Any]:
    """Remove every live ingested alert (demo cleanup before presentations)."""
    return {"cleared": clear_ingested_alerts()}


@app.post("/api/investigate")
def investigate(req: InvestigateRequest) -> Dict[str, Any]:
    alert_data = _resolve_alert(req)
    investigation_id = f"INV-{uuid.uuid4().hex[:8].upper()}"
    thread_id = f"thread-{uuid.uuid4().hex}"
    config = _config(thread_id)

    compiled_graph = _get_graph(provider=req.provider, api_key=req.api_key)
    initial_state = create_initial_state(investigation_id, alert_data)
    compiled_graph.invoke(initial_state, config)
    snapshot = _snapshot_or_404(compiled_graph, thread_id)
    return _investigation_response(snapshot.values, snapshot, thread_id)


def _stream_node_message(node: str, update: Dict[str, Any]) -> str:
    """Build a concise, sanitized summary of one streamed node execution."""

    def last_item(key: str) -> Optional[Dict[str, Any]]:
        items = update.get(key) or []
        if isinstance(items, list) and items and isinstance(items[-1], dict):
            return items[-1]
        return None

    if node == "planner":
        decision = last_item("decision_history")
        if decision:
            message = str(decision.get("reason") or "Investigation plan updated.")
        else:
            message = f"Planned {len(update.get('pending_tasks') or [])} task(s)."
    elif node == "log_agent":
        item = last_item("logs_evidence")
        message = f"Log evidence: {item.get('finding')}" if item else "Log review complete."
    elif node == "threat_intel_agent":
        item = last_item("threat_intel_evidence")
        message = f"Threat intel: {item.get('finding')}" if item else "Threat intel check complete."
    elif node == "correlator":
        confidence = float(update.get("confidence_score") or 0.0)
        techniques = [str(item) for item in update.get("mitre_techniques") or []]
        message = f"Correlated evidence; confidence {confidence:.2f}."
        if techniques:
            message += f" MITRE: {', '.join(techniques)}."
    elif node == "response_agent":
        message = f"Drafted {len(update.get('recommendations') or [])} recommendation(s)."
    elif node == "reporter":
        message = "Drafted the final XAI report for analyst review."
    elif node == "close_false_positive":
        message = "Confidence below 0.30; closed as a false positive."
    elif node == "human_approval":
        message = "Analyst decision applied."
    else:
        message = f"{node} completed."
    return sanitize_untrusted_text(message)[:300]


@app.post("/api/investigate/stream")
def investigate_stream(req: InvestigateRequest) -> StreamingResponse:
    """Stream LangGraph node executions as SSE, then the final payload.

    Emits ``event: node`` per agent execution, then one ``event: complete``
    carrying the exact same shape as ``POST /api/investigate``. Failures emit
    ``event: error`` with only the exception class name — never provider
    configuration or API keys.
    """
    alert_data = _resolve_alert(req)
    investigation_id = f"INV-{uuid.uuid4().hex[:8].upper()}"
    thread_id = f"thread-{uuid.uuid4().hex}"
    config = _config(thread_id)
    compiled_graph = _get_graph(provider=req.provider, api_key=req.api_key)

    def sse_event(name: str, data: Dict[str, Any]) -> str:
        return (
            f"event: {name}\n"
            f"data: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"
        )

    def generate():
        try:
            initial_state = create_initial_state(investigation_id, alert_data)
            step = 0
            for chunk in compiled_graph.stream(
                initial_state, config, stream_mode="updates"
            ):
                if not isinstance(chunk, dict):
                    continue
                for node, update in chunk.items():
                    if str(node).startswith("__") or not isinstance(update, dict):
                        continue
                    step += 1
                    snapshot = _snapshot_or_404(compiled_graph, thread_id)
                    values = snapshot.values or {}
                    yield sse_event(
                        "node",
                        {
                            "node": str(node),
                            "step": step,
                            "message": _stream_node_message(str(node), update),
                            "completed_checks": values.get("completed_checks") or [],
                            "hypotheses_count": len(values.get("hypotheses") or []),
                            "confidence_score": float(
                                values.get("confidence_score") or 0.0
                            ),
                            "mitre_techniques": values.get("mitre_techniques") or [],
                        },
                    )

            snapshot = _snapshot_or_404(compiled_graph, thread_id)
            yield sse_event(
                "complete",
                _investigation_response(snapshot.values, snapshot, thread_id),
            )
        except Exception as exc:  # noqa: BLE001 - stream must fail closed.
            # Only the exception class is exposed; keys/provider config never leak.
            yield sse_event(
                "error",
                {
                    "detail": "Investigation stream failed.",
                    "error": type(exc).__name__,
                },
            )

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/ingest")
def ingest_alert(payload: Any = Body(...)) -> Dict[str, Any]:
    """Normalize an arbitrary alert/raw log and run the full investigation graph."""
    raw_for_store: str | None = None
    if isinstance(payload, str):
        if not payload.strip():
            raise HTTPException(status_code=400, detail="Empty ingest payload.")
        raw_for_store = payload
        alert_data = normalize_alert(payload)
    elif isinstance(payload, dict):
        if not payload:
            raise HTTPException(status_code=400, detail="Empty ingest payload.")
        raw_log = payload.get("raw_log") or payload.get("raw") or payload.get("log_line")
        raw_for_store = raw_log if isinstance(raw_log, str) and raw_log.strip() else None
        alert_data = normalize_alert(raw_log if isinstance(raw_log, str) and raw_log.strip() else payload)
    else:
        raise HTTPException(status_code=400, detail="Ingest payload must be an object or raw log text.")

    # Persist for the sidebar's live-alert list; never fail the ingest on this.
    live_alert_id: str | None = None
    dst_hint: str | None = None
    if isinstance(payload, dict):
        dst_hint = payload.get("dst_host") or payload.get("destination_host")
    try:
        live_alert_id = save_ingested_alert(alert_data, raw_for_store, dst_hint)
    except Exception:
        live_alert_id = None

    investigation_id = f"INV-{uuid.uuid4().hex[:8].upper()}"
    thread_id = f"thread-{uuid.uuid4().hex}"
    config = _config(thread_id)

    # Ingest intentionally uses the server-configured/default provider path.
    # Untrusted payload fields are never treated as provider credentials.
    compiled_graph = _get_graph()
    initial_state = create_initial_state(investigation_id, alert_data)
    compiled_graph.invoke(initial_state, config)
    snapshot = _snapshot_or_404(compiled_graph, thread_id)

    response = _investigation_response(snapshot.values, snapshot, thread_id)
    response["alert_id"] = alert_data.get("id")
    response["live_alert_id"] = live_alert_id or alert_data.get("id")
    response["auto_investigate"] = True
    response["source_tool"] = alert_data.get("source_tool")
    response["extracted_iocs"] = alert_data.get("extracted_iocs") or {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "users": [],
    }
    return response


@app.get("/api/memory/trust")
def get_entity_trust() -> list[Dict[str, Any]]:
    return list_entity_trust()


@app.get("/api/investigations")
def list_investigations() -> list[Dict[str, Any]]:
    compiled_graph = _get_graph()
    cases: list[Dict[str, Any]] = []
    for thread_id in _saved_thread_ids():
        try:
            snapshot = compiled_graph.get_state(_config(thread_id))
        except Exception:
            continue
        values = snapshot.values or {}
        if not values:
            continue
        cases.append(
            _saved_case_summary(
                thread_id,
                values,
                "human_approval" in (snapshot.next or ()),
            )
        )
    return cases


@app.get("/api/investigations/{thread_id}")
def get_investigation(thread_id: str) -> Dict[str, Any]:
    compiled_graph = _get_graph()
    snapshot = _snapshot_or_404(compiled_graph, thread_id)
    return {
        **snapshot.values,
        **_adaptive_fields(snapshot.values),
        "mitre_techniques": snapshot.values.get("mitre_techniques") or [],
        "proposed_actions": draft_response_actions(snapshot.values),
        "needs_approval": "human_approval" in (snapshot.next or ()),
    }


@app.post("/api/investigations/{thread_id}/decision")
def submit_decision(thread_id: str, req: DecisionRequest) -> Dict[str, Any]:
    compiled_graph = _get_graph()
    config = _config(thread_id)
    snapshot = _snapshot_or_404(compiled_graph, thread_id)

    if "human_approval" not in (snapshot.next or ()):
        raise HTTPException(
            status_code=400,
            detail="Investigation is not paused at human approval.",
        )

    compiled_graph.update_state(config, {"human_decision": req.decision})
    compiled_graph.invoke(None, config)
    final_snapshot = _snapshot_or_404(compiled_graph, thread_id)
    values = final_snapshot.values
    adaptive_fields = _adaptive_fields(values)
    entity_trust_recorded = _record_decision_trust(values, req, thread_id)
    analyst_note = sanitize_untrusted_text(req.analyst_note or "")[:500] or None

    # Governed dry-run actions: approval executes them in dry-run mode only;
    # rejection skips them. No OS command or network call is ever made.
    proposed_actions = draft_response_actions(values)
    for action in proposed_actions:
        if req.decision == "APPROVED":
            if action.get("status") == "pending_approval":
                action["status"] = "executed_dry_run"
        else:
            action["status"] = "skipped"

    return {
        "thread_id": thread_id,
        "status": values.get("status"),
        "confidence_score": values.get("confidence_score", 0.0),
        "event_log": values.get("event_log", []),
        "hypotheses": adaptive_fields["hypotheses"],
        "completed_checks": adaptive_fields["completed_checks"],
        "decision_history": adaptive_fields["decision_history"],
        "open_questions": adaptive_fields["open_questions"],
        "kb_references": adaptive_fields["kb_references"],
        "historical_incidents": adaptive_fields["historical_incidents"],
        "entity_trust_matches": adaptive_fields["entity_trust_matches"],
        "mitre_techniques": values.get("mitre_techniques") or [],
        "proposed_actions": proposed_actions,
        "recommendations": values.get("recommendations", []),
        "final_report": values.get("final_report"),
        "human_decision": values.get("human_decision"),
        "analyst_note": analyst_note,
        "entity_trust_recorded": entity_trust_recorded,
    }
