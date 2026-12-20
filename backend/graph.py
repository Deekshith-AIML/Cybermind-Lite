"""LangGraph wiring for CyberMind Lite.

Flow: START -> planner -> (log_agent | threat_intel_agent) -> correlator ->
planner loop, false-positive closure, or response_agent -> reporter ->
human_approval. Agents use deterministic offline fallbacks when no LLM
provider is available, so the full adaptive workflow remains verifiable
offline.
"""

import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph

try:  # Package import when backend is imported as a package.
    from .state import InvestigationState
    from .storage_config import mark_postgres_unreachable, postgres_active, postgres_url
    from .memory.history_store import save_completed_incident
    from .agents.correlator import correlator as _run_correlator
    from .agents.log_agent import log_agent as _run_log_agent
    from .agents.planner import planner_agent as _run_planner_agent
    from .agents.reporter import reporter as _run_reporter
    from .agents.response_agent import response_agent as _run_response_agent
    from .agents.threat_intel import threat_intel_agent as _run_threat_intel_agent
except ImportError:  # Script import with backend/ on sys.path (used in tests).
    from state import InvestigationState
    from storage_config import mark_postgres_unreachable, postgres_active, postgres_url
    from memory.history_store import save_completed_incident
    from agents.correlator import correlator as _run_correlator
    from agents.log_agent import log_agent as _run_log_agent
    from agents.planner import planner_agent as _run_planner_agent
    from agents.reporter import reporter as _run_reporter
    from agents.response_agent import response_agent as _run_response_agent
    from agents.threat_intel import threat_intel_agent as _run_threat_intel_agent


BACKEND_DIR = Path(__file__).resolve().parent
CHECKPOINT_DB_PATH = BACKEND_DIR / "db" / "checkpoints.db"

# Step C: process-wide checkpointer choice, decided once on first build so
# investigations never split across two checkpoint stores.
_checkpointer_lock = threading.Lock()
_checkpointer_choice: str | None = None
_postgres_checkpointer: Any = None
_postgres_pool: Any = None


def _build_checkpointer():
    """Return the process-wide checkpointer: PostgreSQL when reachable, else SQLite.

    PostgreSQL is selected on the first build when POSTGRES_URL is set and
    reachable (tables created via ``PostgresSaver.setup()``); otherwise --
    and on any connection/setup failure -- the original local SQLite saver
    keeps every offline test and demo working exactly as before.
    """
    global _checkpointer_choice, _postgres_checkpointer, _postgres_pool

    if _checkpointer_choice is None:
        with _checkpointer_lock:
            if _checkpointer_choice is None:
                if postgres_active():
                    pool = None
                    try:
                        from langgraph.checkpoint.postgres import PostgresSaver
                        from psycopg_pool import ConnectionPool

                        pool = ConnectionPool(
                            postgres_url(),
                            kwargs={"autocommit": True, "prepare_threshold": 0},
                            min_size=1,
                            max_size=5,
                            timeout=5.0,
                        )
                        saver = PostgresSaver(pool)
                        saver.setup()  # Creates checkpoint tables once.
                    except Exception:
                        mark_postgres_unreachable()
                        if pool is not None:
                            try:
                                pool.close()
                            except Exception:
                                pass
                    else:
                        _postgres_pool = pool
                        _postgres_checkpointer = saver
                        _checkpointer_choice = "postgresql"
                if _checkpointer_choice is None:
                    _checkpointer_choice = "sqlite"

    if _checkpointer_choice == "postgresql":
        return _postgres_checkpointer

    CHECKPOINT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(CHECKPOINT_DB_PATH, check_same_thread=False)
    checkpointer = SqliteSaver(connection)
    checkpointer.setup()
    return checkpointer


def checkpoint_backend() -> str:
    """Checkpoint store in use, for ``GET /api/health``."""
    return _checkpointer_choice or "sqlite"


def _loop_base(loop_count: int) -> int:
    """Return the first shared E-number reserved for one investigation loop."""
    return loop_count * 6 + 1


def _timestamp(sequence: int) -> str:
    start = datetime(2026, 12, 19, tzinfo=timezone.utc)
    return (start + timedelta(seconds=sequence)).isoformat().replace("+00:00", "Z")


def _event(sequence: int, agent: str, action: str, note: str) -> dict[str, Any]:
    return {
        "id": f"E{sequence}",
        "agent": agent,
        "action": action,
        "note": note,
        "timestamp": _timestamp(sequence),
    }


def _used_sequence_ids(state: InvestigationState) -> set[int]:
    used: set[int] = set()
    for key in ("logs_evidence", "threat_intel_evidence", "event_log"):
        for item in state.get(key) or []:
            item_id = item.get("id") if isinstance(item, dict) else None
            if isinstance(item_id, str) and item_id.startswith("E") and item_id[1:].isdigit():
                used.add(int(item_id[1:]))
    return used


def _unchecked_iocs(state: InvestigationState) -> list[str]:
    checked = set(state.get("checked_iocs") or [])
    return [ioc for ioc in (state.get("new_iocs") or []) if ioc not in checked]


def _has_unresolved_vpn_followup(state: InvestigationState) -> bool:
    completed = state.get("completed_checks") or []
    if any(str(check).startswith("vpn_session:") for check in completed):
        return False
    return any(
        "matching VPN session" in str(question)
        for question in (state.get("open_questions") or [])
    )


def _save_completed_incident(state: InvestigationState) -> None:
    """Best-effort historical persistence; graph completion must not fail on DB locks."""
    try:
        save_completed_incident(dict(state))
    except Exception:
        pass


def planner(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Graph node wrapper for the adaptive Planner agent."""
    return _run_planner_agent(state, provider=provider, api_key=api_key)


def log_agent(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Graph node wrapper for the real LogAgent."""
    return _run_log_agent(state, provider=provider, api_key=api_key)


def threat_intel_agent(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Graph node wrapper for the real ThreatIntelAgent."""
    return _run_threat_intel_agent(state, provider=provider, api_key=api_key)


def correlator(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Graph node wrapper for the real Correlator agent."""
    return _run_correlator(state, provider=provider, api_key=api_key)


def response_agent(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Graph node wrapper for the real Response agent."""
    return _run_response_agent(state, provider=provider, api_key=api_key)


def route_after_correlation(state: InvestigationState) -> str:
    """Route to re-planning, false-positive closure, or response/reporter."""
    unchecked = _unchecked_iocs(state)
    if (unchecked or _has_unresolved_vpn_followup(state)) and state.get("loop_count", 0) < 3:
        return "planner"
    if state.get("confidence_score", 0.0) < 0.30:
        return "close_false_positive"
    return "response_agent"


def close_false_positive(state: InvestigationState) -> dict[str, Any]:
    """Close the investigation without producing a report."""
    _save_completed_incident({**state, "status": "CLOSED_FALSE_POSITIVE"})
    return {"status": "CLOSED_FALSE_POSITIVE"}


def reporter(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Graph node wrapper for the real Reporter agent."""
    return _run_reporter(state, provider=provider, api_key=api_key)


def human_approval(state: InvestigationState) -> dict[str, Any]:
    """Apply the analyst decision recorded before this interrupt gate."""
    decision = state.get("human_decision")
    if decision == "APPROVED":
        status = "CLOSED_RESOLVED"
        note = "Analyst approved the report; investigation closed as resolved."
    elif decision == "REJECTED":
        status = "CLOSED_FALSE_POSITIVE"
        note = "Analyst rejected the report; investigation closed as a false positive."
    else:
        status = "NEEDS_REVIEW"
        note = "Human approval node resumed without a recorded decision."

    loop_count = state.get("loop_count", 0) or 0
    sequence = _loop_base(loop_count + 1)
    used_ids = _used_sequence_ids(state)
    while sequence in used_ids:
        sequence += 1
    event = _event(
        sequence,
        "HumanApproval",
        "Recorded analyst decision",
        note,
    )
    if status in {"CLOSED_RESOLVED", "CLOSED_FALSE_POSITIVE"}:
        _save_completed_incident(
            {
                **state,
                "status": status,
                "human_decision": decision,
                "event_log": [*(state.get("event_log") or []), event],
            }
        )
    return {
        "status": status,
        "event_log": [event],
    }


def build_graph(
    provider: str | None = None,
    api_key: str | None = None,
):
    """Build and compile the six-agent graph with dual-backend checkpoints.

    ``provider``/``api_key`` are captured by lightweight wrappers and passed
    through to agents that may call an LLM. Defaults preserve offline
    fallback. Checkpoints live in PostgreSQL when POSTGRES_URL is set and
    reachable, otherwise in the local SQLite file (see ``_build_checkpointer``).
    """
    checkpointer = _build_checkpointer()

    def _planner_node(state: InvestigationState) -> dict[str, Any]:
        return planner(state, provider=provider, api_key=api_key)

    def _log_agent_node(state: InvestigationState) -> dict[str, Any]:
        return log_agent(state, provider=provider, api_key=api_key)

    def _threat_intel_agent_node(state: InvestigationState) -> dict[str, Any]:
        return threat_intel_agent(state, provider=provider, api_key=api_key)

    def _correlator_node(state: InvestigationState) -> dict[str, Any]:
        return correlator(state, provider=provider, api_key=api_key)

    def _response_agent_node(state: InvestigationState) -> dict[str, Any]:
        return response_agent(state, provider=provider, api_key=api_key)

    def _reporter_node(state: InvestigationState) -> dict[str, Any]:
        return reporter(state, provider=provider, api_key=api_key)

    builder = StateGraph(InvestigationState)
    builder.add_node("planner", _planner_node)
    builder.add_node("log_agent", _log_agent_node)
    builder.add_node("threat_intel_agent", _threat_intel_agent_node)
    builder.add_node("correlator", _correlator_node)
    builder.add_node("response_agent", _response_agent_node)
    builder.add_node("close_false_positive", close_false_positive)
    builder.add_node("reporter", _reporter_node)
    builder.add_node("human_approval", human_approval)

    builder.add_edge(START, "planner")
    builder.add_edge("planner", "log_agent")
    builder.add_edge("planner", "threat_intel_agent")
    builder.add_edge("log_agent", "correlator")
    builder.add_edge("threat_intel_agent", "correlator")
    builder.add_conditional_edges(
        "correlator",
        route_after_correlation,
        {
            "planner": "planner",
            "close_false_positive": "close_false_positive",
            "response_agent": "response_agent",
        },
    )
    builder.add_edge("response_agent", "reporter")
    builder.add_edge("reporter", "human_approval")
    builder.add_edge("human_approval", END)
    builder.add_edge("close_false_positive", END)

    return builder.compile(
        checkpointer=checkpointer,
        interrupt_before=["human_approval"],
    )


graph = build_graph()
