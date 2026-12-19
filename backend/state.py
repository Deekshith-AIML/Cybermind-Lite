"""Adaptive investigation state and reducers for LangGraph.

Parallel agents return partial updates to their own evidence fields rather than
mutating shared state. LangGraph applies reducers at superstep boundaries;
reducers merge updates, not provide locks or atomic IOC work reservations.
"""

import operator
from typing import Annotated, Any, Dict, List, Literal, Optional

from typing_extensions import TypedDict


def dedup_add(
    existing: Optional[List[str]], new: Optional[List[str]]
) -> List[str]:
    """Merge IOC lists in order without duplicates or input mutation."""
    return list(dict.fromkeys((existing or []) + (new or [])))


def merge_hypotheses(
    existing: Optional[List[Any]], new: Optional[List[Any]]
) -> List[Any]:
    """Merge hypothesis dicts by ID, preserving order and latest updates.

    Planner/correlator updates return a full dict for an existing hypothesis;
    this reducer replaces that ID in place instead of appending a duplicate.
    New hypothesis IDs are appended. Legacy string hypotheses are preserved
    as-is for backward-compatible checkpoint reads.
    """
    merged: List[Any] = []
    positions: Dict[str, int] = {}
    for item in list(existing or []) + list(new or []):
        if isinstance(item, dict):
            hypothesis_id = item.get("id")
            copied = dict(item)
            for key in ("supporting_evidence", "weakening_evidence"):
                value = copied.get(key)
                if isinstance(value, list):
                    copied[key] = list(value)
            if isinstance(hypothesis_id, str) and hypothesis_id in positions:
                merged[positions[hypothesis_id]] = copied
                continue
            if isinstance(hypothesis_id, str):
                positions[hypothesis_id] = len(merged)
            merged.append(copied)
        else:
            merged.append(item)
    return merged


class TaskItem(TypedDict):
    """A planner-assigned task with an optional IOC target."""

    task_id: str
    assigned_to: str
    action: str
    target_ioc: Optional[str]


class EvidenceItem(TypedDict):
    """A concise finding whose ID supports final-report citations."""

    id: str
    agent: str
    category: Literal["log", "threat_intel", "correlation"]
    finding: str
    timestamp: str


class EventLogItem(TypedDict):
    """An attributable investigation action for the XAI audit trail."""

    id: str
    agent: str
    action: str
    note: str
    timestamp: str


class HypothesisItem(TypedDict):
    """A falsifiable investigation hypothesis with supporting/weakening evidence."""

    id: str
    statement: str
    status: Literal["active", "weakened", "supported", "refuted"]
    confidence: float
    supporting_evidence: List[str]
    weakening_evidence: List[str]


class DecisionItem(TypedDict):
    """A planner/correlator/response decision and its rationale."""

    step: int
    agent: str
    reason: str
    next_action: str


class InvestigationState(TypedDict):
    """Shared state; nodes return only changed fields, using list deltas.

    TypedDict describes structure, not runtime validation. The graph enforces
    the three-loop cap, confidence bounds, and single-writer control fields.
    """

    # Core Identity & Control
    investigation_id: str
    version: int
    status: Literal[
        "OPEN",
        "IN_PROGRESS",
        "NEEDS_REVIEW",
        "CLOSED_FALSE_POSITIVE",
        "CLOSED_RESOLVED",
    ]
    loop_count: int

    # Input Alert (Step 1)
    alert: Dict[str, Any]

    # Planner Scope (Step 2)
    pending_tasks: List[TaskItem]
    # Merge by hypothesis ID so correlator updates replace (not duplicate) H1.
    hypotheses: Annotated[List[HypothesisItem], merge_hypotheses]
    # Append-only, deduplicated record of checks that must not be repeated.
    completed_checks: Annotated[List[str], dedup_add]
    # Append-only rationale trail for planner/correlator/response pivots.
    decision_history: Annotated[List[DecisionItem], operator.add]
    # Replaced by the current single writer (planner/correlator) as questions
    # are added when discovered and removed when follow-up checks complete.
    open_questions: List[str]

    # Parallel Investigation Scope (Step 3)
    # Separate agent-owned channels avoid overwrites; downstream nodes read
    # completed evidence after LangGraph's parallel superstep barrier.
    logs_evidence: Annotated[List[EvidenceItem], operator.add]
    threat_intel_evidence: Annotated[List[EvidenceItem], operator.add]

    # IOC Tracking (Prevents duplicate Threat Intel API calls across loops)
    # Unique histories support checking membership before subsequent lookups.
    # They do not atomically reserve an IOC: the graph must assign one lookup
    # owner, or use external atomic claims for concurrent workers/retries.
    new_iocs: Annotated[List[str], dedup_add]
    checked_iocs: Annotated[List[str], dedup_add]

    # Correlation & XAI Audit Trail (Step 4)
    confidence_score: float
    # Append each agent's new events without replacing earlier audit entries.
    event_log: Annotated[List[EventLogItem], operator.add]
    # Local RAG and historical-memory context retrieved by the correlator.
    kb_references: List[Dict[str, Any]]
    historical_incidents: List[Dict[str, Any]]
    mitre_techniques: List[str]
    entity_trust_matches: List[Dict[str, Any]]

    # Final Output & Human-in-the-Loop Gate (Step 5)
    recommendations: List[str]
    final_report: Optional[str]
    human_decision: Optional[Literal["APPROVED", "REJECTED"]]


def create_initial_state(
    investigation_id: str, alert: Dict[str, Any]
) -> InvestigationState:
    """Create a new investigation with fresh lists and a shallow alert copy."""
    return {
        "investigation_id": investigation_id,
        "version": 1,
        "status": "OPEN",
        "loop_count": 0,
        "alert": dict(alert),
        "pending_tasks": [],
        "hypotheses": [],
        "completed_checks": [],
        "decision_history": [],
        "open_questions": [],
        "logs_evidence": [],
        "threat_intel_evidence": [],
        "new_iocs": [],
        "checked_iocs": [],
        "confidence_score": 0.0,
        "event_log": [],
        "kb_references": [],
        "historical_incidents": [],
        "mitre_techniques": [],
        "entity_trust_matches": [],
        "recommendations": [],
        "final_report": None,
        "human_decision": None,
    }
