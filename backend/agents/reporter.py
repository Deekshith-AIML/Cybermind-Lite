"""Reporter agent for CyberMind Lite.

The reporter collects merged evidence IDs, drafts a structured XAI report,
provides concrete recommendations, sets ``NEEDS_REVIEW``, and returns only
reporter-scoped partial updates.
"""

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any

try:  # Package import when backend is imported as a package.
    from ..llm_factory import get_llm
    from ..state import InvestigationState
except ImportError:  # Script import with backend/ on sys.path (used in tests).
    from llm_factory import get_llm
    from state import InvestigationState


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _used_evidence_ids(state: InvestigationState) -> set[int]:
    used: set[int] = set()
    for key in ("logs_evidence", "threat_intel_evidence", "event_log"):
        for item in state.get(key) or []:
            item_id = item.get("id") if isinstance(item, dict) else None
            if isinstance(item_id, str) and item_id.startswith("E") and item_id[1:].isdigit():
                used.add(int(item_id[1:]))
    return used


def _next_event_id(state: InvestigationState) -> str:
    used = _used_evidence_ids(state)
    sequence = (max(used) + 1) if used else 1
    return f"E{sequence}"


def _is_private_ip(value: Any) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_private
    except ValueError:
        return False


def _public_iocs(state: InvestigationState) -> list[str]:
    candidates: list[str] = []
    for value in [
        *(state.get("checked_iocs") or []),
        *(state.get("new_iocs") or []),
        (state.get("alert") or {}).get("source_ip"),
    ]:
        if value and str(value) not in candidates and not _is_private_ip(value):
            candidates.append(str(value))
    return candidates


def _recommendations(state: InvestigationState) -> list[str]:
    existing = [
        str(item).strip()
        for item in (state.get("recommendations") or [])
        if isinstance(item, str) and str(item).strip()
    ]
    if len(existing) >= 2:
        return existing[:4]

    alert = state.get("alert") or {}
    confidence = float(state.get("confidence_score", 0.0) or 0.0)
    destination = alert.get("destination_host") or alert.get("destination_ip") or "the affected host"
    source_ip = alert.get("source_ip")
    public_iocs = _public_iocs(state)
    checked = set(state.get("checked_iocs") or [])
    unchecked = [ioc for ioc in (state.get("new_iocs") or []) if ioc not in checked]
    event_type = str(alert.get("event_type") or "").lower()
    username = alert.get("username")

    recommendations: list[str] = []
    if confidence < 0.30:
        recommendations.append(
            f"Validate the {source_ip} activity with the service owner and change records before closing as benign."
        )
        recommendations.append(
            "Document the approved internal automation and tune the detection rule for known admin scripts."
        )
        recommendations.append(
            f"Monitor {destination} for repeated failures and alert only if the pattern changes."
        )
        return recommendations[:4]

    recommendations.append(f"Isolate or tightly restrict {destination} pending forensic review.")
    if public_iocs:
        recommendations.append(
            f"Block {', '.join(public_iocs)} at the perimeter and monitor for retries."
        )
    if unchecked:
        recommendations.append(
            f"Prioritize threat-intelligence checks for unchecked IOC(s): {', '.join(unchecked)}."
        )
    if username or "ssh" in event_type or "login" in event_type:
        account_text = f" for {username}" if username else ""
        recommendations.append(
            f"Disable compromised credentials{account_text} and rotate SSH keys and related secrets."
        )
    elif "sql" in event_type or "injection" in event_type:
        recommendations.append(
            "Patch the vulnerable request handling, enforce parameterized queries, and review WAF rules."
        )
    if len(recommendations) < 4:
        recommendations.append(
            "Preserve host, authentication, network, and application logs for follow-up hunting."
        )
    return recommendations[:4]


def _risk_label(confidence: float) -> str:
    if confidence >= 0.80:
        return "High"
    if confidence >= 0.50:
        return "Moderate"
    if confidence >= 0.30:
        return "Elevated"
    return "Low"


def _hypothesis_lines(state: InvestigationState) -> str:
    hypotheses = [item for item in (state.get("hypotheses") or []) if isinstance(item, dict)]
    if not hypotheses:
        return "- No hypotheses were recorded."
    lines: list[str] = []
    for item in hypotheses:
        supporting = ", ".join(
            f"[{evidence_id}]" for evidence_id in item.get("supporting_evidence", []) or []
        ) or "none"
        weakening = ", ".join(
            f"[{evidence_id}]" for evidence_id in item.get("weakening_evidence", []) or []
        ) or "none"
        confidence = float(item.get("confidence", 0.0) or 0.0)
        lines.append(
            f"- [{item.get('id', 'H?')}] {item.get('statement', '')} "
            f"(status: {item.get('status', 'active')}; confidence: {confidence:.2f}); "
            f"supporting: {supporting}; weakening: {weakening}"
        )
    return "\n".join(lines)


def _completed_check_lines(state: InvestigationState) -> str:
    checks = [str(item) for item in (state.get("completed_checks") or []) if str(item)]
    if not checks:
        return "- No completed checks were recorded."
    return "\n".join(f"- {check}" for check in checks)


def _open_question_lines(state: InvestigationState) -> str:
    questions = [str(item) for item in (state.get("open_questions") or []) if str(item)]
    if not questions:
        return "- No remaining uncertainty was recorded."
    return "\n".join(f"- {question}" for question in questions)


def _knowledge_context_lines(state: InvestigationState) -> str:
    kb_references = [
        item for item in (state.get("kb_references") or []) if isinstance(item, dict)
    ]
    historical_incidents = [
        item
        for item in (state.get("historical_incidents") or [])
        if isinstance(item, dict)
    ]

    lines: list[str] = []
    if kb_references:
        lines.append("Knowledge references:")
        for item in kb_references:
            lines.append(
                f"- [{item.get('id')}] {item.get('title', 'Untitled')} "
                f"({item.get('source', 'unknown')}): {item.get('snippet', '')}"
            )
    else:
        lines.append("Knowledge references: none retrieved.")

    if historical_incidents:
        lines.append("Historical incidents:")
        for item in historical_incidents:
            lines.append(
                f"- [{item.get('id')}] {item.get('title', 'Untitled')} "
                f"(outcome: {item.get('outcome', 'unknown')}; resolving check: "
                f"{item.get('resolving_check', 'unknown')}): {item.get('summary', '')}"
            )
    else:
        lines.append("Historical incidents: none retrieved.")

    trust_matches = [
        item
        for item in (state.get("entity_trust_matches") or [])
        if isinstance(item, dict)
    ]
    if trust_matches:
        lines.append("Learned entity trust:")
        for item in trust_matches:
            lines.append(
                f"- [{item.get('entity_type')}] {item.get('entity_value')} "
                f"({item.get('trust_status')}): {item.get('reason') or 'analyst feedback'}"
            )
    else:
        lines.append("Learned entity trust: none retrieved.")

    lines.append(
        "Historical cases guide the check but do not override current evidence."
    )
    return "\n".join(lines)


def _plain_summary(state: InvestigationState) -> str:
    """Short plain-English summary (what / risk / next) for the report body.

    Recommendations are returned separately in state and rendered once by
    the UI, so the report body must not duplicate them as a numbered list.
    """
    alert = state.get("alert") or {}
    confidence = float(state.get("confidence_score", 0.0) or 0.0)
    percent = int(round(confidence * 100))
    event = str(alert.get("event_type") or "suspicious activity").replace("_", " ").strip()
    event_sentence = (event[:1].upper() + event[1:]) if event else "Suspicious activity"
    source_ip = alert.get("source_ip") or "an unknown source"
    destination = (
        alert.get("destination_host") or alert.get("destination_ip") or "the target host"
    )
    what = f"{event_sentence} was detected from {source_ip} targeting {destination}."
    risk = f"The confidence is {percent}% ({_risk_label(confidence).lower()} risk)."
    if confidence < 0.30:
        nxt = "This looks like a false positive, so it can be closed without taking action."
    else:
        nxt = (
            "An analyst needs to review the evidence next; any response actions are "
            "drafted in dry-run mode and nothing is executed yet."
        )
    return f"{what} {risk} {nxt}"


def _fallback_report(
    state: InvestigationState,
    evidence_items: list[dict[str, Any]],
    recommendations: list[str],
) -> str:
    alert = state.get("alert") or {}
    confidence = float(state.get("confidence_score", 0.0) or 0.0)
    source_ip = alert.get("source_ip", "unknown source")
    destination = alert.get("destination_host") or alert.get("destination_ip") or "unknown destination"
    event_type = str(alert.get("event_type") or "unknown event").replace("_", " ")
    risk_label = _risk_label(confidence)

    if evidence_items:
        evidence_lines = "\n".join(
            f"- [{item.get('id')}] {item.get('agent', 'unknown')} "
            f"({item.get('category', 'unknown')}): {item.get('finding', '')}"
            for item in evidence_items
        )
    else:
        evidence_lines = "- No evidence items were recorded."

    return (
        f"CyberMind Lite Incident Report - {state.get('investigation_id', 'unknown')}\n\n"
        "Executive Summary\n"
        f"{event_type} activity from {source_ip} against {destination} produced "
        f"{risk_label.lower()} confidence ({confidence:.2f}) after correlating log and threat-intelligence evidence.\n\n"
        "Summary\n"
        f"{_plain_summary(state)}\n\n"
        "Evidence & Citations\n"
        f"{evidence_lines}\n\n"
        "Hypothesis Assessment\n"
        f"{_hypothesis_lines(state)}\n\n"
        "Completed Checks\n"
        f"{_completed_check_lines(state)}\n\n"
        "Remaining Uncertainty\n"
        f"{_open_question_lines(state)}\n\n"
        "Knowledge & Historical Context\n"
        f"{_knowledge_context_lines(state)}\n\n"
        "Risk Score\n"
        f"{confidence:.2f} ({risk_label})\n"
        f"MITRE ATT&CK techniques: {', '.join(str(item) for item in (state.get('mitre_techniques') or [])) or 'none'}"
    )


def _llm_report(prompt: str, provider: str | None, api_key: str | None) -> str | None:
    """Return a validated LLM report, or None for deterministic fallback."""
    try:
        response = get_llm(provider=provider, api_key=api_key).invoke(prompt)
        content = getattr(response, "content", response)
        if isinstance(content, list):
            parts: list[str] = []
            for part in content:
                if isinstance(part, dict):
                    parts.append(str(part.get("text", "")))
                else:
                    parts.append(str(part))
            content = "".join(parts)
        report = str(content).strip()
        return report or None
    except Exception:
        # Offline demo safety: missing Ollama, missing cloud keys, provider
        # errors, and network failures must never crash the agent.
        return None


def _report_is_complete(
    report: str,
    evidence_items: list[dict[str, Any]],
    kb_references: list[dict[str, Any]] | None = None,
    historical_incidents: list[dict[str, Any]] | None = None,
) -> bool:
    required_sections = [
        "Executive Summary",
        "Summary",
        "Evidence & Citations",
        "Hypothesis Assessment",
        "Completed Checks",
        "Remaining Uncertainty",
        "Knowledge & Historical Context",
        "Risk Score",
    ]
    if not all(section in report for section in required_sections if section != "Summary"):
        return False
    # "Summary" must be its own heading line (not just part of "Executive Summary").
    heading_lines = {
        line.strip().lstrip("#").strip().rstrip(":") for line in report.splitlines()
    }
    if "Summary" not in heading_lines:
        return False
    if not all(f"[{item.get('id')}]" in report for item in evidence_items if item.get("id")):
        return False
    if not all(
        f"[{item.get('id')}]" in report for item in (kb_references or []) if item.get("id")
    ):
        return False
    if not all(
        f"[{item.get('id')}]" in report
        for item in (historical_incidents or [])
        if item.get("id")
    ):
        return False
    return "do not override current evidence" in report


def reporter(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Draft the XAI report and return only reporter-scoped updates."""
    alert = state.get("alert") or {}
    evidence_items = [
        *list(state.get("logs_evidence") or []),
        *list(state.get("threat_intel_evidence") or []),
    ]
    recommendations = _recommendations(state)
    fallback_report = _fallback_report(state, evidence_items, recommendations)

    prompt = (
        "Write a concise structured SOC incident report with exactly these headings: "
        "Executive Summary, Summary, Evidence & Citations, Hypothesis Assessment, Completed Checks, "
        "Remaining Uncertainty, Knowledge & Historical Context, Risk Score. "
        "In Summary, write 2-4 short plain-English sentences covering what happened "
        "(source, target, attack type), the confidence and risk, and what happens next; "
        "do NOT include any recommended-actions list because recommendations are shown "
        "separately in the UI. "
        "In Evidence & Citations, explicitly reference every evidence ID in square "
        "brackets exactly as supplied. In Knowledge & Historical Context, cite every supplied "
        "KB and historical ID in square brackets and explicitly note that historical cases guide "
        "the check but do not override current evidence. Summarize active/weakened hypotheses, "
        "completed checks, and remaining uncertainty using the supplied state. Use the supplied "
        "risk score and response-agent recommendations. Do not invent evidence.\n\n"
        f"{json.dumps({'investigation_id': state.get('investigation_id'), 'alert': alert, 'confidence_score': state.get('confidence_score', 0.0), 'evidence': evidence_items, 'hypotheses': state.get('hypotheses') or [], 'completed_checks': state.get('completed_checks') or [], 'open_questions': state.get('open_questions') or [], 'mitre_techniques': state.get('mitre_techniques') or [], 'entity_trust_matches': state.get('entity_trust_matches') or [], 'kb_references': state.get('kb_references') or [], 'historical_incidents': state.get('historical_incidents') or [], 'recommendations': recommendations}, sort_keys=True, default=str)}"
    )
    llm_report = _llm_report(prompt, provider, api_key)
    final_report = (
        llm_report
        if llm_report is not None
        and _report_is_complete(
            llm_report,
            evidence_items,
            kb_references=[
                item
                for item in (state.get("kb_references") or [])
                if isinstance(item, dict)
            ],
            historical_incidents=[
                item
                for item in (state.get("historical_incidents") or [])
                if isinstance(item, dict)
            ],
        )
        else fallback_report
    )

    event_id = _next_event_id(state)
    evidence_ids = [str(item.get("id")) for item in evidence_items if item.get("id")]
    event = {
        "id": event_id,
        "agent": "Reporter",
        "action": "Drafted incident report for human review",
        "note": (
            f"Report cites evidence {', '.join(evidence_ids) if evidence_ids else 'none'} "
            f"and sets status=NEEDS_REVIEW."
        ),
        "timestamp": _timestamp(),
    }

    decision = {
        "step": len(state.get("decision_history") or []) + 1,
        "agent": "Reporter",
        "reason": (
            f"Drafted a cited report from {len(evidence_ids)} evidence item(s) for human review."
        ),
        "next_action": "Pause for analyst approval at human_approval.",
    }

    return {
        "status": "NEEDS_REVIEW",
        "version": int(state.get("version", 1) or 1) + 1,
        "final_report": final_report,
        "recommendations": recommendations,
        "event_log": [event],
        "decision_history": [decision],
    }
