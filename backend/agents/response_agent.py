"""Response recommendation agent for CyberMind Lite.

The response agent turns correlated findings, hypotheses, open questions, and
confidence into a short list of concrete actions. It asks an LLM when one is
available and otherwise uses deterministic offline recommendations.
"""

import json
import re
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


def _used_sequence_ids(state: InvestigationState) -> set[int]:
    used: set[int] = set()
    for key in ("logs_evidence", "threat_intel_evidence", "event_log"):
        for item in state.get(key) or []:
            item_id = item.get("id") if isinstance(item, dict) else None
            if isinstance(item_id, str) and item_id.startswith("E") and item_id[1:].isdigit():
                used.add(int(item_id[1:]))
    return used


def _next_event_id(state: InvestigationState) -> str:
    used = _used_sequence_ids(state)
    return f"E{(max(used) + 1) if used else 1}"


def _evidence_text(state: InvestigationState) -> str:
    return " ".join(
        str(item.get("finding", ""))
        for item in [
            *(state.get("logs_evidence") or []),
            *(state.get("threat_intel_evidence") or []),
        ]
        if isinstance(item, dict)
    ).lower()


def _fallback_recommendations(state: InvestigationState) -> list[str]:
    alert = state.get("alert") or {}
    confidence = float(state.get("confidence_score", 0.0) or 0.0)
    destination = alert.get("destination_host") or alert.get("destination_ip") or "the affected host"
    source_ip = alert.get("source_ip")
    username = alert.get("username")
    login_time = alert.get("login_time") or alert.get("timestamp") or "the reported time"
    event_type = str(alert.get("event_type") or "").lower()
    hypotheses = [item for item in (state.get("hypotheses") or []) if isinstance(item, dict)]
    weakened = any(item.get("status") in {"weakened", "refuted"} for item in hypotheses)
    corporate_vpn = "corporate_vpn" in _evidence_text(state) or "corporate vpn" in _evidence_text(state)
    checked = set(state.get("checked_iocs") or [])
    unchecked = [ioc for ioc in (state.get("new_iocs") or []) if ioc not in checked]
    public_iocs = [
        ioc
        for ioc in dict.fromkeys(
            [
                *(state.get("checked_iocs") or []),
                *(state.get("new_iocs") or []),
                *([source_ip] if source_ip else []),
            ]
        )
        if ioc and not str(ioc).startswith(("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.", "192.168."))
    ]

    if weakened and corporate_vpn:
        account_text = str(username or "the account user")
        recommendations = [
            f"Confirm with {account_text} that the {login_time} login from {source_ip} was expected.",
            "Verify the matching VPN session, device posture, and MFA result for the account.",
            "Keep enhanced monitoring on the account and destination until the owner confirms the activity.",
            "Tune unfamiliar-login detections to recognize verified corporate VPN exits after confirmation.",
        ]
        return recommendations[:4]

    if confidence < 0.30:
        return [
            f"Validate the {source_ip} activity with the service owner and change records before closing as benign.",
            "Document the approved internal automation and tune the detection rule for known admin scripts.",
            f"Monitor {destination} for repeated failures and alert only if the pattern changes.",
        ][:4]

    recommendations: list[str] = [
        f"Isolate or tightly restrict {destination} pending forensic review."
    ]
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


def _llm_recommendations(
    prompt: str, provider: str | None, api_key: str | None
) -> list[str] | None:
    """Return 2-4 LLM recommendation lines, or None for deterministic fallback."""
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

        recommendations: list[str] = []
        for raw_line in str(content).splitlines():
            line = re.sub(r"^\s*(?:[-*•]\s*|\d+[.)]\s*)", "", raw_line).strip()
            if line and len(line) <= 240:
                recommendations.append(line)
        return recommendations[:4] if 2 <= len(recommendations) <= 4 else None
    except Exception:
        # Offline/demo safety: provider construction, missing keys, network,
        # and parsing failures all fall back to deterministic recommendations.
        return None


def response_agent(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Generate concrete response recommendations from correlated findings."""
    alert = state.get("alert") or {}
    confidence = float(state.get("confidence_score", 0.0) or 0.0)
    hypotheses = list(state.get("hypotheses") or [])
    open_questions = list(state.get("open_questions") or [])
    evidence_items = [
        *(state.get("logs_evidence") or []),
        *(state.get("threat_intel_evidence") or []),
    ]

    prompt = (
        "Return only 2-4 concrete SOC response recommendations, one per line, with no "
        "introduction or markdown. If uncertainty remains, prioritize verification steps. "
        "If malicious indicators are confirmed, prioritize containment steps. Do not invent facts.\n\n"
        f"{json.dumps({'alert': alert, 'confidence_score': confidence, 'hypotheses': hypotheses, 'open_questions': open_questions, 'completed_checks': state.get('completed_checks') or [], 'evidence': evidence_items}, sort_keys=True, default=str)}"
    )
    recommendations = _llm_recommendations(prompt, provider, api_key) or _fallback_recommendations(state)

    weakened = any(
        isinstance(item, dict) and item.get("status") in {"weakened", "refuted"}
        for item in hypotheses
    )
    if weakened or open_questions:
        reason = (
            f"Confidence is {confidence:.2f} with remaining uncertainty "
            f"({', '.join(open_questions) if open_questions else 'weakened hypothesis'}), "
            "so verification steps are included before containment is assumed."
        )
    elif confidence >= 0.80:
        reason = (
            f"Confidence is {confidence:.2f} and malicious indicators are supported, "
            "so containment recommendations are prioritized."
        )
    else:
        reason = (
            f"Confidence is {confidence:.2f}; recommendations balance containment "
            "with evidence preservation."
        )

    event = {
        "id": _next_event_id(state),
        "agent": "ResponseAgent",
        "action": "Generated response recommendations",
        "note": f"Produced {len(recommendations)} recommendation(s) at confidence {confidence:.2f}.",
        "timestamp": _timestamp(),
    }
    decision = {
        "step": len(state.get("decision_history") or []) + 1,
        "agent": "ResponseAgent",
        "reason": reason,
        "next_action": "Reporter to draft the final report for human review.",
    }

    return {
        "recommendations": recommendations,
        "event_log": [event],
        "decision_history": [decision],
    }
