"""Threat intelligence agent for CyberMind Lite.

This agent returns only ThreatIntelAgent-scoped partial updates:
``threat_intel_evidence``, newly ``checked_iocs``, and its own ``event_log``
delta. IOCs already present in ``checked_iocs`` are skipped.
"""

import json
from datetime import datetime, timedelta, timezone
from typing import Any

try:  # Package import when backend is imported as a package.
    from ..llm_factory import get_llm
    from ..state import InvestigationState
    from .tools import check_ip_reputation
except ImportError:  # Script import with backend/ on sys.path (used in tests).
    from llm_factory import get_llm
    from state import InvestigationState
    from agents.tools import check_ip_reputation


def _loop_base(loop_count: int) -> int:
    """Match graph.py's reserved E-number block for this investigation loop."""
    return loop_count * 6 + 1


def _timestamp(sequence: int) -> str:
    start = datetime(2026, 12, 19, tzinfo=timezone.utc)
    return (start + timedelta(seconds=sequence)).isoformat().replace("+00:00", "Z")


def _used_evidence_ids(state: InvestigationState) -> set[int]:
    used: set[int] = set()
    for key in ("logs_evidence", "threat_intel_evidence", "event_log"):
        for item in state.get(key) or []:
            item_id = item.get("id") if isinstance(item, dict) else None
            if isinstance(item_id, str) and item_id.startswith("E") and item_id[1:].isdigit():
                used.add(int(item_id[1:]))
    return used


def _allocate_id(start: int, used: set[int]) -> int:
    sequence = start
    while sequence in used:
        sequence += 1
    used.add(sequence)
    return sequence


def _target_iocs(state: InvestigationState) -> list[str]:
    targets: list[str] = []
    for task in state.get("pending_tasks") or []:
        if task.get("assigned_to") != "ThreatIntelAgent":
            continue
        target = task.get("target_ioc")
        if target:
            target_text = str(target).strip()
            if target_text and target_text not in targets:
                targets.append(target_text)

    if targets:
        return targets

    checked = set(state.get("checked_iocs") or [])
    unchecked = [
        ioc for ioc in (state.get("new_iocs") or []) if ioc and ioc not in checked
    ]
    if unchecked:
        return list(dict.fromkeys(unchecked))

    source_ip = (state.get("alert") or {}).get("source_ip")
    return [str(source_ip)] if source_ip else []


def _llm_summary(prompt: str, provider: str | None, api_key: str | None) -> str | None:
    """Return a concise LLM summary, or None for deterministic fallback."""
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
        summary = " ".join(str(content).split()).strip()
        return summary or None
    except Exception:
        # Offline demo safety: missing Ollama, missing cloud keys, provider
        # errors, and network failures must never crash the agent.
        return None


def _fallback_summary(ip: str, profile: dict[str, Any]) -> str:
    return (
        f"{ip} has an abuse score of {profile.get('abuse_score', 'unknown')} "
        f"and is categorized as {profile.get('category', 'unknown')} "
        f"({profile.get('verdict', 'unknown')}): {profile.get('description', '')}"
    ).strip()


def threat_intel_agent(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Check unchecked IOCs once and return only scoped threat-intel deltas."""
    alert = state.get("alert") or {}
    checked = set(state.get("checked_iocs") or [])
    completed_checks = set(state.get("completed_checks") or [])
    targets = _target_iocs(state)
    candidates = [
        ioc
        for ioc in dict.fromkeys(targets)
        if ioc not in checked and f"ip_ownership:{ioc}" not in completed_checks
    ]
    skipped = [
        ioc
        for ioc in dict.fromkeys(targets)
        if ioc in checked or f"ip_ownership:{ioc}" in completed_checks
    ]

    loop_count = state.get("loop_count", 0) or 0
    base = _loop_base(loop_count)
    used_ids = _used_evidence_ids(state)
    evidence: list[dict[str, Any]] = []

    for ip in candidates:
        profile = check_ip_reputation(ip)
        prompt = (
            "Summarize this IP reputation result in one concise sentence. "
            "Include the IP, abuse score, category, and verdict. Do not add "
            "facts that are not present in the result.\n\n"
            f"{json.dumps(profile, sort_keys=True)}"
        )
        finding = _llm_summary(prompt, provider, api_key) or _fallback_summary(ip, profile)
        sequence = _allocate_id(base + 3, used_ids)
        evidence.append(
            {
                "id": f"E{sequence}",
                "agent": "ThreatIntelAgent",
                "category": "threat_intel",
                "finding": finding,
                "timestamp": _timestamp(sequence),
            }
        )

    event_sequence = _allocate_id(base + 4, used_ids)
    if candidates:
        note = f"Checked {', '.join(candidates)} and marked them as checked."
        if skipped:
            note += f" Skipped already-checked IOC(s): {', '.join(skipped)}."
    elif skipped:
        note = f"Skipped already-checked IOC(s): {', '.join(skipped)}."
    elif targets:
        note = "No unchecked ThreatIntelAgent IOCs remained to check."
    else:
        note = f"No ThreatIntelAgent target IOC was found for alert {alert.get('alert_id', 'unknown')}."
    event = {
        "id": f"E{event_sequence}",
        "agent": "ThreatIntelAgent",
        "action": "Checked IOC threat intelligence",
        "note": note,
        "timestamp": _timestamp(event_sequence),
    }

    return {
        "threat_intel_evidence": evidence,
        "checked_iocs": candidates,
        "completed_checks": [f"ip_ownership:{ip}" for ip in candidates],
        "event_log": [event],
    }


# Short alias matching this module's filename.
threat_intel = threat_intel_agent
