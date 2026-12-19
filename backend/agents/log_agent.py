"""Log analysis agent for CyberMind Lite.

This agent returns only LogAgent-scoped partial updates: ``logs_evidence``,
newly discovered ``new_iocs``, and its own ``event_log`` delta. It never
mutates the incoming state or writes another agent's evidence channel.
"""

from datetime import datetime, timedelta, timezone
from typing import Any

try:  # Package import when backend is imported as a package.
    from ..llm_factory import get_llm
    from ..state import InvestigationState
    from .tools import extract_iocs, search_related_logs
except ImportError:  # Script import with backend/ on sys.path (used in tests).
    from llm_factory import get_llm
    from state import InvestigationState
    from agents.tools import extract_iocs, search_related_logs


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
        if task.get("assigned_to") != "LogAgent":
            continue
        target = task.get("target_ioc")
        if target:
            target_text = str(target).strip()
            if target_text and target_text not in targets:
                targets.append(target_text)

    if not targets:
        source_ip = (state.get("alert") or {}).get("source_ip")
        if source_ip:
            targets.append(str(source_ip))
    return targets


def _related_log_lines(alert: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for entry in alert.get("related_logs", []) or []:
        lines.append(entry if isinstance(entry, str) else str(entry))
    return lines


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


def _fallback_summary(
    alert: dict[str, Any],
    matched_logs: list[str],
    target_ioc: str,
    discovered_iocs: list[str],
) -> str:
    joined = "\n".join(matched_logs)
    lowered = joined.lower()
    destination_host = alert.get("destination_host", "the target host")
    attempts = alert.get("attempts")
    if isinstance(attempts, int) and attempts > 0 and "fail" in lowered:
        failed_count = attempts
    else:
        failed_count = sum(1 for line in matched_logs if "fail" in line.lower())

    parts: list[str] = []
    if failed_count:
        parts.append(
            f"Logs show {failed_count} failed login attempt(s) against "
            f"{destination_host} involving {target_ioc}"
        )
    if "accepted" in lowered:
        parts.append("including one successful login")
    elif "outbound" in lowered:
        parts.append("including an outbound connection")
    if not parts:
        parts.append(
            f"Matched {len(matched_logs)} related log line(s) for {target_ioc} "
            f"on {destination_host}"
        )

    summary = "; ".join(parts) + "."
    if discovered_iocs:
        summary += f" Newly observed IOC(s): {', '.join(discovered_iocs)}."
    return summary


def log_agent(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Summarize LogAgent-targeted logs and return only scoped deltas."""
    alert = state.get("alert") or {}
    targets = _target_iocs(state)
    all_log_lines = _related_log_lines(alert)
    checked = set(state.get("checked_iocs") or [])

    known_iocs = set(targets)
    for key in ("source_ip", "destination_ip"):
        value = alert.get(key)
        if value:
            known_iocs.add(str(value))

    discovered_iocs: list[str] = []
    if targets:
        for ioc in extract_iocs("\n".join(all_log_lines)):
            if ioc not in checked and ioc not in known_iocs and ioc not in discovered_iocs:
                discovered_iocs.append(ioc)

    loop_count = state.get("loop_count", 0) or 0
    base = _loop_base(loop_count)
    used_ids = _used_evidence_ids(state)
    evidence: list[dict[str, Any]] = []

    for target_ioc in targets:
        wanted: list[str] = []
        for search_ioc in [target_ioc, *discovered_iocs]:
            wanted.extend(search_related_logs(alert, search_ioc))
        wanted_set = set(wanted)
        matched_logs = [line for line in dict.fromkeys(all_log_lines) if line in wanted_set]
        if not matched_logs:
            continue

        prompt = (
            "Summarize the following security logs in 1-2 concise sentences. "
            "Mention failed attempts, successful logins, outbound connections, "
            "and notable IOCs when present. Do not output raw log lines.\n\n"
            + "\n".join(matched_logs[:20])
        )
        finding = _llm_summary(prompt, provider, api_key) or _fallback_summary(
            alert, matched_logs, target_ioc, discovered_iocs
        )
        sequence = _allocate_id(base + 2, used_ids)
        evidence.append(
            {
                "id": f"E{sequence}",
                "agent": "LogAgent",
                "category": "log",
                "finding": finding,
                "timestamp": _timestamp(sequence),
            }
        )

    event_sequence = _allocate_id(base + 1, used_ids)
    if targets:
        discovered_text = ", ".join(discovered_iocs) if discovered_iocs else "none"
        note = (
            f"Searched logs for {', '.join(targets)}; "
            f"newly discovered IOCs: {discovered_text}."
        )
    else:
        note = "No LogAgent target IOC was found in pending tasks or the alert source_ip."
    event = {
        "id": f"E{event_sequence}",
        "agent": "LogAgent",
        "action": "Searched and summarized related logs",
        "note": note,
        "timestamp": _timestamp(event_sequence),
    }

    return {
        "logs_evidence": evidence,
        "new_iocs": discovered_iocs,
        "event_log": [event],
    }
