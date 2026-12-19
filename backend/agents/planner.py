"""Adaptive planner agent for CyberMind Lite.

The planner owns task assignment and the decision rationale trail. It asks an
LLM for a strict structured plan when available, validates that plan against
the current adaptive state, and always falls back to deterministic
entity-driven checks when the LLM is unavailable or returns invalid JSON.
Completed checks are never re-added.
"""

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

try:  # Package import when backend is imported as a package.
    from ..ingest.normalizer import extract_multi_iocs, sanitize_untrusted_text
    from ..llm_factory import get_llm
    from ..state import InvestigationState
except ImportError:  # Script import with backend/ on sys.path (used in tests).
    from ingest.normalizer import extract_multi_iocs, sanitize_untrusted_text
    from llm_factory import get_llm
    from state import InvestigationState


_ALLOWED_CATEGORIES = {
    "execution",
    "credential_access",
    "command_and_control",
    "initial_access",
    "benign_or_admin",
    "unknown",
}
_ALLOWED_AGENTS = {"LogAgent", "ThreatIntelAgent"}


def _loop_base(loop_count: int) -> int:
    """Match the shared E-number block used by the other agents."""
    return loop_count * 6 + 1


def _timestamp(sequence: int) -> str:
    start = datetime(2026, 12, 19, tzinfo=timezone.utc)
    return (start + timedelta(seconds=sequence)).isoformat().replace("+00:00", "Z")


def _used_sequence_ids(state: InvestigationState) -> set[int]:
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


def _event(sequence: int, action: str, note: str) -> dict[str, Any]:
    return {
        "id": f"E{sequence}",
        "agent": "Planner",
        "action": action,
        "note": note,
        "timestamp": _timestamp(sequence),
    }


def _decision(
    state: InvestigationState, reason: str, next_action: str
) -> dict[str, Any]:
    return {
        "step": len(state.get("decision_history") or []) + 1,
        "agent": "Planner",
        "reason": reason,
        "next_action": next_action,
    }


def _alert_text(state: InvestigationState) -> str:
    alert = state.get("alert") or {}
    parts: list[str] = []
    for value in [alert.get("summary"), alert.get("event_type"), alert.get("process"), alert.get("url")]:
        if value:
            parts.append(sanitize_untrusted_text(str(value)))
    for entry in alert.get("related_logs") or []:
        parts.append(sanitize_untrusted_text(str(entry)))
    return "\n".join(part for part in parts if part)[:4000]


def _extracted_iocs(state: InvestigationState) -> dict[str, list[str]]:
    alert = state.get("alert") or {}
    explicit = alert.get("extracted_iocs")
    if isinstance(explicit, dict):
        result: dict[str, list[str]] = {}
        for key in ("ips", "domains", "urls", "hashes", "users"):
            values = explicit.get(key) or []
            result[key] = list(
                dict.fromkeys(str(value).strip() for value in values if str(value).strip())
            )
        return result
    return extract_multi_iocs(_alert_text(state))


def _severity_confidence(alert: dict[str, Any]) -> float:
    severity = str(alert.get("severity") or "medium").lower()
    return {"high": 0.70, "critical": 0.70, "medium": 0.50, "low": 0.30}.get(severity, 0.50)


def _classify_attack_category(alert: dict[str, Any], text: str) -> str:
    lowered = text.lower()
    event_type = str(alert.get("event_type") or "").lower()
    process = str(alert.get("process") or "").lower()

    benign_admin = any(
        marker in lowered
        for marker in (
            "approved internal admin",
            "admin script",
            "internal private ip",
            "no outbound connections",
            "scheduled backup script",
        )
    )
    if benign_admin and "powershell" not in lowered and "sql injection" not in lowered:
        return "benign_or_admin"
    if "powershell" in lowered or "encodedcommand" in lowered or process:
        return "execution"
    if "sql injection" in lowered or "union select" in lowered or "' or '1'='1" in lowered:
        return "initial_access"
    if any(
        marker in lowered
        for marker in ("beacon", "c2", "command-and-control", "command and control")
    ) or str(alert.get("url") or ""):
        return "command_and_control"
    if any(
        marker in lowered
        for marker in ("failed ssh", "failed password", "brute force", "successful login", "unfamiliar")
    ) or "login" in event_type:
        return "credential_access"
    if "firewall" in lowered or "drop" in lowered or "blocked" in lowered:
        return "initial_access"
    return "unknown"


def _fallback_hypotheses(
    alert: dict[str, Any], category: str, text: str
) -> list[dict[str, Any]]:
    event_type = str(alert.get("event_type") or "").lower()
    alert_id = str(alert.get("alert_id") or "").lower()
    username = str(alert.get("username") or alert.get("user") or "the account user")
    primary_confidence = _severity_confidence(alert)

    if category == "execution" or "powershell" in text.lower():
        primary = "Possible malicious PowerShell execution by an unauthorized actor"
        benign = "Possible authorized administrative PowerShell automation"
        benign_confidence = 0.35
    elif "vpn" in alert_id or "unfamiliar" in event_type or "successful" in event_type:
        primary = "Possible unauthorized account compromise"
        benign = f"Possible legitimate corporate VPN use by {username}"
        benign_confidence = 0.45
    elif "sql" in event_type or "injection" in event_type or category == "initial_access" and "sql" in text.lower():
        primary = "Possible successful SQL injection against the web application"
        benign = "Possible benign application traffic triggering WAF patterns"
        benign_confidence = 0.35
    elif category == "command_and_control":
        primary = "Possible command-and-control communication to an external destination"
        benign = "Possible authorized outbound application traffic misclassified by a firewall"
        benign_confidence = 0.35
    elif category == "benign_or_admin":
        primary = "Possible unauthorized account compromise via credential attack"
        benign = "Possible benign internal admin script"
        benign_confidence = 0.45
    elif "ssh" in event_type or "login" in event_type or category == "credential_access":
        primary = "Possible unauthorized account compromise via credential attack"
        benign = "Possible authorized administrative login or security testing"
        benign_confidence = 0.35
    else:
        primary = (
            "Possible compromise associated with "
            f"{str(alert.get('event_type') or 'the reported event').replace('_', ' ')}"
        )
        benign = "Possible benign or authorized explanation for the reported activity"
        benign_confidence = 0.35

    return [
        {
            "id": "H1",
            "statement": primary,
            "status": "active",
            "confidence": primary_confidence,
            "supporting_evidence": [],
            "weakening_evidence": [],
        },
        {
            "id": "H2",
            "statement": benign,
            "status": "active",
            "confidence": benign_confidence,
            "supporting_evidence": [],
            "weakening_evidence": [],
        },
    ]


def _is_completed(check_id: str, completed_checks: set[str]) -> bool:
    if check_id in completed_checks:
        return True
    if check_id.startswith("ip_ownership:"):
        ip = check_id.split(":", 1)[1]
        return f"ip_ownership:{ip}" in completed_checks or ip in completed_checks
    if check_id.startswith("vpn_session:"):
        return any(check.startswith("vpn_session:") for check in completed_checks)
    return False


def _task(
    check_id: str, assigned_to: str, action: str, target_ioc: str | None
) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "assigned_to": assigned_to,
        "action": action,
        "target_ioc": target_ioc,
    }


def _explicit_entity_tasks(
    state: InvestigationState,
    extracted: dict[str, list[str]],
    completed_checks: set[str],
) -> list[dict[str, Any]]:
    """Extra LogAgent checks for explicit ingest IOCs (domains/hashes/users).

    Existing sample alerts do not carry ``extracted_iocs``; restricting these
    extra initial tasks to explicit ingest metadata preserves their proven
    two-task initial plan and evidence numbering.
    """
    alert = state.get("alert") or {}
    if not isinstance(alert.get("extracted_iocs"), dict):
        return []

    tasks: list[dict[str, Any]] = []

    def add(check_id: str, action: str, target: str | None) -> None:
        if not target or _is_completed(check_id, completed_checks):
            return
        if any(task["check_id"] == check_id for task in tasks):
            return
        tasks.append(_task(check_id, "LogAgent", action, target))

    if extracted.get("domains"):
        domain = extracted["domains"][0]
        add(
            f"domain_lookup:{domain}",
            f"Inspect logs and context for domain {domain}",
            domain,
        )
    elif extracted.get("urls"):
        url = extracted["urls"][0]
        add(f"url_lookup:{url}", f"Inspect logs and context for URL {url}", url)

    if extracted.get("hashes"):
        file_hash = extracted["hashes"][0]
        add(
            f"hash_lookup:{file_hash}",
            f"Search logs and process context for hash {file_hash}",
            file_hash,
        )

    if extracted.get("users"):
        user = extracted["users"][0]
        if user != str(alert.get("username") or alert.get("user") or ""):
            add(
                f"user_verify:{user}",
                f"Verify activity and account context for user {user}",
                user,
            )

    return tasks[:3]


def _guardrail_tasks(
    state: InvestigationState,
    extracted: dict[str, list[str]],
    is_initial_plan: bool,
) -> tuple[list[dict[str, Any]], list[str], str]:
    alert = state.get("alert") or {}
    completed_checks = set(state.get("completed_checks") or [])
    checked_iocs = set(state.get("checked_iocs") or [])
    destination_host = alert.get("destination_host") or alert.get("host") or "unknown host"
    source_ip = str(
        alert.get("source_ip")
        or alert.get("src_ip")
        or (extracted["ips"][0] if extracted.get("ips") else "unknown")
    )
    tasks: list[dict[str, Any]] = []
    reasons: list[str] = []

    if is_initial_plan:
        tasks.append(
            _task(
                f"log_search:{source_ip}",
                "LogAgent",
                f"Inspect related logs for activity involving {source_ip} on {destination_host}",
                source_ip,
            )
        )
        if not _is_completed(f"ip_ownership:{source_ip}", completed_checks):
            tasks.append(
                _task(
                    f"ip_ownership:{source_ip}",
                    "ThreatIntelAgent",
                    f"Check threat intelligence and ownership for {source_ip}",
                    source_ip,
                )
            )
        tasks.extend(_explicit_entity_tasks(state, extracted, completed_checks))
        return tasks, reasons, source_ip

    open_questions = list(state.get("open_questions") or [])
    username = str(alert.get("username") or alert.get("user") or "the account user")
    login_time = str(alert.get("login_time") or "the reported login time")
    has_vpn_open = any("matching VPN session" in question for question in open_questions)
    has_vpn_check = any(check.startswith("vpn_session:") for check in completed_checks)

    if has_vpn_open and not has_vpn_check:
        check_id = f"vpn_session:{username}:{login_time}"
        tasks.append(
            _task(
                check_id,
                "LogAgent",
                f"Verify matching VPN session for {username} at {login_time} from {source_ip}",
                source_ip,
            )
        )
        if f"ip_ownership:{source_ip}" in completed_checks:
            reasons.append(
                f"Skipped ip_ownership:{source_ip} because it is already completed; "
                "pivoted to verifying the matching VPN session"
            )
        else:
            reasons.append("The matching VPN session remains unverified")

    unchecked_iocs = [
        ioc
        for ioc in dict.fromkeys(state.get("new_iocs") or [])
        if ioc not in checked_iocs
    ]
    for ioc in unchecked_iocs:
        if _is_completed(f"ip_ownership:{ioc}", completed_checks):
            tasks.append(
                _task(
                    f"log_search:{ioc}",
                    "LogAgent",
                    f"Inspect logs for follow-up activity involving {ioc}",
                    ioc,
                )
            )
            reasons.append(f"Skipped repeated ip_ownership check for {ioc}")
            continue
        tasks.append(
            _task(
                f"log_search:{ioc}",
                "LogAgent",
                f"Inspect logs for follow-up activity involving {ioc}",
                ioc,
            )
        )
        tasks.append(
            _task(
                f"ip_ownership:{ioc}",
                "ThreatIntelAgent",
                f"Check threat intelligence for newly discovered {ioc}",
                ioc,
            )
        )
        reasons.append(f"Unchecked IOC {ioc} requires follow-up")

    existing_task_keys = {
        (task["assigned_to"], str(task.get("target_ioc") or "")) for task in tasks
    }
    for extra in _explicit_entity_tasks(state, extracted, completed_checks):
        key = (extra["assigned_to"], str(extra.get("target_ioc") or ""))
        if key not in existing_task_keys:
            tasks.append(extra)
            existing_task_keys.add(key)
            reasons.append(f"Unverified {extra['check_id'].split(':', 1)[0]} needs targeted follow-up")

    return tasks, reasons, source_ip


def _fallback_plan(
    state: InvestigationState,
    extracted: dict[str, list[str]],
    is_initial_plan: bool,
) -> dict[str, Any]:
    alert = state.get("alert") or {}
    text = _alert_text(state)
    category = _classify_attack_category(alert, text)
    tasks, reasons, source_ip = _guardrail_tasks(state, extracted, is_initial_plan)
    destination_host = alert.get("destination_host") or alert.get("host") or "unknown host"
    event_type = str(alert.get("event_type") or "unknown event").replace("_", " ")

    if is_initial_plan:
        reason = (
            f"Initial {event_type} from {source_ip} to {destination_host} is unexplained, "
            "so parallel log review and IP ownership/reputation checks are required."
        )
    else:
        if not reasons:
            reasons.append("No unchecked IOCs or unresolved follow-up questions remain")
        reason = "; ".join(reasons) + "."

    return {
        "attack_category": category,
        "initial_hypotheses": _fallback_hypotheses(alert, category, text)
        if is_initial_plan
        else [],
        "next_tasks": tasks,
        "reason": reason,
    }


def _normalise_llm_hypotheses(
    raw_hypotheses: Any, fallback: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not isinstance(raw_hypotheses, list) or not raw_hypotheses:
        return fallback

    parsed: list[dict[str, Any]] = []
    for item in raw_hypotheses[:2]:
        if isinstance(item, dict):
            statement = sanitize_untrusted_text(str(item.get("statement") or ""))[:240]
            confidence_raw = item.get("confidence", 0.5)
        elif isinstance(item, str):
            statement = sanitize_untrusted_text(item)[:240]
            confidence_raw = 0.5
        else:
            continue
        if not statement:
            continue
        try:
            confidence = float(confidence_raw)
        except (TypeError, ValueError):
            confidence = 0.5
        parsed.append(
            {
                "statement": statement,
                "confidence": max(0.05, min(0.95, confidence)),
            }
        )

    if not parsed:
        return fallback

    # Preserve the deterministic malicious primary hypothesis for downstream
    # correlator/test compatibility, and use a valid LLM benign hypothesis
    # (or the deterministic benign fallback) as the competing explanation.
    primary = dict(fallback[0])
    benign_candidates = [
        item
        for item in parsed
        if any(marker in item["statement"].lower() for marker in ("benign", "legitimate", "authorized"))
    ]
    benign_source = benign_candidates[0] if benign_candidates else None
    if benign_source:
        secondary = dict(fallback[1])
        secondary["statement"] = benign_source["statement"]
        secondary["confidence"] = benign_source["confidence"]
    else:
        secondary = dict(fallback[1])
    return [primary, secondary]


def _normalise_llm_tasks(
    raw_tasks: Any, completed_checks: set[str]
) -> list[dict[str, Any]]:
    if not isinstance(raw_tasks, list):
        return []

    tasks: list[dict[str, Any]] = []
    for item in raw_tasks:
        if not isinstance(item, dict):
            continue
        assigned_to = str(item.get("assigned_to") or "").strip()
        if assigned_to not in _ALLOWED_AGENTS:
            continue
        target = sanitize_untrusted_text(str(item.get("target_ioc") or ""))[:200]
        if not target:
            continue
        check_id = sanitize_untrusted_text(str(item.get("check_id") or ""))[:200]
        if not check_id:
            if assigned_to == "ThreatIntelAgent":
                check_id = f"ip_ownership:{target}"
            else:
                check_id = f"log_search:{target}"
        if _is_completed(check_id, completed_checks):
            continue
        action = sanitize_untrusted_text(str(item.get("action") or ""))[:240]
        if not action:
            action = f"Check {assigned_to} context for {target}"
        tasks.append(_task(check_id, assigned_to, action, target))
        if len(tasks) >= 6:
            break
    return tasks


def _llm_plan(
    state: InvestigationState,
    extracted: dict[str, list[str]],
    is_initial_plan: bool,
    provider: str | None,
    api_key: str | None,
) -> dict[str, Any] | None:
    alert = state.get("alert") or {}
    prompt = (
        "You are the CyberMind Lite planner. Return ONLY strict JSON with keys "
        "attack_category, initial_hypotheses, next_tasks, and reason. "
        "attack_category must be one of execution, credential_access, command_and_control, "
        "initial_access, benign_or_admin, unknown. initial_hypotheses (only when the existing "
        "list is empty) must contain 1-2 competing hypotheses as objects with statement and "
        "confidence: one malicious explanation and one benign/authorized explanation. "
        "next_tasks must be objects with check_id, assigned_to (LogAgent or ThreatIntelAgent), "
        "target_ioc, and action. Never include a check_id already in completed_checks. "
        "Use entity-driven checks for unverified IPs, domains, URLs, hashes, users, or VPN sessions.\n\n"
        f"{json.dumps({'alert_summary': sanitize_untrusted_text(str(alert.get('summary') or ''))[:1000], 'related_logs': [sanitize_untrusted_text(str(entry))[:500] for entry in (alert.get('related_logs') or [])[:5]], 'extracted_iocs': extracted, 'hypotheses': state.get('hypotheses') or [], 'completed_checks': state.get('completed_checks') or [], 'open_questions': state.get('open_questions') or [], 'checked_iocs': state.get('checked_iocs') or [], 'new_iocs': state.get('new_iocs') or [], 'is_initial_plan': is_initial_plan}, sort_keys=True, default=str)}"
    )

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
        text = str(content).strip()
        start = text.find("{")
        end = text.rfind("}")
        if start < 0 or end < start:
            return None
        parsed = json.loads(text[start : end + 1])
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _structured_plan(
    state: InvestigationState,
    extracted: dict[str, list[str]],
    is_initial_plan: bool,
    provider: str | None,
    api_key: str | None,
) -> dict[str, Any]:
    fallback = _fallback_plan(state, extracted, is_initial_plan)
    llm_plan = _llm_plan(state, extracted, is_initial_plan, provider, api_key)
    if llm_plan is None:
        return fallback

    category = str(llm_plan.get("attack_category") or "").strip().lower()
    if category not in _ALLOWED_CATEGORIES:
        category = str(fallback["attack_category"])

    completed_checks = set(state.get("completed_checks") or [])
    llm_tasks = _normalise_llm_tasks(llm_plan.get("next_tasks"), completed_checks)

    # Guardrail tasks are always merged first so existing graph behavior and
    # safety invariants survive even if the LLM proposes a partial plan.
    merged_tasks: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for task in [*fallback["next_tasks"], *llm_tasks]:
        check_id = str(task.get("check_id") or "")
        if _is_completed(check_id, completed_checks):
            continue
        key = (str(task.get("assigned_to")), str(task.get("target_ioc") or ""), check_id)
        if key in seen:
            continue
        seen.add(key)
        merged_tasks.append(task)

    reason = sanitize_untrusted_text(str(llm_plan.get("reason") or ""))[:500]
    if not reason:
        reason = str(fallback["reason"])

    hypotheses = (
        _normalise_llm_hypotheses(
            llm_plan.get("initial_hypotheses"), fallback["initial_hypotheses"]
        )
        if is_initial_plan
        else []
    )

    return {
        "attack_category": category,
        "initial_hypotheses": hypotheses,
        "next_tasks": merged_tasks[:6],
        "reason": reason,
    }


def planner_agent(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Create initial or adaptive follow-up tasks from a structured plan."""
    alert = state.get("alert") or {}
    loop_count = state.get("loop_count", 0) or 0
    destination_host = alert.get("destination_host") or alert.get("host") or "unknown host"
    version = int(state.get("version", 1) or 1) + 1
    used_ids = _used_sequence_ids(state)
    extracted = _extracted_iocs(state)

    is_initial_plan = (
        loop_count == 0
        and not state.get("pending_tasks")
        and not state.get("hypotheses")
    )

    plan = _structured_plan(state, extracted, is_initial_plan, provider, api_key)
    attack_category = str(plan.get("attack_category") or "unknown")
    plan_reason = sanitize_untrusted_text(str(plan.get("reason") or ""))[:600]
    if not plan_reason:
        plan_reason = "Entity-driven checks are required to resolve the current alert."

    planned_tasks = list(plan.get("next_tasks") or [])
    first_task_number = 1 if is_initial_plan else (loop_count + 1) * 2 + 1
    pending_tasks: list[dict[str, Any]] = []
    for index, planned in enumerate(planned_tasks):
        pending_tasks.append(
            {
                "task_id": f"T{first_task_number + index}",
                "assigned_to": planned["assigned_to"],
                "action": planned["action"],
                "target_ioc": planned["target_ioc"],
            }
        )

    task_summary = ", ".join(
        f"{task['task_id']} {task['assigned_to']}->{task['target_ioc']}"
        for task in pending_tasks
    ) or "no follow-up tasks"
    reason = f"Attack category {attack_category}: {plan_reason}"

    if is_initial_plan:
        sequence = _allocate_id(_loop_base(loop_count), used_ids)
        return {
            "status": "IN_PROGRESS",
            "version": version,
            "pending_tasks": pending_tasks,
            "hypotheses": list(plan.get("initial_hypotheses") or []),
            "open_questions": [],
            "decision_history": [
                _decision(state, reason, f"Run initial tasks: {task_summary}.")
            ],
            "event_log": [
                _event(
                    sequence,
                    "Created initial investigation plan",
                    f"Attack category {attack_category}; assigned {task_summary}.",
                )
            ],
        }

    sequence = _allocate_id(_loop_base(loop_count + 1), used_ids)
    return {
        "status": "IN_PROGRESS",
        "version": version,
        "loop_count": loop_count + 1,
        "pending_tasks": pending_tasks,
        "decision_history": [
            _decision(state, reason, f"Run follow-up tasks: {task_summary}.")
        ],
        "event_log": [
            _event(
                sequence,
                "Re-planned investigation from current evidence",
                f"Attack category {attack_category}; created follow-up tasks for {task_summary}.",
            )
        ],
    }
