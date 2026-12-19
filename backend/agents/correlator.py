"""Correlation agent for CyberMind Lite.

The correlator builds a small NetworkX attack-path graph, maps the alert to
MITRE ATT&CK, computes a bounded confidence score, weighs evidence for and
against hypotheses, and returns only its scoped updates.
"""

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import networkx as nx

try:  # Package import when backend is imported as a package.
    from ..ingest.normalizer import extract_multi_iocs
    from ..llm_factory import get_llm
    from ..memory.history_store import lookup_entity_trust, search_similar_incidents
    from ..rag.retriever import retrieve_knowledge
    from ..state import InvestigationState
except ImportError:  # Script import with backend/ on sys.path (used in tests).
    from ingest.normalizer import extract_multi_iocs
    from llm_factory import get_llm
    from memory.history_store import lookup_entity_trust, search_similar_incidents
    from rag.retriever import retrieve_knowledge
    from state import InvestigationState


_MITRE_BY_EVENT_TYPE = {
    "failed_ssh_login": "T1110 Brute Force",
    "ssh_brute_force": "T1110 Brute Force",
    "ssh": "T1110 Brute Force",
    "login": "T1110 Brute Force",
    "sql_injection": "T1190 Exploit Public-Facing Application",
    "sqli": "T1190 Exploit Public-Facing Application",
    "xss": "T1190 Exploit Public-Facing Application",
    "web_attack": "T1190 Exploit Public-Facing Application",
    "phishing": "T1566 Phishing",
    "malware": "T1204.002 User Execution: Malicious File",
    "port_scan": "T1046 Network Service Discovery",
    "dns_tunneling": "T1071.004 Application Layer Protocol: DNS",
    "unauthorized_access": "T1078 Valid Accounts",
    "successful_login": "T1078 Valid Accounts",
    "unfamiliar_login_success": "T1078 Valid Accounts",
    "unfamiliar_login": "T1078 Valid Accounts",
}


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


def _mitre_reference(event_type: Any) -> str:
    normalized = str(event_type or "").strip().lower()
    if normalized in _MITRE_BY_EVENT_TYPE:
        return _MITRE_BY_EVENT_TYPE[normalized]
    for key, reference in _MITRE_BY_EVENT_TYPE.items():
        if key and key in normalized:
            return reference
    if "sql" in normalized or "web" in normalized or "http" in normalized:
        return _MITRE_BY_EVENT_TYPE["sql_injection"]
    if "ssh" in normalized or "login" in normalized or "password" in normalized:
        return _MITRE_BY_EVENT_TYPE["failed_ssh_login"]
    return f"Unmapped (event_type={normalized or 'unknown'})"


def _is_private_ip(value: Any) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_private
    except ValueError:
        return False


def _max_abuse_score(threat_evidence: list[dict[str, Any]]) -> int | None:
    scores: list[int] = []
    for item in threat_evidence:
        finding = str(item.get("finding", ""))
        for match in re.finditer(
            r"abuse score(?: of| is|:|=)?\s*(\d{1,3})", finding, flags=re.IGNORECASE
        ):
            scores.append(int(match.group(1)))
        for match in re.finditer(r"\b(\d{1,3})\s*%\s*abuse", finding, flags=re.IGNORECASE):
            scores.append(int(match.group(1)))
    return max(scores) if scores else None


def _normalise_hypotheses(state: InvestigationState) -> list[dict[str, Any]]:
    hypotheses: list[dict[str, Any]] = []
    for index, item in enumerate(state.get("hypotheses") or [], start=1):
        if isinstance(item, dict):
            copied = dict(item)
            copied.setdefault("id", f"H{index}")
            copied.setdefault("statement", "Possible unauthorized account compromise")
            copied.setdefault("status", "active")
            copied.setdefault("confidence", float(state.get("confidence_score", 0.0) or 0.0))
            for key in ("supporting_evidence", "weakening_evidence"):
                value = copied.get(key)
                copied[key] = list(value) if isinstance(value, list) else []
            hypotheses.append(copied)
        elif isinstance(item, str):
            hypotheses.append(
                {
                    "id": f"H{index}",
                    "statement": item,
                    "status": "active",
                    "confidence": float(state.get("confidence_score", 0.0) or 0.0),
                    "supporting_evidence": [],
                    "weakening_evidence": [],
                }
            )
    if not hypotheses:
        hypotheses.append(
            {
                "id": "H1",
                "statement": "Possible unauthorized account compromise",
                "status": "active",
                "confidence": float(state.get("confidence_score", 0.0) or 0.0),
                "supporting_evidence": [],
                "weakening_evidence": [],
            }
        )
    return hypotheses


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _matching_vpn_session(state: InvestigationState) -> tuple[str, str, bool]:
    alert = state.get("alert") or {}
    username = str(alert.get("username") or "")
    login_time = str(alert.get("login_time") or "")
    source_ip = str(alert.get("source_ip") or "")
    logs_text = "\n".join(str(entry) for entry in alert.get("related_logs", []) or [])
    lowered = logs_text.lower()

    if not username:
        match = re.search(r"(?:for|user(?:name)?[:=]\s*)([a-z][a-z0-9_-]{1,31})", lowered)
        username = match.group(1) if match else "alice"
    if not login_time:
        match = re.search(r"\b([01]?\d|2[0-3]):[0-5]\d\b", logs_text)
        login_time = match.group(0) if match else "09:42"

    matched = (
        "vpn" in lowered
        and "session" in lowered
        and username.lower() in lowered
        and login_time in logs_text
        and (not source_ip or source_ip in logs_text)
    )
    return username, login_time, matched


def _updated_hypotheses(
    state: InvestigationState,
    confidence_score: float,
    unchecked: list[str],
    supporting_ids: list[str],
    weakening_ids: list[str],
    corporate_ids: list[str],
    matching_vpn_verified: bool,
    trusted_notes: list[str] | None = None,
    malicious_notes: list[str] | None = None,
) -> list[dict[str, Any]]:
    updated: list[dict[str, Any]] = []
    for hypothesis in _normalise_hypotheses(state):
        copied = dict(hypothesis)
        statement = str(copied.get("statement", "")).lower()
        is_primary = copied.get("id") == "H1"
        is_benign_hypothesis = any(
            marker in statement for marker in ("benign", "legitimate", "authorized")
        )

        if is_primary:
            copied["supporting_evidence"] = _dedupe(
                [str(item) for item in copied.get("supporting_evidence", [])]
                + supporting_ids
            )
            copied["weakening_evidence"] = _dedupe(
                [str(item) for item in copied.get("weakening_evidence", [])]
                + weakening_ids
            )
            if trusted_notes:
                copied["supporting_evidence"] = _dedupe(
                    [str(item) for item in copied.get("supporting_evidence", [])]
                )
                copied["weakening_evidence"] = _dedupe(
                    [str(item) for item in copied.get("weakening_evidence", [])]
                    + trusted_notes
                )
                copied["status"] = "weakened"
                copied["confidence"] = confidence_score
            elif corporate_ids:
                copied["status"] = "weakened"
                copied["confidence"] = 0.20 if matching_vpn_verified else 0.25
            elif weakening_ids and confidence_score < 0.30:
                copied["status"] = "weakened"
                copied["confidence"] = confidence_score
            elif confidence_score >= 0.80 and not unchecked:
                copied["status"] = "supported"
                copied["confidence"] = confidence_score
            else:
                copied["status"] = "active"
                copied["confidence"] = confidence_score
        elif is_benign_hypothesis and trusted_notes:
            copied["supporting_evidence"] = _dedupe(
                [str(item) for item in copied.get("supporting_evidence", [])]
                + trusted_notes
            )
            copied["status"] = "supported"
            copied["confidence"] = 0.75
        elif is_benign_hypothesis and corporate_ids and matching_vpn_verified:
            copied["supporting_evidence"] = _dedupe(
                [str(item) for item in copied.get("supporting_evidence", [])]
                + supporting_ids
            )
            copied["status"] = "supported"
            copied["confidence"] = 0.75
        elif is_benign_hypothesis and confidence_score < 0.30 and weakening_ids:
            copied["supporting_evidence"] = _dedupe(
                [str(item) for item in copied.get("supporting_evidence", [])]
                + weakening_ids
            )
            copied["status"] = "supported"
            copied["confidence"] = 0.75

        updated.append(copied)
    return updated


def _extracted_iocs_for_state(state: InvestigationState, evidence_text: str) -> dict[str, list[str]]:
    alert = state.get("alert") or {}
    explicit = alert.get("extracted_iocs")
    if isinstance(explicit, dict):
        return {
            key: [
                str(value).strip()
                for value in (explicit.get(key) or [])
                if str(value).strip()
            ]
            for key in ("ips", "domains", "urls", "hashes", "users")
        }
    alert_text = " ".join(
        str(part)
        for part in [
            alert.get("summary"),
            alert.get("process"),
            alert.get("url"),
            *(alert.get("related_logs") or []),
        ]
        if part
    )
    return extract_multi_iocs(f"{alert_text}\n{evidence_text}")


_TECHNIQUE_LABELS = {
    "T1059.001": "T1059.001 PowerShell",
    "T1059": "T1059 Command and Scripting Interpreter",
    "T1071": "T1071 Application Layer Protocol",
    "T1078": "T1078 Valid Accounts",
    "T1110": "T1110 Brute Force",
    "T1190": "T1190 Exploit Public-Facing Application",
}


def _mitre_techniques(
    state: InvestigationState,
    evidence_text: str,
    kb_references: list[dict[str, Any]],
    extracted: dict[str, list[str]],
) -> list[str]:
    alert = state.get("alert") or {}
    combined = " ".join(
        [
            str(alert.get("event_type") or ""),
            str(alert.get("summary") or ""),
            str(alert.get("process") or ""),
            str(alert.get("url") or ""),
            " ".join(str(entry) for entry in (alert.get("related_logs") or [])),
            evidence_text,
            " ".join(
                f"{item.get('title', '')} {item.get('snippet', '')}"
                for item in kb_references
                if isinstance(item, dict)
            ),
            " ".join(
                value
                for values in extracted.values()
                for value in values
            ),
        ]
    ).lower()

    techniques: list[str] = []

    def add(code: str) -> None:
        label = _TECHNIQUE_LABELS.get(code, code)
        if label not in techniques:
            techniques.append(label)

    if "powershell" in combined or "encodedcommand" in combined:
        add("T1059.001")
    elif str(alert.get("process") or ""):
        add("T1059")

    if "sql injection" in combined or "union select" in combined or "' or '1'='1" in combined:
        add("T1190")

    if (
        "failed ssh" in combined
        or "failed password" in combined
        or "brute force" in combined
        or "brute-force" in combined
    ):
        add("T1110")

    if any(
        marker in combined
        for marker in ("successful login", "unfamiliar login", "accepted", "valid accounts")
    ) and "failed ssh" not in combined:
        add("T1078")

    if any(
        marker in combined
        for marker in ("beacon", "command-and-control", "command and control", "c2 server", "outbound connection")
    ) or extracted.get("domains") or extracted.get("urls"):
        # Outbound web/C2 indicators are application-layer communication.
        if "failed ssh" not in combined or "outbound" in combined or extracted.get("domains"):
            add("T1071")

    for code in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", combined.upper()):
        add(code)

    return techniques


def _compute_confidence(state: InvestigationState, unchecked: list[str]) -> float:
    alert = state.get("alert") or {}
    log_evidence = list(state.get("logs_evidence") or [])
    threat_evidence = list(state.get("threat_intel_evidence") or [])
    all_findings = " ".join(
        str(item.get("finding", "")) for item in [*log_evidence, *threat_evidence]
    ).lower()
    threat_findings = " ".join(
        str(item.get("finding", "")) for item in threat_evidence
    ).lower()
    max_abuse_score = _max_abuse_score(threat_evidence)

    malicious_confirmed = (
        (max_abuse_score is not None and max_abuse_score >= 80)
        or any(
            marker in threat_findings
            for marker in (
                "malicious",
                "command-and-control",
                "c2 server",
                "tor exit",
                "credential-stuffing",
            )
        )
        or (
            "successful" in all_findings
            and "outbound" in all_findings
            and bool(state.get("checked_iocs"))
            and not unchecked
        )
    )
    suspicious_evidence = (
        (max_abuse_score is not None and max_abuse_score >= 50)
        or any(
            marker in all_findings
            for marker in ("suspicious", "scanner", "sql injection", "brute-force", "brute force")
        )
        or str(alert.get("severity", "")).lower() in {"high", "critical"}
    )
    benign_evidence = any(
        marker in all_findings
        for marker in ("internal private", "approved", "benign", "admin script", "no outbound")
    )
    private_source = _is_private_ip(alert.get("source_ip"))
    corporate_vpn = "corporate_vpn" in threat_findings or "corporate vpn" in threat_findings
    benign = (
        (max_abuse_score == 0 or private_source)
        and not corporate_vpn
        and not malicious_confirmed
        and not suspicious_evidence
        and (benign_evidence or private_source or max_abuse_score == 0)
    )

    if benign:
        confidence = 0.15
    elif unchecked and (suspicious_evidence or malicious_confirmed or log_evidence):
        confidence = 0.60 if malicious_confirmed else 0.55
    elif not unchecked and malicious_confirmed:
        if max_abuse_score is not None:
            confidence = 0.80 + min(0.12, max(0, max_abuse_score - 80) / 200)
        else:
            confidence = 0.85
    elif not unchecked and suspicious_evidence:
        confidence = 0.65
    elif log_evidence or threat_evidence:
        confidence = 0.35
    else:
        confidence = 0.15

    return round(max(0.0, min(1.0, confidence)), 2)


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


def correlator(
    state: InvestigationState,
    provider: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Correlate merged evidence over a NetworkX attack-path graph."""
    alert = state.get("alert") or {}
    source_ip = str(alert.get("source_ip") or "unknown-source")
    destination = str(
        alert.get("destination_host") or alert.get("destination_ip") or "unknown-destination"
    )
    event_type = str(alert.get("event_type") or "unknown")
    mitre_reference = _mitre_reference(event_type)

    graph = nx.DiGraph()
    graph.add_node(source_ip, node_type="source")
    graph.add_node(destination, node_type="destination")
    graph.add_edge(source_ip, destination, relation="targeted", event_type=event_type)
    for ioc in dict.fromkeys(state.get("new_iocs") or []):
        graph.add_node(str(ioc), node_type="new_ioc")
        graph.add_edge(destination, str(ioc), relation="observed_connection")

    alert_extracted = _extracted_iocs_for_state(state, "")
    for kind in ("domains", "urls", "hashes", "users"):
        for value in alert_extracted.get(kind) or []:
            graph.add_node(str(value), node_type=kind[:-1])
            graph.add_edge(destination, str(value), relation=f"observed_{kind[:-1]}")

    checked = set(state.get("checked_iocs") or [])
    unchecked = [
        ioc for ioc in dict.fromkeys(state.get("new_iocs") or []) if ioc not in checked
    ]
    reachable_iocs = [
        ioc
        for ioc in dict.fromkeys(state.get("new_iocs") or [])
        if source_ip in graph and nx.has_path(graph, source_ip, str(ioc))
    ]
    confidence_score = _compute_confidence(state, unchecked)
    loop_count = state.get("loop_count", 0) or 0

    log_evidence = list(state.get("logs_evidence") or [])
    threat_evidence = list(state.get("threat_intel_evidence") or [])
    log_ids = [str(item.get("id")) for item in log_evidence if item.get("id")]
    corporate_ids: list[str] = []
    weakening_ids: list[str] = []
    malicious_threat_ids: list[str] = []
    for item in threat_evidence:
        item_id = str(item.get("id") or "")
        finding = str(item.get("finding", ""))
        lowered = finding.lower()
        score = _max_abuse_score([item])
        if "corporate_vpn" in lowered or "corporate vpn" in lowered:
            if item_id:
                corporate_ids.append(item_id)
        if score is not None and score <= 10:
            if item_id:
                weakening_ids.append(item_id)
        if (score is not None and score >= 50) or "malicious" in lowered or "suspicious" in lowered:
            if item_id:
                malicious_threat_ids.append(item_id)
    weakening_ids = _dedupe(weakening_ids + corporate_ids)
    supporting_ids = _dedupe(log_ids + malicious_threat_ids)

    evidence_text_for_trust = " ".join(
        str(item.get("finding", "")) for item in [*log_evidence, *threat_evidence]
    )
    extracted_iocs = _extracted_iocs_for_state(state, evidence_text_for_trust)
    entity_trust_matches = lookup_entity_trust(extracted_iocs)
    trusted_matches = [
        item for item in entity_trust_matches if item.get("trust_status") == "trusted"
    ]
    malicious_matches = [
        item for item in entity_trust_matches if item.get("trust_status") == "malicious"
    ]
    trusted_notes = [
        (
            f"Prior analyst verdict marked {item.get('entity_value')} as trusted: "
            f"{item.get('reason') or 'analyst feedback'}"
        )
        for item in trusted_matches
    ]
    malicious_notes = [
        (
            f"Prior analyst verdict marked {item.get('entity_value')} as malicious: "
            f"{item.get('reason') or 'analyst feedback'}"
        )
        for item in malicious_matches
    ]
    if trusted_matches and not malicious_matches:
        primary_ip_trusted = any(
            item.get("entity_type") == "ip" and item.get("entity_value") == source_ip
            for item in trusted_matches
        )
        confidence_score = (
            0.18
            if primary_ip_trusted
            else round(max(0.15, confidence_score - 0.20), 2)
        )
    elif malicious_matches and not trusted_matches:
        confidence_score = (
            round(min(0.95, confidence_score + 0.15), 2)
            if confidence_score >= 0.30
            else 0.55
        )

    username, login_time, matching_session_in_logs = _matching_vpn_session(state)
    matching_vpn_verified = bool(matching_session_in_logs and loop_count >= 1)
    vpn_completed_check = f"vpn_session:{username}:{login_time}"
    completed_checks = set(state.get("completed_checks") or [])
    completed_delta: list[str] = []
    if matching_vpn_verified and vpn_completed_check not in completed_checks:
        completed_delta.append(vpn_completed_check)

    open_questions = list(state.get("open_questions") or [])
    if corporate_ids:
        if matching_vpn_verified:
            open_questions = [
                question
                for question in open_questions
                if "matching VPN session" not in question
            ]
            confirm_question = (
                f"Confirm with {username} that the {login_time} login was expected"
            )
            if confirm_question not in open_questions:
                open_questions.append(confirm_question)
        elif "matching VPN session" not in open_questions:
            open_questions.append("matching VPN session")

    updated_hypotheses = _updated_hypotheses(
        state,
        confidence_score,
        unchecked,
        supporting_ids,
        weakening_ids,
        corporate_ids,
        matching_vpn_verified,
        trusted_notes=trusted_notes,
        malicious_notes=malicious_notes,
    )
    primary_hypothesis = updated_hypotheses[0] if updated_hypotheses else {}

    evidence_for_retrieval = " ".join(
        str(item.get("finding", "")) for item in [*log_evidence, *threat_evidence]
    )
    extracted_iocs = _extracted_iocs_for_state(state, evidence_for_retrieval)
    extracted_text = " ".join(
        value for values in extracted_iocs.values() for value in values
    )
    retrieval_query = (
        f"{event_type} {mitre_reference} {source_ip} {destination} "
        f"{extracted_text} {evidence_for_retrieval}"
    )
    kb_references = retrieve_knowledge(retrieval_query, top_k=2)
    historical_query = (
        f"{event_type} {mitre_reference} {source_ip} {destination} {extracted_text} "
        f"{primary_hypothesis.get('statement', '')} {evidence_for_retrieval}"
    )
    historical_incidents = search_similar_incidents(
        event_type, historical_query, top_k=1
    )
    mitre_techniques = _mitre_techniques(
        state, evidence_for_retrieval, kb_references, extracted_iocs
    )

    evidence_summary = [
        {
            "id": item.get("id"),
            "agent": item.get("agent"),
            "category": item.get("category"),
            "finding": item.get("finding"),
        }
        for item in [*log_evidence, *threat_evidence]
    ]
    prompt = (
        "Write a concise 1-2 sentence correlation summary for a SOC investigation. "
        "Mention the attack path, MITRE ATT&CK technique, evidence confidence, "
        "hypothesis status, and whether IOCs or open questions remain. Do not invent facts.\n\n"
        f"{json.dumps({'alert': alert, 'mitre': mitre_reference, 'confidence_score': confidence_score, 'unchecked_iocs': unchecked, 'open_questions': open_questions, 'completed_checks': list(completed_checks) + completed_delta, 'hypotheses': updated_hypotheses, 'extracted_iocs': extracted_iocs, 'entity_trust_matches': entity_trust_matches, 'mitre_techniques': mitre_techniques, 'kb_references': kb_references, 'historical_incidents': historical_incidents, 'graph_edges': [(str(u), str(v)) for u, v in graph.edges()], 'evidence': evidence_summary}, sort_keys=True, default=str)}"
    )
    llm_summary = _llm_summary(prompt, provider, api_key)
    path_text = " -> ".join([source_ip, destination] + [str(ioc) for ioc in reachable_iocs])
    unchecked_text = ", ".join(unchecked) if unchecked else "none"
    summary = llm_summary or (
        f"The NetworkX path {path_text} aligns with {mitre_reference}; "
        f"merged evidence confidence is {confidence_score:.2f} with unchecked IOCs: {unchecked_text}."
    )

    if trusted_notes:
        decision_reason = (
            "; ".join(trusted_notes)
            + f"; confidence lowered to {confidence_score:.2f}."
        )
        next_action = (
            "Close as a false positive."
            if confidence_score < 0.30
            else "ResponseAgent to generate verification-oriented recommendations."
        )
    elif malicious_notes:
        decision_reason = (
            "; ".join(malicious_notes)
            + f"; confidence boosted to {confidence_score:.2f}."
        )
        next_action = "ResponseAgent to generate containment recommendations."
    elif corporate_ids:
        evidence_refs = ", ".join(f"[{item_id}]" for item in corporate_ids)
        if matching_vpn_verified:
            decision_reason = (
                f"Corporate VPN exit evidence {evidence_refs} weakens H1, and the matching "
                f"VPN session for {username} at {login_time} has now been verified."
            )
            next_action = "ResponseAgent to generate verification-oriented recommendations."
        else:
            decision_reason = (
                f"Corporate VPN exit evidence {evidence_refs} weakens H1; the matching "
                "VPN session has not yet been verified."
            )
            next_action = "Planner to verify the matching VPN session without repeating IP ownership."
    elif confidence_score < 0.30:
        decision_reason = (
            f"Evidence is benign/low risk at confidence {confidence_score:.2f}; "
            "the compromise hypothesis is weakened."
        )
        next_action = "Close as a false positive unless new evidence appears."
    elif unchecked:
        decision_reason = (
            f"Evidence supports further investigation at confidence {confidence_score:.2f}, "
            f"but unchecked IOC(s) remain: {unchecked_text}."
        )
        next_action = "Planner to investigate unchecked IOCs."
    else:
        decision_reason = (
            f"Evidence supports H1={primary_hypothesis.get('status', 'active')} "
            f"at confidence {confidence_score:.2f}."
        )
        next_action = "ResponseAgent to generate recommendations."

    decision = {
        "step": len(state.get("decision_history") or []) + 1,
        "agent": "Correlator",
        "reason": decision_reason,
        "next_action": next_action,
    }

    base = _loop_base(loop_count)
    used_ids = _used_evidence_ids(state)
    event_sequence = _allocate_id(base + 5, used_ids)
    event = {
        "id": f"E{event_sequence}",
        "agent": "Correlator",
        "action": "Correlated evidence and updated confidence",
        "note": (
            f"MITRE {mitre_reference}; techniques={', '.join(mitre_techniques) or 'none'}; "
            f"confidence={confidence_score:.2f}; "
            f"H1={primary_hypothesis.get('status', 'unknown')}; "
            f"graph path {path_text}; unchecked IOCs: {unchecked_text}; "
            f"open questions: {', '.join(open_questions) if open_questions else 'none'}; "
            f"KB: {', '.join(str(item.get('id')) for item in kb_references) or 'none'}; "
            f"historical: {', '.join(str(item.get('id')) for item in historical_incidents) or 'none'}; "
            f"entity trust: {'; '.join(trusted_notes + malicious_notes) or 'none'}."
        ),
        "timestamp": _timestamp(event_sequence),
    }

    return {
        "confidence_score": confidence_score,
        "version": int(state.get("version", 1) or 1) + 1,
        "hypotheses": updated_hypotheses,
        "completed_checks": completed_delta,
        "open_questions": open_questions,
        "decision_history": [decision],
        "event_log": [event],
        "kb_references": kb_references,
        "historical_incidents": historical_incidents,
        "mitre_techniques": mitre_techniques,
        "entity_trust_matches": entity_trust_matches,
    }
