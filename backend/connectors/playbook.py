"""Deterministic dry-run response playbook for CyberMind Lite.

``draft_response_actions`` turns a correlated investigation state into safe,
governed response *drafts* (firewall block, identity containment, EDR
isolate). Everything produced here is an audit payload only:

* no OS command is ever executed (``mode`` is always ``dry_run``),
* no external network call is ever made,
* output is deterministic for a given state (no LLM, no randomness).

The analyst remains the approval gate: actions start as
``pending_approval`` and only flip status when the API records a decision.
"""

import ipaddress
import re
from typing import Any, Dict, List

try:  # Package import when backend is imported as a package.
    from ..ingest.normalizer import sanitize_untrusted_text
except ImportError:  # Script import with backend/ on sys.path (used in tests).
    from ingest.normalizer import sanitize_untrusted_text


# Conditions are keyed on MITRE technique prefixes and event-type keywords so
# the playbook stays deterministic and easy to audit.
_CREDENTIAL_TECHNIQUES = ("T1110", "T1078", "T1110.001", "T1110.002", "T1110.003", "T1110.004")
_EXECUTION_TECHNIQUES = ("T1059", "T1204", "T1047", "T1053", "T1569")
_CREDENTIAL_EVENT_KEYWORDS = (
    "login",
    "ssh",
    "brute",
    "credential",
    "password",
    "account",
    "auth",
)
_EXECUTION_EVENT_KEYWORDS = (
    "edr",
    "execution",
    "execute",
    "powershell",
    "process",
    "malware",
    "ransomware",
    "script",
    "endpoint",
)
_BENIGN_IP_CATEGORIES = ("benign", "internal", "approved", "allowlist", "whitelist")


def _clean(value: Any, limit: int = 200) -> str:
    """Sanitize untrusted alert text before it enters a drafted payload."""
    return sanitize_untrusted_text(str(value or ""))[:limit].strip()


def _technique_ids(state: Dict[str, Any]) -> List[str]:
    ids: List[str] = []
    for item in state.get("mitre_techniques") or []:
        match = re.match(r"\s*(T\d{4}(?:\.\d{3})?)", str(item))
        if match and match.group(1) not in ids:
            ids.append(match.group(1))
    return ids


def _technique_matches(technique_ids: List[str], prefixes: tuple[str, ...]) -> bool:
    return any(
        technique == prefix or technique.startswith(f"{prefix}.")
        for technique in technique_ids
        for prefix in prefixes
    )


def _event_text(state: Dict[str, Any], alert: Dict[str, Any]) -> str:
    parts = [
        str(alert.get("event_type") or ""),
        str(alert.get("source_tool") or ""),
        str(alert.get("severity") or ""),
        " ".join(str(item.get("statement") or "") for item in state.get("hypotheses") or []),
    ]
    return " ".join(parts).lower()


def _source_ip(state: Dict[str, Any], alert: Dict[str, Any]) -> str:
    candidate = _clean(alert.get("source_ip") or alert.get("src_ip"), 64)
    if candidate:
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            return ""
    # Ingested raw logs may not set source_ip; fall back to extracted IOCs.
    extracted = alert.get("extracted_iocs")
    if isinstance(extracted, dict):
        for value in extracted.get("ips") or []:
            ip = _clean(value, 64)
            try:
                ipaddress.ip_address(ip)
                return ip
            except ValueError:
                continue
    return ""


def _primary_user(alert: Dict[str, Any]) -> str:
    user = _clean(alert.get("user") or alert.get("username"))
    if user:
        return user
    extracted = alert.get("extracted_iocs")
    if isinstance(extracted, dict) and extracted.get("users"):
        return _clean(extracted["users"][0])
    return ""


def _target_host(alert: Dict[str, Any]) -> str:
    return _clean(
        alert.get("destination_host")
        or alert.get("host")
        or alert.get("hostname")
        or alert.get("destination_ip"),
        120,
    )


def _ip_trust_status(state: Dict[str, Any], ip: str) -> str:
    """Return 'trusted', 'malicious', or 'untrusted' for the source IP."""
    for match in state.get("entity_trust_matches") or []:
        if not isinstance(match, dict):
            continue
        if match.get("entity_value") == ip:
            status = str(match.get("trust_status") or "")
            if status in ("trusted", "malicious"):
                return status
    return "untrusted"


def _ip_is_benign_in_intel(state: Dict[str, Any], ip: str) -> bool:
    for item in state.get("threat_intel_evidence") or []:
        finding = str(item.get("finding") or "")
        if ip and ip in finding:
            lowered = finding.lower()
            if any(f"({category})" in lowered for category in _BENIGN_IP_CATEGORIES):
                return True
    return False


def _is_internal_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return bool(address.is_private or address.is_loopback or address.is_link_local)


def draft_response_actions(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Draft governed dry-run response actions for a correlated case.

    Returns a deterministic list of action dicts with keys ``id``,
    ``connector``, ``target``, ``mode`` (always ``dry_run``), ``status``,
    ``command_or_payload``, and ``reason``. Nothing is executed.
    """
    try:
        return _draft(state if isinstance(state, dict) else {})
    except Exception:
        # A playbook bug must never break an API response.
        return []


def _draft(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    confidence = float(state.get("confidence_score") or 0.0)
    alert = state.get("alert") if isinstance(state.get("alert"), dict) else {}
    event_text = _event_text(state, alert)
    technique_ids = _technique_ids(state)
    actions: List[Dict[str, Any]] = []

    # A case auto-closed below the 0.30 threshold is benign: no response is
    # drafted because there is nothing for the analyst to approve.
    if confidence < 0.30:
        return actions

    ip = _source_ip(state, alert)
    if ip:
        trusted = _ip_trust_status(state, ip) == "trusted"
        internal = _is_internal_ip(ip)
        benign_intel = _ip_is_benign_in_intel(state, ip)
        if not trusted and not internal and not benign_intel:
            actions.append(
                {
                    "id": "firewall_block",
                    "connector": "firewall",
                    "target": ip,
                    "mode": "dry_run",
                    "status": "pending_approval",
                    "command_or_payload": f"iptables -A INPUT -s {ip} -j DROP",
                    "reason": (
                        f"Source {ip} is untrusted at confidence {confidence:.2f}; "
                        "draft a perimeter block for analyst approval."
                    ),
                }
            )

    user = _primary_user(alert)
    credential_risk = _technique_matches(technique_ids, _CREDENTIAL_TECHNIQUES) or any(
        keyword in event_text for keyword in _CREDENTIAL_EVENT_KEYWORDS
    )
    if user and credential_risk:
        actions.append(
            {
                "id": "identity_containment",
                "connector": "identity",
                "target": user,
                "mode": "dry_run",
                "status": "pending_approval",
                "command_or_payload": (
                    'POST /soar/identity/sessions/revoke '
                    f'{{"user": "{user}", "enforce_mfa_reset": true}}'
                ),
                "reason": (
                    f"Credential/login risk for user {user} "
                    f"({', '.join(technique_ids) or 'auth event'}); "
                    "draft session revocation and MFA reset for analyst approval."
                ),
            }
        )

    host = _target_host(alert)
    execution_risk = _technique_matches(technique_ids, _EXECUTION_TECHNIQUES) or any(
        keyword in event_text for keyword in _EXECUTION_EVENT_KEYWORDS
    )
    if host and execution_risk:
        actions.append(
            {
                "id": "edr_isolate",
                "connector": "edr",
                "target": host,
                "mode": "dry_run",
                "status": "pending_approval",
                "command_or_payload": (
                    'POST /soar/edr/isolate '
                    f'{{"host": "{host}", "isolate": true}}'
                ),
                "reason": (
                    f"Execution/high-severity endpoint risk on {host}; "
                    "draft an endpoint isolation payload for analyst approval."
                ),
            }
        )

    return actions
