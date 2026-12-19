"""Benchmark structured-state CyberMind Lite against an unstructured baseline.

The baseline intentionally performs redundant per-occurrence IP lookups,
tracks no hypotheses or completed checks, emits an uncited plain summary,
and escalates every alert. CyberMind Lite runs the real adaptive LangGraph
workflow (hypotheses, completed checks, decision history, RAG `[KB#]`, and
historical `[H#]` context) and auto-approves human-review cases so the
benchmark completes end to end across all four sample alerts.
"""

import json
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


BACKEND_DIR = Path(__file__).resolve().parents[1]
SAMPLE_ALERTS_DIR = BACKEND_DIR / "data" / "sample_alerts"
RESULTS_PATH = Path(__file__).resolve().parent / "results.json"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from agents.tools import check_ip_reputation
from graph import build_graph
from state import create_initial_state


SAMPLE_FILES = [
    "ssh_brute_force.json",
    "sqli_attempt.json",
    "false_positive.json",
    "unfamiliar_login_vpn.json",
]

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_E_CITATION_RE = re.compile(r"\[E(\d+)\]")
_KB_CITATION_RE = re.compile(r"\[KB(\d+)\]")
_H_CITATION_RE = re.compile(r"\[H(\d+)\]")


def _load_alerts() -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for filename in SAMPLE_FILES:
        path = SAMPLE_ALERTS_DIR / filename
        alert = json.loads(path.read_text(encoding="utf-8"))
        alerts.append(
            {
                "filename": filename,
                "alert_id": alert.get("alert_id", filename),
                "alert": alert,
            }
        )
    return alerts


def _all_ip_occurrences(alert: dict[str, Any]) -> list[str]:
    occurrences: list[str] = []
    for entry in alert.get("related_logs", []) or []:
        occurrences.extend(_IPV4_RE.findall(str(entry)))
    return occurrences


def _evidence_items(values: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        *(values.get("logs_evidence") or []),
        *(values.get("threat_intel_evidence") or []),
    ]


def _report_section(report: str, heading: str, end_headings: list[str]) -> str:
    start = report.find(heading)
    if start < 0:
        return ""
    start += len(heading)
    ends = [
        report.find(end_heading, start)
        for end_heading in end_headings
        if report.find(end_heading, start) >= 0
    ]
    end = min(ends) if ends else len(report)
    return report[start:end]


def _citation_counts(
    report: str | None,
    evidence: list[dict[str, Any]],
    kb_references: list[dict[str, Any]] | None = None,
    historical_incidents: list[dict[str, Any]] | None = None,
) -> tuple[int, int]:
    """Count valid E/KB/H citations in their dedicated report sections.

    Section-aware counting avoids confusing the hypothesis ID `[H1]` in the
    Hypothesis Assessment with a historical incident citation `[H1]`.
    """
    text = report or ""
    evidence_section = _report_section(
        text, "Evidence & Citations", ["Hypothesis Assessment"]
    )
    knowledge_section = _report_section(
        text, "Knowledge & Historical Context", ["Risk Score"]
    )

    evidence_ids = {
        str(item.get("id")) for item in evidence if isinstance(item, dict) and item.get("id")
    }
    kb_ids = {
        str(item.get("id"))
        for item in (kb_references or [])
        if isinstance(item, dict) and item.get("id")
    }
    historical_ids = {
        str(item.get("id"))
        for item in (historical_incidents or [])
        if isinstance(item, dict) and item.get("id")
    }

    # Reporter citations are line-leading markers. Counting only those avoids
    # treating bracketed IDs embedded inside a historical summary snippet as
    # if they were citations made by the current report.
    e_citations = re.findall(r"(?m)^-\s*\[E(\d+)\]", evidence_section)
    kb_citations = re.findall(r"(?m)^-\s*\[KB(\d+)\]", knowledge_section)
    historical_citations = re.findall(r"(?m)^-\s*\[H(\d+)\]", knowledge_section)

    valid = sum(1 for number in e_citations if f"E{number}" in evidence_ids)
    valid += sum(1 for number in kb_citations if f"KB{number}" in kb_ids)
    valid += sum(1 for number in historical_citations if f"H{number}" in historical_ids)
    total = len(e_citations) + len(kb_citations) + len(historical_citations)
    return valid, total


def _citation_accuracy_pct(
    report: str | None,
    evidence: list[dict[str, Any]],
    kb_references: list[dict[str, Any]] | None = None,
    historical_incidents: list[dict[str, Any]] | None = None,
) -> float:
    valid, total = _citation_counts(report, evidence, kb_references, historical_incidents)
    if total:
        return round((valid / total) * 100, 2)
    # A non-empty report with no citations scores zero. A correctly closed
    # false positive has no report to cite, so it is not penalized here.
    return 0.0 if report else 100.0


def _vpn_hypothesis_adaptation(filename: str, values: dict[str, Any]) -> bool:
    if filename != "unfamiliar_login_vpn.json":
        return False

    hypotheses = [
        item for item in (values.get("hypotheses") or []) if isinstance(item, dict)
    ]
    weakened_compromise = any(
        "unauthorized account compromise" in str(item.get("statement", "")).lower()
        and item.get("status") == "weakened"
        and bool(item.get("weakening_evidence"))
        for item in hypotheses
    )
    completed = set(str(item) for item in (values.get("completed_checks") or []))
    decision_text = " ".join(
        f"{item.get('reason', '')} {item.get('next_action', '')}"
        for item in (values.get("decision_history") or [])
        if isinstance(item, dict)
    ).lower()

    return bool(
        weakened_compromise
        and "ip_ownership:203.0.113.45" in completed
        and "vpn_session:alice:09:42" in completed
        and "matching vpn session" in decision_text
    )


def _run_baseline(filename: str, alert: dict[str, Any]) -> dict[str, Any]:
    """Run the intentionally naive, non-adaptive single-pass baseline."""
    start = time.perf_counter()

    ip_occurrences = _all_ip_occurrences(alert)
    profiles = [check_ip_reputation(ip) for ip in ip_occurrences]
    unique_iocs = list(dict.fromkeys(ip_occurrences))
    max_abuse_score = max(
        [int(profile.get("abuse_score", 0) or 0) for profile in profiles],
        default=0,
    )
    duplicate_lookups = max(0, len(ip_occurrences) - len(unique_iocs))

    source_ip = alert.get("source_ip", "unknown source")
    destination = alert.get("destination_host", "unknown destination")
    event_type = str(alert.get("event_type") or "unknown event").replace("_", " ")
    final_report = (
        f"Baseline summary: {event_type} activity from {source_ip} against "
        f"{destination} involved {', '.join(unique_iocs) or 'no IPs'} and reached "
        f"a maximum abuse score of {max_abuse_score}. Review recommended."
    )
    # Naive behavior: every alert is generically escalated, including the
    # benign internal admin script.
    status = "NEEDS_REVIEW"

    latency_ms = (time.perf_counter() - start) * 1000
    valid_citations, citation_count = _citation_counts(final_report, [])

    evidence_support_pct = _citation_accuracy_pct(final_report, [])

    return {
        "filename": filename,
        "latency_ms": round(latency_ms, 3),
        "repeated_work": duplicate_lookups,
        "duplicate_ioc_lookups": duplicate_lookups,
        "total_ioc_lookups": len(ip_occurrences),
        "unique_iocs": unique_iocs,
        "checked_iocs": ip_occurrences,
        "completed_checks": [],
        "hypotheses": [],
        "hypotheses_tracked": False,
        "kb_references": [],
        "historical_incidents": [],
        "evidence_citation_support_pct": evidence_support_pct,
        "citation_accuracy_pct": evidence_support_pct,
        "valid_citations": valid_citations,
        "citation_count": citation_count,
        "status": status,
        "false_positive_handled": (
            filename == "false_positive.json" and status == "CLOSED_FALSE_POSITIVE"
        ),
        "vpn_hypothesis_adaptation": False,
        "final_report": final_report,
    }


def _run_cybermind_lite(
    compiled_graph,
    filename: str,
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Run the real adaptive LangGraph workflow for one alert."""
    thread_id = f"benchmark-{Path(filename).stem}-{uuid.uuid4().hex}"
    config = {"configurable": {"thread_id": thread_id}}
    initial_state = create_initial_state(
        investigation_id=f"INV-BENCH-{uuid.uuid4().hex[:8]}",
        alert=alert,
    )

    start = time.perf_counter()
    compiled_graph.invoke(initial_state, config)
    snapshot = compiled_graph.get_state(config)
    needs_approval = "human_approval" in (snapshot.next or ())

    if needs_approval:
        compiled_graph.update_state(config, {"human_decision": "APPROVED"})
        compiled_graph.invoke(None, config)
        snapshot = compiled_graph.get_state(config)

    latency_ms = (time.perf_counter() - start) * 1000
    values = snapshot.values or {}
    evidence = _evidence_items(values)
    checked_iocs = list(values.get("checked_iocs") or [])
    duplicate_lookups = max(0, len(checked_iocs) - len(set(checked_iocs)))
    kb_references = list(values.get("kb_references") or [])
    historical_incidents = list(values.get("historical_incidents") or [])
    hypotheses = list(values.get("hypotheses") or [])
    valid_citations, citation_count = _citation_counts(
        values.get("final_report"), evidence, kb_references, historical_incidents
    )
    evidence_support_pct = _citation_accuracy_pct(
        values.get("final_report"), evidence, kb_references, historical_incidents
    )

    return {
        "filename": filename,
        "thread_id": thread_id,
        "latency_ms": round(latency_ms, 3),
        "repeated_work": duplicate_lookups,
        "duplicate_ioc_lookups": duplicate_lookups,
        "total_ioc_lookups": len(checked_iocs),
        "unique_iocs": list(dict.fromkeys(checked_iocs)),
        "checked_iocs": checked_iocs,
        "new_iocs": list(values.get("new_iocs") or []),
        "completed_checks": list(values.get("completed_checks") or []),
        "open_questions": list(values.get("open_questions") or []),
        "decision_history": list(values.get("decision_history") or []),
        "hypotheses": hypotheses,
        "hypotheses_tracked": bool(hypotheses),
        "kb_references": kb_references,
        "historical_incidents": historical_incidents,
        "evidence_citation_support_pct": evidence_support_pct,
        "citation_accuracy_pct": evidence_support_pct,
        "valid_citations": valid_citations,
        "citation_count": citation_count,
        "status": values.get("status"),
        "confidence_score": values.get("confidence_score"),
        "loop_count": values.get("loop_count"),
        "needs_approval_initial": needs_approval,
        "auto_approved": needs_approval,
        "human_decision": values.get("human_decision"),
        "false_positive_handled": (
            filename == "false_positive.json"
            and values.get("status") == "CLOSED_FALSE_POSITIVE"
            and not needs_approval
            and values.get("human_decision") is None
        ),
        "vpn_hypothesis_adaptation": _vpn_hypothesis_adaptation(filename, values),
        "final_report": values.get("final_report"),
    }


def _aggregate(per_alert: list[dict[str, Any]]) -> dict[str, Any]:
    def pooled_citation_pct(approach: str) -> float:
        valid = sum(item[approach]["valid_citations"] for item in per_alert)
        total = sum(item[approach]["citation_count"] for item in per_alert)
        return round((valid / total) * 100, 2) if total else 0.0

    false_positive = next(
        item for item in per_alert if item["filename"] == "false_positive.json"
    )
    vpn_case = next(
        item for item in per_alert if item["filename"] == "unfamiliar_login_vpn.json"
    )

    baseline_support = pooled_citation_pct("baseline")
    cyber_support = pooled_citation_pct("cybermind_lite")
    baseline_repeated = sum(item["baseline"]["repeated_work"] for item in per_alert)
    cyber_repeated = sum(item["cybermind_lite"]["repeated_work"] for item in per_alert)

    return {
        "baseline": {
            "repeated_work": baseline_repeated,
            "duplicate_ioc_lookups": baseline_repeated,
            "avg_latency_ms": round(
                sum(item["baseline"]["latency_ms"] for item in per_alert) / len(per_alert),
                3,
            ),
            "evidence_citation_support_pct": baseline_support,
            "citation_accuracy_pct": baseline_support,
            "false_positive_handled": bool(
                false_positive["baseline"]["false_positive_handled"]
            ),
            "vpn_hypothesis_adaptation": bool(
                vpn_case["baseline"]["vpn_hypothesis_adaptation"]
            ),
        },
        "cybermind_lite": {
            "repeated_work": cyber_repeated,
            "duplicate_ioc_lookups": cyber_repeated,
            "avg_latency_ms": round(
                sum(item["cybermind_lite"]["latency_ms"] for item in per_alert)
                / len(per_alert),
                3,
            ),
            "evidence_citation_support_pct": cyber_support,
            "citation_accuracy_pct": cyber_support,
            "false_positive_handled": bool(
                false_positive["cybermind_lite"]["false_positive_handled"]
            ),
            "vpn_hypothesis_adaptation": bool(
                vpn_case["cybermind_lite"]["vpn_hypothesis_adaptation"]
            ),
        },
    }


def _print_table(per_alert: list[dict[str, Any]], summary: dict[str, Any]) -> None:
    print("CyberMind Lite Benchmark")
    print("========================")
    print(
        f"{'Alert':<28} {'Base rep':>9} {'Cyber rep':>10} "
        f"{'Base ms':>10} {'Cyber ms':>12} {'Base support':>13} {'Cyber support':>14}  Cyber status"
    )
    print("-" * 126)
    for item in per_alert:
        baseline = item["baseline"]
        cyber = item["cybermind_lite"]
        print(
            f"{item['filename']:<28} {baseline['repeated_work']:>9} "
            f"{cyber['repeated_work']:>10} {baseline['latency_ms']:>10.3f} "
            f"{cyber['latency_ms']:>12.3f} {baseline['evidence_citation_support_pct']:>12.1f}% "
            f"{cyber['evidence_citation_support_pct']:>13.1f}%  {cyber['status']}"
        )

    baseline = summary["baseline"]
    cyber = summary["cybermind_lite"]
    print("\nMetric comparison (all 4 alerts)")
    print("-" * 72)
    print(f"{'Metric':<34} {'Baseline':>18} {'CyberMind Lite':>18}")
    print("-" * 72)
    print(
        f"{'Repeated Work (duplicate checks)':<34} {baseline['repeated_work']:>18} "
        f"{cyber['repeated_work']:>18}"
    )
    print(
        f"{'Evidence & Citation Support (%)':<34} "
        f"{baseline['evidence_citation_support_pct']:>17.1f}% "
        f"{cyber['evidence_citation_support_pct']:>17.1f}%"
    )
    print(
        f"{'False Positive Handling':<34} "
        f"{'PASS' if baseline['false_positive_handled'] else 'FAIL':>18} "
        f"{'PASS' if cyber['false_positive_handled'] else 'FAIL':>18}"
    )
    print(
        f"{'VPN Hypothesis Adaptation':<34} "
        f"{'PASS' if baseline['vpn_hypothesis_adaptation'] else 'FAIL':>18} "
        f"{'PASS' if cyber['vpn_hypothesis_adaptation'] else 'FAIL':>18}"
    )
    print(
        f"{'Avg Latency (ms)':<34} {baseline['avg_latency_ms']:>18.3f} "
        f"{cyber['avg_latency_ms']:>18.3f}"
    )


def main() -> None:
    alerts = _load_alerts()
    compiled_graph = build_graph()

    per_alert: list[dict[str, Any]] = []
    for item in alerts:
        filename = item["filename"]
        alert = item["alert"]
        baseline = _run_baseline(filename, alert)
        cybermind_lite = _run_cybermind_lite(compiled_graph, filename, alert)
        per_alert.append(
            {
                "filename": filename,
                "alert_id": item["alert_id"],
                "baseline": baseline,
                "cybermind_lite": cybermind_lite,
            }
        )

    summary = _aggregate(per_alert)
    results = {
        "generated_at": datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
        "summary": summary,
        "per_alert": per_alert,
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")

    _print_table(per_alert, summary)
    print(f"\nSaved structured results to {RESULTS_PATH}")


if __name__ == "__main__":
    main()
