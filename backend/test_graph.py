"""End-to-end checks for all CyberMind Lite sample alerts."""

import json
import uuid
from pathlib import Path

from graph import graph
from state import create_initial_state


SAMPLE_ALERTS_DIR = Path(__file__).resolve().parent / "data" / "sample_alerts"


def _load_alert(filename: str) -> dict:
    return json.loads((SAMPLE_ALERTS_DIR / filename).read_text(encoding="utf-8"))


def _config(label: str) -> dict:
    return {
        "configurable": {
            "thread_id": f"cybermind-lite-{label}-{uuid.uuid4().hex}",
        }
    }


def _print_state(label: str, state: dict) -> None:
    print(f"\n=== {label} ===")
    print(f"loop_count: {state.get('loop_count')}")
    print(f"status: {state.get('status')}")
    print(f"confidence_score: {state.get('confidence_score')}")
    print(f"new_iocs: {state.get('new_iocs')}")
    print(f"checked_iocs: {state.get('checked_iocs')}")
    print(f"hypotheses: {state.get('hypotheses')}")
    print(f"completed_checks: {state.get('completed_checks')}")
    print(f"open_questions: {state.get('open_questions')}")
    print(f"decision_history: {state.get('decision_history')}")
    print(f"kb_references: {state.get('kb_references')}")
    print(f"historical_incidents: {state.get('historical_incidents')}")
    print(f"logs_evidence: {state.get('logs_evidence')}")
    print(f"threat_intel_evidence: {state.get('threat_intel_evidence')}")


def _run_until_human_pause(label: str, filename: str) -> tuple[dict, dict]:
    config = _config(label)
    alert = _load_alert(filename)
    initial_state = create_initial_state(
        investigation_id=f"INV-{label}-{uuid.uuid4().hex[:8]}",
        alert=alert,
    )

    graph.invoke(initial_state, config)
    snapshot = graph.get_state(config)
    paused_state = snapshot.values
    _print_state(f"{label} paused before human approval", paused_state)
    print(f"next_nodes: {snapshot.next}")
    assert snapshot.next == ("human_approval",)
    assert paused_state.get("status") == "NEEDS_REVIEW"
    return config, paused_state


def _approve_and_finish(config: dict) -> dict:
    graph.update_state(config, {"human_decision": "APPROVED"})
    graph.invoke(None, config)
    return graph.get_state(config).values


def _assert_knowledge_context(state: dict, expected_source: str | None = None) -> None:
    kb_references = state.get("kb_references") or []
    historical_incidents = state.get("historical_incidents") or []
    assert kb_references, "kb_references should be populated by the correlator"
    assert historical_incidents, "historical_incidents should be populated by the correlator"
    assert all(item.get("id", "").startswith("KB") for item in kb_references)
    assert all(item.get("id", "").startswith("H") for item in historical_incidents)
    if expected_source:
        assert any(item.get("source") == expected_source for item in kb_references)


def _assert_report_knowledge_citations(state: dict, report: str) -> None:
    for item in state.get("kb_references") or []:
        assert f"[{item['id']}]" in report
    for item in state.get("historical_incidents") or []:
        assert f"[{item['id']}]" in report
    assert "Knowledge & Historical Context" in report
    assert "do not override current evidence" in report


def test_ssh_brute_force() -> None:
    config, paused_state = _run_until_human_pause(
        "ssh-brute-force", "ssh_brute_force.json"
    )

    assert paused_state.get("loop_count") == 1
    assert paused_state.get("new_iocs") == ["91.199.212.52"]
    assert paused_state.get("checked_iocs") == [
        "185.220.101.4",
        "91.199.212.52",
    ]
    assert [item["id"] for item in paused_state.get("logs_evidence", [])] == [
        "E3",
        "E9",
    ]
    assert [
        item["id"] for item in paused_state.get("threat_intel_evidence", [])
    ] == ["E4", "E10"]
    assert 0.80 <= float(paused_state.get("confidence_score", 0.0)) <= 0.92
    _assert_knowledge_context(paused_state, "t1110_brute_force.md")

    final_state = _approve_and_finish(config)
    _print_state("ssh_brute_force final state", final_state)
    print(f"final_report:\n{final_state.get('final_report')}")
    assert final_state.get("status") == "CLOSED_RESOLVED"
    assert final_state.get("human_decision") == "APPROVED"
    assert 0.80 <= float(final_state.get("confidence_score", 0.0)) <= 0.92
    assert "[E3]" in (final_state.get("final_report") or "")
    assert "[E4]" in (final_state.get("final_report") or "")
    assert final_state.get("recommendations")
    _assert_report_knowledge_citations(paused_state, final_state.get("final_report") or "")


def test_sqli_attempt() -> None:
    config, paused_state = _run_until_human_pause("sqli", "sqli_attempt.json")

    assert paused_state.get("loop_count") == 0
    assert paused_state.get("new_iocs") == []
    assert paused_state.get("checked_iocs") == ["103.21.244.0"]
    assert paused_state.get("logs_evidence")
    assert paused_state.get("threat_intel_evidence")
    assert 0.50 <= float(paused_state.get("confidence_score", 0.0)) <= 0.65
    _assert_knowledge_context(paused_state, "t1190_sqli.md")

    final_state = _approve_and_finish(config)
    _print_state("sqli_attempt final state", final_state)
    print(f"final_report:\n{final_state.get('final_report')}")
    assert final_state.get("status") == "CLOSED_RESOLVED"
    assert final_state.get("human_decision") == "APPROVED"
    assert final_state.get("final_report")
    assert final_state.get("recommendations")
    for item in [
        *(paused_state.get("logs_evidence") or []),
        *(paused_state.get("threat_intel_evidence") or []),
    ]:
        assert f"[{item['id']}]" in final_state["final_report"]
    _assert_report_knowledge_citations(paused_state, final_state["final_report"])


def test_false_positive() -> None:
    config = _config("false-positive")
    alert = _load_alert("false_positive.json")
    initial_state = create_initial_state(
        investigation_id=f"INV-false-positive-{uuid.uuid4().hex[:8]}",
        alert=alert,
    )

    graph.invoke(initial_state, config)
    snapshot = graph.get_state(config)
    final_state = snapshot.values
    _print_state("false_positive final state", final_state)
    print(f"next_nodes: {snapshot.next}")

    assert snapshot.next == ()
    assert final_state.get("status") == "CLOSED_FALSE_POSITIVE"
    assert final_state.get("loop_count") == 0
    assert final_state.get("new_iocs") == []
    assert final_state.get("checked_iocs") == ["10.0.0.15"]
    _assert_knowledge_context(final_state, "false_positive_triage.md")
    assert float(final_state.get("confidence_score", 1.0)) < 0.30
    assert final_state.get("human_decision") is None
    assert final_state.get("final_report") is None


def test_unfamiliar_login_vpn() -> None:
    config, paused_state = _run_until_human_pause(
        "unfamiliar-login-vpn", "unfamiliar_login_vpn.json"
    )

    assert paused_state.get("loop_count") == 1
    assert paused_state.get("checked_iocs") == ["203.0.113.45"]
    assert paused_state.get("new_iocs") == []
    assert [item["id"] for item in paused_state.get("logs_evidence", [])] == [
        "E3",
        "E9",
    ]
    assert [
        item["id"] for item in paused_state.get("threat_intel_evidence", [])
    ] == ["E4"]

    hypotheses = paused_state.get("hypotheses") or []
    assert hypotheses and hypotheses[0].get("statement") == "Possible unauthorized account compromise"
    assert hypotheses[0].get("status") == "weakened"
    assert "E4" in (hypotheses[0].get("weakening_evidence") or [])

    completed_checks = paused_state.get("completed_checks") or []
    assert completed_checks.count("ip_ownership:203.0.113.45") == 1
    assert "vpn_session:alice:09:42" in completed_checks

    decision_text = " ".join(
        f"{item.get('agent', '')} {item.get('reason', '')} {item.get('next_action', '')}"
        for item in (paused_state.get("decision_history") or [])
        if isinstance(item, dict)
    ).lower()
    assert "matching vpn session" in decision_text
    assert "skipped ip_ownership:203.0.113.45" in decision_text
    assert "corporate vpn" in decision_text

    open_questions = paused_state.get("open_questions") or []
    assert "matching VPN session" not in open_questions
    assert any("Confirm with alice" in question for question in open_questions)
    _assert_knowledge_context(paused_state, "vpn_unfamiliar_login.md")
    assert any(
        "matching VPN session" in str(item.get("resolving_check", ""))
        for item in (paused_state.get("historical_incidents") or [])
    )

    final_state = _approve_and_finish(config)
    _print_state("unfamiliar_login_vpn final state", final_state)
    print(f"final_report:\n{final_state.get('final_report')}")
    assert final_state.get("status") == "CLOSED_RESOLVED"
    assert final_state.get("human_decision") == "APPROVED"
    report = final_state.get("final_report") or ""
    assert "[E3]" in report
    assert "[E4]" in report
    assert "Possible unauthorized account compromise" in report
    assert "weakened" in report
    assert "ip_ownership:203.0.113.45" in report
    assert "vpn_session:alice:09:42" in report
    assert "Confirm with alice" in report
    assert final_state.get("recommendations")
    _assert_report_knowledge_citations(paused_state, report)


def main() -> None:
    test_ssh_brute_force()
    test_sqli_attempt()
    test_false_positive()
    test_unfamiliar_login_vpn()
    print("\nAll 4 graph scenarios passed.")


if __name__ == "__main__":
    main()
