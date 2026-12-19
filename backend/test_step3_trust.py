"""Step 3 closed-loop verification: ingest -> decision -> trust -> recall."""

from fastapi.testclient import TestClient

from main import app

client = TestClient(app)

ALERT = {
    "alert_id": "ALERT-TRUST-001",
    "event_type": "suspicious_login",
    "severity": "high",
    "timestamp": "2026-12-19T10:00:00Z",
    "source_ip": "198.51.100.77",
    "destination_host": "mail.corp.example",
    "summary": "Unusual login from unknown IP 198.51.100.77 for user dana.",
    "related_logs": [
        "login success user=dana src=198.51.100.77 dst=mail.corp.example",
    ],
}


def main() -> None:
    # Ensure a clean trust state for the test IP (remove any prior run artifacts).
    import sqlite3
    from pathlib import Path

    db_path = Path(__file__).resolve().parent / "db" / "checkpoints.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "DELETE FROM entity_trust WHERE entity_value = '198.51.100.77'"
        )
        conn.commit()

    # 1. Ingest a new alert from an unknown IP.
    response = client.post("/api/ingest", json={"alert": ALERT})
    assert response.status_code == 200, response.text
    first = response.json()
    thread_id = first["thread_id"]
    first_confidence = float(first["confidence_score"])
    print(f"[1] ingested thread={thread_id} confidence={first_confidence}")

    # 2. Reject as false positive with an analyst note.
    decision = client.post(
        f"/api/investigations/{thread_id}/decision",
        json={
            "decision": "REJECTED",
            "analyst_note": "New branch office NAT gateway",
        },
    )
    assert decision.status_code == 200, decision.text
    decision_data = decision.json()
    recorded = decision_data.get("entity_trust_recorded") or []
    print(f"[2] decision recorded trust={recorded}")
    assert decision_data.get("analyst_note") == "New branch office NAT gateway"
    assert any(
        item.get("entity_value") == "198.51.100.77"
        and item.get("trust_status") == "trusted"
        for item in recorded
    ), "expected 198.51.100.77 recorded as trusted"

    # 3. GET /api/memory/trust includes the trusted IP.
    trust = client.get("/api/memory/trust")
    assert trust.status_code == 200, trust.text
    entries = trust.json()
    match = [
        item
        for item in entries
        if item.get("entity_value") == "198.51.100.77"
        and item.get("trust_status") == "trusted"
    ]
    print(f"[3] trust entries={len(entries)} matched={match}")
    assert match, "198.51.100.77 missing from /api/memory/trust"
    assert match[0].get("reason") == "New branch office NAT gateway"

    # 4. Second alert from the same IP: correlator recalls the verdict.
    second_alert = dict(ALERT)
    second_alert["alert_id"] = "ALERT-TRUST-002"
    second_alert["related_logs"] = [
        "login success user=dana src=198.51.100.77 dst=mail.corp.example "
        "attempt=2",
    ]
    response2 = client.post("/api/ingest", json={"alert": second_alert})
    assert response2.status_code == 200, response2.text
    second = response2.json()
    second_confidence = float(second["confidence_score"])
    print(
        f"[4] second thread={second['thread_id']} "
        f"confidence={second_confidence} (first={first_confidence})"
    )

    trust_matches = second.get("entity_trust_matches") or []
    assert any(
        item.get("entity_value") == "198.51.100.77"
        and item.get("trust_status") == "trusted"
        for item in trust_matches
    ), f"correlator did not recall trust: {trust_matches}"

    event_text = " ".join(
        str(item.get("note", "")) for item in second.get("event_log") or []
    )
    assert "Prior analyst verdict marked 198.51.100.77 as trusted" in event_text, (
        f"trust note missing from event_log: {event_text}"
    )
    assert second_confidence < first_confidence, (
        f"confidence not lowered: {second_confidence} >= {first_confidence}"
    )

    decision_text = " ".join(
        str(item.get("reason", "")) for item in second.get("decision_history") or []
    )
    assert "trusted" in decision_text.lower(), (
        f"trust reasoning missing from decision_history: {decision_text}"
    )

    print("STEP 3 CLOSED-LOOP VERIFICATION PASSED")


if __name__ == "__main__":
    main()
