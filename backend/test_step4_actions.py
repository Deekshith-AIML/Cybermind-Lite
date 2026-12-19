"""Step 4 verification: governed dry-run response connectors via TestClient."""

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from main import app

client = TestClient(app)

# Sample-scenario IPs this test touches; decisions record trust verdicts for
# them, which would shift test_graph.py confidence bands. Clean at start and
# end so the suites are order-independent.
_FIXTURE_IPS = ("185.220.101.4", "103.21.244.0")
_DB_PATH = Path(__file__).resolve().parent / "db" / "checkpoints.db"


def _clean_fixture_trust() -> None:
    with sqlite3.connect(_DB_PATH) as connection:
        connection.execute(
            "DELETE FROM entity_trust WHERE entity_value IN (?, ?)",
            _FIXTURE_IPS,
        )
        connection.commit()


def _actions_by_id(response_data: dict) -> dict:
    return {item["id"]: item for item in response_data.get("proposed_actions") or []}


def main() -> None:
    _clean_fixture_trust()
    # 1. ssh_brute_force pauses at human approval with pending dry-run actions.
    response = client.post(
        "/api/investigate", json={"sample_name": "ssh_brute_force"}
    )
    assert response.status_code == 200, response.text
    paused = response.json()
    assert paused["needs_approval"] is True, "expected pause at human approval"
    assert paused.get("mitre_techniques"), "mitre_techniques missing from response"
    actions = _actions_by_id(paused)
    print(f"[1] paused actions={list(actions)}", flush=True)

    assert "firewall_block" in actions, "firewall_block not drafted for ssh case"
    firewall = actions["firewall_block"]
    assert firewall["connector"] == "firewall"
    assert firewall["target"] == "185.220.101.4"
    assert firewall["mode"] == "dry_run"
    assert firewall["status"] == "pending_approval", firewall["status"]
    assert "iptables -A INPUT -s 185.220.101.4 -j DROP" == firewall["command_or_payload"]
    assert firewall["reason"]

    assert "identity_containment" in actions, "identity_containment not drafted"
    identity = actions["identity_containment"]
    assert identity["connector"] == "identity"
    assert identity["target"] == "root"
    assert identity["mode"] == "dry_run"
    assert identity["status"] == "pending_approval", identity["status"]

    # GET returns the same pending drafts for the workspace.
    fetched = client.get(f"/api/investigations/{paused['thread_id']}")
    assert fetched.status_code == 200, fetched.text
    fetched_actions = _actions_by_id(fetched.json())
    assert fetched_actions.get("firewall_block", {}).get("status") == "pending_approval"
    print("[2] GET investigation returns pending actions", flush=True)

    # 2. APPROVED flips drafted actions to executed_dry_run (dry run only).
    decision = client.post(
        f"/api/investigations/{paused['thread_id']}/decision",
        json={"decision": "APPROVED", "analyst_note": "confirmed brute force"},
    )
    assert decision.status_code == 200, decision.text
    approved = decision.json()
    approved_actions = _actions_by_id(approved)
    print(f"[3] approved statuses="
          f"{ {k: v['status'] for k, v in approved_actions.items()} }", flush=True)
    assert approved_actions, "decision response missing proposed_actions"
    assert all(
        item["mode"] == "dry_run" for item in approved_actions.values()
    ), "actions must stay dry_run"
    assert all(
        item["status"] == "executed_dry_run" for item in approved_actions.values()
    ), approved_actions
    assert approved["status"] == "CLOSED_RESOLVED"

    # 3. REJECTED marks drafted actions as skipped.
    second = client.post("/api/investigate", json={"sample_name": "sqli_attempt"})
    assert second.status_code == 200, second.text
    sqli = second.json()
    sqli_actions = _actions_by_id(sqli)
    assert sqli_actions.get("firewall_block", {}).get("status") == "pending_approval"
    rejected = client.post(
        f"/api/investigations/{sqli['thread_id']}/decision",
        json={"decision": "REJECTED"},
    )
    assert rejected.status_code == 200, rejected.text
    rejected_actions = _actions_by_id(rejected.json())
    print(f"[4] rejected statuses="
          f"{ {k: v['status'] for k, v in rejected_actions.items()} }", flush=True)
    assert rejected_actions, "rejected response missing proposed_actions"
    assert all(item["status"] == "skipped" for item in rejected_actions.values())

    # 4. Auto-closed false positive drafts no actions (nothing to approve).
    fp = client.post("/api/investigate", json={"sample_name": "false_positive"})
    assert fp.status_code == 200, fp.text
    fp_data = fp.json()
    assert fp_data["needs_approval"] is False
    assert fp_data.get("proposed_actions") == [], fp_data.get("proposed_actions")
    print("[5] false positive drafts no actions", flush=True)

    # Leave the shared trust store exactly as the sample scenarios expect it.
    _clean_fixture_trust()

    print("STEP 4 DRY-RUN CONNECTOR VERIFICATION PASSED")


if __name__ == "__main__":
    main()
