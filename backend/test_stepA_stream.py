"""Step A verification: SSE investigation stream and expanded knowledge base."""

import json
from typing import Any

from fastapi.testclient import TestClient

from main import app
from rag.retriever import retrieve_knowledge

client = TestClient(app)


def _parse_sse(body: str) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    for block in body.split("\n\n"):
        lines = [line for line in block.splitlines() if line.strip()]
        if not lines:
            continue
        name = None
        data = None
        for line in lines:
            if line.startswith("event:"):
                name = line[len("event:"):].strip()
            elif line.startswith("data:"):
                data = json.loads(line[len("data:"):].strip())
        if name is not None and data is not None:
            events.append((name, data))
    return events


def main() -> None:
    # 1. Stream the ssh_brute_force sample end to end.
    with client.stream(
        "POST",
        "/api/investigate/stream",
        json={"sample_name": "ssh_brute_force"},
    ) as response:
        assert response.status_code == 200, response.status_code
        assert response.headers["content-type"].startswith("text/event-stream")
        body = "".join(chunk for chunk in response.iter_text())

    events = _parse_sse(body)
    names = [name for name, _ in events]
    print(f"[1] events: {names}", flush=True)

    node_events = [data for name, data in events if name == "node"]
    assert node_events, "no node events streamed"
    assert names[-1] == "complete", f"last event must be complete, got {names[-1]}"
    assert "error" not in names, "stream reported an error event"

    # 2. Node events are sequential and carry the documented fields.
    assert node_events[0]["node"] == "planner", node_events[0]["node"]
    steps = [item["step"] for item in node_events]
    assert steps == list(range(1, len(steps) + 1)), f"steps not sequential: {steps}"
    seen_nodes = []
    for item in node_events:
        for key in (
            "node",
            "step",
            "message",
            "completed_checks",
            "hypotheses_count",
            "confidence_score",
            "mitre_techniques",
        ):
            assert key in item, f"node event missing {key}: {item}"
        assert item["message"], "node message must be non-empty"
        seen_nodes.append(item["node"])
    assert "correlator" in seen_nodes, seen_nodes
    assert "reporter" in seen_nodes, seen_nodes
    print(f"[2] node order: {seen_nodes}", flush=True)

    # 3. Complete payload matches POST /api/investigate shape.
    complete = dict(events[-1][1])
    for key in (
        "thread_id",
        "status",
        "confidence_score",
        "hypotheses",
        "completed_checks",
        "mitre_techniques",
        "proposed_actions",
        "needs_approval",
        "final_report",
        "event_log",
    ):
        assert key in complete, f"complete payload missing {key}"
    assert complete["needs_approval"] is True
    assert complete["mitre_techniques"], "complete payload missing MITRE mapping"
    assert complete["proposed_actions"], "complete payload missing proposed_actions"
    assert all(
        item["mode"] == "dry_run" for item in complete["proposed_actions"]
    )
    print(
        f"[3] complete: thread={complete['thread_id']} "
        f"confidence={complete['confidence_score']} "
        f"actions={[a['id'] for a in complete['proposed_actions']]}",
        flush=True,
    )

    # 4. Plain POST /api/investigate still works exactly as before.
    plain = client.post("/api/investigate", json={"sample_name": "sqli_attempt"})
    assert plain.status_code == 200, plain.text
    plain_data = plain.json()
    assert plain_data["thread_id"] and "proposed_actions" in plain_data
    print("[4] POST /api/investigate unchanged", flush=True)

    # 5. Expanded knowledge base retriever queries.
    xss_hits = retrieve_knowledge("SQLi OR XSS <script> alert", top_k=3)
    assert any(item["source"] == "xss_reflected_stored.md" for item in xss_hits), xss_hits
    ssrf_hits = retrieve_knowledge("curl metadata ssrf", top_k=3)
    assert any(item["source"] == "ssrf_internal_probe.md" for item in ssrf_hits), ssrf_hits
    print(
        f"[5] retrieval: xss={xss_hits[0]['source']} ssrf={ssrf_hits[0]['source']}",
        flush=True,
    )

    print("STEP A STREAM + KB VERIFICATION PASSED")


if __name__ == "__main__":
    main()
