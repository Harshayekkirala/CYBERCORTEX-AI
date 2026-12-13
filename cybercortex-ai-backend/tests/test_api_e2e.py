"""End-to-end synthetic investigation through the HTTP API."""
import json

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client(db_dataset):
    from app.api.main import app
    with TestClient(app) as c:
        yield c


def test_health_and_ready(client):
    assert client.get("/api/health").json()["status"] == "ok"
    r = client.get("/api/ready").json()
    assert r["status"] == "ready" and r["events"] > 10_000


def test_full_investigation_flow(client):
    ov = client.get("/api/dashboard/overview").json()
    assert ov["totalEvents"] > 10_000 and ov["openIncidents"] >= 5 and ov["anchorTime"]
    incs = client.get("/api/incidents", params={"include_suppressed": False}).json()
    top = incs[0]
    assert top["severity"] == "Critical" and not top["suppressed"]
    d = client.get(f"/api/incidents/{top['id']}").json()
    assert d["timeline"] and d["agentFindings"] and d["recommendations"] and d["riskFactors"]
    assert {f["agentId"] for f in d["agentFindings"]} >= {"identity", "network", "endpoint", "triage", "investigation"}
    ev = client.get(f"/api/events/{d['eventIds'][0]}").json()
    assert ev["incidentId"] == top["id"] and ev["raw"] and ev["normalized"]["provenance"]
    path = client.get(f"/api/attack-paths/{top['id']}").json()
    assert path["stages"] and all(s["evidence"] for s in path["stages"])
    ex = client.get(f"/api/explanations/{top['id']}").json()
    assert ex["method"] == "template-evidence-v1" and ex["observations"] and ex["inferences"] and "not model feature attributions" in ex["disclaimer"]
    g = client.get("/api/knowledge-graph", params={"incident_id": top["id"]}).json()
    assert g["nodes"] and g["edges"]
    e0 = next(e for e in g["edges"] if e["evidenceCount"])
    assert client.get(f"/api/knowledge-graph/edges/{e0['id']}").json()["supportingEvents"]
    # analyst workflow
    p = client.patch(f"/api/incidents/{top['id']}", json={"status": "Investigating", "assignee": "S. Chen", "author": "tester"}).json()
    assert p["status"] == "Investigating" and any(t["kind"] == "analyst" for t in p["timeline"])
    client.post(f"/api/incidents/{top['id']}/notes", json={"text": "<script>alert(1)</script> checked FS-CLAIMS-01", "author": "tester"})
    rep = client.post("/api/reports/generate", json={"incident_id": top["id"], "author": "tester"}).json()
    html = client.get(f"/api/reports/{rep['id']}/export.html").text
    assert "&lt;script&gt;" in html and "<script>alert" not in html
    js = client.get(f"/api/reports/{rep['id']}/export.json").json()
    assert js["incidentId"] == top["id"] and js["observations"] and js["inferences"] and js["recommendations"]
    rv = client.post(f"/api/explanations/{top['id']}/review", json={"reviewer": "t", "correctness": 4, "clarity": 5, "usefulness": 4}).json()
    assert rv["id"].startswith("REV-")


def test_validation_errors_are_structured(client):
    assert client.patch("/api/incidents/INC-NOPE", json={"status": "New"}).status_code == 404
    top = client.get("/api/incidents").json()[0]["id"]
    r = client.patch(f"/api/incidents/{top}", json={"status": "Exploded"})
    assert r.status_code == 400 and "status must be one of" in r.json()["detail"]
    assert client.get("/api/events", params={"range": "1y"}).status_code == 422


def test_event_search_and_pagination(client):
    r = client.get("/api/events", params={"page_size": 5, "page": 2, "source": "Network"}).json()
    assert r["page"] == 2 and len(r["items"]) == 5 and all(i["source"] == "Network" for i in r["items"])
    r2 = client.get("/api/events", params={"q": "type:file_rename", "page_size": 3}).json()
    assert r2["total"] >= 100 and all(i["rawEventType"] == "file_rename" for i in r2["items"])


def test_upload_with_mapping_and_rejections(client):
    csv = "ts,src,dst,user\n2026-01-01T00:00:00Z,10.0.0.1,198.51.100.9,alice\nnot-a-time,10.0.0.1,198.51.100.9,bob\n"
    mp = {"timestamp": "ts", "source_type": "network", "event_type_value": "flow", "source_ip": "src", "destination_ip": "dst", "user_id": "user"}
    r = client.post("/api/datasets/upload", files={"file": ("x.csv", csv, "text/csv")},
                    data={"dataset_id": "upload-test", "mapping": json.dumps(mp), "file_format": "csv", "analyze": "false"})
    job = r.json()["job"]
    assert job["accepted"] == 1 and job["rejected"] == 1
    detail = client.get(f"/api/imports/{job['id']}").json()
    assert detail["rejectedRows"][0]["reason"].startswith("mapping_error")


def test_agent_cards_describe_one_incident(client):
    agents = client.get("/api/agents").json()
    focus = {a["assignedIncident"] for a in agents}
    assert len(focus) == 1
    assert all(a["currentTask"].startswith(f"{a['assignedIncident']}:") for a in agents)
