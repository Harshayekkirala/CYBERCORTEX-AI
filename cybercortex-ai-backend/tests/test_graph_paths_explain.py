"""Graph idempotency, time-ordered attack paths, hypotheses policy, explanation validity and LLM claim rejection."""
import json

import httpx
from sqlalchemy import func, select

from app import models as m
from app.explain import llm
from app.explain.templates import build_explanation
from app.evaluation.metrics import reference_validity


def test_graph_ingestion_is_idempotent(db_dataset):
    from app.db import session_scope
    from app.services import run_analysis
    with session_scope() as s:
        before = (s.scalar(select(func.count()).select_from(m.GraphNode)), s.scalar(select(func.count()).select_from(m.GraphEdge)))
        ev_before = {e.edge_id: sorted(e.evidence_event_ids) for e in s.scalars(select(m.GraphEdge))}
    with session_scope() as s:
        run_analysis(s, db_dataset)
    with session_scope() as s:
        after = (s.scalar(select(func.count()).select_from(m.GraphNode)), s.scalar(select(func.count()).select_from(m.GraphEdge)))
        ev_after = {e.edge_id: sorted(e.evidence_event_ids) for e in s.scalars(select(m.GraphEdge))}
    assert before == after and ev_before == ev_after


def test_graph_builder_upsert_twice_adds_nothing(db_dataset):
    from app.db import session_scope
    from app.graph.store import GraphBuilder
    with session_scope() as s:
        b = GraphBuilder(db_dataset, {}, "t")
        b.node("user:test", "User", "test")
        b.node("host:test", "Device", "test")
        b.edge("user:test", "USER_AUTHENTICATED_TO_HOST", "host:test", "observed", "unit", ["EVT-1"], None)
        first = b.upsert(s)
        second = b.upsert(s)
    assert first["new_edges"] == 1 and second["new_edges"] == 0 and second["new_nodes"] == 0


def test_every_edge_has_evidence_or_declared_basis(db_dataset):
    from app.db import session_scope
    with session_scope() as s:
        edges = list(s.scalars(select(m.GraphEdge).where(m.GraphEdge.dataset_id == db_dataset)))
    assert edges
    for e in edges:
        assert e.method and e.basis in ("observed", "enriched", "inferred", "inventory", "rule", "agent") and e.provenance.get("dataset_id") == db_dataset
        if e.basis in ("observed", "enriched"):
            assert e.evidence_event_ids


def test_attack_paths_are_time_ordered(full_result):
    for inc in full_result.incidents:
        stages = inc.ctx.investigation["path"]["stages"]
        times = [s["timestamp"] for s in stages]
        assert times == sorted(times)
        for t in inc.ctx.investigation["path"]["transitions"]:
            assert t["basis"] in ("observed", "inferred") and "causality" in t["reasoning"]


def test_no_hypotheses_without_topology(mem_dataset):
    from app.analysis import analyze
    events, inventory, _ = mem_dataset
    res = analyze(events, "test-seed7", {k: v for k, v in inventory.items() if k != "topology_rules"}, [], mode="full")
    assert all(not i.ctx.investigation["path"]["hypotheses"] for i in res.incidents if i.ctx.investigation)


def test_template_explanations_cite_valid_events(full_result, mem_dataset):
    events, _, _ = mem_dataset
    existing = {e["event_id"] for e in events}
    for inc in full_result.predicted:
        ex = build_explanation(inc.ctx, inc.draft.alerts)
        v = reference_validity(ex["citedEventIds"], set(inc.all_event_ids), existing)
        assert v["validity"] == 1.0, v["invalid"]
        assert ex["observations"] and ex["method"] == "template-evidence-v1"


PAYLOAD = {"incident_id": "INC-1", "findings": [{"type": "x", "agent": "network", "summary": "4.2 GB from FS-CLAIMS-01 to 198.51.100.23", "event_ids": ["EVT-A"]}],
           "events": [{"event_id": "EVT-A", "time": "t", "type": "network_flow", "user": None, "host": "FS-CLAIMS-01", "src": "10.20.5.21", "dst": "198.51.100.23",
                       "description": "https/443 FS-CLAIMS-01 → 198.51.100.23: 1.0 GB out"}]}


def test_llm_validation_accepts_supported_statement():
    ok = {"summary": "Large transfer from FS-CLAIMS-01 to 198.51.100.23.", "statements": [{"text": "FS-CLAIMS-01 sent data to 198.51.100.23.", "event_ids": ["EVT-A"]}]}
    assert llm.validate(ok, PAYLOAD) == []


def test_llm_validation_rejects_unsupported_claims():
    bad_id = {"summary": "x", "statements": [{"text": "FS-CLAIMS-01 sent data.", "event_ids": ["EVT-Z"]}]}
    assert any("unknown event IDs" in e for e in llm.validate(bad_id, PAYLOAD))
    invented = {"summary": "Attack by 203.0.113.250 on DB-HR-02.", "statements": [{"text": "FS-CLAIMS-01 sent 9,999 files.", "event_ids": ["EVT-A"]}]}
    errs = llm.validate(invented, PAYLOAD)
    assert any("203.0.113.250" in e for e in errs) and any("DB-HR-02" in e for e in errs) and any("9,999" in e for e in errs)
    uncited = {"summary": "x", "statements": [{"text": "something", "event_ids": []}]}
    assert any("cites no event IDs" in e for e in llm.validate(uncited, PAYLOAD))


def test_llm_falls_back_on_invalid_output():
    def handler(request):
        body = json.loads(request.content)
        assert body["messages"][0]["role"] == "system" and "untrusted" in body["messages"][0]["content"]
        content = json.dumps({"summary": "Ransomware gang XYZ-GROUP struck.", "statements": [{"text": "x", "event_ids": ["EVT-A"]}]})
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    cfg = llm.LLMConfig("http://llm.local/v1", None, "test-model")
    res, errors = llm.summarise(PAYLOAD, cfg, transport=httpx.MockTransport(handler))
    assert res is None and errors


def test_llm_not_configured_is_reported():
    res, errors = llm.summarise(PAYLOAD, None)
    assert res is None and errors == ["LLM not configured"]
