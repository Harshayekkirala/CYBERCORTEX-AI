"""Incident, agent, graph, attack-path, explanation, intel, report, evaluation and analytics endpoints."""
from __future__ import annotations

import threading
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from fastapi import Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import models as m
from app import reference
from app.agents.intel import parse_indicator_file
from app.api.main import anchor_time, app, dataset_or_active, settings
from app.db import get_db, session_scope
from app.explain import llm
from app.graph.store import query_graph
from app.reports.export import build_report, render_html
from app.services import get_active_dataset, run_analysis, utcnow
from app.views import (AGENT_META, SOURCE_LABEL, agent_views, alert_view, attack_path_view, event_view, explanation_view, finding_view, incident_detail,
                       incident_summary, indicator_view, iso, report_meta, technique_view)

INCIDENT_STATUSES = ("New", "Investigating", "Contained", "Resolved", "Closed")


def _incident(s: Session, iid: str) -> m.Incident:
    i = s.get(m.Incident, iid)
    if i is None:
        raise HTTPException(404, f"Incident {iid} not found")
    return i


# ================================================================== incidents
@app.get("/api/incidents", tags=["incidents"])
def list_incidents(dataset_id: str | None = None, status: str | None = None, severity: str | None = None, q: str | None = None,
                   include_suppressed: bool = True, s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    query = select(m.Incident).where(m.Incident.dataset_id == did)
    if status:
        query = query.where(m.Incident.status.in_(status.split(",")))
    if severity:
        query = query.where(m.Incident.severity.in_(severity.split(",")))
    if not include_suppressed:
        query = query.where(m.Incident.suppressed.is_(False))
    if q:
        like = f"%{q}%"
        query = query.where(m.Incident.incident_id.ilike(like) | m.Incident.title.ilike(like) | m.Incident.category.ilike(like))
    return [incident_summary(i) for i in s.scalars(query.order_by(m.Incident.suppressed, m.Incident.risk_score.desc(), m.Incident.detected_at.desc()))]


@app.get("/api/incidents/{iid}", tags=["incidents"])
def get_incident(iid: str, s: Session = Depends(get_db)):
    i = _incident(s, iid)
    ids = list(i.event_ids) + list(i.supporting_event_ids)
    events = {e.event_id: e for e in s.scalars(select(m.Event).where(m.Event.event_id.in_(ids)))}
    findings = list(s.scalars(select(m.Finding).where(m.Finding.incident_id == iid).order_by(m.Finding.agent_name)))
    runs = list(s.scalars(select(m.AgentRun).where(m.AgentRun.incident_id == iid).order_by(m.AgentRun.started_at)))
    notes = list(s.scalars(select(m.Note).where(m.Note.incident_id == iid).order_by(m.Note.created_at.desc())))
    hist = list(s.scalars(select(m.IncidentHistory).where(m.IncidentHistory.incident_id == iid).order_by(m.IncidentHistory.at)))
    return incident_detail(i, events, findings, runs, notes, hist)


class IncidentPatch(BaseModel):
    status: str | None = None
    assignee: str | None = Field(None, max_length=80)
    author: str = Field("analyst", max_length=80)


@app.patch("/api/incidents/{iid}", tags=["incidents"])
def patch_incident(iid: str, body: IncidentPatch, s: Session = Depends(get_db)):
    i = _incident(s, iid)
    if body.status and body.status not in INCIDENT_STATUSES:
        raise HTTPException(400, f"status must be one of {INCIDENT_STATUSES}")
    now = utcnow()
    for field, val in (("status", body.status), ("assignee", body.assignee)):
        if val is not None and getattr(i, field) != val:
            s.add(m.IncidentHistory(incident_id=iid, field=field, old_value=getattr(i, field), new_value=val, author=body.author, at=now))
            setattr(i, field, val)
            i.updated_at = now
    s.commit()
    return get_incident(iid, s)


class NoteIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000)
    author: str = Field("analyst", max_length=80)


@app.get("/api/incidents/{iid}/notes", tags=["incidents"])
def list_notes(iid: str, s: Session = Depends(get_db)):
    _incident(s, iid)
    return [{"id": n.id, "incidentId": n.incident_id, "author": n.author, "text": n.text, "createdAt": iso(n.created_at)}
            for n in s.scalars(select(m.Note).where(m.Note.incident_id == iid).order_by(m.Note.created_at.desc()))]


@app.post("/api/incidents/{iid}/notes", tags=["incidents"])
def add_note(iid: str, body: NoteIn, s: Session = Depends(get_db)):
    _incident(s, iid)
    n = m.Note(id=f"NOTE-{uuid.uuid4().hex[:10].upper()}", incident_id=iid, author=body.author, text=body.text.strip(), created_at=utcnow())
    s.add(n)
    s.commit()
    return {"id": n.id, "incidentId": iid, "author": n.author, "text": n.text, "createdAt": iso(n.created_at)}


@app.get("/api/incidents/{iid}/findings", tags=["agents"])
def incident_findings(iid: str, s: Session = Depends(get_db)):
    _incident(s, iid)
    return [finding_view(f) for f in s.scalars(select(m.Finding).where(m.Finding.incident_id == iid))]


@app.get("/api/incidents/{iid}/agent-runs", tags=["agents"])
def incident_runs(iid: str, s: Session = Depends(get_db)):
    i = _incident(s, iid)
    runs = s.scalars(select(m.AgentRun).where(m.AgentRun.incident_id == iid).order_by(m.AgentRun.started_at))
    return {"incidentId": iid, "notes": (i.explanation or {}).get("notes", []),
            "runs": [{"id": r.id, "agentId": r.agent_name, "agentName": AGENT_META[r.agent_name].title if r.agent_name in AGENT_META else r.agent_name,
                      "status": r.status, "startedAt": iso(r.started_at), "durationMs": r.duration_ms, "inputs": r.inputs, "outputs": r.outputs, "error": r.error}
                     for r in runs]}


# ================================================================== alerts ("threats")
@app.get("/api/threats", tags=["alerts"])
def list_threats(dataset_id: str | None = None, s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    incs = list(s.scalars(select(m.Incident).where(m.Incident.dataset_id == did)))
    inc_of = {a: i for i in incs for a in i.alert_ids}
    alerts = s.scalars(select(m.Alert).where(m.Alert.dataset_id == did).order_by(m.Alert.first_seen.desc()))
    out = []
    ev_desc = {}
    alerts = list(alerts)
    want = {e for a in alerts for e in a.event_ids[:12]}
    for eid, desc in s.execute(select(m.Event.event_id, m.Event.description).where(m.Event.event_id.in_(want))):
        ev_desc[eid] = desc
    for a in alerts:
        v = alert_view(a, inc_of.get(a.alert_id))
        v["evidence"] = [{"eventId": e["eventId"], "summary": ev_desc.get(e["eventId"], "")} for e in v["evidence"]]
        out.append(v)
    return out


# ================================================================== agents
@app.get("/api/agents", tags=["agents"])
def list_agents(dataset_id: str | None = None, s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    inc_ids = select(m.Incident.incident_id).where(m.Incident.dataset_id == did)
    runs = list(s.scalars(select(m.AgentRun).where(m.AgentRun.incident_id.in_(inc_ids))))
    counts = dict(s.execute(select(m.Finding.agent_name, func.count()).where(m.Finding.incident_id.in_(inc_ids)).group_by(m.Finding.agent_name)).all())
    # Runs of one analysis share a timestamp, so cards are anchored to a single focus incident (highest risk, not suppressed)
    focus = s.scalar(select(m.Incident.incident_id).where(m.Incident.dataset_id == did, m.Incident.suppressed.is_(False)).order_by(m.Incident.risk_score.desc()).limit(1))
    latest = {}
    for f in s.scalars(select(m.Finding).where(m.Finding.incident_id == focus).order_by(m.Finding.confidence_score)):
        latest[f.agent_name] = f"{f.incident_id}: {f.summary[:140]}"
    return agent_views(runs, counts, latest, focus)


class InvestigateIn(BaseModel):
    incident_id: str
    agents: list[str] | None = None


@app.post("/api/agents/investigate", tags=["agents"])
def investigate(body: InvestigateIn, s: Session = Depends(get_db)):
    """Re-run the full pipeline (rules → correlation → six agents → graph) for the incident's dataset and return
    the recorded agent runs and shared-context messages for that incident."""
    i = _incident(s, body.incident_id)
    did = i.dataset_id
    run = run_analysis(s, did, "full")
    s.commit()
    if s.get(m.Incident, body.incident_id) is None:
        raise HTTPException(409, "The incident no longer exists after re-analysis (its alert grouping changed).")
    return {"run_id": run.run_id, "incident_id": body.incident_id, "mode": "backend", "stats": run.stats, **incident_runs(body.incident_id, s)}


@app.post("/api/analysis/run", tags=["analysis"])
def analysis_run(dataset_id: str | None = None, mode: str = Query("full", pattern="^(full|correlation|rules|no_graph|no_fusion)$"), s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    run = run_analysis(s, did, mode)
    s.commit()
    return {"runId": run.run_id, "datasetId": did, "mode": mode, "stats": run.stats}


@app.get("/api/analysis/runs", tags=["analysis"])
def analysis_runs(dataset_id: str | None = None, s: Session = Depends(get_db)):
    q = select(m.AnalysisRun).order_by(m.AnalysisRun.started_at.desc()).limit(50)
    if dataset_id:
        q = q.where(m.AnalysisRun.dataset_id == dataset_id)
    return [{"runId": r.run_id, "datasetId": r.dataset_id, "mode": r.mode, "status": r.status, "stats": r.stats, "config": r.config,
             "startedAt": iso(r.started_at), "finishedAt": iso(r.finished_at)} for r in s.scalars(q)]


# ================================================================== knowledge graph
@app.get("/api/knowledge-graph", tags=["graph"])
def knowledge_graph(dataset_id: str | None = None, incident_id: str | None = None, node_types: str | None = None, rel_types: str | None = None,
                    start: datetime | None = None, end: datetime | None = None, limit: int = Query(800, ge=10), s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    limit = min(limit, settings.max_graph_nodes)
    g = query_graph(s, did, incident_id, node_types.split(",") if node_types else None, rel_types.split(",") if rel_types else None, start, end, limit)
    return {"nodes": [{"id": n.node_id, "label": n.label, "type": n.node_type, "incidentIds": g["incidents"].get(n.node_id, []),
                       "meta": {k: str(v) for k, v in n.props.items()}, "firstSeen": iso(n.first_seen), "lastSeen": iso(n.last_seen)} for n in g["nodes"]],
            "edges": [{"id": e.edge_id, "source": e.source, "target": e.target, "label": e.rel_type.lower().replace("_", " "), "relType": e.rel_type,
                       "basis": e.basis, "method": e.method, "evidenceCount": len(e.evidence_event_ids), "evidence": e.evidence_event_ids[:20],
                       "firstSeen": iso(e.first_seen), "lastSeen": iso(e.last_seen), "provenance": e.provenance} for e in g["edges"]],
            "truncated": g["truncated"], "limit": limit,
            "relTypes": sorted({r for (r,) in s.execute(select(m.GraphEdge.rel_type).where(m.GraphEdge.dataset_id == did).distinct())})}


def _events_brief(s: Session, ids: list[str]) -> list[dict]:
    rows = s.execute(select(m.Event, m.EventAnnotation).outerjoin(m.EventAnnotation, m.EventAnnotation.event_id == m.Event.event_id).where(m.Event.event_id.in_(ids[:50])))
    return sorted((event_view(e, a) for e, a in rows), key=lambda x: x["timestamp"])


@app.get("/api/knowledge-graph/nodes/{node_id:path}", tags=["graph"])
def graph_node(node_id: str, s: Session = Depends(get_db)):
    n = s.get(m.GraphNode, node_id)
    if n is None:
        raise HTTPException(404, "Node not found")
    edges = list(s.scalars(select(m.GraphEdge).where((m.GraphEdge.source == node_id) | (m.GraphEdge.target == node_id)).limit(200)))
    ev = list(dict.fromkeys(e for x in edges for e in x.evidence_event_ids))
    return {"id": n.node_id, "type": n.node_type, "label": n.label, "meta": n.props, "firstSeen": iso(n.first_seen), "lastSeen": iso(n.last_seen),
            "edges": [{"id": x.edge_id, "source": x.source, "target": x.target, "relType": x.rel_type, "basis": x.basis, "method": x.method, "evidenceCount": len(x.evidence_event_ids)} for x in edges],
            "supportingEvents": _events_brief(s, ev)}


@app.get("/api/knowledge-graph/edges/{edge_id}", tags=["graph"])
def graph_edge(edge_id: str, s: Session = Depends(get_db)):
    e = s.get(m.GraphEdge, edge_id)
    if e is None:
        raise HTTPException(404, "Edge not found")
    return {"id": e.edge_id, "source": e.source, "target": e.target, "relType": e.rel_type, "basis": e.basis, "method": e.method,
            "firstSeen": iso(e.first_seen), "lastSeen": iso(e.last_seen), "provenance": e.provenance, "evidenceCount": len(e.evidence_event_ids),
            "supportingEvents": _events_brief(s, e.evidence_event_ids)}


# ================================================================== attack paths & explanations
@app.get("/api/attack-paths/{iid}", tags=["investigation"])
def attack_path(iid: str, s: Session = Depends(get_db)):
    return attack_path_view(_incident(s, iid))


@app.get("/api/explanations/{iid}", tags=["investigation"])
def explanation(iid: str, engine: str = Query("template", pattern="^(template|llm)$"), s: Session = Depends(get_db)):
    i = _incident(s, iid)
    out = explanation_view(i)
    out["llm"] = {"configured": bool(llm.config_from_settings()), "used": False}
    if engine == "llm":
        cfg = llm.config_from_settings()
        if cfg is None:
            out["llm"]["error"] = "No LLM configured (set CC_LLM_BASE_URL and CC_LLM_MODEL); showing the deterministic explanation."
        else:
            findings = [finding_view(f) | {"finding_type": f.finding_type, "agent_name": f.agent_name, "evidence_event_ids": f.evidence_event_ids} for f in
                        s.scalars(select(m.Finding).where(m.Finding.incident_id == iid))]
            evs = [{"event_id": e.event_id, "timestamp": e.timestamp, "event_type": e.event_type, "user_id": e.user_id, "host_id": e.host_id,
                    "source_ip": e.source_ip, "destination_ip": e.destination_ip, "description": e.description}
                   for e in s.scalars(select(m.Event).where(m.Event.event_id.in_(i.event_ids[:60])).order_by(m.Event.timestamp))]
            payload = llm.build_payload(iid, findings, evs)
            res, errors = llm.summarise(payload, cfg)
            out["llm"] = {"configured": True, "used": res is not None, "result": res, "rejectedBecause": errors[:10]}
            if res is None:
                out["llm"]["fallback"] = "Deterministic template explanation shown because the model output failed validation or the call failed."
    return out


class ReviewIn(BaseModel):
    reviewer: str = Field(..., min_length=1, max_length=80)
    correctness: int = Field(..., ge=1, le=5)
    clarity: int = Field(..., ge=1, le=5)
    usefulness: int = Field(..., ge=1, le=5)
    comment: str = Field("", max_length=3000)


@app.post("/api/explanations/{iid}/review", tags=["evaluation"])
def review_explanation(iid: str, body: ReviewIn, s: Session = Depends(get_db)):
    i = _incident(s, iid)
    r = m.ExplanationReview(id=f"REV-{uuid.uuid4().hex[:10].upper()}", incident_id=iid, reviewer=body.reviewer, correctness=body.correctness,
                            clarity=body.clarity, usefulness=body.usefulness, comment=body.comment,
                            explanation_method=(i.explanation or {}).get("template", {}).get("method", "unknown"), created_at=utcnow())
    s.add(r)
    s.commit()
    return {"id": r.id, "incidentId": iid, "createdAt": iso(r.created_at)}


@app.get("/api/explanations/reviews/all", tags=["evaluation"])
def all_reviews(s: Session = Depends(get_db)):
    rows = list(s.scalars(select(m.ExplanationReview).order_by(m.ExplanationReview.created_at.desc())))
    agg = {k: round(sum(getattr(r, k) for r in rows) / len(rows), 2) if rows else None for k in ("correctness", "clarity", "usefulness")}
    return {"count": len(rows), "means": agg, "items": [{"id": r.id, "incidentId": r.incident_id, "reviewer": r.reviewer, "correctness": r.correctness,
                                                         "clarity": r.clarity, "usefulness": r.usefulness, "comment": r.comment, "method": r.explanation_method,
                                                         "createdAt": iso(r.created_at)} for r in rows]}


# ================================================================== threat intelligence & ATT&CK
@app.get("/api/threat-intelligence", tags=["intel"])
def threat_intel(dataset_id: str | None = None, s: Session = Depends(get_db)):
    did = get_active_dataset(s) if dataset_id is None else dataset_id
    related = defaultdict(set)
    if did:
        for f in s.scalars(select(m.Finding).where(m.Finding.finding_type == "indicator_match", m.Finding.incident_id.in_(select(m.Incident.incident_id).where(m.Incident.dataset_id == did)))):
            for e in f.affected_entities:
                related[e.split(":", 1)[1].lower()].add(f.incident_id)
    return [indicator_view(i, sorted(related.get(i.value.lower(), []))) for i in s.scalars(select(m.Indicator).order_by(m.Indicator.id))]


@app.post("/api/threat-intelligence/import", tags=["intel"])
async def import_indicators(file: UploadFile = File(...), source: str = Query("Imported indicator file", max_length=120), s: Session = Depends(get_db)):
    data = await file.read(5 * 1024 * 1024 + 1)
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(413, "Indicator files are limited to 5 MB")
    rows, errors = parse_indicator_file(data, file.filename or "indicators.csv")
    version = f"import-{utcnow():%Y%m%d%H%M%S}"
    n = 0
    for r in rows:
        s.add(m.Indicator(id=f"IOC-{uuid.uuid4().hex[:8].upper()}", ioc_type=r["type"], value=r["value"], severity=r["severity"], confidence=r["confidence"],
                          source=source, feed_version=version, demo=False, tags=r["tags"], techniques=[t for t in r["techniques"] if t in reference.techniques()],
                          description=r["description"]))
        n += 1
    s.commit()
    return {"imported": n, "feedVersion": version, "errors": errors[:50], "note": "Re-run analysis for new indicators to be matched against incidents."}


@app.get("/api/mitre", tags=["intel"])
def mitre_catalog():
    a = reference.attack()
    return {"version": a["version"], "release": a["attack_release"], "source": a["source"], "policy": a["policy"], "tacticOrder": a["tactic_order"],
            "techniques": [technique_view(t["id"]) for t in a["techniques"]]}


@app.get("/api/assets", tags=["datasets"])
def assets(dataset_id: str | None = None, s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    inv = s.get(m.Dataset, did).inventory or {}
    return {"datasetId": did, "assets": inv.get("assets", []), "users": len(inv.get("users", [])), "hasInventory": bool(inv)}


# ================================================================== reports
@app.get("/api/reports", tags=["reports"])
def list_reports(dataset_id: str | None = None, s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    q = select(m.Report).where(m.Report.incident_id.in_(select(m.Incident.incident_id).where(m.Incident.dataset_id == did))).order_by(m.Report.generated_at.desc())
    return [report_meta(r) for r in s.scalars(q)]


class ReportIn(BaseModel):
    incident_id: str
    author: str = Field("analyst", max_length=120)


@app.post("/api/reports/generate", tags=["reports"])
def generate_report(body: ReportIn, s: Session = Depends(get_db)):
    i = _incident(s, body.incident_id)
    ds = s.get(m.Dataset, i.dataset_id)
    events = {e.event_id: e for e in s.scalars(select(m.Event).where(m.Event.event_id.in_(i.event_ids[:200])))}
    findings = list(s.scalars(select(m.Finding).where(m.Finding.incident_id == i.incident_id)))
    notes = list(s.scalars(select(m.Note).where(m.Note.incident_id == i.incident_id).order_by(m.Note.created_at)))
    n = s.scalar(select(func.count()).select_from(m.Report)) + 1
    rid = f"RPT-{n:04d}-{uuid.uuid4().hex[:4].upper()}"
    content = build_report(rid, body.author, ds, i, events, findings, notes)
    r = m.Report(report_id=rid, incident_id=i.incident_id, title=f"Investigation report — {i.title}", generated_at=utcnow(), author=body.author,
                 status="Draft", severity=i.severity, content=content)
    s.add(r)
    s.commit()
    return report_meta(r)


@app.get("/api/reports/{rid}", tags=["reports"])
def get_report(rid: str, s: Session = Depends(get_db)):
    r = s.get(m.Report, rid)
    if r is None:
        raise HTTPException(404, "Report not found")
    return {**report_meta(r), "content": r.content}


@app.get("/api/reports/{rid}/export.json", tags=["reports"])
def export_json(rid: str, s: Session = Depends(get_db)):
    r = s.get(m.Report, rid)
    if r is None:
        raise HTTPException(404, "Report not found")
    return JSONResponse(r.content, headers={"Content-Disposition": f'attachment; filename="{rid}_{r.incident_id}.json"'})


@app.get("/api/reports/{rid}/export.html", tags=["reports"], response_class=HTMLResponse)
def export_html(rid: str, s: Session = Depends(get_db)):
    r = s.get(m.Report, rid)
    if r is None:
        raise HTTPException(404, "Report not found")
    return HTMLResponse(render_html(r.content))


# ================================================================== evaluation
class EvalIn(BaseModel):
    kind: str = Field("synthetic", pattern="^(synthetic|cicids2017|mscad)$")
    seeds: list[int] | None = None
    files: list[str] | None = None
    max_rows_per_file: int | None = Field(None, ge=1000)


def _run_eval(run_id: str, body: EvalIn) -> None:
    from app.evaluation import public_eval, runner
    try:
        if body.kind == "synthetic":
            res = runner.run_synthetic_evaluation(seeds=body.seeds)
        elif body.kind == "cicids2017":
            res = public_eval.run_cicids2017(files=body.files, max_rows_per_file=body.max_rows_per_file)
        else:
            res = public_eval.run_mscad()
        with session_scope() as s:
            r = s.get(m.EvaluationRun, run_id)
            r.status, r.results, r.finished_at, r.environment = "completed", res, utcnow(), res.get("environment", {})
    except Exception as e:  # recorded and shown in the UI
        with session_scope() as s:
            r = s.get(m.EvaluationRun, run_id)
            r.status, r.error, r.finished_at = "failed", f"{type(e).__name__}: {e}", utcnow()


@app.post("/api/evaluation/run", tags=["evaluation"])
def start_evaluation(body: EvalIn, s: Session = Depends(get_db)):
    run_id = f"EVR-{utcnow():%Y%m%d%H%M%S}-{uuid.uuid4().hex[:4].upper()}"
    s.add(m.EvaluationRun(run_id=run_id, kind=body.kind, status="running", config=body.model_dump(), environment={}, started_at=utcnow()))
    s.commit()
    threading.Thread(target=_run_eval, args=(run_id, body), daemon=True).start()
    return {"runId": run_id, "status": "running"}


@app.get("/api/evaluation/runs", tags=["evaluation"])
def evaluation_runs(s: Session = Depends(get_db)):
    return [{"runId": r.run_id, "kind": r.kind, "status": r.status, "startedAt": iso(r.started_at), "finishedAt": iso(r.finished_at), "error": r.error,
             "headline": _headline(r), "split": (r.results or {}).get("split")} for r in s.scalars(select(m.EvaluationRun).order_by(m.EvaluationRun.started_at.desc()).limit(50))]


def _headline(r: m.EvaluationRun) -> dict | None:
    res = r.results or {}
    if r.kind == "synthetic" and res.get("aggregate"):
        return {k: v["incident_micro"]["f1"] for k, v in res["aggregate"].items()}
    return res.get("headline")


@app.get("/api/evaluation/runs/{run_id}", tags=["evaluation"])
def evaluation_run(run_id: str, s: Session = Depends(get_db)):
    r = s.get(m.EvaluationRun, run_id)
    if r is None:
        raise HTTPException(404, "Evaluation run not found")
    return {"runId": r.run_id, "kind": r.kind, "status": r.status, "config": r.config, "environment": r.environment, "results": r.results,
            "error": r.error, "startedAt": iso(r.started_at), "finishedAt": iso(r.finished_at)}


# ================================================================== dashboard, analytics, search
@app.get("/api/dashboard/overview", tags=["analytics"])
def overview(dataset_id: str | None = None, s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    ds = s.get(m.Dataset, did)
    open_ = ("New", "Investigating", "Contained")
    inc = select(func.count()).select_from(m.Incident).where(m.Incident.dataset_id == did, m.Incident.suppressed.is_(False))
    hosts = len((ds.inventory or {}).get("assets", [])) or s.scalar(select(func.count(func.distinct(m.Event.host_id))).where(m.Event.dataset_id == did))
    runs = s.scalars(select(m.AgentRun.status).where(m.AgentRun.incident_id.in_(select(m.Incident.incident_id).where(m.Incident.dataset_id == did)))).all()
    failed_agents = {r.agent_name for r in s.scalars(select(m.AgentRun).where(m.AgentRun.status == "Failed", m.AgentRun.incident_id.in_(select(m.Incident.incident_id).where(m.Incident.dataset_id == did))))}
    return {"datasetId": did, "datasetName": ds.name, "datasetKind": ds.kind, "anchorTime": iso(anchor_time(s, did)),
            "totalEvents": s.scalar(select(func.count()).select_from(m.Event).where(m.Event.dataset_id == did)),
            "totalAlerts": s.scalar(select(func.count()).select_from(m.Alert).where(m.Alert.dataset_id == did)),
            "activeThreats": sum(len(i.alert_ids) for i in s.scalars(select(m.Incident).where(m.Incident.dataset_id == did, m.Incident.suppressed.is_(False), m.Incident.status.in_(open_)))),
            "openIncidents": s.scalar(inc.where(m.Incident.status.in_(open_))),
            "criticalIncidents": s.scalar(inc.where(m.Incident.severity == "Critical", m.Incident.status.in_(open_))),
            "resolvedIncidents": s.scalar(inc.where(m.Incident.status.in_(("Resolved", "Closed")))),
            "suppressedIncidents": s.scalar(select(func.count()).select_from(m.Incident).where(m.Incident.dataset_id == did, m.Incident.suppressed.is_(True))),
            "monitoredAssets": hosts, "agentsOnline": 6 - len(failed_agents), "agentsTotal": 6, "agentRuns": len(runs)}


@app.get("/api/analytics/summary", tags=["analytics"])
def analytics(dataset_id: str | None = None, rng: str = Query("7d", alias="range", pattern="^(24h|7d|30d)$"), sources: str | None = None, severities: str | None = None,
              s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    end = anchor_time(s, did)
    if end is None:
        return {"anchorTime": None, "buckets": [], "severity": [], "bySource": [], "techniques": [], "topHosts": [], "topUsers": []}
    hours = {"24h": 24, "7d": 168, "30d": 720}[rng]
    size = 1 if rng == "24h" else 6 if rng == "7d" else 24
    start = end - timedelta(hours=hours)
    sev = func.coalesce(m.EventAnnotation.severity, "Low")
    hour = func.strftime("%Y-%m-%dT%H", m.Event.timestamp)
    q = (select(hour, sev, m.Event.source_type, func.count()).outerjoin(m.EventAnnotation, m.EventAnnotation.event_id == m.Event.event_id)
         .where(m.Event.dataset_id == did, m.Event.timestamp > start, m.Event.timestamp <= end))
    if sources:
        from app.views import SOURCE_KEY
        q = q.where(m.Event.source_type.in_([SOURCE_KEY.get(x, x) for x in sources.split(",")]))
    if severities:
        q = q.where(sev.in_(severities.split(",")))
    rows = s.execute(q.group_by(hour, sev, m.Event.source_type)).all()
    n = hours // size
    b0 = end - timedelta(hours=n * size)
    buckets = [{"start": iso(b0 + timedelta(hours=k * size)), "label": "", "total": 0, "Critical": 0, "High": 0, "Medium": 0, "Low": 0} for k in range(n)]
    for k, b in enumerate(buckets):
        t = b0 + timedelta(hours=(k + 1) * size)
        b["label"] = f"{t:%H}:00" if size == 1 else f"{t:%a %H}h" if size == 6 else f"{t:%b %d}"
    sev_c, src_c = Counter(), Counter()
    for h, sv, src, c in rows:
        t = datetime.strptime(h, "%Y-%m-%dT%H")
        idx = min(n - 1, max(0, int((t - b0).total_seconds() // (size * 3600))))
        buckets[idx]["total"] += c
        buckets[idx][sv] += c
        sev_c[sv] += c
        src_c[SOURCE_LABEL.get(src, src)] += c
    tq = (select(m.EventAnnotation.technique, func.count()).join(m.Event, m.Event.event_id == m.EventAnnotation.event_id)
          .where(m.EventAnnotation.dataset_id == did, m.EventAnnotation.technique.is_not(None), m.EventAnnotation.status != "Suppressed", m.Event.timestamp > start)
          .group_by(m.EventAnnotation.technique).order_by(func.count().desc()).limit(10))
    techniques = [{"id": t, "name": technique_view(t)["name"], "value": c} for t, c in s.execute(tq)]
    flagged = (select(m.Event.host_id, m.Event.user_id).join(m.EventAnnotation, m.EventAnnotation.event_id == m.Event.event_id)
               .where(m.EventAnnotation.dataset_id == did, m.EventAnnotation.status == "Escalated", m.Event.timestamp > start))
    hc, uc = Counter(), Counter()
    for h, u in s.execute(flagged):
        if h:
            hc[h] += 1
        if u:
            uc[u] += 1
    incs = list(s.scalars(select(m.Incident).where(m.Incident.dataset_id == did)))
    return {"anchorTime": iso(end), "range": rng, "bucketHours": size, "buckets": buckets,
            "severity": [{"name": k, "value": sev_c.get(k, 0)} for k in ("Critical", "High", "Medium", "Low")],
            "bySource": [{"name": k, "value": src_c.get(k, 0)} for k in ("Authentication", "Network", "Endpoint", "Application", "Database")],
            "techniques": techniques, "topHosts": [{"name": k, "value": v} for k, v in hc.most_common(8)], "topUsers": [{"name": k, "value": v} for k, v in uc.most_common(8)],
            "incidentStatus": [{"name": st, "value": sum(1 for i in incs if i.status == st and not i.suppressed)} for st in INCIDENT_STATUSES],
            "incidentsBySeverity": [{"name": sv, "value": sum(1 for i in incs if i.severity == sv and not i.suppressed)} for sv in ("Critical", "High", "Medium", "Low")],
            "suppressedIncidents": sum(1 for i in incs if i.suppressed), "alertsByRule": [{"name": r, "value": c} for r, c in s.execute(
                select(m.Alert.rule_id, func.count()).where(m.Alert.dataset_id == did).group_by(m.Alert.rule_id).order_by(func.count().desc()))]}


@app.get("/api/search", tags=["analytics"])
def search(q: str = Query(..., min_length=2, max_length=120), dataset_id: str | None = None, s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    like = f"%{q}%"
    incs = s.scalars(select(m.Incident).where(m.Incident.dataset_id == did, m.Incident.incident_id.ilike(like) | m.Incident.title.ilike(like) | m.Incident.category.ilike(like)).limit(6))
    evs = s.execute(select(m.Event, m.EventAnnotation).outerjoin(m.EventAnnotation, m.EventAnnotation.event_id == m.Event.event_id).where(
        m.Event.dataset_id == did, m.Event.event_id.ilike(like) | m.Event.user_id.ilike(like) | m.Event.source_ip.like(like) | m.Event.destination_ip.like(like) | m.Event.host_id.ilike(like))
        .order_by(func.coalesce(m.EventAnnotation.status, "z"), m.Event.timestamp.desc()).limit(6)).all()
    alerts = s.scalars(select(m.Alert).where(m.Alert.dataset_id == did, m.Alert.alert_id.ilike(like) | m.Alert.rule_name.ilike(like) | m.Alert.description.ilike(like)).limit(6))
    iocs = s.scalars(select(m.Indicator).where(m.Indicator.value.ilike(like) | m.Indicator.id.ilike(like)).limit(5))
    techs = [technique_view(t["id"]) for t in reference.attack()["techniques"] if q.lower() in (t["id"] + " " + t["name"]).lower()][:5]
    return {"incidents": [incident_summary(i) for i in incs], "events": [event_view(e, a) for e, a in evs],
            "threats": [{"id": a.alert_id, "title": a.rule_name, "severity": a.severity, "category": a.category} for a in alerts],
            "indicators": [{"id": i.id, "type": i.ioc_type, "value": i.value, "severity": i.severity} for i in iocs], "techniques": techs}


@app.get("/api/case-study", tags=["analytics"])
def case_study(dataset_id: str | None = None, s: Session = Depends(get_db)):
    """Step-by-step view of the Change Healthcare–inspired scenario as the system reconstructed it (from the persisted
    incident: stages, agent findings and replayed risk). Synthetic data; not a reconstruction of the real incident."""
    from app.casestudy import build_case_study
    did = dataset_or_active(s, dataset_id)
    return build_case_study(s, did)


@app.get("/api/settings/info", tags=["health"])
def info():
    from app.evaluation.runner import config_snapshot
    return {"config": config_snapshot(), "llmConfigured": bool(settings.llm_base_url and settings.llm_model), "llmModel": settings.llm_model,
            "neo4jMirror": bool(settings.neo4j_uri), "maxUploadMb": settings.max_upload_mb, "maxGraphNodes": settings.max_graph_nodes,
            "bind": f"{settings.host}:{settings.port}", "auth": "none (demonstration deployment; add authentication before any production use)"}
