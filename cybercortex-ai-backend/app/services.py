"""Database-backed operations: run and persist analyses, active dataset, threat-intel feed, replay."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app import models as m
from app import reference
from app.agents.base import EventIndex
from app.agents.intel import load_demo_feed
from app.analysis import AnalysisResult, analyze
from app.explain.templates import build_explanation
from app.graph import neo4j_store
from app.graph.store import GraphBuilder, clear_graph
from app.paths.attack_path import event_techniques

EVENT_COLS = [c.name for c in m.Event.__table__.columns]
SEV_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ------------------------------------------------------------------ app state
def get_active_dataset(s: Session) -> str | None:
    st = s.get(m.AppState, "active_dataset")
    if st and s.get(m.Dataset, st.value):
        return st.value
    ds = s.scalars(select(m.Dataset).where(m.Dataset.kind == "synthetic").order_by(m.Dataset.created_at.desc())).first() or s.scalars(select(m.Dataset)).first()
    return ds.id if ds else None


def set_active_dataset(s: Session, dataset_id: str) -> None:
    st = s.get(m.AppState, "active_dataset")
    if st:
        st.value = dataset_id
    else:
        s.add(m.AppState(key="active_dataset", value=dataset_id))
    s.flush()


def load_events(s: Session, dataset_id: str, start: datetime | None = None, end: datetime | None = None) -> list[dict]:
    q = select(*[getattr(m.Event, c) for c in EVENT_COLS]).where(m.Event.dataset_id == dataset_id)
    if start:
        q = q.where(m.Event.timestamp >= start)
    if end:
        q = q.where(m.Event.timestamp <= end)
    return [dict(zip(EVENT_COLS, r)) for r in s.execute(q.order_by(m.Event.timestamp))]


# ------------------------------------------------------------------ threat intel
def seed_demo_feed(s: Session) -> int:
    feed = load_demo_feed()
    n = 0
    for k, i in enumerate(feed["indicators"], 1):
        iid = f"IOC-DEMO-{k:03d}"
        if s.get(m.Indicator, iid) is None:
            s.add(m.Indicator(id=iid, ioc_type=i["type"], value=i["value"], severity=i["severity"], confidence=i["confidence"], source=feed["feed"],
                              feed_version=feed["version"], demo=True, tags=i["tags"], techniques=i["techniques"], description=i["description"]))
            n += 1
    s.flush()
    return n


def indicators(s: Session) -> list[dict]:
    return [{"type": i.ioc_type, "value": i.value, "severity": i.severity, "confidence": i.confidence, "source": i.source, "feed_version": i.feed_version,
             "demo": i.demo, "tags": i.tags, "techniques": i.techniques, "description": i.description, "id": i.id} for i in s.scalars(select(m.Indicator))]


# ------------------------------------------------------------------ analysis
def run_analysis(s: Session, dataset_id: str, mode: str = "full", until: datetime | None = None) -> m.AnalysisRun:
    """Run the pipeline over a dataset (optionally only events up to `until`, for chronological replay) and persist results."""
    ds = s.get(m.Dataset, dataset_id)
    if ds is None:
        raise ValueError(f"dataset {dataset_id} not found")
    run = m.AnalysisRun(run_id=f"RUN-{utcnow():%Y%m%d%H%M%S}-{uuid.uuid4().hex[:4].upper()}", dataset_id=dataset_id, mode=mode,
                        config={"detection_rules": reference.rules_config()["version"], "correlation_rules": reference.correlation_config()["version"],
                                "attack_mapping": reference.attack()["version"], "until": until.isoformat() if until else None},
                        status="running", started_at=utcnow())
    s.add(run)
    s.flush()
    t0 = time.perf_counter()
    events = load_events(s, dataset_id, end=until)
    if not events:
        run.status, run.finished_at, run.stats = "completed", utcnow(), {"events": 0, "note": "no events"}
        return run
    index = EventIndex(events)
    result = analyze(events, dataset_id, ds.inventory or {}, indicators(s), mode=mode, index=index)
    stats = persist(s, ds, run, result, index)
    run.stats = {**stats, "events": len(events), "timings_s": {k: round(v, 3) for k, v in result.timings.items()}, "seconds": round(time.perf_counter() - t0, 2)}
    run.status, run.finished_at = "completed", utcnow()
    s.flush()
    return run


def persist(s: Session, ds: m.Dataset, run: m.AnalysisRun, result: AnalysisResult, index: EventIndex) -> dict:
    did = ds.id
    # keep analyst work across re-analysis (incident IDs are stable)
    old = {i.incident_id: i for i in s.scalars(select(m.Incident).where(m.Incident.dataset_id == did))}
    kept = {iid: {"status": i.status, "assignee": i.assignee, "updated_at": i.updated_at} for iid, i in old.items() if i.status != "New" or i.assignee != "Unassigned"}
    notes = list(s.scalars(select(m.Note).join(m.Incident).where(m.Incident.dataset_id == did)))
    hist = list(s.scalars(select(m.IncidentHistory).join(m.Incident).where(m.Incident.dataset_id == did)))
    reviews = list(s.scalars(select(m.ExplanationReview).join(m.Incident).where(m.Incident.dataset_id == did)))
    reports = list(s.scalars(select(m.Report).join(m.Incident).where(m.Incident.dataset_id == did)))
    saved = [{c.name: getattr(x, c.name) for c in x.__table__.columns} for x in notes + hist + reviews + reports]
    saved_types = [type(x) for x in notes + hist + reviews + reports]
    s.expunge_all()
    clear_graph(s, did)
    s.execute(delete(m.EventAnnotation).where(m.EventAnnotation.dataset_id == did))
    s.execute(delete(m.Incident).where(m.Incident.dataset_id == did))
    s.execute(delete(m.Alert).where(m.Alert.dataset_id == did))
    s.flush()

    now = utcnow()
    s.execute(insert(m.Alert), [{"alert_id": a.alert_id, "dataset_id": did, "run_id": run.run_id, "rule_id": a.rule_id, "rule_name": a.rule_name,
                                 "category": a.category, "severity": a.severity, "first_seen": a.first_seen, "last_seen": a.last_seen,
                                 "event_ids": a.event_ids, "entities": a.entities, "techniques": a.techniques, "description": a.description,
                                 "confidence": a.confidence, "status": "Active"} for a in {a.alert_id: a for a in result.alerts}.values()] or [])
    builder = GraphBuilder(did, ds.inventory or {}, run.run_id)
    ann: dict[str, dict] = {}
    inc_rows, ie_rows, f_rows, r_rows = [], [], [], []
    for ai in result.incidents:
        ctx, d = ai.ctx, ai.draft
        tri, inv = ctx.triage or {}, ctx.investigation or {}
        path = inv.get("path", {})
        hosts = sorted({h for st in path.get("stages", []) for h in st["assets"]} or {h for a in d.alerts for h in a.entities.get("hosts", [])})
        assets = {a["hostname"]: a for a in (ds.inventory or {}).get("assets", [])}
        tier = {"Tier 0": 0, "Tier 1": 1, "Tier 2": 2, "Tier 3": 3}
        primary = min(hosts, key=lambda h: (tier.get(assets.get(h, {}).get("criticality"), 9), h)) if hosts else None
        prev = kept.get(ai.incident_id, {})
        expl = build_explanation(ctx, d.alerts) if tri else {}
        entities = entity_roles(ctx, d)
        inc_rows.append({
            "incident_id": ai.incident_id, "dataset_id": did, "run_id": run.run_id,
            "title": inv.get("title") or f"{d.alerts[0].category}: {d.alerts[0].rule_name}", "category": inv.get("category") or d.alerts[0].category,
            "severity": ai.severity, "risk_score": tri.get("risk_score", max(SEV_RANK[a.severity] for a in d.alerts) * 25 + 20),
            "confidence": tri.get("confidence", max(a.confidence for a in d.alerts)), "priority": tri.get("priority", "P3"),
            "status": prev.get("status", "New"), "assignee": prev.get("assignee", "Unassigned"), "detected_at": d.detected_at,
            "updated_at": prev.get("updated_at", now), "first_seen": d.first_seen, "last_seen": d.last_seen,
            "summary": inv.get("narrative") or "; ".join(a.description for a in d.alerts[:3]),
            "alert_ids": [a.alert_id for a in d.alerts], "event_ids": d.event_ids, "supporting_event_ids": sorted(ctx.supporting_event_ids),
            "entities": entities, "primary_asset": primary, "affected_assets": hosts, "techniques": tri.get("techniques") or sorted({t for a in d.alerts for t in a.techniques}),
            "correlation_basis": d.basis, "score_factors": tri.get("factors", []), "recommendations": inv.get("recommendations", []),
            "explanation": {"template": expl, "path": serialise_path(path), "triage": {k: v for k, v in tri.items() if k != "factors"},
                            "notes": ctx.notes, "missing_evidence": inv.get("missing_evidence", [])},
            "suppressed": ai.suppressed, "suppression_reason": tri.get("suppression_reason"),
        })
        tech, sev = event_techniques(ctx)
        for eid in d.event_ids:
            ie_rows.append({"incident_id": ai.incident_id, "event_id": eid, "role": "alerted"})
        for eid in sorted(ctx.supporting_event_ids - set(d.event_ids)):
            ie_rows.append({"incident_id": ai.incident_id, "event_id": eid, "role": "supporting"})
        for eid in list(d.event_ids) + sorted(ctx.supporting_event_ids):
            cur = ann.get(eid)
            evsev = sev.get(eid, "Low")
            if cur and SEV_RANK[cur["severity"]] >= SEV_RANK[evsev] and not cur["status"] == "Suppressed":
                continue
            ann[eid] = {"event_id": eid, "dataset_id": did, "severity": evsev, "status": "Suppressed" if ai.suppressed else "Escalated",
                        "correlation": "Correlated", "incident_id": ai.incident_id, "technique": sorted(tech.get(eid, []))[0] if tech.get(eid) else None,
                        "alert_ids": [a.alert_id for a in d.alerts if eid in a.event_ids]}
        for f in ctx.findings:
            f_rows.append({"finding_id": f.finding_id, "incident_id": ai.incident_id, "agent_name": f.agent_name, "finding_type": f.finding_type, "summary": f.summary,
                           "evidence_event_ids": f.evidence_event_ids, "affected_entities": f.affected_entities, "rule_or_method": f.rule_or_method,
                           "confidence_score": f.confidence_score, "confidence_basis": f.confidence_basis,
                           "limitations": f.limitations + ([f"kind: {f.kind}"] if f.kind != "suspicious" else []),
                           "attack_mappings": f.attack_mappings, "created_at": now})
        if ai.runs:
            for k, rr in enumerate(ai.runs.runs):
                r_rows.append({"id": f"AR-{ai.incident_id[4:]}-{rr.agent_name[:3].upper()}-{uuid.uuid4().hex[:4]}", "analysis_run_id": run.run_id, "incident_id": ai.incident_id,
                               "agent_name": rr.agent_name, "status": rr.status, "started_at": rr.started_at.replace(tzinfo=None), "finished_at": rr.finished_at.replace(tzinfo=None),
                               "duration_ms": rr.duration_ms, "inputs": rr.inputs, "outputs": rr.outputs, "error": rr.error})
        builder.add_incident(inc_rows[-1], d.alerts, ctx.findings, index.by_id, d.basis)
    if inc_rows:
        s.execute(insert(m.Incident), inc_rows)
    if ie_rows:
        s.execute(insert(m.IncidentEvent), list({(r["incident_id"], r["event_id"]): r for r in ie_rows}.values()))
    if f_rows:
        s.execute(insert(m.Finding), list({r["finding_id"]: r for r in f_rows}.values()))
    if r_rows:
        s.execute(insert(m.AgentRun), r_rows)
    if ann:
        s.execute(insert(m.EventAnnotation), list(ann.values()))
    gstats = builder.upsert(s)
    live = {r["incident_id"] for r in inc_rows}
    for typ, row in zip(saved_types, saved):
        if row.get("incident_id") in live:
            s.merge(typ(**row))
    s.flush()
    if neo4j_store.enabled():
        try:
            gstats["neo4j"] = neo4j_store.mirror(s, did)
        except Exception as e:  # mirror failures never block the SQLite system of record
            gstats["neo4j_error"] = f"{type(e).__name__}: {e}"
    return {"alerts": len(result.alerts), "incidents": len(inc_rows), "predicted": len(result.predicted), "suppressed": len(inc_rows) - len(result.predicted),
            "findings": len(f_rows), "graph": gstats}


def entity_roles(ctx, d) -> list[dict]:
    """Affected entities with the role each played, taken from findings (agent-stated) or alerts."""
    out: dict[str, dict] = {}
    for f in ctx.findings:
        if f.kind != "suspicious":
            continue
        for e in f.affected_entities:
            kind, _, val = e.partition(":")
            typ = {"user": "User", "host": "Device", "ip": "IP", "hash": "File Hash"}.get(kind, "Asset")
            out.setdefault(e, {"type": typ, "value": val, "role": f.finding_type.replace("_", " ")})
    for a in d.alerts:
        for k, typ in (("users", "User"), ("hosts", "Device"), ("ips", "IP")):
            for v in a.entities.get(k, []):
                out.setdefault(f"{typ}:{v}", {"type": typ, "value": v, "role": f"named in alert: {a.rule_name.lower()}"})
    return list(out.values())[:40]


def serialise_path(path: dict) -> dict:
    def ser(x):
        if isinstance(x, datetime):
            return x.isoformat() + "Z"
        if isinstance(x, dict):
            return {k: ser(v) for k, v in x.items()}
        if isinstance(x, (list, tuple)):
            return [ser(v) for v in x]
        return x

    return ser(path)


# ------------------------------------------------------------------ replay
def replay(s: Session, dataset_id: str, step_hours: float = 6.0, progress=None) -> list[dict]:
    """Process events chronologically in increasing windows, persisting the state after each step."""
    first = s.scalar(select(m.Event.timestamp).where(m.Event.dataset_id == dataset_id).order_by(m.Event.timestamp).limit(1))
    last = s.scalar(select(m.Event.timestamp).where(m.Event.dataset_id == dataset_id).order_by(m.Event.timestamp.desc()).limit(1))
    out, t = [], first
    while t is not None and t < last:
        t = min(last, t + timedelta(hours=step_hours))
        run = run_analysis(s, dataset_id, "full", until=t)
        s.commit()
        step = {"until": t.isoformat() + "Z", "events": run.stats.get("events"), "alerts": run.stats.get("alerts"), "incidents": run.stats.get("predicted")}
        out.append(step)
        if progress:
            progress(step)
    return out
