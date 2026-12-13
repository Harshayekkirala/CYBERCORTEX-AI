"""FastAPI application. Interactive documentation: http://127.0.0.1:8000/docs (OpenAPI at /openapi.json).

Demonstration deployment only: binds to localhost, no authentication. Production use needs authentication,
authorisation, TLS, rate limiting and operational hardening (see docs/README).
"""
from __future__ import annotations

import json
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app import models as m
from app.config import get_settings
from app.db import get_db, init_db, session_scope
from app.ingest.adapters import MappedAdapter
from app.ingest.canonical import SOURCE_TYPES
from app.ingest.pipeline import delete_dataset, get_or_create_dataset, import_cicids2017, import_file, import_synthetic, register_mscad
from app.services import get_active_dataset, run_analysis, seed_demo_feed, set_active_dataset
from app.synth.generator import generate_dataset
from app.views import SOURCE_KEY, dataset_view, event_view, job_view, normalized_view

VERSION = "1.0.0"
settings = get_settings()


@asynccontextmanager
async def lifespan(_app):
    init_db()
    with session_scope() as s:
        seed_demo_feed(s)
    yield


app = FastAPI(title="CyberCortex AI API", version=VERSION, lifespan=lifespan,
              description="Explainable multi-agent framework for cyber threat correlation and attack-path investigation. "
                          "Demonstration deployment: localhost only, no authentication.")
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"], allow_headers=["*"])


@app.exception_handler(ValueError)
async def _value_error(request: Request, exc: ValueError):
    return JSONResponse(status_code=400, content={"detail": str(exc), "code": "bad_request"})


def dataset_or_active(s: Session, dataset_id: str | None) -> str:
    did = dataset_id or get_active_dataset(s)
    if not did:
        raise HTTPException(404, "No dataset loaded yet. Generate the synthetic demonstration dataset first (POST /api/datasets/synthetic or `cybercortex demo`).")
    if s.get(m.Dataset, did) is None:
        raise HTTPException(404, f"Dataset {did} not found")
    return did


def anchor_time(s: Session, did: str) -> datetime | None:
    return s.scalar(select(func.max(m.Event.timestamp)).where(m.Event.dataset_id == did))


# ================================================================== health
@app.get("/api/health", tags=["health"])
def health():
    return {"status": "ok", "version": VERSION}


@app.get("/api/ready", tags=["health"])
def ready(s: Session = Depends(get_db)):
    did = get_active_dataset(s)
    return {"status": "ready" if did else "no_data", "database": "ok", "activeDataset": did,
            "datasets": s.scalar(select(func.count()).select_from(m.Dataset)), "events": s.scalar(select(func.count()).select_from(m.Event)),
            "llmConfigured": bool(settings.llm_base_url and settings.llm_model), "neo4jMirror": bool(settings.neo4j_uri)}


# ================================================================== datasets & imports
def _counts(s: Session, did: str) -> dict:
    return {"events": s.scalar(select(func.count()).select_from(m.Event).where(m.Event.dataset_id == did)),
            "incidents": s.scalar(select(func.count()).select_from(m.Incident).where(m.Incident.dataset_id == did, m.Incident.suppressed.is_(False))),
            "suppressedIncidents": s.scalar(select(func.count()).select_from(m.Incident).where(m.Incident.dataset_id == did, m.Incident.suppressed.is_(True))),
            "alerts": s.scalar(select(func.count()).select_from(m.Alert).where(m.Alert.dataset_id == did)),
            "timeRange": [x.isoformat() + "Z" if x else None for x in s.execute(select(func.min(m.Event.timestamp), func.max(m.Event.timestamp)).where(m.Event.dataset_id == did)).one()]}


@app.get("/api/datasets", tags=["datasets"])
def list_datasets(s: Session = Depends(get_db)):
    active = get_active_dataset(s)
    return {"active": active, "items": [dataset_view(d, _counts(s, d.id)) for d in s.scalars(select(m.Dataset).order_by(m.Dataset.created_at.desc()))]}


class ActiveIn(BaseModel):
    dataset_id: str


@app.put("/api/datasets/active", tags=["datasets"])
def put_active(body: ActiveIn, s: Session = Depends(get_db)):
    ds = s.get(m.Dataset, body.dataset_id)
    if ds is None:
        raise HTTPException(404, "Dataset not found")
    if not ds.capabilities.get("event_store", True):
        raise HTTPException(400, f"{ds.name} has no event records (classification-only dataset) and cannot be the active investigation dataset.")
    set_active_dataset(s, ds.id)
    s.commit()
    return {"active": ds.id}


class SyntheticIn(BaseModel):
    seed: int = Field(7, ge=0, le=1_000_000)
    days: int = Field(7, ge=2, le=14)
    analyze: bool = True
    activate: bool = True


@app.post("/api/datasets/synthetic", tags=["datasets"])
def create_synthetic(body: SyntheticIn, s: Session = Depends(get_db)):
    out, manifest = generate_dataset(body.seed, settings.synthetic_dir, days=body.days)
    ds = import_synthetic(s, out, dataset_id=f"synthetic-seed{body.seed}")
    s.commit()
    run = run_analysis(s, ds.id) if body.analyze else None
    if body.activate:
        set_active_dataset(s, ds.id)
    s.commit()
    return {"dataset": dataset_view(ds, _counts(s, ds.id)), "manifest": manifest, "analysis": run.stats if run else None}


@app.delete("/api/datasets/{dataset_id}", tags=["datasets"])
def remove_dataset(dataset_id: str, s: Session = Depends(get_db)):
    if s.get(m.Dataset, dataset_id) is None:
        raise HTTPException(404, "Dataset not found")
    delete_dataset(s, dataset_id)
    s.commit()
    return {"deleted": dataset_id}


@app.post("/api/datasets/upload", tags=["datasets"])
async def upload(file: UploadFile = File(...), dataset_id: str = Form(...), dataset_name: str = Form(""), file_format: str = Form("csv"),
                 mapping: str = Form(..., description="JSON column mapping, see MappedAdapter"), analyze: bool = Form(True), s: Session = Depends(get_db)):
    if file_format not in ("csv", "jsonl", "json"):
        raise HTTPException(400, "file_format must be csv, jsonl or json")
    try:
        mp = json.loads(mapping)
    except json.JSONDecodeError as e:
        raise HTTPException(400, f"mapping is not valid JSON: {e.msg}")
    if mp.get("source_type") not in SOURCE_TYPES:
        raise HTTPException(400, f"mapping.source_type must be one of {SOURCE_TYPES}")
    if not dataset_id.replace("-", "").replace("_", "").isalnum() or len(dataset_id) > 60:
        raise HTTPException(400, "dataset_id may contain letters, digits, '-' and '_' (max 60 chars)")
    limit = settings.max_upload_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File exceeds the {settings.max_upload_mb} MB upload limit")
    if not data.strip():
        raise HTTPException(400, "File is empty")
    adapter = MappedAdapter(mp, file_format)
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    safe = "".join(c for c in (file.filename or "upload") if c.isalnum() or c in "._-")[:120] or "upload"
    with tempfile.NamedTemporaryFile(dir=settings.upload_dir, suffix="_" + safe, delete=False) as tmp:
        tmp.write(data)
        path = Path(tmp.name)
    ds = s.get(m.Dataset, dataset_id) or get_or_create_dataset(
        s, dataset_id, name=dataset_name or dataset_id, kind="upload", mode="demo", description="User-uploaded records (provenance per import job).",
        source_url=None, version=None, license=None, citation=None, seed=None, file_hashes={}, inventory={},
        capabilities={"event_store": True, "correlation": True, "note": "No asset inventory: host names are not enriched from IP addresses."}, notes=[], status="ready")
    job = import_file(s, ds.id, path, adapter, filename=safe, mapping=mp)
    ds.file_hashes = {**(ds.file_hashes or {}), safe: job.file_sha256}
    s.commit()
    run = run_analysis(s, ds.id) if analyze and job.accepted else None
    s.commit()
    return {"job": job_view(job), "analysis": run.stats if run else None}


class CICIn(BaseModel):
    files: list[str] = Field(default_factory=lambda: ["Portscan-Friday-WorkingHours-Afternoon.pcap_ISCX.csv"])
    max_rows_per_file: int | None = Field(60_000, ge=1000, le=1_000_000)
    analyze: bool = True


@app.post("/api/datasets/public/cicids2017", tags=["datasets"])
def load_cic(body: CICIn, s: Session = Depends(get_db)):
    raw = settings.raw_dir / "cicids2017"
    missing = [f for f in body.files if not (raw / f).exists()]
    if missing:
        raise HTTPException(404, f"Files not found in {raw}: {missing}. Download them first (see README: Public datasets).")
    if s.get(m.Dataset, "cicids2017"):
        delete_dataset(s, "cicids2017")
    ds = import_cicids2017(s, raw, body.files, body.max_rows_per_file)
    s.commit()
    run = run_analysis(s, ds.id) if body.analyze else None
    s.commit()
    return {"dataset": dataset_view(ds, _counts(s, ds.id)), "analysis": run.stats if run else None}


@app.post("/api/datasets/public/mscad", tags=["datasets"])
def load_mscad(s: Session = Depends(get_db)):
    raw = settings.raw_dir / "mscad"
    if not (raw / "MSCAD.csv").exists():
        raise HTTPException(404, f"MSCAD.csv not found in {raw}. Download it first (see README: Public datasets).")
    ds = register_mscad(s, raw)
    s.commit()
    return {"dataset": dataset_view(ds, _counts(s, ds.id))}


@app.get("/api/imports", tags=["datasets"])
def list_imports(dataset_id: str | None = None, s: Session = Depends(get_db)):
    q = select(m.ImportJob).order_by(m.ImportJob.started_at.desc())
    if dataset_id:
        q = q.where(m.ImportJob.dataset_id == dataset_id)
    return [job_view(j) for j in s.scalars(q.limit(200))]


@app.get("/api/imports/{job_id}", tags=["datasets"])
def get_import(job_id: str, limit: int = Query(50, le=500), s: Session = Depends(get_db)):
    j = s.get(m.ImportJob, job_id)
    if j is None:
        raise HTTPException(404, "Import job not found")
    rej = s.scalars(select(m.RejectedRow).where(m.RejectedRow.job_id == job_id).order_by(m.RejectedRow.row_number).limit(limit))
    return {**job_view(j), "rejectedRows": [{"row": r.row_number, "reason": r.reason, "raw": r.raw} for r in rej]}


# ================================================================== events
def _range_start(s: Session, did: str, rng: str | None) -> datetime | None:
    hours = {"24h": 24, "7d": 168, "30d": 720}.get(rng or "")
    if not hours:
        return None
    end = anchor_time(s, did)
    return end - timedelta(hours=hours) if end else None


def _apply_search(q, text: str):
    for tok in text.split():
        field, _, val = tok.partition(":")
        like = f"%{val or field}%"
        if val and field == "user":
            q = q.where(m.Event.user_id.ilike(like))
        elif val and field == "ip":
            q = q.where(or_(m.Event.source_ip.like(like), m.Event.destination_ip.like(like)))
        elif val and field == "src":
            q = q.where(m.Event.source_ip.like(like))
        elif val and field == "dst":
            q = q.where(m.Event.destination_ip.like(like))
        elif val and field in ("device", "host"):
            q = q.where(or_(m.Event.host_id.ilike(like), cast(m.Event.observed_attributes, String).ilike(like)))
        elif val and field == "incident":
            q = q.where(m.EventAnnotation.incident_id.ilike(like))
        elif val and field == "mitre":
            q = q.where(m.EventAnnotation.technique.ilike(like))
        elif val and field == "type":
            q = q.where(m.Event.event_type.ilike(like.replace(" ", "_")))
        else:
            q = q.where(or_(m.Event.event_id.ilike(like), m.Event.description.ilike(like), m.Event.user_id.ilike(like), m.Event.source_ip.like(like),
                            m.Event.destination_ip.like(like), m.Event.host_id.ilike(like), m.Event.event_type.ilike(like)))
    return q


@app.get("/api/events", tags=["events"])
def list_events(dataset_id: str | None = None, q: str | None = Query(None, max_length=300), severity: str | None = None, source: str | None = None,
                correlation: str | None = None, rng: str | None = Query(None, alias="range", pattern="^(24h|7d|30d|all)$"), start: datetime | None = None,
                end: datetime | None = None, incident_id: str | None = None, sort: str = Query("desc", pattern="^(asc|desc)$"),
                page: int = Query(1, ge=1), page_size: int = Query(50, ge=1), s: Session = Depends(get_db)):
    did = dataset_or_active(s, dataset_id)
    page_size = min(page_size, settings.max_page_size)
    base = select(m.Event, m.EventAnnotation).outerjoin(m.EventAnnotation, m.EventAnnotation.event_id == m.Event.event_id).where(m.Event.dataset_id == did)
    if q:
        base = _apply_search(base, q)
    if severity:
        base = base.where(func.coalesce(m.EventAnnotation.severity, "Low").in_(severity.split(",")))
    if source:
        base = base.where(m.Event.source_type.in_([SOURCE_KEY.get(x, x) for x in source.split(",")]))
    if correlation:
        base = base.where(func.coalesce(m.EventAnnotation.correlation, "Uncorrelated").in_(correlation.split(",")))
    st = start or _range_start(s, did, rng)
    if st:
        base = base.where(m.Event.timestamp >= st)
    if end:
        base = base.where(m.Event.timestamp <= end)
    if incident_id:
        base = base.where(m.Event.event_id.in_(select(m.IncidentEvent.event_id).where(m.IncidentEvent.incident_id == incident_id)))
    total = s.scalar(select(func.count()).select_from(base.subquery()))
    order = m.Event.timestamp.desc() if sort == "desc" else m.Event.timestamp.asc()
    rows = s.execute(base.order_by(order, m.Event.event_id).offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [event_view(e, a) for e, a in rows], "total": total, "page": page, "pageSize": page_size}


@app.get("/api/events/{event_id}", tags=["events"])
def get_event(event_id: str, s: Session = Depends(get_db)):
    e = s.get(m.Event, event_id)
    if e is None:
        raise HTTPException(404, f"Event {event_id} not found")
    a = s.get(m.EventAnnotation, event_id)
    raw = s.get(m.RawRecord, f"RAW-{event_id[4:]}")
    incs = [i for i in s.scalars(select(m.Incident).where(m.Incident.incident_id.in_(select(m.IncidentEvent.incident_id).where(m.IncidentEvent.event_id == event_id))))]
    alerts = list(s.scalars(select(m.Alert).where(m.Alert.alert_id.in_(a.alert_ids)))) if a and a.alert_ids else []
    return {**event_view(e, a), "normalized": normalized_view(e), "raw": raw.raw if raw else None,
            "rawNote": "Original record as received (label columns, if any, were moved to the evaluation store).",
            "incidents": [{"id": i.incident_id, "title": i.title, "severity": i.severity, "riskScore": i.risk_score, "eventCount": len(i.event_ids), "suppressed": i.suppressed} for i in incs],
            "alerts": [{"id": x.alert_id, "rule": x.rule_id, "name": x.rule_name, "severity": x.severity} for x in alerts]}


from app.api import routes  # noqa: E402  (registers the remaining endpoints on `app`)

__all__ = ["app", "routes"]
