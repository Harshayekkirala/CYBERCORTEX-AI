"""Import pipeline: read -> separate labels -> map -> validate -> de-duplicate -> store, with rejected-row reporting."""
from __future__ import annotations

import csv
import json
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from app import models as m
from app.ingest.adapters import SYNTHETIC_FILES, Adapter, MapContext
from app.ingest.canonical import CanonicalEvent, make_event_id, stable_hash
from app.ingest.public import PUBLIC_DATASETS, CICIDS2017Adapter, normalise_cic_label
from app.synth.generator import sha256_file

BATCH = 2000
MAX_STORED_REJECTS = 500


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def naive_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def get_or_create_dataset(s: Session, dataset_id: str, **fields) -> m.Dataset:
    ds = s.get(m.Dataset, dataset_id)
    if ds is None:
        ds = m.Dataset(id=dataset_id, created_at=now(), **fields)
        s.add(ds)
    else:
        for k, v in fields.items():
            setattr(ds, k, v)
    s.flush()
    return ds


def iter_canonical(adapter: Adapter, path: Path, dataset_id: str, ctx: MapContext, provenance: dict, seen: set[str], max_rows: int | None = None):
    """Shared normalisation loop used by database imports and in-memory evaluation runs.

    Yields ("reject", row_no, reason, raw) | ("duplicate", row_no) | ("ok", row_no, CanonicalEvent, raw_without_labels, label_or_None).
    """
    total = 0
    for row_no, raw in adapter.read(path):
        if max_rows and total >= max_rows:
            break
        total += 1
        if isinstance(raw, Exception):
            yield "reject", row_no, f"parse_error: {raw}", ""
            continue
        label = {k: raw.pop(k) for k in adapter.label_fields if k in raw}  # labels never reach the event store
        try:
            ref = adapter.record_ref(raw, row_no, ctx)
            fields = adapter.map(raw, ctx)
        except (KeyError, ValueError, TypeError, AttributeError) as e:
            yield "reject", row_no, f"mapping_error: {type(e).__name__}: {e}", raw
            continue
        chash = stable_hash(raw)
        if chash in seen:
            yield "duplicate", row_no
            continue
        try:
            ev = CanonicalEvent(event_id=make_event_id(dataset_id, chash), dataset_id=dataset_id, content_hash=chash, original_record_reference=ref,
                                provenance={**provenance, "row": row_no, "adapter": adapter.name}, **fields)
        except ValidationError as e:
            yield "reject", row_no, "validation_error: " + "; ".join(f"{'.'.join(map(str, er['loc']))}: {er['msg']}" for er in e.errors()), raw
            continue
        seen.add(chash)
        lab = normalise_cic_label(str(next(iter(label.values())))) if label else None
        yield "ok", row_no, ev, raw, lab


def event_row(ev: CanonicalEvent) -> dict:
    d = ev.model_dump()
    d["timestamp"] = naive_utc(ev.timestamp)
    return d


def import_file(s: Session, dataset_id: str, path: Path, adapter: Adapter, *, inventory: dict | None = None,
                max_rows: int | None = None, filename: str | None = None, mapping: dict | None = None) -> m.ImportJob:
    t0 = time.perf_counter()
    filename = filename or path.name
    job = m.ImportJob(id=f"JOB-{uuid.uuid4().hex[:10].upper()}", dataset_id=dataset_id, filename=filename, source_type=adapter.source_type,
                      adapter=adapter.name, file_sha256=sha256_file(path), column_mapping=mapping or {}, status="running", started_at=now())
    s.add(job)
    s.flush()
    ctx = MapContext(dataset_id=dataset_id, filename=filename, inventory=inventory or {})
    seen: set[str] = set(s.scalars(select(m.Event.content_hash).where(m.Event.dataset_id == dataset_id)))
    events, raws, labels, rejects = [], [], [], []
    reasons, types, missing = Counter(), Counter(), Counter()
    total = accepted = rejected = dups = 0
    tmin = tmax = None

    def flush():
        if events:
            s.execute(insert(m.Event), events)
            s.execute(insert(m.RawRecord), raws)
        if labels:
            s.execute(insert(m.GTEventLabel), labels)
        if rejects:
            s.execute(insert(m.RejectedRow), rejects)
        events.clear(); raws.clear(); labels.clear(); rejects.clear()

    prov = {"dataset_id": dataset_id, "import_job": job.id, "file": filename, "file_sha256": job.file_sha256}
    for item in iter_canonical(adapter, path, dataset_id, ctx, prov, seen, max_rows):
        total += 1
        kind = item[0]
        if kind == "reject":
            _, row_no, reason, raw = item
            rejected += 1
            reasons[reason.split(":")[0][:80]] += 1
            if rejected <= MAX_STORED_REJECTS:
                rejects.append({"job_id": job.id, "row_number": row_no, "reason": reason[:500],
                                "raw": (json.dumps(raw, default=str) if isinstance(raw, dict) else str(raw))[:2000]})
            continue
        if kind == "duplicate":
            dups += 1
            continue
        _, row_no, ev, raw, lab = item
        accepted += 1
        types[ev.event_type] += 1
        for f in ("user_id", "host_id", "source_ip", "destination_ip"):
            if getattr(ev, f) is None:
                missing[f] += 1
        d = event_row(ev)
        ts = d["timestamp"]
        tmin = ts if tmin is None or ts < tmin else tmin
        tmax = ts if tmax is None or ts > tmax else tmax
        events.append(d)
        raws.append({"id": f"RAW-{ev.event_id[4:]}", "dataset_id": dataset_id, "job_id": job.id, "row_number": row_no, "raw": raw})
        if lab is not None:
            labels.append({"dataset_id": dataset_id, "record_ref": ev.original_record_reference, "label": lab, "is_malicious": lab.upper() != "BENIGN",
                           "scenario_id": lab, "stage": None})
        if len(events) >= BATCH:
            flush()
    flush()
    job.total_rows, job.accepted, job.rejected, job.duplicates = total, accepted, rejected, dups
    job.status = "completed"
    job.finished_at = now()
    job.summary = {
        "event_types": dict(types.most_common()), "rejection_reasons": dict(reasons), "missing_fields": dict(missing),
        "time_range": [tmin.isoformat() + "Z" if tmin else None, tmax.isoformat() + "Z" if tmax else None],
        "labels_moved_to_evaluation_store": bool(adapter.label_fields), "seconds": round(time.perf_counter() - t0, 2),
        "stored_rejected_rows": min(rejected, MAX_STORED_REJECTS),
    }
    s.flush()
    return job


def load_synthetic_in_memory(directory: Path, dataset_id: str) -> tuple[list[dict], dict, dict]:
    """Normalise a generated dataset without a database (evaluation runs). Returns (events, inventory, stats).
    Ground truth is NOT returned here; evaluation loads it separately from the ground-truth files."""
    inventory = json.loads((directory / "inventory.json").read_text())
    seen: set[str] = set()
    events, stats = [], Counter()
    for fname, adapter_cls in SYNTHETIC_FILES.items():
        ctx = MapContext(dataset_id=dataset_id, filename=fname, inventory=inventory)
        for item in iter_canonical(adapter_cls(), directory / fname, dataset_id, ctx, {"dataset_id": dataset_id, "file": fname}, seen):
            stats[item[0]] += 1
            if item[0] == "ok":
                events.append(event_row(item[2]))
    return events, inventory, dict(stats)


def load_synthetic_ground_truth(s: Session, dataset_id: str, directory: Path) -> dict:
    """Load evaluation-only labels from the generator's separate ground-truth files."""
    s.query(m.GTEventLabel).filter_by(dataset_id=dataset_id).delete()
    s.query(m.GTIncident).filter_by(dataset_id=dataset_id).delete()
    rows = []
    with open(directory / "ground_truth_events.csv", newline="") as fh:
        for r in csv.DictReader(fh):
            rows.append({"dataset_id": dataset_id, "record_ref": r["record_ref"], "label": r["label"], "is_malicious": r["is_malicious"] == "True",
                         "scenario_id": r["scenario_id"] or None, "stage": r["stage"] or None})
    for i in range(0, len(rows), 5000):
        s.execute(insert(m.GTEventLabel), rows[i:i + 5000])
    incidents = json.loads((directory / "ground_truth_incidents.json").read_text())
    for inc in incidents:
        s.add(m.GTIncident(id=f"{dataset_id}:{inc['scenario_id']}", dataset_id=dataset_id, scenario_type=inc["type"], is_malicious=inc["is_malicious"], data=inc))
    s.flush()
    return {"event_labels": len(rows), "incidents": len(incidents)}


def import_synthetic(s: Session, directory: Path, dataset_id: str | None = None) -> m.Dataset:
    manifest = json.loads((directory / "manifest.json").read_text())
    inventory = json.loads((directory / "inventory.json").read_text())
    dataset_id = dataset_id or f"synthetic-seed{manifest['seed']}"
    delete_dataset(s, dataset_id)
    ds = get_or_create_dataset(
        s, dataset_id, name=f"Synthetic healthcare telemetry (seed {manifest['seed']}, {manifest['split']})", kind="synthetic", mode="demo",
        description="Fictional Northwind Health Services; linked authentication, network, endpoint, application and database logs. "
                    "Includes a Change Healthcare–inspired multi-stage scenario (synthetic; not a reconstruction).",
        source_url=None, version=manifest["generator_version"], license="Generated for this project",
        citation=None, seed=manifest["seed"], file_hashes=manifest["files"], inventory=inventory,
        capabilities={"event_store": True, "correlation": True, "classification": False, "split": manifest["split"]},
        notes=[f"Injected quality issues: {manifest['injected_quality_issues']}"], status="importing")
    for fname, adapter_cls in SYNTHETIC_FILES.items():
        import_file(s, dataset_id, directory / fname, adapter_cls(), inventory=inventory)
    load_synthetic_ground_truth(s, dataset_id, directory)
    ds.status = "ready"
    s.flush()
    return ds


def import_cicids2017(s: Session, raw_dir: Path, files: list[str], max_rows_per_file: int | None = None) -> m.Dataset:
    meta = PUBLIC_DATASETS["cicids2017"]
    ds = get_or_create_dataset(
        s, "cicids2017", name=meta["name"], kind="public", mode="public_eval", description=meta["capabilities"]["note"],
        source_url=meta["source_url"], version=meta["version_used"], license=meta["license"], citation=meta["citation"], seed=None,
        file_hashes={f: sha256_file(raw_dir / f) for f in files}, inventory={}, capabilities=meta["capabilities"],
        notes=CICIDS2017Adapter.provenance_notes(), status="importing")
    for f in files:
        import_file(s, ds.id, raw_dir / f, CICIDS2017Adapter(), max_rows=max_rows_per_file)
    ds.status = "ready"
    s.flush()
    return ds


def register_mscad(s: Session, raw_dir: Path) -> m.Dataset:
    meta = PUBLIC_DATASETS["mscad"]
    path = raw_dir / "MSCAD.csv"
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        header = next(csv.reader(fh))
        n = sum(1 for _ in fh)
    return get_or_create_dataset(
        s, "mscad", name=meta["name"], kind="public", mode="public_eval", description=meta["capabilities"]["note"],
        source_url=meta["source_url"], version=meta["version_used"], license=meta["license"], citation=meta["citation"], seed=None,
        file_hashes={"MSCAD.csv": sha256_file(path)}, inventory={}, capabilities=meta["capabilities"],
        notes=[f"{len(header) - 1} feature columns + Label, {n:,} rows; no timestamp, IP address or port columns.",
               "Not loaded into the event store; used only by the classification evaluation."], status="ready")


def delete_dataset(s: Session, dataset_id: str) -> None:
    """Remove a dataset and everything derived from it (ON DELETE CASCADE plus non-FK link tables)."""
    inc_ids = list(s.scalars(select(m.Incident.incident_id).where(m.Incident.dataset_id == dataset_id)))
    if inc_ids:
        s.query(m.GraphMembership).filter(m.GraphMembership.incident_id.in_(inc_ids)).delete(synchronize_session=False)
    ds = s.get(m.Dataset, dataset_id)
    if ds is not None:
        s.delete(ds)
        s.flush()
