"""Command-line interface: `cybercortex <command>` (or `python -m app.cli <command>`)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.config import get_settings


def _db():
    from app.db import init_db, session_scope
    init_db()
    return session_scope


def cmd_demo(a):
    from app.ingest.pipeline import import_synthetic
    from app.services import run_analysis, seed_demo_feed, set_active_dataset
    from app.synth.generator import generate_dataset
    scope = _db()
    out, man = generate_dataset(a.seed, get_settings().synthetic_dir)
    print(f"generated {man['total_records']:,} records ({man['malicious_scenarios']} malicious scenarios) -> {out}")
    with scope() as s:
        seed_demo_feed(s)
        ds = import_synthetic(s, out)
        set_active_dataset(s, ds.id)
    with scope() as s:
        run = run_analysis(s, f"synthetic-seed{a.seed}")
        print(f"analysis {run.run_id}: {json.dumps({k: run.stats[k] for k in ('events', 'alerts', 'incidents', 'predicted', 'suppressed', 'findings')})}")
    print("ready: start the API with `cybercortex serve`")


def cmd_generate(a):
    from app.synth.generator import generate_dataset
    out, man = generate_dataset(a.seed, Path(a.out) if a.out else get_settings().synthetic_dir, days=a.days)
    print(json.dumps({"dir": str(out), **{k: man[k] for k in ("seed", "split", "record_counts", "malicious_scenarios", "injected_quality_issues")}}, indent=2))


def cmd_import_synthetic(a):
    from app.ingest.pipeline import import_synthetic
    with _db()() as s:
        ds = import_synthetic(s, Path(a.dir))
        print(f"imported dataset {ds.id}")


def cmd_analyze(a):
    from app.services import get_active_dataset, run_analysis
    with _db()() as s:
        did = a.dataset or get_active_dataset(s)
        run = run_analysis(s, did, a.mode)
        print(json.dumps({"run": run.run_id, "dataset": did, **run.stats}, indent=2, default=str))


def cmd_replay(a):
    from app.services import get_active_dataset, replay
    with _db()() as s:
        did = a.dataset or get_active_dataset(s)
        print(f"replaying {did} chronologically in {a.step_hours} h steps")
        replay(s, did, a.step_hours, progress=lambda st: print(f"  until {st['until']}: {st['events']:>6} events, {st['alerts']:>3} alerts, {st['incidents']:>3} incidents"))


def cmd_import_cicids(a):
    from app.ingest.pipeline import import_cicids2017
    from app.services import run_analysis
    with _db()() as s:
        ds = import_cicids2017(s, get_settings().raw_dir / "cicids2017", a.files, a.max_rows)
    with _db()() as s:
        run = run_analysis(s, ds.id)
        print(json.dumps(run.stats, indent=2, default=str))


def cmd_register_mscad(a):
    from app.ingest.pipeline import register_mscad
    with _db()() as s:
        ds = register_mscad(s, get_settings().raw_dir / "mscad")
        print(json.dumps({"id": ds.id, "notes": ds.notes, "capabilities": ds.capabilities}, indent=2))


def cmd_evaluate(a):
    if a.kind == "synthetic":
        from app.evaluation.runner import run_synthetic_evaluation
        seeds = [int(x) for x in a.seeds.split(",")] if a.seeds else None
        r = run_synthetic_evaluation(seeds=seeds, progress=print)
        print((Path(r["output_dir"]) / "summary.md").read_text().split("Definitions")[0])
    elif a.kind == "cicids2017":
        from app.evaluation.public_eval import run_cicids2017
        r = run_cicids2017(files=a.files, max_rows_per_file=a.max_rows, progress=print)
        print(json.dumps({"calibration": r["calibration"], "headline": r["headline"]}, indent=2))
    else:
        from app.evaluation.public_eval import run_mscad
        r = run_mscad()
        print(json.dumps({"headline": r["headline"], "data_quality": r["data_quality"]}, indent=2))
    print(f"results: {r['output_dir']}")
    if a.store:
        from app import models as m
        from app.services import utcnow
        with _db()() as s:
            s.add(m.EvaluationRun(run_id=r["run_id"], kind=r["kind"], status="completed", config={"source": "cli"}, environment=r.get("environment", {}),
                                  results=r, started_at=utcnow(), finished_at=utcnow()))
        print(f"stored evaluation run {r['run_id']} in the database (visible on the Evaluation page)")


def cmd_verify(a):
    """Record SHA-256 hashes and versions of downloaded public datasets (data/raw/MANIFEST.json)."""
    from app.ingest.public import PUBLIC_DATASETS
    from app.synth.generator import sha256_file
    raw = get_settings().raw_dir
    man = {}
    for key, meta in PUBLIC_DATASETS.items():
        files = sorted(p for p in (raw / key).glob("*") if p.is_file() and not p.name.endswith(".zip"))
        man[key] = {k: meta[k] for k in ("kaggle_ref", "source_url", "resolved_url", "version_used", "license", "citation")} | {
            "files": {p.name: {"sha256": sha256_file(p), "bytes": p.stat().st_size} for p in files}}
        print(f"{key}: {len(files)} file(s)" + ("" if files else " — NOT DOWNLOADED (see README: Public datasets)"))
    (raw / "MANIFEST.json").write_text(json.dumps(man, indent=2))
    print(f"wrote {raw / 'MANIFEST.json'}")


def cmd_serve(a):
    import uvicorn
    s = get_settings()
    uvicorn.run("app.api.main:app", host=a.host or s.host, port=a.port or s.port, reload=a.reload)


def main(argv=None):
    p = argparse.ArgumentParser(prog="cybercortex", description="CyberCortex AI backend")
    sp = p.add_subparsers(dest="cmd", required=True)
    x = sp.add_parser("demo", help="generate + import + analyse the synthetic demonstration dataset"); x.add_argument("--seed", type=int, default=7); x.set_defaults(fn=cmd_demo)
    x = sp.add_parser("generate", help="generate a synthetic dataset"); x.add_argument("--seed", type=int, default=7); x.add_argument("--days", type=int, default=7); x.add_argument("--out"); x.set_defaults(fn=cmd_generate)
    x = sp.add_parser("import-synthetic", help="import a generated dataset directory"); x.add_argument("dir"); x.set_defaults(fn=cmd_import_synthetic)
    x = sp.add_parser("analyze", help="run analysis on a dataset"); x.add_argument("--dataset"); x.add_argument("--mode", default="full", choices=["full", "correlation", "rules", "no_graph", "no_fusion"]); x.set_defaults(fn=cmd_analyze)
    x = sp.add_parser("replay", help="process a dataset chronologically in time steps"); x.add_argument("--dataset"); x.add_argument("--step-hours", type=float, default=6.0); x.set_defaults(fn=cmd_replay)
    x = sp.add_parser("import-cicids", help="import CIC-IDS2017 day files into the event store"); x.add_argument("--files", nargs="+", default=["Portscan-Friday-WorkingHours-Afternoon.pcap_ISCX.csv"]); x.add_argument("--max-rows", type=int, default=60000); x.set_defaults(fn=cmd_import_cicids)
    x = sp.add_parser("register-mscad", help="register MSCAD (classification-only)"); x.set_defaults(fn=cmd_register_mscad)
    x = sp.add_parser("evaluate", help="run a research evaluation"); x.add_argument("kind", choices=["synthetic", "cicids2017", "mscad"]); x.add_argument("--seeds"); x.add_argument("--files", nargs="+"); x.add_argument("--max-rows", type=int); x.add_argument("--store", action="store_true", help="also store the run in the database for the UI"); x.set_defaults(fn=cmd_evaluate)
    x = sp.add_parser("verify-datasets", help="hash downloaded public datasets into data/raw/MANIFEST.json"); x.set_defaults(fn=cmd_verify)
    x = sp.add_parser("serve", help="run the API (localhost)"); x.add_argument("--host"); x.add_argument("--port", type=int); x.add_argument("--reload", action="store_true"); x.set_defaults(fn=cmd_serve)
    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
