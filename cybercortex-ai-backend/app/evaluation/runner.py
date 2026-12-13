"""Synthetic research evaluation: A (rules) vs B (correlation) vs C (full CyberCortex) + ablations.

Seeds: development seeds (101-103) were used to set thresholds; reported results use held-out seeds (201-205)
unless explicitly requested otherwise. Each seed is a separately generated 7-day dataset with its own scenario
variants. Ground truth is read only here, after the systems have produced their outputs.
"""
from __future__ import annotations

import csv
import json
import os
import platform
import subprocess
import time
import uuid
from datetime import datetime, timezone
from importlib.metadata import version as pkg_version
from pathlib import Path
from statistics import mean, pstdev

from app import reference
from app.analysis import analyze
from app.agents.intel import load_demo_feed
from app.config import get_settings
from app.evaluation import metrics as M
from app.explain.templates import build_explanation
from app.ingest.pipeline import load_synthetic_in_memory
from app.synth.generator import DEV_SEEDS, GENERATOR_VERSION, HELDOUT_SEEDS, generate_dataset

MODES = {"rules": "A — individual alert rules", "correlation": "B — correlation rules only", "full": "C — full CyberCortex",
         "no_graph": "C without graph reasoning (ablation)", "no_fusion": "C without agent fusion (ablation)"}


def environment() -> dict:
    def mem():
        try:
            return int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=5).stdout.strip())
        except Exception:
            return None

    def cpu():
        try:
            return subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True, timeout=5).stdout.strip() or platform.processor()
        except Exception:
            return platform.processor()

    pk = {}
    for p in ("fastapi", "pydantic", "sqlalchemy", "pandas", "numpy", "scikit-learn"):
        try:
            pk[p] = pkg_version(p)
        except Exception:
            pk[p] = None
    return {"python": platform.python_version(), "platform": platform.platform(), "cpu": cpu(), "cpu_count": os.cpu_count(),
            "memory_bytes": mem(), "packages": pk, "timestamp_utc": datetime.now(timezone.utc).isoformat()}


def config_snapshot() -> dict:
    return {"generator": GENERATOR_VERSION, "detection_rules": reference.rules_config()["version"], "correlation_rules": reference.correlation_config()["version"],
            "attack_mapping": reference.attack()["version"], "hypothesis_model": reference.hypothesis_model()["version"],
            "intel_feed": load_demo_feed()["version"], "thresholds_tuned_on": reference.rules_config()["tuned_on"]}


def demo_indicators() -> list[dict]:
    feed = load_demo_feed()
    return [{**i, "source": feed["feed"], "feed_version": feed["version"], "demo": True} for i in feed["indicators"]]


def load_ground_truth(directory: Path) -> tuple[dict[str, bool], list[dict]]:
    labels = {}
    with open(directory / "ground_truth_events.csv", newline="") as fh:
        for r in csv.DictReader(fh):
            labels[r["record_ref"]] = r["is_malicious"] == "True"
    return labels, json.loads((directory / "ground_truth_incidents.json").read_text())


def evaluate_seed(seed: int, out_root: Path, modes: list[str]) -> dict:
    d = out_root / f"synthetic-seed{seed}"
    if not (d / "manifest.json").exists():
        generate_dataset(seed, out_root)
    manifest = json.loads((d / "manifest.json").read_text())
    ds_id = f"eval-seed{seed}"
    t0 = time.perf_counter()
    events, inventory, ingest_stats = load_synthetic_in_memory(d, ds_id)
    ingest_s = time.perf_counter() - t0
    ref_of = {e["event_id"]: e["original_record_reference"] for e in events}
    existing = set(ref_of)
    labels, gt = load_ground_truth(d)  # read only after this point, never passed to analyze()
    benign_refs = {r for r, mal in labels.items() if not mal}
    gt_sets = [set(g["record_refs"]) for g in gt]
    gt_start = [datetime.fromisoformat(g["start"]).replace(tzinfo=None) for g in gt]
    inds = demo_indicators()
    seed_res = {"seed": seed, "split": manifest["split"], "events": len(events), "ingest": ingest_stats, "ingest_seconds": round(ingest_s, 3),
                "gt_incidents": len(gt), "dataset_files_sha256": manifest["files"], "modes": {}}
    for mode in modes:
        res = analyze(events, ds_id, inventory, inds, mode=mode)
        preds = res.predicted
        pred_sets = [{ref_of[e] for e in p.all_event_ids if e in ref_of} for p in preds]
        matches, up, ug = M.match_incidents(pred_sets, gt_sets)
        inc = M.prf(len(matches), len(up), len(ug))
        flagged = set().union(*pred_sets) if pred_sets else set()
        alert_mal = sum(1 for a in res.alerts if any(labels.get(ref_of.get(e, ""), False) for e in a.event_ids))
        delays = [(preds[i].draft.detected_at - gt_start[j]).total_seconds() for i, j, _ in matches]
        cov = [0.0] * len(gt)
        etp = efp = efn = 0
        for i, j, _ in matches:
            stages = [set(s["record_refs"]) for s in gt[j]["stages"]]
            cov[j] = M.stage_coverage(pred_sets[i], stages)
            pe = {tuple(x) for x in preds[i].ctx.investigation.get("path", {}).get("path_edges", [])}
            ge = {tuple(x) for x in gt[j]["expected_path_edges"]}
            sc = M.edge_scores(pe, ge)
            etp += sc["tp"]; efp += sc["fp"]; efn += sc["fn"]
        for j in ug:
            efn += len(gt[j]["expected_path_edges"])
        expl = None
        if mode in ("full", "no_graph"):
            vals, cited_total, valid_total = [], 0, 0
            for p in preds:
                ex = build_explanation(p.ctx, p.draft.alerts)
                v = M.reference_validity(ex["citedEventIds"], set(p.all_event_ids), existing)
                cited_total += v["cited"]; valid_total += v["valid"]
                if v["validity"] is not None:
                    vals.append(v["validity"])
            expl = {"incidents": len(vals), "cited": cited_total, "valid": valid_total, "validity": round(valid_total / cited_total, 4) if cited_total else None}
        seed_res["modes"][mode] = {
            "alerts": len(res.alerts), "alert_precision": round(alert_mal / len(res.alerts), 4) if res.alerts else None,
            "incidents_total": len(res.incidents), "predicted_incidents": len(preds), "suppressed": len(res.incidents) - len(preds),
            "incident": inc, "event_fpr": M.event_fpr(flagged, benign_refs), "alert_reduction": M.alert_reduction(len(res.alerts), len(preds)),
            "stage_coverage": round(mean(cov), 4) if cov else 0.0, "path_edges": M.prf(etp, efp, efn),
            "detection_delay": M.summarise_delays(delays), "explanation_reference_validity": expl,
            "timings_s": {k: round(v, 4) for k, v in res.timings.items()}, "events_per_second": round(len(events) / res.timings["total_s"]) if res.timings.get("total_s") else None,
            "per_gt": [{"scenario_id": gt[j]["scenario_id"], "type": gt[j]["type"], "matched": any(m[1] == j for m in matches), "stage_coverage": round(cov[j], 3)} for j in range(len(gt))],
        }
    return seed_res


def aggregate(seeds: list[dict], modes: list[str]) -> dict:
    agg = {}
    for mode in modes:
        rows = [s["modes"][mode] for s in seeds]
        tp, fp, fn = (sum(r["incident"][k] for r in rows) for k in ("tp", "fp", "fn"))
        etp, efp, efn = (sum(r["path_edges"][k] for r in rows) for k in ("tp", "fp", "fn"))

        def ms(key, sub=None):
            vals = [(r[key][sub] if sub else r[key]) for r in rows]
            vals = [v for v in vals if v is not None]
            return {"mean": round(mean(vals), 4), "std": round(pstdev(vals), 4)} if vals else None

        ev = [r["explanation_reference_validity"] for r in rows if r["explanation_reference_validity"]]
        agg[mode] = {"label": MODES[mode], "incident_micro": M.prf(tp, fp, fn), "incident_f1": ms("incident", "f1"),
                     "precision": ms("incident", "precision"), "recall": ms("incident", "recall"),
                     "alerts": sum(r["alerts"] for r in rows), "predicted_incidents": sum(r["predicted_incidents"] for r in rows),
                     "alert_reduction": ms("alert_reduction"), "event_fpr": ms("event_fpr"), "stage_coverage": ms("stage_coverage"),
                     "path_edges_micro": M.prf(etp, efp, efn), "median_detection_delay_s": ms("detection_delay", "median_s"),
                     "events_per_second": ms("events_per_second"),
                     "explanation_reference_validity": round(sum(e["valid"] for e in ev) / sum(e["cited"] for e in ev), 4) if ev and sum(e["cited"] for e in ev) else None}
    return agg


def run_synthetic_evaluation(seeds: list[int] | None = None, modes: list[str] | None = None, out_dir: Path | None = None, progress=None) -> dict:
    seeds = seeds or HELDOUT_SEEDS
    modes = modes or list(MODES)
    s = get_settings()
    out_root = s.synthetic_dir
    run_id = f"EVAL-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4].upper()}"
    out = out_dir or (s.evaluation_dir / run_id)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    seed_results = []
    for k, seed in enumerate(seeds):
        if progress:
            progress(f"seed {seed} ({k + 1}/{len(seeds)})")
        seed_results.append(evaluate_seed(seed, out_root, modes))
    used_dev = sorted(set(seeds) & set(DEV_SEEDS))
    results = {
        "run_id": run_id, "kind": "synthetic", "seeds": seeds, "split": "held-out" if not used_dev else f"includes development seeds {used_dev}",
        "dev_seeds": DEV_SEEDS, "heldout_seeds": HELDOUT_SEEDS, "modes": {m: MODES[m] for m in modes},
        "config": config_snapshot(), "environment": environment(), "duration_s": round(time.perf_counter() - t0, 2),
        "aggregate": aggregate(seed_results, modes), "per_seed": seed_results,
        "definitions": DEFINITIONS, "rubric": RUBRIC,
    }
    (out / "results.json").write_text(json.dumps(results, indent=2, default=str))
    (out / "summary.md").write_text(markdown_summary(results))
    results["output_dir"] = str(out)
    return results


DEFINITIONS = {
    "evaluation_unit": "Incident. A: each rule alert is one predicted incident. B: each correlated alert group. C: each non-suppressed incident (suppressed incidents are negative predictions).",
    "matching": "One-to-one greedy matching by record overlap with the ground-truth malicious scenarios; extra predictions overlapping an already-matched scenario (fragments) and predictions with no malicious overlap are false positives.",
    "precision_recall_f1": "TP = matched predictions; FP = unmatched predictions; FN = unmatched ground-truth incidents. Micro-averaged over seeds, plus per-seed mean ± std.",
    "event_fpr": "Benign records contained in positive predictions / all benign records.",
    "alert_reduction": "1 − predicted incidents / rule alerts (always read together with recall).",
    "stage_coverage": "Per ground-truth incident: share of its stages with at least one record in the matched prediction (0 if unmatched); averaged.",
    "path_edges": "Directed entity→entity moves (host:/ip:) observed in the reconstructed path vs the generator's expected path edges, micro P/R/F1; unmatched scenarios contribute all their edges as FN.",
    "detection_delay": "Matched prediction's first alert detection time − first malicious record of the scenario (replay time, not wall-clock).",
    "events_per_second": "Wall-clock throughput of the whole analysis (rules + correlation + agents + graph) for one 7-day dataset on the recorded hardware.",
    "explanation_reference_validity": "Cited event IDs that exist and belong to the incident / all cited IDs. Validity of references does not establish that the reasoning is correct; see the analyst rubric.",
}

RUBRIC = {
    "instructions": "An analyst reviews each explanation against the cited events and scores 1-5 on each criterion. Scores are entered via POST /api/explanations/{incident_id}/review and summarised on the Evaluation page.",
    "criteria": {
        "correctness": "1 = contradicts the evidence; 3 = mostly supported with minor unsupported claims; 5 = every statement is supported by the cited events.",
        "clarity": "1 = hard to follow; 3 = understandable with effort; 5 = an analyst can act on it immediately.",
        "usefulness": "1 = no investigative value; 3 = helps prioritise; 5 = directly guides the next investigation steps.",
    },
}


def markdown_summary(r: dict) -> str:
    lines = [f"# Synthetic evaluation {r['run_id']}", "", f"Seeds: {r['seeds']} ({r['split']}). Duration {r['duration_s']} s.", "",
             "| System | Precision | Recall | F1 | Alerts | Predicted | Alert reduction | Event FPR | Stage coverage | Path-edge F1 | Expl. ref. validity |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for m, a in r["aggregate"].items():
        im = a["incident_micro"]
        lines.append(f"| {a['label']} | {im['precision']:.3f} | {im['recall']:.3f} | {im['f1']:.3f} | {a['alerts']} | {a['predicted_incidents']} | "
                     f"{a['alert_reduction']['mean']:.3f} | {a['event_fpr']['mean']:.5f} | {a['stage_coverage']['mean']:.3f} | {a['path_edges_micro']['f1']:.3f} | "
                     f"{a['explanation_reference_validity'] if a['explanation_reference_validity'] is not None else '—'} |")
    lines += ["", "Definitions:"] + [f"- **{k}**: {v}" for k, v in r["definitions"].items()]
    return "\n".join(lines) + "\n"
