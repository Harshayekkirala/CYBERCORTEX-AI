"""Public-dataset evaluation, kept separate from the synthetic healthcare results.

CIC-IDS2017 (network flows only)
  * Chronological split: Monday (benign only) calibrates NET-SERVICE-BURST's min_flows (smallest candidate whose
    false alerts on Monday stay within a budget); Tuesday–Friday files are evaluated with that frozen value.
    No attack-day label is used for any choice.
  * Systems A (rules), B (correlation) and C (full) run on the canonical flow events of each day file separately.
  * Metrics: flow-level precision/recall/FPR (+ recall per attack class) and episode-level detection, where an
    episode is a run of same-label malicious flows from one source with gaps ≤ 10 minutes.
  * Labels are read through the adapter's label channel and never reach the detectors.

MSCAD (classification only: the CSV has no timestamps, IPs or ports)
  * Stratified group 5-fold cross-validation; groups = identical feature rows, so exact duplicates never straddle folds.
  * Majority-class baseline, decision tree and random forest. Row order carries no documented time meaning, so no
    chronological split is possible; results are not comparable with the incident-level synthetic metrics.
"""
from __future__ import annotations

import copy
import hashlib
import json
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import reference
from app.analysis import analyze
from app.config import get_settings
from app.evaluation import metrics as M
from app.evaluation.runner import config_snapshot, environment
from app.ingest.adapters import MapContext
from app.ingest.pipeline import event_row, iter_canonical
from app.ingest.public import PUBLIC_DATASETS, CICIDS2017Adapter
from app.synth.generator import sha256_file

CIC_DAYS = ["Benign-Monday-WorkingHours.pcap_ISCX.csv", "Bruteforce-Tuesday-WorkingHours.pcap_ISCX.csv", "DoS-Wednesday-WorkingHours.pcap_ISCX.csv",
            "WebAttacks-Thursday-WorkingHours-Morning.pcap_ISCX.csv", "Infiltration-Thursday-WorkingHours-Afternoon.pcap_ISCX.csv",
            "Botnet-Friday-WorkingHours-Morning.pcap_ISCX.csv", "Portscan-Friday-WorkingHours-Afternoon.pcap_ISCX.csv", "DDoS-Friday-WorkingHours-Afternoon.pcap_ISCX.csv"]
CALIBRATION_CANDIDATES = [50, 100, 200, 400, 800]
CALIBRATION_FALSE_ALERT_BUDGET = 10


def load_cic(path: Path, dataset_id: str, max_rows: int | None = None) -> tuple[list[dict], dict[str, str], dict]:
    """Canonical events + labels (record_ref -> label), returned on separate channels."""
    ctx = MapContext(dataset_id=dataset_id, filename=path.name)
    events, labels, stats = [], {}, Counter()
    for item in iter_canonical(CICIDS2017Adapter(), path, dataset_id, ctx, {"dataset_id": dataset_id, "file": path.name}, set(), max_rows):
        stats[item[0]] += 1
        if item[0] == "ok":
            ev, lab = item[2], item[4]
            d = event_row(ev)
            d["observed_attributes"] = {k: v for k, v in d["observed_attributes"].items() if k in ("bytes_out", "bytes_in", "protocol", "flow_id", "timestamp_pm_assumed")}
            events.append(d)
            labels[ev.original_record_reference] = lab
    return events, labels, dict(stats)


def episodes(events: list[dict], labels: dict[str, str], gap_min: int = 10) -> list[dict]:
    by = defaultdict(list)
    for e in events:
        lab = labels.get(e["original_record_reference"], "BENIGN")
        if lab.upper() != "BENIGN":
            by[(lab, e["source_ip"])].append(e)
    out = []
    for (lab, src), evs in by.items():
        evs.sort(key=lambda e: e["timestamp"])
        cur = [evs[0]]
        for e in evs[1:]:
            if e["timestamp"] - cur[-1]["timestamp"] > timedelta(minutes=gap_min):
                out.append({"label": lab, "src": src, "events": cur})
                cur = [e]
            else:
                cur.append(e)
        out.append({"label": lab, "src": src, "events": cur})
    return [{"label": x["label"], "src": x["src"], "refs": {e["original_record_reference"] for e in x["events"]}, "flows": len(x["events"]),
             "start": x["events"][0]["timestamp"], "end": x["events"][-1]["timestamp"]} for x in out]


def calibrate_service_burst(events: list[dict]) -> dict:
    """Pick the smallest min_flows whose alerts on benign-only traffic stay within the budget."""
    base = reference.rules_config()
    results = []
    for cand in CALIBRATION_CANDIDATES:
        cfg = copy.deepcopy(base)
        cfg["rules"]["NET-SERVICE-BURST"]["min_flows"] = cand
        from app.detect.rules import RuleEngine
        n = sum(1 for a in RuleEngine(cfg).run(events) if a.rule_id == "NET-SERVICE-BURST")
        results.append({"min_flows": cand, "false_alerts_on_benign_day": n})
    chosen = next((r["min_flows"] for r in results if r["false_alerts_on_benign_day"] <= CALIBRATION_FALSE_ALERT_BUDGET), CALIBRATION_CANDIDATES[-1])
    return {"chosen_min_flows": chosen, "budget": CALIBRATION_FALSE_ALERT_BUDGET, "candidates": results}


def evaluate_day(path: Path, rules_cfg: dict, max_rows: int | None) -> dict:
    t0 = time.perf_counter()
    events, labels, stats = load_cic(path, "cic-eval", max_rows)
    load_s = time.perf_counter() - t0
    ref = {e["event_id"]: e["original_record_reference"] for e in events}
    mal = {r for r, l in labels.items() if l.upper() != "BENIGN"}
    ben = set(labels) - mal
    eps = episodes(events, labels)
    class_counts = Counter(labels.values())
    out = {"file": path.name, "load": stats, "load_seconds": round(load_s, 1), "flows": len(events), "label_counts": dict(class_counts),
           "episodes": len(eps), "pm_adjusted_flows": sum(1 for e in events if e["observed_attributes"].get("timestamp_pm_assumed")), "modes": {}}
    for mode in ("rules", "correlation", "full"):
        t1 = time.perf_counter()
        res = analyze(events, "cic-eval", {}, [], mode=mode, rules_config=rules_cfg)
        preds = res.predicted
        pred_sets = [{ref[e] for e in p.all_event_ids if e in ref} for p in preds]
        flagged = set().union(*pred_sets) if pred_sets else set()
        tp, fp = len(flagged & mal), len(flagged & ben)
        per_class = {}
        for lab in class_counts:
            if lab.upper() == "BENIGN":
                continue
            refs = {r for r, l in labels.items() if l == lab}
            ep = [x for x in eps if x["label"] == lab]
            per_class[lab] = {"flows": len(refs), "flow_recall": round(len(refs & flagged) / len(refs), 4) if refs else None,
                              "episodes": len(ep), "episodes_detected": sum(1 for x in ep if x["refs"] & flagged)}
        matches, up, ug = M.match_incidents(pred_sets, [x["refs"] for x in eps])
        out["modes"][mode] = {
            "alerts": len(res.alerts), "predicted_incidents": len(preds), "alerts_by_rule": dict(Counter(a.rule_id for a in res.alerts)),
            "flow": {"precision": round(tp / (tp + fp), 4) if tp + fp else None, "recall": round(tp / len(mal), 4) if mal else None,
                     "fpr": round(fp / len(ben), 6) if ben else None, "flagged": len(flagged)},
            "episode_incident": M.prf(len(matches), len(up), len(ug)), "per_class": per_class,
            "alert_reduction": M.alert_reduction(len(res.alerts), len(preds)), "seconds": round(time.perf_counter() - t1, 2)}
    return out


def run_cicids2017(files: list[str] | None = None, max_rows_per_file: int | None = None, out_dir: Path | None = None, progress=None) -> dict:
    s = get_settings()
    raw = s.raw_dir / "cicids2017"
    files = files or [f for f in CIC_DAYS if f != CIC_DAYS[0]]
    run_id = f"EVAL-CIC-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4].upper()}"
    out = out_dir or (s.evaluation_dir / run_id)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    if progress:
        progress("calibrating on Monday (benign only)")
    mon, _, _ = load_cic(raw / CIC_DAYS[0], "cic-calibration", max_rows_per_file)
    cal = calibrate_service_burst(mon)
    del mon
    cfg = copy.deepcopy(reference.rules_config())
    cfg["rules"]["NET-SERVICE-BURST"]["min_flows"] = cal["chosen_min_flows"]
    days = []
    for k, f in enumerate(files):
        if progress:
            progress(f"{f} ({k + 1}/{len(files)})")
        days.append(evaluate_day(raw / f, cfg, max_rows_per_file))
    meta = PUBLIC_DATASETS["cicids2017"]
    headline = {d["file"].split("-")[0]: {m_: {"flow_recall": d["modes"][m_]["flow"]["recall"], "flow_precision": d["modes"][m_]["flow"]["precision"],
                                                "episode_f1": d["modes"][m_]["episode_incident"]["f1"]} for m_ in d["modes"]} for d in days}
    res = {"run_id": run_id, "kind": "cicids2017", "dataset": {k: meta[k] for k in ("name", "source_url", "kaggle_ref", "version_used", "license", "citation")},
           "files_sha256": {f: sha256_file(raw / f) for f in [CIC_DAYS[0]] + files}, "max_rows_per_file": max_rows_per_file,
           "split": "chronological: Monday (benign) for calibration only; Tuesday–Friday evaluated", "calibration": cal,
           "config": config_snapshot(), "environment": environment(), "duration_s": round(time.perf_counter() - t0, 1), "days": days, "headline": headline,
           "notes": ["Network flows only: identity, endpoint, application and database agents have no telemetry here.",
                     "Without an asset inventory there is no benign-context suppression, so C differs from B mainly through agent evidence expansion and graph reasoning.",
                     "Episode = same-label malicious flows from one source with gaps ≤ 10 min; DoS/DDoS days contain very large episodes.",
                     "Results are from these files only and are not comparable with the synthetic incident-level metrics."]}
    (out / "results.json").write_text(json.dumps(res, indent=2, default=str))
    res["output_dir"] = str(out)
    return res


def run_mscad(out_dir: Path | None = None, folds: int = 5, seed: int = 0) -> dict:
    import numpy as np
    import pandas as pd
    from sklearn.dummy import DummyClassifier
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.impute import SimpleImputer
    from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
    from sklearn.model_selection import StratifiedGroupKFold
    from sklearn.pipeline import make_pipeline
    from sklearn.tree import DecisionTreeClassifier

    s = get_settings()
    path = s.raw_dir / "mscad" / "MSCAD.csv"
    run_id = f"EVAL-MSCAD-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4].upper()}"
    out = out_dir or (s.evaluation_dir / run_id)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip().strip("'") for c in df.columns]
    y = df.pop("Label").astype(str)  # label kept apart from the feature matrix
    X = df.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    missing = int(X.isna().sum().sum())
    keys = X.fillna(-1).astype(str).agg("|".join, axis=1)
    groups = keys.map(lambda k: int(hashlib.md5(k.encode()).hexdigest()[:8], 16))
    dup_rows = int(keys.duplicated().sum())
    conflicting = int(pd.DataFrame({"k": keys, "y": y}).groupby("k")["y"].nunique().gt(1).sum())
    classes = sorted(y.unique())
    models = {"majority_baseline": lambda: DummyClassifier(strategy="most_frequent"),
              "decision_tree": lambda: make_pipeline(SimpleImputer(strategy="median"), DecisionTreeClassifier(random_state=seed)),
              "random_forest": lambda: make_pipeline(SimpleImputer(strategy="median"), RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=seed))}
    cv = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)
    results = {}
    for name, make in models.items():
        y_true, y_pred = [], []
        for tr, te in cv.split(X, y, groups):
            mdl = make()
            mdl.fit(X.iloc[tr] if name != "majority_baseline" else X.iloc[tr].fillna(0), y.iloc[tr])
            y_pred += list(mdl.predict(X.iloc[te] if name != "majority_baseline" else X.iloc[te].fillna(0)))
            y_true += list(y.iloc[te])
        p, r, f, sup = precision_recall_fscore_support(y_true, y_pred, labels=classes, zero_division=0)
        mp, mr, mf, _ = precision_recall_fscore_support(y_true, y_pred, average="macro", zero_division=0)
        results[name] = {"accuracy": round(float(np.mean(np.array(y_true) == np.array(y_pred))), 4), "macro_precision": round(float(mp), 4),
                         "macro_recall": round(float(mr), 4), "macro_f1": round(float(mf), 4),
                         "per_class": {c: {"precision": round(float(p[i]), 4), "recall": round(float(r[i]), 4), "f1": round(float(f[i]), 4), "support": int(sup[i])} for i, c in enumerate(classes)},
                         "confusion_matrix": {"labels": classes, "matrix": confusion_matrix(y_true, y_pred, labels=classes).tolist()}}
    meta = PUBLIC_DATASETS["mscad"]
    res = {"run_id": run_id, "kind": "mscad", "dataset": {k: meta[k] for k in ("name", "source_url", "kaggle_ref", "version_used", "license", "citation")},
           "file_sha256": sha256_file(path), "rows": len(df), "features": X.shape[1], "label_counts": y.value_counts().to_dict(),
           "data_quality": {"missing_or_non_finite_values": missing, "exact_duplicate_feature_rows": dup_rows, "duplicate_groups_with_conflicting_labels": conflicting},
           "protocol": f"StratifiedGroupKFold(n_splits={folds}, shuffle=True, random_state={seed}); groups = identical feature rows (prevents duplicate leakage); median imputation inside each fold.",
           "models": results, "config": config_snapshot(), "environment": environment(), "duration_s": round(time.perf_counter() - t0, 1),
           "headline": {k: v["macro_f1"] for k, v in results.items()},
           "notes": ["Classification only: MSCAD.csv has no timestamps, addresses or ports, so correlation, graph and attack-path features cannot be evaluated on it.",
                     "No chronological split is possible (no time column); flow-level classification scores are typically optimistic.",
                     "These numbers are not comparable with the synthetic incident-level metrics or with CIC-IDS2017."]}
    (out / "results.json").write_text(json.dumps(res, indent=2, default=str))
    res["output_dir"] = str(out)
    return res
