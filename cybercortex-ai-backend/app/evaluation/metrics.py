"""Evaluation metrics (pure functions; see docs/methodology.md for definitions).

Unit of evaluation: the incident. Every system's output is converted to a list of *predicted incidents*
(sets of record references): baseline A = one per rule alert; B = one per correlated group; C = one per
non-suppressed incident. Ground-truth incidents are the generator's malicious scenarios.

Matching: each prediction is scored against the ground-truth incident it overlaps most. Matching is one-to-one,
greedy by overlap (largest first); additional predictions that overlap an already-matched ground-truth incident
are counted as false positives (fragmentation), as are predictions with no malicious overlap.
"""
from __future__ import annotations

from statistics import median


def match_incidents(pred: list[set[str]], gt: list[set[str]]) -> tuple[list[tuple[int, int, int]], list[int], list[int]]:
    """Return (matches [(pred_idx, gt_idx, overlap)], unmatched_pred, unmatched_gt)."""
    pairs = sorted(((len(p & g), -i, -j, i, j) for i, p in enumerate(pred) for j, g in enumerate(gt) if p & g), reverse=True)
    used_p, used_g, matches = set(), set(), []
    for ov, _, _, i, j in pairs:
        if i in used_p or j in used_g:
            continue
        used_p.add(i); used_g.add(j)
        matches.append((i, j, ov))
    return matches, [i for i in range(len(pred)) if i not in used_p], [j for j in range(len(gt)) if j not in used_g]


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}


def event_fpr(flagged: set[str], benign: set[str]) -> float:
    """Share of benign records that ended up in a positive prediction."""
    return round(len(flagged & benign) / len(benign), 6) if benign else 0.0


def alert_reduction(n_alerts: int, n_predicted: int) -> float:
    return round(1 - n_predicted / n_alerts, 4) if n_alerts else 0.0


def stage_coverage(pred_refs: set[str], stages: list[set[str]]) -> float:
    """Fraction of ground-truth stages with at least one record in the matched prediction."""
    stages = [s for s in stages if s]
    return sum(1 for s in stages if s & pred_refs) / len(stages) if stages else 0.0


def edge_scores(pred_edges: set[tuple[str, str]], gt_edges: set[tuple[str, str]]) -> dict:
    tp = len(pred_edges & gt_edges)
    return {"tp": tp, "fp": len(pred_edges - gt_edges), "fn": len(gt_edges - pred_edges)}


def summarise_delays(delays_s: list[float]) -> dict:
    return {"median_s": round(median(delays_s), 1) if delays_s else None, "max_s": round(max(delays_s), 1) if delays_s else None, "n": len(delays_s)}


def reference_validity(cited: list[str], allowed: set[str], existing: set[str]) -> dict:
    """Explanation evidence-reference validity: cited IDs that exist in the dataset AND belong to the incident."""
    cited = list(dict.fromkeys(cited))
    valid = [c for c in cited if c in existing and c in allowed]
    return {"cited": len(cited), "valid": len(valid), "invalid": [c for c in cited if c not in valid][:20],
            "validity": round(len(valid) / len(cited), 4) if cited else None}
