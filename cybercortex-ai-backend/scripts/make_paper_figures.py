"""Build the research-paper figures from recorded evaluation runs.

    .venv/bin/python scripts/make_paper_figures.py [--out ../images]

Every number is read from data/evaluation/<run_id>/results.json; nothing is typed in by hand.
Each figure is written as PNG (300 dpi) and PDF (vector, for LaTeX).
"""
import argparse
import json
import shutil
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "data" / "evaluation"
RUNS = {
    "heldout": "EVAL-20261030-065404-81A3",
    "dev": "EVAL-20261030-065714-784A",
    "cic": "EVAL-CIC-20261030-065625-D997",
    "mscad": "EVAL-MSCAD-20261030-065503-785D",
}
MODES = ["rules", "correlation", "full", "no_graph", "no_fusion"]
SHORT = {"rules": "A\nrules", "correlation": "B\ncorrelation", "full": "C\nfull", "no_graph": "C − graph\n(ablation)", "no_fusion": "C − fusion\n(ablation)"}

# Validated categorical slots 1-3 (light surface); aqua is below 3:1 contrast, so every bar carries a value label.
BLUE, ORANGE, AQUA = "#2a78d6", "#eb6834", "#1baf7a"
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.titlesize": 10, "axes.titleweight": "bold",
    "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2, "ytick.color": INK2,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "axes.grid.axis": "y",
    "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True, "legend.frameon": False,
    "figure.facecolor": "white", "axes.facecolor": "white", "savefig.facecolor": "white",
})


def load(key: str) -> dict:
    return json.loads((EVAL / RUNS[key] / "results.json").read_text())


def save(fig, out: Path, name: str) -> None:
    fig.tight_layout()
    fig.savefig(out / f"{name}.png", dpi=300, bbox_inches="tight")
    fig.savefig(out / f"{name}.pdf", bbox_inches="tight")
    plt.close(fig)
    print("wrote", name)


def top_legend(ax, ncol):
    """Legend in its own row above the plot area, so it never covers bars or value labels."""
    ax.legend(ncol=ncol, loc="lower left", bbox_to_anchor=(0, 1.0), borderaxespad=0.2, handlelength=1.2, columnspacing=1.4)


def grouped_bars(ax, groups, series, fmt="{:.2f}", ylim=1.0, label_size=7):
    """series: list of (label, color, values). Bars separated by a 2px white gap; values labelled in ink."""
    n = len(series)
    width = 0.8 / n
    x = np.arange(len(groups))
    for i, (label, color, vals) in enumerate(series):
        pos = x - 0.4 + width * (i + 0.5)
        bars = ax.bar(pos, vals, width, color=color, label=label, edgecolor="white", linewidth=1.5)
        for b, v in zip(bars, vals):
            if not label_size:
                break  # values are given in an accompanying table
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + ylim * 0.01, fmt.format(v), ha="center", va="bottom", fontsize=label_size, color=INK)
    ax.set_xticks(x, groups)
    ax.set_ylim(0, ylim * 1.12)
    ax.tick_params(axis="x", length=0)


def fig_prf(h, out):
    agg = h["aggregate"]
    fig, ax = plt.subplots(figsize=(7, 3.2))
    grouped_bars(ax, [SHORT[m] for m in MODES], [
        ("Precision", BLUE, [agg[m]["incident_micro"]["precision"] for m in MODES]),
        ("Recall", ORANGE, [agg[m]["incident_micro"]["recall"] for m in MODES]),
        ("F1", AQUA, [agg[m]["incident_micro"]["f1"] for m in MODES]),
    ])
    ax.set_ylabel("Incident-level score")
    ax.set_title("Held-out synthetic seeds 201–205: incident-level precision, recall and F1", loc="left", pad=22)
    top_legend(ax, 3)
    save(fig, out, "fig01_heldout_precision_recall_f1")


def fig_alerts(h, out):
    agg = h["aggregate"]
    fig, ax = plt.subplots(figsize=(7, 3.0))
    vals = [agg[m]["predicted_incidents"] for m in MODES]
    bars = ax.bar(range(len(MODES)), vals, 0.55, color=BLUE, edgecolor="white", linewidth=1.5)
    for b, m in zip(bars, MODES):
        rec = agg[m]["incident_micro"]["recall"]
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 4, f"{int(b.get_height())} incidents\nrecall {rec:.3f}", ha="center", va="bottom", fontsize=7.5, color=INK)
    total = agg["rules"]["alerts"]
    ax.axhline(total, color=INK2, linewidth=1, linestyle=(0, (4, 3)))
    ax.text(len(MODES) - 0.5, total + 4, f"{total} rule alerts", ha="right", va="bottom", fontsize=7.5, color=INK2)
    ax.set_xticks(range(len(MODES)), [SHORT[m] for m in MODES])
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, total * 1.2)
    ax.set_ylabel("Items an analyst must review")
    ax.set_title("Analyst workload: rule alerts vs predicted incidents (held-out), with recall", loc="left")
    save(fig, out, "fig02_alert_reduction_vs_recall")


def fig_dev_vs_heldout(d, h, out):
    fig, ax = plt.subplots(figsize=(7, 3.0))
    grouped_bars(ax, [SHORT[m] for m in MODES], [
        ("Development seeds 101–103 (tuned on)", BLUE, [d["aggregate"][m]["incident_micro"]["f1"] for m in MODES]),
        ("Held-out seeds 201–205", ORANGE, [h["aggregate"][m]["incident_micro"]["f1"] for m in MODES]),
    ], fmt="{:.3f}")
    ax.set_ylabel("Incident F1")
    ax.set_title("Development vs held-out incident F1", loc="left", pad=22)
    top_legend(ax, 2)
    save(fig, out, "fig03_dev_vs_heldout_f1")


def fig_per_seed(h, out):
    fig, ax = plt.subplots(figsize=(7, 3.0))
    seeds = [s["seed"] for s in h["per_seed"]]

    def f1(m):
        out_ = []
        for s in h["per_seed"]:
            i = s["modes"][m]["incident"]
            out_.append(2 * i["tp"] / (2 * i["tp"] + i["fp"] + i["fn"]))
        return out_
    grouped_bars(ax, [str(s) for s in seeds], [("A rules", BLUE, f1("rules")), ("B correlation", ORANGE, f1("correlation")), ("C full", AQUA, f1("full"))], fmt="{:.2f}")
    ax.set_xlabel("Held-out seed")
    ax.set_ylabel("Incident F1")
    ax.set_title("Per-seed incident F1 (held-out)", loc="left", pad=22)
    top_legend(ax, 3)
    save(fig, out, "fig04_per_seed_f1")


def fig_stage_path(h, out):
    agg = h["aggregate"]
    fig, ax = plt.subplots(figsize=(7, 3.0))
    grouped_bars(ax, [SHORT[m] for m in MODES], [
        ("Stage coverage", BLUE, [agg[m]["stage_coverage"]["mean"] for m in MODES]),
        ("Attack-path edge F1", ORANGE, [agg[m]["path_edges_micro"]["f1"] for m in MODES]),
    ])
    ax.set_ylabel("Score")
    ax.set_title("Attack-stage coverage and path-edge F1 (held-out)", loc="left", pad=22)
    top_legend(ax, 2)
    save(fig, out, "fig05_stage_coverage_path_edges")


def fig_latency(h, out):
    keys = [("index_s", "Index"), ("rules_s", "Rules"), ("correlation_s", "Correlation"), ("agents_s", "Agents"), ("graph_s", "Graph merge"), ("agents_rerun_s", "Agents re-run")]
    means = [np.mean([s["modes"]["full"]["timings_s"].get(k, 0) for s in h["per_seed"]]) * 1000 for k, _ in keys]
    fig, ax = plt.subplots(figsize=(7, 2.6))
    ax.grid(axis="x"); ax.grid(axis="y", visible=False)
    y = np.arange(len(keys))[::-1]
    bars = ax.barh(y, means, 0.55, color=BLUE, edgecolor="white", linewidth=1.5)
    for b, v in zip(bars, means):
        ax.text(v + max(means) * 0.01, b.get_y() + b.get_height() / 2, f"{v:.1f} ms", va="center", fontsize=7.5, color=INK)
    ax.set_yticks(y, [l for _, l in keys])
    ax.tick_params(axis="y", length=0)
    ax.set_xlim(0, max(means) * 1.2)
    ax.set_xlabel("Mean wall-clock time per 7-day dataset (ms)")
    eps = h["aggregate"]["full"]["events_per_second"]["mean"]
    ax.set_title(f"System C stage latency (held-out; ~{eps / 1000:.0f}k events/s, Apple M5)", loc="left")
    save(fig, out, "fig06_pipeline_latency")


def fig_cic(c, out):
    days = c["days"]
    names = ["Tue\nPatator", "Wed\nDoS", "Thu am\nWeb", "Thu pm\nInfiltr.", "Fri am\nBotnet", "Fri pm\nPortScan", "Fri pm\nDDoS"]
    fig, ax = plt.subplots(figsize=(8, 3.2))
    grouped_bars(ax, names, [(lab, col, [d["modes"][m]["episode_incident"]["f1"] for d in days]) for lab, col, m in
                             [("A rules", BLUE, "rules"), ("B correlation", ORANGE, "correlation"), ("C full", AQUA, "full")]], fmt="{:.2f}", label_size=6)
    ax.set_ylabel("Episode-level F1")
    ax.set_title("CIC-IDS2017 (Tue–Fri, all rows): episode-level F1 per day", loc="left", pad=22)
    top_legend(ax, 3)
    save(fig, out, "fig07_cicids2017_episode_f1")

    fig, ax = plt.subplots(figsize=(7, 2.8))
    fpr = [d["modes"]["full"]["flow"]["fpr"] for d in days]
    rec = [d["modes"]["full"]["flow"]["recall"] for d in days]
    grouped_bars(ax, names, [("Flow recall (C)", BLUE, rec), ("Benign-flow FPR (C)", ORANGE, fpr)], fmt="{:.2f}")
    ax.set_ylabel("Share of flows")
    ax.set_title("CIC-IDS2017: flow recall and benign false-positive rate (negative result)", loc="left", pad=22)
    top_legend(ax, 2)
    save(fig, out, "fig08_cicids2017_flow_fpr")

    cal = c["calibration"]
    fig, ax = plt.subplots(figsize=(5, 2.8))
    xs = [r["min_flows"] for r in cal["candidates"]]
    ys = [r["false_alerts_on_benign_day"] for r in cal["candidates"]]
    ax.plot(xs, ys, color=BLUE, linewidth=2, marker="o", markersize=6, markeredgecolor="white", markeredgewidth=1.5)
    for x_, y_ in zip(xs, ys):
        ax.annotate(str(y_), (x_, y_), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=7.5, color=INK)
    ax.axhline(cal["budget"], color=INK2, linewidth=1, linestyle=(0, (4, 3)))
    ax.text(xs[0], cal["budget"] + 12, f"budget = {cal['budget']} false alerts", fontsize=7.5, color=INK2)
    ax.set_ylim(0, max(ys) * 1.15)
    ax.set_xscale("log", base=2)
    ax.set_xticks(xs, [str(x) for x in xs])
    ax.set_xlabel("NET-SERVICE-BURST min_flows (log scale)")
    ax.set_ylabel("False alerts on benign Monday")
    ax.set_title(f"CIC-IDS2017 calibration on Monday → chose {cal['chosen_min_flows']}", loc="left")
    save(fig, out, "fig09_cicids2017_monday_calibration")


def fig_mscad(ms, out):
    models = ms["models"]
    labels = models["random_forest"]["confusion_matrix"]["labels"]
    order = sorted(labels, key=lambda l: -models["random_forest"]["per_class"][l]["support"])
    fig, ax = plt.subplots(figsize=(7, 3.0))
    grouped_bars(ax, [f"{l}\n(n={models['random_forest']['per_class'][l]['support']:,})" for l in order], [
        ("Decision tree", BLUE, [models["decision_tree"]["per_class"][l]["f1"] for l in order]),
        ("Random forest", ORANGE, [models["random_forest"]["per_class"][l]["f1"] for l in order]),
    ])
    ax.set_ylabel("F1")
    ax.set_title(f"MSCAD per-class F1 (grouped stratified 5-fold; RF macro-F1 {models['random_forest']['macro_f1']:.3f})", loc="left", pad=22)
    top_legend(ax, 2)
    save(fig, out, "fig10_mscad_per_class_f1")

    cm = np.array(models["random_forest"]["confusion_matrix"]["matrix"], dtype=float)
    norm = cm / cm.sum(axis=1, keepdims=True)
    fig, ax = plt.subplots(figsize=(5.2, 4.2))
    ax.grid(False)
    im = ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)  # sequential: one hue, light → dark
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, f"{norm[i, j]:.2f}\n({int(cm[i, j]):,})", ha="center", va="center", fontsize=6.5, color="white" if norm[i, j] > 0.55 else INK)
    ax.set_xticks(range(len(labels)), labels, rotation=30, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    ax.set_xlabel("Predicted"); ax.set_ylabel("True")
    ax.spines[:].set_visible(False)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, label="Row-normalised share")
    ax.set_title("MSCAD random forest: confusion matrix (row-normalised)", loc="left")
    save(fig, out, "fig11_mscad_confusion_matrix")


def paper_figures(h, c, out: Path) -> None:
    """Single-column (3.5 in) versions for the IEEE paper: no in-figure titles (captions carry them), 7 pt text."""
    out.mkdir(parents=True, exist_ok=True)
    with plt.rc_context({"font.size": 7, "legend.fontsize": 6.5, "axes.labelsize": 7, "xtick.labelsize": 6.5, "ytick.labelsize": 6.5}):
        agg = h["aggregate"]
        short = {"rules": "A", "correlation": "B", "full": "C", "no_graph": "C−graph", "no_fusion": "C−fusion"}
        fig, ax = plt.subplots(figsize=(3.5, 2.05))
        grouped_bars(ax, [short[m] for m in MODES], [
            ("Precision", BLUE, [agg[m]["incident_micro"]["precision"] for m in MODES]),
            ("Recall", ORANGE, [agg[m]["incident_micro"]["recall"] for m in MODES]),
            ("F1", AQUA, [agg[m]["incident_micro"]["f1"] for m in MODES]),
        ], label_size=5)
        ax.set_ylabel("Incident-level score")
        top_legend(ax, 3)
        save(fig, out, "paper_fig_prf")

        fig, ax = plt.subplots(figsize=(3.5, 1.95))
        vals = [agg[m]["predicted_incidents"] for m in MODES]
        bars = ax.bar(range(len(MODES)), vals, 0.55, color=BLUE, edgecolor="white", linewidth=1.2)
        for b, m in zip(bars, MODES):
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 4, f"{int(b.get_height())}\nR={agg[m]['incident_micro']['recall']:.3f}", ha="center", va="bottom", fontsize=5.5, color=INK)
        total = agg["rules"]["alerts"]
        ax.axhline(total, color=INK2, linewidth=0.8, linestyle=(0, (4, 3)))
        ax.text(len(MODES) - 0.6, total + 5, f"{total} rule alerts", ha="right", va="bottom", fontsize=5.5, color=INK2)
        ax.set_xticks(range(len(MODES)), [short[m] for m in MODES])
        ax.tick_params(axis="x", length=0)
        ax.set_ylim(0, total * 1.3)
        ax.set_ylabel("Items to review")
        save(fig, out, "paper_fig_workload")

        days = c["days"]
        names = ["Tue\nPatator", "Wed\nDoS", "Thu\nWeb", "Thu\nInfiltr.", "Fri\nBotnet", "Fri\nPortScan", "Fri\nDDoS"]
        fig, ax = plt.subplots(figsize=(3.5, 2.05))
        grouped_bars(ax, names, [(lab, col, [d["modes"][m]["episode_incident"]["f1"] for d in days]) for lab, col, m in
                                 [("A", BLUE, "rules"), ("B", ORANGE, "correlation"), ("C", AQUA, "full")]], fmt="{:.2f}", label_size=0)
        ax.set_ylabel("Episode-level F1")
        top_legend(ax, 3)
        save(fig, out, "paper_fig_cic")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT.parent / "images")
    ap.add_argument("--paper", type=Path, help="also write single-column IEEE figures to this folder")
    a = ap.parse_args()
    if a.paper:
        paper_figures(load("heldout"), load("cic"), a.paper)
    charts = a.out / "charts"
    charts.mkdir(parents=True, exist_ok=True)
    h, d, c, ms = load("heldout"), load("dev"), load("cic"), load("mscad")
    fig_prf(h, charts); fig_alerts(h, charts); fig_dev_vs_heldout(d, h, charts); fig_per_seed(h, charts)
    fig_stage_path(h, charts); fig_latency(h, charts); fig_cic(c, charts); fig_mscad(ms, charts)
    (charts / "SOURCE_RUNS.json").write_text(json.dumps(RUNS, indent=2) + "\n")
    # keep a copy of each source results file next to the figures for traceability
    for key, rid in RUNS.items():
        shutil.copy(EVAL / rid / "results.json", charts / f"results_{key}_{rid}.json")


if __name__ == "__main__":
    main()
