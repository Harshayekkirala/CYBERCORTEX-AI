"""Two-column architecture figure for the IEEE paper (vector PDF + 300 dpi PNG).

    .venv/bin/python scripts/make_architecture_figure.py ../research-paper/figures
"""
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

INK, INK2, LINE = "#0b0b0b", "#52514e", "#8a8984"
FILL, STORE, GT = "#f3f3f1", "#eef3fb", "#fdf1ea"
BLUE, ORANGE = "#2a78d6", "#eb6834"

PIPELINE = [
    ("Log sources", "auth · network\nendpoint · app · DB\nCSV / JSON / upload"),
    ("Ingestion", "adapters → canonical\nevent · validation\ndedup · provenance"),
    ("Detection (A)", "20 deterministic\nrules → alerts"),
    ("Correlation (B)", "shared user / host / IP\nwindows + sequence\nrules + exclusions"),
    ("Six agents (C)", "Identity · Network\nEndpoint · Threat Intel\nTriage · Investigation"),
    ("Graph reasoning", "benign-context\nsuppression · pivot /\naccount merge"),
    ("Outputs", "knowledge graph\nattack path\nexplanations · reports"),
]


def box(ax, x, y, w, h, title, body, fill=FILL, edge=LINE):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.04", facecolor=fill, edgecolor=edge, linewidth=0.8))
    ax.text(x + w / 2, y + h - 0.09, title, ha="center", va="top", fontsize=6.6, fontweight="bold", color=INK)
    ax.text(x + w / 2, y + h - 0.27, body, ha="center", va="top", fontsize=5.4, color=INK2, linespacing=1.25)


def arrow(ax, p, q, dashed=False, color=LINE, label=None):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=7, linewidth=0.8, color=color, linestyle=(0, (3, 2)) if dashed else "-", shrinkA=0, shrinkB=0))
    if label:
        ax.text((p[0] + q[0]) / 2 + 0.04, (p[1] + q[1]) / 2, label, fontsize=5, color=INK2, ha="left", va="center")


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    W, H = 7.0, 1.95
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W); ax.set_ylim(0, H); ax.axis("off")

    n, gap, bw, bh, y1 = len(PIPELINE), 0.13, 0.0, 0.78, 1.08
    bw = (W - 0.1 - gap * (n - 1)) / n
    xs = [0.05 + i * (bw + gap) for i in range(n)]
    for x, (t, b) in zip(xs, PIPELINE):
        box(ax, x, y1, bw, bh, t, b)
    for i in range(n - 1):
        arrow(ax, (xs[i] + bw, y1 + bh / 2), (xs[i + 1], y1 + bh / 2))

    # bottom row: ground truth under ingestion, SQLite store spanning the middle, UI under outputs
    y2, h2 = 0.12, 0.62
    box(ax, xs[1], y2, bw, h2, "Ground truth", "labels split off at\nimport · read only\nby evaluation", fill=GT, edge=ORANGE)
    sx, sw = xs[2], xs[5] + bw - xs[2]
    box(ax, sx, y2, sw, h2, "SQLite store (single machine, localhost)", "events · raw records · alerts · incidents · findings · agent runs\ntyped graph edges with evidence, method and provenance", fill=STORE, edge=BLUE)
    box(ax, xs[6], y2, bw, h2, "React SOC UI", "via FastAPI REST\n(127.0.0.1:8000)")

    arrow(ax, (xs[1] + bw / 2, y1), (xs[1] + bw / 2, y2 + h2), dashed=True, color=ORANGE)
    arrow(ax, (xs[1] + bw, y1 + 0.12), (sx + 0.25, y2 + h2), label="events")
    arrow(ax, (xs[6] + bw * 0.25, y1), (xs[5] + bw - 0.25, y2 + h2), label=None)
    arrow(ax, (xs[5] + bw, y2 + h2 / 2), (xs[6], y2 + h2 / 2))

    for ext in ("pdf", "png"):
        fig.savefig(out / f"paper_fig_architecture.{ext}", dpi=300, facecolor="white")
    plt.close(fig)
    print("wrote paper_fig_architecture")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "../research-paper/figures"))
