# Research paper images

Generated 2026-10-30. Charts are built from recorded evaluation runs by
`cybercortex-ai-backend/scripts/make_paper_figures.py`. Rerun it to regenerate:

```bash
cd cybercortex-ai-backend && .venv/bin/python scripts/make_paper_figures.py
```

Each chart comes as a `.png` (300 dpi, for Word) and a `.pdf` (vector, for LaTeX). The source `results.json` files are copied into `charts/` so every number can be traced.

## charts/ — results

| File | Suggested caption | Source run |
|---|---|---|
| fig01_heldout_precision_recall_f1 | Incident-level precision, recall and F1 of rule alerts (A), correlation (B), full CyberCortex (C) and two ablations on held-out synthetic seeds 201–205. | EVAL-20261030-065404-81A3 |
| fig02_alert_reduction_vs_recall | Analyst workload: 246 rule alerts reduced to 34 incidents by C, shown with the recall of each system. | same |
| fig03_dev_vs_heldout_f1 | Incident F1 on the development seeds used for tuning vs the held-out seeds. | EVAL-20261030-065714-784A, EVAL-20261030-065404-81A3 |
| fig04_per_seed_f1 | Per-seed incident F1 for A, B and C (held-out). | EVAL-20261030-065404-81A3 |
| fig05_stage_coverage_path_edges | Attack-stage coverage and attack-path edge F1 (held-out). | same |
| fig06_pipeline_latency | Mean wall-clock time of each pipeline stage of C per 7-day dataset (Apple M5, 16 GB). | same |
| fig07_cicids2017_episode_f1 | CIC-IDS2017 Tuesday–Friday: episode-level F1 per day for A, B and C. | EVAL-CIC-20261030-065625-D997 |
| fig08_cicids2017_flow_fpr | CIC-IDS2017: flow recall and benign-flow false-positive rate of C. This is a negative result: the rules do not transfer without recalibration. | same |
| fig09_cicids2017_monday_calibration | Calibration of NET-SERVICE-BURST on benign Monday traffic (budget of 10 false alerts). | same |
| fig10_mscad_per_class_f1 | MSCAD per-class F1 of decision-tree and random-forest baselines (grouped stratified 5-fold). | EVAL-MSCAD-20261030-065503-785D |
| fig11_mscad_confusion_matrix | MSCAD random-forest confusion matrix, row-normalised (counts in brackets). | same |

Do not put synthetic, CIC-IDS2017 and MSCAD numbers in the same chart or table as if they were comparable; they measure different things.

## screenshots/ — the running application (dark UI, 2× resolution)

01 dashboard · 02 data sources and import jobs · 03 security events · 04 event replay · 05 incident detail (INC-978FA1) · 06 multi-agent center · 07 knowledge graph · 08 attack path (observed stages and transitions) · 09 explainable AI (observations / inferences / benign context) · 10 investigation report · 11 analytics · 12 research evaluation · 13 case study · 14 threat intelligence

Caption screenshots as *synthetic demonstration data* (the yellow banner is visible in each).

## diagrams/ — architecture, data flow, UML

**As implemented (use these to describe the built system):**

| File | Suggested caption |
|---|---|
| architecture_as_implemented.png | Layered architecture of CyberCortex AI as implemented: ingestion, detection (A), correlation (B), multi-agent analysis (C), graph reasoning and outputs; ground truth is split off at import and read only by the evaluation. |
| data_flow_as_implemented.png | Data flow of one analysis run, from source files to reports, including rejected-row and duplicate handling. |
| deployment_as_implemented.png | Deployment: a single machine on localhost (browser, FastAPI, CLI, SQLite, local files); the LLM is optional and off by default. |

**Original design diagrams** (copied from `../UML Diagrams/`): sequence, class, component, system architecture, activity, use case, deployment, DFD level 0 and level 1.
These show the system as it was *planned*, and differ from what was built:
- `7_deployment_diagram`: PostgreSQL, Neo4j, object storage and four servers. The build uses one machine with SQLite; Neo4j is an untested optional mirror.
- `4_system_architecture_diagram`: "ML-based detection", a "Planner Agent", GeoIP/CVE enrichment and "retrain models". The build uses deterministic rules and a coordinator, has no GeoIP/CVE feed and does no retraining.

Use the as-implemented diagrams in the implementation and results sections. If you include the original ones, label them as the proposed design.
