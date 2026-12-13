# CyberCortex AI — Backend

**CyberCortex AI: an explainable multi-agent framework for cyber threat correlation and attack-path investigation.**

FastAPI + SQLite service behind the existing CyberCortex React frontend (`../cybercortex-ai-frontend`). It ingests security logs into a canonical event schema, runs rule detection, correlation, six analysis agents and a knowledge graph, reconstructs attack paths, generates evidence-cited explanations and reports, and evaluates itself against ground truth that the pipeline never sees.

Runs entirely on localhost: Python 3.11+, SQLite, no Docker, no external services. An LLM and Neo4j are optional and off by default.

## Quick start

```bash
# backend (this folder)
uv venv --python 3.12 .venv            # or: python3 -m venv .venv
uv pip install -e ".[dev]"              # or: .venv/bin/pip install -e ".[dev]"
.venv/bin/cybercortex demo              # generate seed 7, import, analyse (~10 s)
.venv/bin/cybercortex serve             # http://127.0.0.1:8000  (Swagger UI at /docs)

# frontend (other terminal)
cd ../cybercortex-ai-frontend
npm ci
npm run dev                             # http://localhost:5173
```

The database is `data/cybercortex.db`. Delete it and run `cybercortex demo` again for a clean start.

## Command line

| Command | What it does |
|---|---|
| `cybercortex demo` | Generate synthetic seed 7, import it, run the full analysis and make it the active dataset |
| `cybercortex generate --seed N [--days 7]` | Write a synthetic dataset to `data/synthetic/synthetic-seedN/` |
| `cybercortex import-synthetic DIR` | Import a generated dataset (labels go to `gt_*` tables only) |
| `cybercortex analyze [--dataset ID] [--mode full\|correlation\|rules\|no_graph\|no_fusion]` | Run the pipeline and store incidents, findings, agent runs and the graph |
| `cybercortex replay [--dataset ID] [--step-hours 6]` | Process a dataset chronologically and print incidents as they appear |
| `cybercortex import-cicids [--files ...] [--max-rows 60000]` | Import CIC-IDS2017 day files into the event store |
| `cybercortex register-mscad` | Register MSCAD (classification-only; no events are created) |
| `cybercortex evaluate synthetic [--seeds 201,202] [--store]` | A/B/C + ablations on held-out seeds (default 201–205) |
| `cybercortex evaluate cicids2017 [--max-rows N] [--store]` | Monday calibration, Tuesday–Friday evaluation |
| `cybercortex evaluate mscad [--store]` | Grouped, stratified 5-fold classification baselines |
| `cybercortex verify-datasets` | Recompute SHA-256 of `data/raw/` into `data/raw/MANIFEST.json` |
| `cybercortex serve [--port 8000]` | Run the API on 127.0.0.1 |

`--store` also writes the evaluation run into the database so it appears on the frontend's **Research Evaluation** page. Every run writes `data/evaluation/<run_id>/results.json` with config, dataset hashes, seeds, package versions and hardware.

## Public datasets (Kaggle)

The public data is not bundled. With a Kaggle account and `~/.kaggle/kaggle.json`:

```bash
pip install kaggle
kaggle datasets download -d drjamailalsawwa/mscad -p data/raw/mscad --unzip
kaggle datasets download -d dhoogla/cicids2017 -v 1 -p data/raw/cicids2017 --unzip   # version 1 = original CSVs
.venv/bin/cybercortex verify-datasets
```

Versions, licences, hashes and why version 1 of the CIC dataset is used are in [docs/DATASETS.md](docs/DATASETS.md).

## Configuration

Environment variables (or `.env` in this folder), all prefixed `CC_`:

| Variable | Default | Purpose |
|---|---|---|
| `CC_DATABASE_URL` | `sqlite:///data/cybercortex.db` | SQLAlchemy URL |
| `CC_HOST` / `CC_PORT` | `127.0.0.1` / `8000` | Bind address (localhost only) |
| `CC_CORS_ORIGINS` | Vite dev and preview ports | Allowed frontend origins |
| `CC_MAX_UPLOAD_MB` | `50` | Upload size limit |
| `CC_LLM_BASE_URL`, `CC_LLM_API_KEY`, `CC_LLM_MODEL` | unset | Optional OpenAI-compatible endpoint for LLM explanations; unset = templates only |
| `CC_NEO4J_URI`, `CC_NEO4J_USER`, `CC_NEO4J_PASSWORD` | unset | Optional Neo4j mirror of the graph (`pip install -e ".[neo4j]"`) |

## Tests

```bash
.venv/bin/python -m pytest
```

46 tests: ingestion and validation, label isolation (an AST check that no pipeline module imports ground truth), correlation and agent behaviour, graph idempotency, attack paths, explanation validation, metrics and an end-to-end API investigation.

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Component and data-flow diagrams (Mermaid), module map |
| [docs/API.md](docs/API.md) | Every endpoint (generated from OpenAPI) |
| [docs/DATA_DICTIONARY.md](docs/DATA_DICTIONARY.md) | Canonical event schema, synthetic source files, ground truth, database tables, graph types |
| [docs/DATASETS.md](docs/DATASETS.md) | Kaggle provenance, versions, licences, hashes, adapter decisions |
| [docs/METHODOLOGY.md](docs/METHODOLOGY.md) | Detection, correlation, agents, graph, paths, explanations, evaluation protocol |
| [docs/RESULTS.md](docs/RESULTS.md) | Results of the recorded evaluation runs |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | Limitations, threats to validity, what was not verified |
| [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) | A 10-minute walkthrough for a presentation |

## Safety

The synthetic data describes attack behaviour only as inert log records. It contains no malware, exploit code or working attack instructions. Organisation, people and hosts are fictional; addresses come from RFC 1918 and RFC 5737 documentation ranges; domains use `.example`. The flagship scenario is *inspired by* the publicly reported pattern of the 2024 Change Healthcare ransomware incident and is not a reconstruction of it.
