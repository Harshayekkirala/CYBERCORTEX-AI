# Architecture

## Components

```mermaid
flowchart LR
    subgraph Browser["Browser — existing React frontend"]
        UI["Pages: Dashboard, Data Sources, Events,<br/>Incidents, Agents, Knowledge Graph,<br/>Attack Paths, Explainable AI, Reports, Evaluation"]
        RQ["TanStack Query hooks<br/>(src/hooks/useApi.ts)"]
        UI --> RQ
    end

    subgraph API["FastAPI — 127.0.0.1:8000"]
        R["REST routes<br/>app/api/main.py, routes.py"]
        V["View mappers<br/>app/views.py"]
        S["Services<br/>app/services.py"]
        R --> V
        R --> S
    end

    subgraph Core["Analysis core (no database access)"]
        ING["Ingestion & adapters<br/>app/ingest"]
        DET["Rule engine (A)<br/>app/detect"]
        COR["Correlation (B)<br/>app/correlate"]
        AG["Six agents + coordinator<br/>app/agents"]
        GR["Knowledge graph builder<br/>app/graph"]
        AP["Attack paths<br/>app/paths"]
        EX["Explanations<br/>app/explain"]
    end

    subgraph Store["Storage — SQLite (data/cybercortex.db)"]
        OP[("Operational tables<br/>events, alerts, incidents, findings,<br/>agent_runs, graph_*, reports, notes")]
        GT[("Ground truth<br/>gt_event_labels, gt_incidents")]
    end

    EVAL["Evaluation<br/>app/evaluation"]
    LLM["Optional LLM endpoint<br/>(OpenAI-compatible)"]
    NEO["Optional Neo4j mirror"]

    RQ -- "HTTP/JSON" --> R
    S --> ING --> OP
    S --> DET --> COR --> AG --> GR
    AG --> AP --> EX
    S --> OP
    EX -. "only if configured" .-> LLM
    GR -. "only if configured" .-> NEO
    EVAL --> Core
    EVAL --> GT
```

Ground truth is split off at import time (`app/ingest/pipeline.py` writes it to the `gt_*` tables, never into events) and read only by `app/evaluation`. `tests/test_label_isolation.py` parses every module in `detect`, `correlate`, `agents`, `graph`, `paths`, `explain` plus `analysis.py` and `services.py`, and fails if any of them references the ground-truth models, files or loaders; a second test checks that imported events carry no label fields.

## Data flow of one analysis run

```mermaid
flowchart TD
    A["Source files<br/>CSV / JSON lines / upload"] --> B["Adapter<br/>(column mapping, timestamp parsing)"]
    B -->|invalid| RJ["rejected_rows<br/>(reason + original text)"]
    B -->|exact duplicate content hash| DUP["counted as duplicate"]
    B --> C["CanonicalEvent<br/>(validated, UTC, provenance)"]
    C --> RAW["raw_records<br/>(original record, unchanged)"]
    C --> EVT["events"]
    EVT --> RULES["20 detection rules → alerts"]
    RULES --> CORR["Correlation: shared user / host / IP<br/>within windows + ordered sequence rules<br/>(hub, shared-account and common-IP exclusions)"]
    CORR --> CTX["IncidentContext per group"]
    CTX --> AGENTS["Identity → Network → Endpoint →<br/>Threat Intel → Triage → Investigation"]
    AGENTS --> SUP["Triage: benign-context suppression"]
    SUP --> GM["Graph reasoning merge<br/>(pivot host / account continuity)"]
    GM --> AGENTS2["Agents re-run on merged incidents"]
    AGENTS2 --> INC["incidents, findings, agent_runs"]
    INC --> KG["graph_nodes / graph_edges<br/>(typed, evidence, method, provenance)"]
    INC --> PATH["Attack path:<br/>observed / inferred / hypothetical"]
    PATH --> EXPL["Explanation: observations,<br/>inferences, recommendations"]
    EXPL --> REP["Reports (JSON, printable HTML)"]
```

Modes used for evaluation cut this flow at different points: `rules` (A) stops after the rule engine, `correlation` (B) after correlation, `full` (C) runs everything, `no_graph` skips the graph reasoning merge, and `no_fusion` applies graph reasoning directly to B's correlated groups without agent findings or benign-context suppression.

## Module map

| Module | Responsibility |
|---|---|
| `app/config.py` | Settings (`CC_*` environment variables) |
| `app/db.py`, `app/models.py` | SQLAlchemy engine (SQLite, WAL, foreign keys on) and 24 tables |
| `app/synth/` | Seeded synthetic healthcare organisation and scenario generator |
| `app/ingest/canonical.py` | `CanonicalEvent` model, timestamp parsing, entity extraction |
| `app/ingest/adapters.py`, `public.py` | Synthetic, user-mapped and CIC-IDS2017 adapters; public dataset provenance |
| `app/ingest/pipeline.py` | Import jobs, rejected rows, duplicates, raw record storage, ground-truth separation |
| `app/detect/rules.py` | Rule engine (configuration in `data/reference/detection_rules.json`) |
| `app/correlate/engine.py` | Correlation, exclusions, graph reasoning merge |
| `app/agents/` | Agents, shared `IncidentContext`, coordinator |
| `app/analysis.py` | Orchestrates one analysis in a given mode (pure function over events) |
| `app/graph/` | Graph builder (idempotent upsert), queries, optional Neo4j mirror |
| `app/paths/attack_path.py` | Time-ordered path reconstruction and topology-bounded hypotheses |
| `app/explain/` | Template explanations and optional validated LLM summaries |
| `app/reports/export.py` | Report assembly, JSON and escaped HTML export |
| `app/evaluation/` | Metrics, synthetic / CIC-IDS2017 / MSCAD runners |
| `app/services.py`, `app/views.py` | Persistence of analysis results; mapping to frontend response shapes |
| `app/api/` | HTTP routes |
| `app/cli.py` | `cybercortex` command |

## Deployment

A single machine: `uvicorn` serves the API on 127.0.0.1:8000, and Vite serves the frontend on port 5173 (`npm run dev`) or 4173 (`npm run preview`). CORS allows only those local origins. There is no authentication because the service binds only to localhost.
