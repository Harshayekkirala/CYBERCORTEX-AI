# API reference

Base URL `http://127.0.0.1:8000`. Interactive docs (Swagger UI) at `/docs`, OpenAPI JSON at `/openapi.json`.
This file is generated from the OpenAPI schema (`.venv/bin/python scripts/gen_api_docs.py`); `?` marks an optional query parameter.
Most read endpoints take an optional `dataset_id`; when omitted, the active dataset is used.

## agents

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/incidents/{iid}/findings` |  |  |  |
| GET | `/api/incidents/{iid}/agent-runs` |  |  |  |
| GET | `/api/agents` | `dataset_id`? |  |  |
| POST | `/api/agents/investigate` |  | InvestigateIn | Re-run the full pipeline (rules → correlation → six agents → graph) for the incident's dataset and return |

## alerts

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/threats` | `dataset_id`? |  |  |

## analysis

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| POST | `/api/analysis/run` | `dataset_id`?, `mode`? |  |  |
| GET | `/api/analysis/runs` | `dataset_id`? |  |  |

## analytics

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/dashboard/overview` | `dataset_id`? |  |  |
| GET | `/api/analytics/summary` | `dataset_id`?, `range`?, `sources`?, `severities`? |  |  |
| GET | `/api/search` | `q`, `dataset_id`? |  |  |
| GET | `/api/case-study` | `dataset_id`? |  | Step-by-step view of the Change Healthcare–inspired scenario as the system reconstructed it (from the persisted |

## datasets

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/datasets` |  |  |  |
| PUT | `/api/datasets/active` |  | ActiveIn |  |
| POST | `/api/datasets/synthetic` |  | SyntheticIn |  |
| DELETE | `/api/datasets/{dataset_id}` |  |  |  |
| POST | `/api/datasets/upload` |  | multipart form |  |
| POST | `/api/datasets/public/cicids2017` |  | CICIn |  |
| POST | `/api/datasets/public/mscad` |  |  |  |
| GET | `/api/imports` | `dataset_id`? |  |  |
| GET | `/api/imports/{job_id}` | `limit`? |  |  |
| GET | `/api/assets` | `dataset_id`? |  |  |

## evaluation

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| POST | `/api/explanations/{iid}/review` |  | ReviewIn |  |
| GET | `/api/explanations/reviews/all` |  |  |  |
| POST | `/api/evaluation/run` |  | EvalIn |  |
| GET | `/api/evaluation/runs` |  |  |  |
| GET | `/api/evaluation/runs/{run_id}` |  |  |  |

## events

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/events` | `dataset_id`?, `q`?, `severity`?, `source`?, `correlation`?, `range`?, `start`?, `end`?, `incident_id`?, `sort`?, `page`?, `page_size`? |  |  |
| GET | `/api/events/{event_id}` |  |  |  |

## graph

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/knowledge-graph` | `dataset_id`?, `incident_id`?, `node_types`?, `rel_types`?, `start`?, `end`?, `limit`? |  |  |
| GET | `/api/knowledge-graph/nodes/{node_id}` |  |  |  |
| GET | `/api/knowledge-graph/edges/{edge_id}` |  |  |  |

## health

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/health` |  |  |  |
| GET | `/api/ready` |  |  |  |
| GET | `/api/settings/info` |  |  |  |

## incidents

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/incidents` | `dataset_id`?, `status`?, `severity`?, `q`?, `include_suppressed`? |  |  |
| GET | `/api/incidents/{iid}` |  |  |  |
| PATCH | `/api/incidents/{iid}` |  | IncidentPatch |  |
| GET | `/api/incidents/{iid}/notes` |  |  |  |
| POST | `/api/incidents/{iid}/notes` |  | NoteIn |  |

## intel

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/threat-intelligence` | `dataset_id`? |  |  |
| POST | `/api/threat-intelligence/import` | `source`? | multipart form |  |
| GET | `/api/mitre` |  |  |  |

## investigation

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/attack-paths/{iid}` |  |  |  |
| GET | `/api/explanations/{iid}` | `engine`? |  |  |

## reports

| Method | Path | Query | Body | Notes |
|---|---|---|---|---|
| GET | `/api/reports` | `dataset_id`? |  |  |
| POST | `/api/reports/generate` |  | ReportIn |  |
| GET | `/api/reports/{rid}` |  |  |  |
| GET | `/api/reports/{rid}/export.json` |  |  |  |
| GET | `/api/reports/{rid}/export.html` |  |  |  |

## Request bodies

- **ActiveIn**: `dataset_id`
- **Body_import_indicators_api_threat_intelligence_import_post**: `file`
- **Body_upload_api_datasets_upload_post**: `file`, `dataset_id`, `dataset_name`?, `file_format`?, `mapping`, `analyze`?
- **CICIn**: `files`?, `max_rows_per_file`?, `analyze`?
- **EvalIn**: `kind`?, `seeds`?, `files`?, `max_rows_per_file`?
- **IncidentPatch**: `status`?, `assignee`?, `author`?
- **InvestigateIn**: `incident_id`, `agents`?
- **NoteIn**: `text`, `author`?
- **ReportIn**: `incident_id`, `author`?
- **ReviewIn**: `reviewer`, `correctness`, `clarity`, `usefulness`, `comment`?
- **SyntheticIn**: `seed`?, `days`?, `analyze`?, `activate`?

## Errors

Errors return `{"detail": ...}`: 400 invalid input (e.g. a bad column mapping or unknown mode), 404 unknown dataset / incident / event / report,
409 conflicting state, 413 upload larger than `CC_MAX_UPLOAD_MB`, 422 request validation.
