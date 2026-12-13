# Data dictionary

## 1. Canonical event schema

`app/ingest/canonical.py::CanonicalEvent`. Every adapter (synthetic, user upload with column mapping, CIC-IDS2017) produces this shape.

| Field | Type | Meaning |
|---|---|---|
| `event_id` | string | Stable ID (`EVT-` + first 12 hex of SHA-1 over dataset ID and content hash) |
| `timestamp` | datetime (UTC) | When the event happened; source formats are normalised to UTC |
| `source_type` | enum | `authentication`, `network`, `endpoint`, `application`, `database` |
| `event_type` | string | Source-specific action class, e.g. `logon`, `network_flow`, `process_access`, `file_rename` |
| `user_id` | string? | Account name as observed |
| `host_id` | string? | Host name as observed (inventory resolution goes to `observed_attributes.enrichment`) |
| `source_ip`, `destination_ip` | IPv4/IPv6? | Validated addresses |
| `source_port`, `destination_port` | int 0–65535? | |
| `action` | string? | Verb or protocol as recorded |
| `outcome` | `success` / `failure` / `unknown`? | |
| `asset_id` | string? | Asset named in the record (e.g. database or application) |
| `observed_attributes` | object | All other source fields, plus `enrichment` (explicitly marked) and parsing flags such as `timestamp_pm_assumed` |
| `dataset_id` | string | Dataset the event belongs to |
| `provenance` | object | `dataset_id`, `import_job`, `file`, `file_sha256`, `row` (line number), `adapter` |
| `original_record_reference` | string | `<source>:<record id>`; links to `raw_records` and, for evaluation only, to ground truth |
| `content_hash` | string | SHA-256 of the normalised content; used for duplicate detection |
| `description` | string | Human-readable one-liner built from observed fields only |

`?` = nullable. Missing values stay null and are never filled with guesses.

## 2. Uploading your own logs

`POST /api/datasets/upload` (Data Sources page) takes a CSV or JSON-lines file plus a JSON column mapping:

```json
{"timestamp": "time", "timestamp_format": "auto", "source_type": "network", "event_type_value": "flow",
  "source_ip": "src", "destination_ip": "dst", "user_id": "user", "host_id": "host",
  "label_column": "is_attack"}
```

Mapped columns fill canonical fields; unmapped columns go to `observed_attributes`. Other keys: `record_id`, `tz_offset_hours`, `dayfirst`; `timestamp_format` is `auto`, `epoch`, `epoch_ms` or a strptime pattern. `label_column` (optional) is moved to the evaluation store and never reaches detectors. Rows that fail validation are stored in `rejected_rows` with their reason, and the import job reports read / accepted / rejected / duplicate counts.

## 3. Synthetic source files

Fictional organisation: **Northwind Health Services**. All addresses are RFC 1918 (internal) or RFC 5737
documentation ranges (external); domains use `.example`. Organisation local time is treated as UTC.

Attack behaviour is represented only as **inert log records**. The flagship scenario is *inspired by* the
publicly reported pattern of the 2024 Change Healthcare ransomware incident; it is **not** a reconstruction.

### Files

| File | Format | Timestamp field | Notes |
|---|---|---|---|
| auth.csv | CSV | `time` — `YYYY-MM-DD HH:MM:SS` (UTC) | logons, failures, lockouts, Kerberos TGS, group changes |
| network.csv | CSV | `start_time` — Unix epoch seconds | flow records from the edge firewall / core tap; contains a few exact duplicate rows |
| endpoint.jsonl | JSON lines | `@timestamp` — ISO-8601 `Z` | process, file, service and process-access events |
| application.jsonl | JSON lines | `ts` — ISO-8601 with offset | EHR, Claims, Directory (LDAP), ChangeMgmt and Helpdesk audit logs |
| database.csv | CSV | `event_time` — `DD/MM/YYYY HH:MM:SS.mmm` (UTC, day first) | database audit log |
| inventory.json | JSON | — | assets, users, service-account schedules, allow-listed destinations, topology (CMDB context, **not** labels) |
| scenarios.json | JSON | — | descriptions of malicious scenarios and benign look-alike activity |
| ground_truth_events.csv | CSV | — | **evaluation only**: record-level labels (`record_ref` = `<source>:<record id>`) |
| ground_truth_incidents.json | JSON | — | **evaluation only**: scenario-level incidents, stages, expected relationships and path edges |
| manifest.json | JSON | — | seed, split, counts, injected quality issues, SHA-256 of every file |

Malformed rows are injected on purpose (`AUTH-BAD-*`, `EDR-BAD-*`, one invalid JSON line) to exercise rejected-row handling.

### auth.csv
`record_id`, `time`, `user`, `src_ip`, `dst_host`, `logon_type` (interactive, network, remote_interactive, vpn, portal),
`auth_protocol`, `result` (SUCCESS/FAILURE), `failure_reason`, `mfa_used` (yes/no/na), `event_name`
(logon, logoff, tgs_request, account_locked, group_member_added), `group`, `member`, `device_fingerprint`.

### network.csv
`record_id`, `start_time`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `app_proto`, `bytes_out`, `bytes_in`,
`duration_ms`, `action` (ALLOW/DENY), `sensor`. Flow records carry **no user or host name**; host names may be resolved
from `inventory.json` and are then stored as an explicit enrichment, never as an observed field.

### endpoint.jsonl
`id`, `@timestamp`, `host.name`, `user.name`, `event.kind` (process_start, process_access, file_create, file_rename,
service_install), `process.{name,parent_name,command_line,pid,signed,sha256}`, `file.{path,extension,size}`,
`target.{process,access}`, `remote.source_host`.

### application.jsonl
`rid`, `ts`, `app`, `user`, `client_ip`, `action`, `object`, `records`, `status`, `http_status`, `ticket`.

### database.csv
`rec_id`, `event_time`, `db_host`, `db_user`, `client_ip`, `client_app`, `statement` (SELECT, BACKUP, …), `table_name`,
`rows_affected`, `duration_ms`, `status`.

### Ground truth
* Event level: one row per record; `is_malicious`, `scenario_id`, `stage`, `technique`.
* Incident level: one object per malicious scenario with ordered `stages` (tactic, techniques, record refs),
  `entities`, `expected_relationships` (typed) and `expected_path_edges` (ordered entity → entity moves).
* Path-edge entities are `host:<name>` when the address belongs to an inventory asset, otherwise `ip:<address>`.

Seeds: development (rule tuning) 101–103; held-out (evaluation only) 201–205; demonstration 7.

## 4. Database tables (SQLite)

| Table | Columns |
|---|---|
| `app_state` | key, value |
| `datasets` | id, name, kind, mode, description, source_url, version, license, citation, seed, file_hashes, capabilities, inventory, notes, status, created_at |
| `evaluation_runs` | run_id, kind, status, config, environment, results, error, started_at, finished_at |
| `graph_membership` | item_id, incident_id, kind |
| `indicators` | id, ioc_type, value, severity, confidence, source, feed_version, demo, tags, techniques, description, first_seen, last_seen |
| `alerts` | alert_id, dataset_id, run_id, rule_id, rule_name, category, severity, first_seen, last_seen, event_ids, entities, techniques, description, confidence, status |
| `analysis_runs` | run_id, dataset_id, mode, config, status, stats, started_at, finished_at |
| `events` | event_id, dataset_id, timestamp, source_type, event_type, user_id, host_id, source_ip, destination_ip, source_port, destination_port, action, outcome, asset_id, observed_attributes, provenance, original_record_reference, content_hash, description |
| `graph_edges` | edge_id, dataset_id, source, target, rel_type, basis, method, evidence_event_ids, first_seen, last_seen, provenance |
| `graph_nodes` | node_id, dataset_id, node_type, label, props, first_seen, last_seen |
| `gt_event_labels` | id, dataset_id, record_ref, label, is_malicious, scenario_id, stage |
| `gt_incidents` | id, dataset_id, scenario_type, is_malicious, data |
| `import_jobs` | id, dataset_id, filename, source_type, adapter, file_sha256, column_mapping, status, total_rows, accepted, rejected, duplicates, summary, started_at, finished_at |
| `incidents` | incident_id, dataset_id, run_id, title, category, severity, risk_score, confidence, priority, status, assignee, detected_at, updated_at, first_seen, last_seen, summary, alert_ids, event_ids, supporting_event_ids, entities, primary_asset, affected_assets, techniques, correlation_basis, score_factors, recommendations, explanation, suppressed, suppression_reason |
| `raw_records` | id, dataset_id, job_id, row_number, raw |
| `agent_runs` | id, analysis_run_id, incident_id, agent_name, status, started_at, finished_at, duration_ms, inputs, outputs, error |
| `event_annotations` | event_id, dataset_id, severity, status, correlation, incident_id, technique, alert_ids |
| `explanation_reviews` | id, incident_id, reviewer, correctness, clarity, usefulness, comment, explanation_method, created_at |
| `findings` | finding_id, incident_id, agent_name, finding_type, summary, evidence_event_ids, affected_entities, rule_or_method, confidence_score, confidence_basis, limitations, attack_mappings, created_at |
| `incident_events` | incident_id, event_id, role |
| `incident_history` | id, incident_id, field, old_value, new_value, author, at |
| `notes` | id, incident_id, author, text, created_at |
| `rejected_rows` | id, job_id, row_number, reason, raw |
| `reports` | report_id, incident_id, title, generated_at, author, status, severity, content |

Ground truth lives only in `gt_event_labels` and `gt_incidents`.

## 5. Knowledge graph types

**Node types:** User, Device (host), IP, Asset, Event, Alert, Incident, Finding, Technique.

**Edge types:** `USER_AUTHENTICATED_TO_HOST`, `HOST_CONNECTED_TO_HOST`, `HOST_CONNECTED_TO_IP`, `HOST_QUERIED_DATABASE`, `HOST_ACTED_ON_HOST`, `HOST_HOSTS_ASSET`, `EVENT_INVOLVES_USER`, `EVENT_INVOLVES_IP`, `EVENT_OCCURRED_ON_HOST`, `EVENT_TRIGGERED_ALERT`, `EVENT_PART_OF_INCIDENT`, `ALERT_CORRELATED_WITH`, `ALERT_PART_OF_INCIDENT`, `FINDING_PART_OF_INCIDENT`, `FINDING_SUPPORTED_BY_EVENT`, `FINDING_MAPPED_TO_TECHNIQUE`.

Every edge has `evidence_event_ids`, `method`, `basis` (`observed`, `enriched`, `inventory`, `rule`, `agent`, `inferred`), `first_seen`, `last_seen` and `provenance`.

## 6. Agent finding

`finding_id`, `incident_id`, `agent_name`, `finding_type`, `summary`, `evidence_event_ids`, `affected_entities`, `rule_or_method`, `confidence_score` (0–100), `confidence_basis`, `limitations`, `attack_mappings`.
