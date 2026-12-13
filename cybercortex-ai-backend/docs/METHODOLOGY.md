# Methodology

## 1. Research question

Does correlating alerts across log sources, with specialised agents and graph reasoning on top, reduce analyst workload (fewer, more complete incidents) **without losing recall**, compared with (A) individual rule alerts and (B) correlation rules alone? Can each conclusion be traced to the events that support it?

## 2. Data

| Dataset | Used for | Why |
|---|---|---|
| Synthetic healthcare telemetry (this project) | Development, all incident-level metrics, demo | The only source with linked auth / network / endpoint / application / database logs **and** incident-level ground truth with stages and expected path edges |
| CIC-IDS2017 (original CSVs) | External check on network-only detection and correlation | Real flows with timestamps and addresses; labels per flow; no user/process/app/DB data |
| MSCAD (`MSCAD.csv`) | Classification baselines only | Has no timestamps, IPs or ports, so correlation, graph and path features cannot run on it |

The datasets are never joined. Each one is evaluated with the protocol that its fields support (see [DATASETS.md](DATASETS.md)).

### Synthetic generator

`app/synth/generator.py` builds a fictional 7-day organisation (Northwind Health Services) from a seed: about 17.7k records across five sources, 7 malicious scenarios, 8 benign look-alikes, 23 injected duplicate rows and 4 malformed rows. Scenario actors are drawn without reuse (`pick_person`), so unrelated scenarios share entities only through infrastructure (domain controllers, gateways, shared service accounts), as they would in reality.

| Seeds | Split | Use |
|---|---|---|
| 101, 102, 103 | development | All thresholds, windows and rules were tuned here |
| 201–205 | held-out | Evaluation only; run once with the frozen configuration |
| 7 | demonstration | The dataset the UI shows by default |

Ground truth is written in two separate files: `ground_truth_events.csv` (record-level labels) and `ground_truth_incidents.json` (scenarios with ordered stages, entities, typed expected relationships and expected path edges).

## 3. Ingestion

Each source has an adapter that maps its fields onto `CanonicalEvent` (see [DATA_DICTIONARY.md](DATA_DICTIONARY.md)). Rules:

- Missing fields stay `null`; nothing is guessed into an observed field. Host names resolved from the inventory are stored under `observed_attributes.enrichment`, marked as enrichment.
- Timestamps are parsed per source format and normalised to UTC; implausible or unparsable values reject the row.
- Each event keeps `provenance` (dataset, file, adapter, line/record id) and `original_record_reference`. The untouched original record is stored separately in `raw_records`.
- Exact duplicates are detected by a content hash and counted, not stored twice.
- Rejected rows are stored with the reason and the original text, and every import produces an `import_jobs` summary (read, accepted, rejected, duplicates).
- Labels (`is_malicious`, CIC `Label`, an upload's `label_column`) are moved to the `gt_*` tables during import.

## 4. Detection (system A)

Twenty deterministic rules (`data/reference/detection_rules.json`, version `cc-rules-1.0`):

| Rule | Description | Severity | ATT&CK |
|---|---|---|---|
| AUTH-FAIL-BURST | Failed-login burst against one account | Medium | T1110.001 |
| AUTH-SPRAY | Failures across many accounts from one source | High | T1110.003 |
| AUTH-SUCCESS-AFTER-FAIL | Successful login after repeated failures | High | T1078 |
| AUTH-REMOTE-NO-MFA | Remote access without MFA | Medium | T1133 |
| AUTH-NEW-HOSTS | Account logs on to several hosts it has never used | High | T1021 |
| AUTH-PRIV-GROUP-ADD | Member added to a privileged group | High | T1098 |
| AUTH-SVC-INTERACTIVE | Service account used for interactive logon | Medium | T1078.002 |
| NET-PORT-SCAN | Port scan pattern | Medium | T1046 |
| NET-LARGE-OUTBOUND | Large outbound transfer to an external address | High | T1048 |
| NET-SMB-FANOUT | SMB connections to many internal hosts | High | T1021.002 |
| NET-SERVICE-BURST | Connection burst from one source to one service | Medium | — |
| EP-ENCODED-PS | Encoded PowerShell command | High | T1059.001 |
| EP-SHADOW-DELETE | Volume shadow copies deleted | Critical | T1490 |
| EP-MASS-RENAME | Mass file rename burst | Critical | T1486 |
| EP-LSASS-ACCESS | LSASS memory access by an unexpected process | Critical | T1003.001 |
| EP-REMOTE-SERVICE | Service created from a remote host | High | T1569.002 |
| EP-LARGE-ARCHIVE | Large archive created with an archiving utility | Medium | T1560.001 |
| APP-BULK-EXPORT | Bulk export from a clinical/claims application | Medium | T1213 |
| APP-LDAP-ENUM | Directory enumeration burst | Medium | T1087.002 |
| DB-BULK-READ | Database read far above the account's baseline | High | T1213 |

ATT&CK mappings come from a versioned local table (`attack_mapping.json`, `cc-attack-map-1.0`); an unknown technique ID is rejected rather than displayed.

## 5. Correlation (system B)

`app/correlate/engine.py`, configuration `correlation_rules.json` (`cc-correlation-1.0`, tuned on development seeds only):

- **Entity links**: two alerts are linked when they share a user (3 h window), host (3 h) or IP (2 h).
- **Exclusions**, so that ubiquitous entities do not chain everything together:
  - a *hub* entity (in more than 4 % of all events, e.g. a domain controller or the edge firewall) cannot link alerts on its own;
  - shared or service accounts (`svc-*`, `admin.helpdesk`, `administrator`) link alerts only when a host or IP is also shared;
  - an external IP contacted by 4 or more internal sources (SaaS, CDN, backup provider) cannot link alerts.
- **Ordered sequence rules** link alerts further apart in time when the behaviours appear in order with a shared entity: brute force → access (6 h), collection → egress (12 h), credential access → lateral movement (12 h), execution → impact (12 h).

Each incident records the rule and shared entity behind every link (`correlation_basis`).

## 6. Agents and fusion (system C)

The six agents run in a fixed order over a shared `IncidentContext`. Each emits structured `Finding`s: type, summary, cited event IDs, affected entities, method, confidence score with its basis, limitations and ATT&CK mappings. Every run is recorded in `agent_runs` (inputs, outputs, duration, status).

| Agent | Looks at | Example findings |
|---|---|---|
| Identity | Authentication, directory, service-account schedules | Remote access without MFA from an unregistered device; first-time hosts per account; service account outside its documented schedule |
| Network | Flows, egress baselines, allow-lists | First-seen external destination with a volume far above the host's baseline; new SMB/admin-share pairs |
| Endpoint | Process, file and service events | Unsigned process reading LSASS; shadow-copy deletion; mass rename with ransom note |
| Threat Intel | Local indicator feed (demonstration feed, labelled) | Hash/IP/domain matches; a match is never treated as attribution |
| Triage | All findings + inventory | Risk score, severity, priority, **benign-context suppression** |
| Investigation | All of the above | Time-ordered attack path, narrative, missing evidence, recommendations |

**Triage scoring** is a documented heuristic, not a calibrated probability: a weighted sum of seven factors (asset criticality 0.20, attack-stage depth 0.20, stage breadth 0.15, data exposure 0.15, privilege level 0.10, corroboration 0.10, threat-intel match 0.10) × 10, reduced by the share of alerts explained by benign context. Bands: Critical ≥ 80, High ≥ 60, Medium ≥ 40. Unexplained impact or exfiltration behaviour is never rated below High (floor, recorded when applied).

**Suppression**: an incident whose alerts are all explained by documented benign context (approved change window, authorised scanner, allow-listed destination, MFA-exempt portal, approved export ticket) is suppressed. It stays visible with its reasons and counts as a negative prediction.

**Graph reasoning merge**: after suppression, non-suppressed incidents are merged when the entity graph shows a *pivot* (a host that is the target of one incident's access and the source of the next within 8 h) or *account continuity* (the same non-shared account succeeding in both within 12 h, failed logons excluded), and the opening tactic of the later incident follows the earlier one. Hubs (graph degree above 15), shared accounts and common external IPs never qualify. Agents then run again on the merged incident.

## 7. Knowledge graph

`app/graph/store.py` writes typed nodes (User, Device (host), IP, Asset, Event, Alert, Incident, Finding, Technique) and typed edges (for example `USER_AUTHENTICATED_TO_HOST`, `HOST_CONNECTED_TO_IP`, `HOST_QUERIED_DATABASE`, `EVENT_TRIGGERED_ALERT`, `FINDING_SUPPORTED_BY_EVENT`, `FINDING_MAPPED_TO_TECHNIQUE`). Every edge stores its evidence event IDs, the method that created it, first/last timestamps, provenance and a basis: `observed` (seen in a log), `enriched` (from inventory lookup), `inventory` (CMDB fact), `rule` (alert/correlation), `agent` (agent finding) or `inferred`. Node and edge IDs are deterministic, and ingestion is an upsert, so re-running an analysis does not duplicate anything (tested).

## 8. Attack paths

Stages are built from incident events grouped by ATT&CK tactic and ordered by time. Each transition between consecutive stages is:

- **observed**: the two stages share a user or host, or a direct connection between their entities is in the logs;
- **inferred**: the stages are linked only through a correlation rule, and the rule is named.

Every transition states that temporal order does not establish causality. **Hypothetical** next stages are produced only when the inventory topology makes them reachable (for example, a touched host can reach a database or backup server) and the ATT&CK compatibility table allows the step. They are labelled hypothetical and never counted as detections.

## 9. Explanations

The default engine (`template-evidence-v1`) fills deterministic templates from findings and cited events. It keeps three lists separate: **observations** (what the logs show, each with event IDs), **inferences** (agent conclusions with method and confidence basis) and **recommendations**. Benign context and known uncertainties are listed as well.

The optional LLM engine receives only the incident's evidence payload. Its output is accepted only if it is valid JSON with a summary and statements, every statement cites event IDs belonging to the incident, and every number or identifier it mentions appears in the evidence. Otherwise the template explanation is returned along with the validation errors.

## 10. Evaluation protocol

| Item | Definition |
|---|---|
| Unit | Incident. A: each rule alert; B: each correlated group; C: each non-suppressed incident |
| Matching | One-to-one greedy matching by record overlap with ground-truth scenarios; fragments and predictions without malicious records are false positives |
| P / R / F1 | Micro-averaged over seeds; per-seed mean ± std also reported |
| Event FPR | Benign records inside positive predictions / all benign records |
| Alert reduction | 1 − predicted incidents / rule alerts; always reported together with recall |
| Stage coverage | Share of a scenario's stages with at least one record in the matched prediction |
| Path-edge P/R/F1 | Reconstructed entity → entity moves vs the generator's expected path edges |
| Detection delay | First alert of the matched prediction − first malicious record (replay time) |
| Explanation reference validity | Cited event IDs that exist and belong to the incident / all cited IDs |
| Latency | Wall-clock per stage (rules, correlation, agents, graph) on the recorded hardware |

**Splits and tuning.** Synthetic: thresholds frozen after development seeds 101–103, then one run on held-out seeds 201–205. CIC-IDS2017: the only tuned parameter (`NET-SERVICE-BURST.min_flows`) is chosen on Monday (benign only) from a fixed candidate list with a false-alert budget, then Tuesday–Friday are evaluated chronologically. MSCAD has no time column, so it uses `StratifiedGroupKFold` (5 folds) with identical feature rows grouped together to stop duplicate leakage.

**Reproducibility.** Every run stores its configuration, rule and mapping versions, dataset file hashes, seeds, package versions and hardware in `data/evaluation/<run_id>/results.json`, and optionally in the database (`--store`). All numbers in [RESULTS.md](RESULTS.md) were copied from those files.

**Analyst rubric.** Explanations can be scored 1–5 for correctness, clarity and usefulness on the Explainable AI page (`POST /api/explanations/{id}/review`). No reviews have been collected yet, so no rubric results are reported.
