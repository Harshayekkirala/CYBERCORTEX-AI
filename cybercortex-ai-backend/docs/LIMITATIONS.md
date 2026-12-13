# Limitations and threats to validity

## Threats to validity

**Generator and detector were designed together (most important).** The synthetic scenarios, rules, correlation windows and agent heuristics were written by the same people, for the same project. Even with separate development and held-out seeds, the held-out seeds come from the *same generator*, so they test generalisation across random draws, not across attackers, organisations or logging stacks. The synthetic incident-level scores (C: F1 0.971 held-out) are therefore an **upper bound** on what to expect on real telemetry, not an estimate of it.

**Small held-out set.** Five held-out seeds contain 36 malicious scenarios. One more or one fewer miss moves recall by about 0.03, so differences of that size between systems are not meaningful.

**Synthetic realism.** Benign activity is simplified: a fixed population, regular working hours, a 7-day window (short baselines) and organisation time treated as UTC. Real environments have far more noise, missing log sources, clock skew and identity ambiguity.

**Public data cannot test the full system.** CIC-IDS2017 contains network flows only, so the identity, endpoint, application and database agents have nothing to work with; it tests the network rules and correlation only. MSCAD has no timestamps, IPs or ports and supports only flow classification. No public dataset with linked multi-source logs *and* incident-level ground truth was available, which is why the synthetic data exists.

**Rules do not transfer to CIC-IDS2017.** On real CIC traffic the port-scan rule fires on ordinary busy clients and the NAT gateway, so about 88–92 % of benign flows land inside predicted incidents (run `EVAL-CIC-20261030-065625-D997`). Only one rule was calibrated on the benign Monday. Application-layer attacks (web brute force, XSS, SQL injection) are not detectable from flow volumes. The CIC result is therefore mostly negative; see [RESULTS.md](RESULTS.md) §3.

**CIC-IDS2017 timestamp assumption.** The source clock has no AM/PM. Hours 1–7 are read as afternoon on the basis of the published capture window. This is flagged per event and the count is reported, but it is still an assumption. The timestamps also have only minute resolution, which limits ordering within a minute.

**Matching criterion.** Incident matching is one-to-one by record overlap. A large incident that absorbs two scenarios is credited with only one of them; this penalises over-merging, as intended, but means F1 depends on the matching rule.

## Known failure cases (held-out run EVAL-20261030-065404-81A3)

System C missed 2 of 36 held-out scenarios. Both were diagnosed after the run, and the configuration was **not** changed afterwards:

| Scenario | What happened |
|---|---|
| S204-06 (database exfiltration) | 4 of its 6 records were absorbed into a large (~330-event) incident whose larger overlap matched a different scenario. Happens in B, no-graph and C alike: entity-based correlation over-merges when a small scenario shares hosts with a larger one. |
| S205-03 (brute force → access) | Correctly isolated by B and C-without-graph, but missed by full C and by C-without-fusion: the two modes that apply the graph reasoning merge. In full C it was joined into a 428-event incident. This is a real over-merge by the pivot / account-continuity rule. |

The no-graph ablation therefore shows a trade-off rather than a pure gain: graph reasoning raises precision (0.795 → 1.000) and lowers recall (0.972 → 0.944).

## Design limitations

- **Rules are hand-written** and use fixed thresholds. Nothing is learned from data apart from the one CIC-IDS2017 calibration parameter.
- **Risk score and confidence are heuristics** (weighted factors, documented), not calibrated probabilities.
- **Contribution weights** shown on the Explainable AI page are finding-confidence shares, not SHAP or LIME attributions.
- **Explanation reference validity = 1.0** means that every cited event exists and belongs to the incident. It does **not** mean the reasoning is correct; only analyst review (the rubric) can assess that.
- **Hypothetical next stages** depend on the inventory topology and a small compatibility table; they are possibilities, not predictions.
- **Temporal order is not causality.** Paths state this explicitly; an observed transition means shared entities or a direct connection, not proof that one step caused the next.
- **Threat intelligence** is a small local demonstration feed. Matches illustrate the mechanism and are not real-world intelligence.
- **Event replay** on the monitoring page replays stored events; there is no live log collection.
- **Scale.** SQLite and in-memory analysis suit datasets up to a few million events on one machine. There is no streaming ingestion, sharding or authentication; the API binds to localhost only.

## Not verified

| Item | Status |
|---|---|
| LLM explanation engine against a real model endpoint | Validation and fallback are unit-tested with stubbed responses; no real LLM was called |
| Neo4j mirror (`app/graph/neo4j_store.py`, `docs/neo4j_constraints.cypher`) | Written but never run against a Neo4j server |
| PostgreSQL | Not used; SQLite only (project constraint) |
| Analyst rubric | Mechanism works end to end; **no reviews collected**, so there are no rubric results |
| Frontend automated tests | None; the frontend was checked by type-checking, a production build and manual screenshots of each page |
| MSCAD licence | Listed as "unknown" on Kaggle; not confirmed with the authors |
| Alembic migrations | The schema is created with `create_all`; no migration history |
