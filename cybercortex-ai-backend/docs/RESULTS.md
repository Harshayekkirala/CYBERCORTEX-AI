# Results

Every number below is copied from a `results.json` written by an executed run. The run ID names the folder under `data/evaluation/`, and each run is also stored in the database for the Research Evaluation page. Each run records its configuration (rule, correlation, mapping and hypothesis versions), dataset file hashes, seeds and environment.

**Environment for all runs:** Apple M5 (10 cores), 16 GB RAM, macOS 26.5.2, Python 3.12.14, pandas 3.1.0, numpy 2.5.4, scikit-learn 1.9.1, SQLAlchemy 2.1.6, FastAPI 0.162.0.

The three datasets measure different things and **must not be compared with one another**.

## 1. Synthetic healthcare scenarios — held-out seeds (main result)

Run `EVAL-20261030-065404-81A3` · seeds 201–205 · configuration frozen after development seeds 101–103 · 36 malicious scenarios, 90,169 events.

| System | Precision | Recall | F1 (micro) | F1 per seed (mean ± sd) | Alerts | Predicted incidents | Alert reduction | Event FPR | Stage coverage | Path-edge P / R / F1 | Expl. ref. validity |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A — individual rule alerts | 0.146 | 1.000 | 0.255 | 0.255 ± 0.009 | 246 | 246 | 0.0 % | 0.870 % | 46.2 % | 1.000 / 0.305 / 0.467 | — |
| B — correlation rules only | 0.313 | 0.972 | 0.473 | 0.474 ± 0.023 | 246 | 112 | 54.5 % | 0.870 % | 88.1 % | 0.814 / 0.750 / 0.780 | — |
| **C — full CyberCortex** | **1.000** | **0.944** | **0.971** | 0.971 ± 0.035 | 246 | **34** | **86.2 %** | **0.160 %** | **93.4 %** | 0.823 / 0.836 / **0.830** | 1.0 |
| C without graph reasoning | 0.795 | 0.972 | 0.875 | 0.876 ± 0.035 | 246 | 44 | 82.1 % | 0.160 % | 92.4 % | 0.818 / 0.773 / 0.795 | 1.0 |
| C without agent fusion | 0.362 | 0.944 | 0.523 | 0.523 ± 0.020 | 246 | 94 | 61.8 % | 0.870 % | 89.1 % | 0.800 / 0.813 / 0.806 | — |

Per seed (TP / FP / FN):

| Seed | Events | Scenarios | A | B | C | C − graph | C − fusion |
|---|---|---|---|---|---|---|---|
| 201 | 18,570 | 7 | 7/42/0 | 7/16/0 | 7/0/0 | 7/2/0 | 7/11/0 |
| 202 | 18,001 | 7 | 7/42/0 | 7/16/0 | 7/0/0 | 7/2/0 | 7/13/0 |
| 203 | 17,947 | 7 | 7/43/0 | 7/17/0 | 7/0/0 | 7/2/0 | 7/13/0 |
| 204 | 18,585 | 8 | 8/43/0 | 7/15/1 | 7/0/1 | 7/2/1 | 7/12/1 |
| 205 | 17,066 | 7 | 7/40/0 | 7/13/0 | 6/0/1 | 7/1/0 | 6/11/1 |

**Throughput** (whole pipeline, in memory): C processed about 163,000 events/s (sd 5,100), so one 7-day dataset takes about 0.11 s. A: 323,000 events/s; B: 196,000 events/s.

### Reading the result

- Correlation (B) removes about half of the alerts. Agent fusion and benign-context suppression (C) then remove every remaining false-positive incident on these seeds. The no-fusion ablation (F1 0.523) shows that most of C's precision comes from the agents and suppression, not from the graph merge.
- Graph reasoning is a **trade-off**: compared with C without graph reasoning, it raises precision from 0.795 to 1.000 but lowers recall from 0.972 to 0.944, because it over-merged one scenario (S205-03).
- C missed 2 of 36 scenarios (S204-06 and S205-03). Both cases are analysed in [LIMITATIONS.md](LIMITATIONS.md).
- Explanation reference validity of 1.0 means that every cited event exists and belongs to its incident. It does not show that the explanations are correct, and no analyst rubric scores have been collected.
- Generator and detectors were designed together, so treat these scores as an upper bound (see LIMITATIONS.md).

## 2. Synthetic — development seeds (for transparency)

Run `EVAL-20261030-065714-784A` · seeds 101–103 · **the seeds the thresholds were tuned on**, reported only to show the gap between development and held-out results.

| System | Precision | Recall | F1 | Predicted | Alert reduction | Path-edge F1 |
|---|---|---|---|---|---|---|
| A | 0.149 | 1.000 | 0.260 | 154 | 0.0 % | 0.337 |
| B | 0.343 | 1.000 | 0.511 | 67 | 56.5 % | 0.762 |
| C | 1.000 | 1.000 | 1.000 | 23 | 85.1 % | 0.812 |
| C − graph | 0.793 | 1.000 | 0.885 | 29 | 81.2 % | 0.778 |
| C − fusion | 0.404 | 1.000 | 0.575 | 57 | 63.0 % | 0.788 |

From development to held-out, C's F1 fell from 1.000 to 0.971, which is the expected optimism of tuning on the development seeds.

## 3. CIC-IDS2017 — network flows only

Run `EVAL-CIC-20261030-065625-D997` · all rows of all eight files (2,300,656 evaluated flows Tuesday–Friday) · runtime 16.1 min, peak memory 1.9 GB.

**Protocol (chronological).** Monday contains only benign traffic and was used solely to choose `NET-SERVICE-BURST.min_flows` from {50, 100, 200, 400, 800}, with a budget of at most 10 false alerts. Monday false-alert counts were 537 / 292 / 145 / 34 / 10, so **800** was chosen. Tuesday–Friday were then evaluated once. Labels were read only by the evaluator. Network flows only, and no asset inventory exists, so no benign-context suppression is possible. An *episode* is a run of same-label malicious flows from one source with gaps of 10 minutes or less.

| Day file | Flows | Episodes | Rule alerts (A) | Incidents (B / C) | Episode F1 A / B / C | Flow recall (C) | Flow FPR (C) |
|---|---|---|---|---|---|---|---|
| Tuesday: FTP/SSH-Patator | 445,905 | 2 | 368 | 231 / 231 | 0.005 / 0.009 / 0.009 | 0.441 | 0.891 |
| Wednesday: DoS + Heartbleed | 692,686 | 7 | 254 | 65 / 65 | 0.038 / 0.083 / 0.111 | 1.000 | 0.896 |
| Thursday am: web attacks | 170,365 | 3 | 94 | 19 / 19 | 0 / 0 / 0 | 0.000 | 0.887 |
| Thursday pm: infiltration | 288,460 | 2 | 141 | 87 / 87 | 0.014 / 0.023 / 0.023 | 1.000 | 0.914 |
| Friday am: botnet | 191,031 | 8 | 105 | 70 / 70 | 0.142 / 0.051 / 0.077 | 1.000 | 0.889 |
| Friday pm: port scan | 286,466 | 4 | 82 | 4 / 4 | 0.023 / 0.250 / 0.250 | 0.999 | 0.880 |
| Friday pm: DDoS | 225,743 | 2 | 34 | 2 / 2 | 0.111 / 1.000 / 1.000 | 1.000 | 0.919 |
| **Total** | 2,300,656 | 28 | 1,078 | 478 / 478 | | | |

Alert reduction from A to B/C: 55.7 % (1,078 alerts → 478 incidents).

### Reading the result: mostly negative

- **False positives dominate.** About 88–92 % of benign flows on every day fall inside a predicted incident, in every mode. The cause is the `NET-PORT-SCAN` rule (25 host:port pairs and 10 ports within 10 minutes), which produced 1,046 of the 1,078 alerts. On CIC-IDS2017, ordinary busy clients and the NAT gateway meet that threshold, and the rule attaches the source's whole 10-minute burst to the alert. The rule was designed on the synthetic data, and the Monday calibration covered only `NET-SERVICE-BURST`, so the rule was never fitted to this network. **The rules do not transfer to CIC-IDS2017 without recalibration.**
- **Flow precision and flow recall are therefore not informative.** When nearly every flow is flagged, high flow recall comes for free. The same applies to "episodes touched by a flagged flow" (A/B: 20 of 28, C: 24 of 28).
- **Where the attack structure is coarse, correlation helps.** DDoS episode F1 rose from 0.111 (A) to 1.000 (B/C), and port scan from 0.023 to 0.250. Wednesday DoS rose from 0.038 to 0.111. This is the same effect as on the synthetic data, many alerts collapsing into few incidents, but here it is achieved on top of a very noisy rule.
- **No coverage of application-layer attacks.** Web brute force, XSS and SQL injection (Thursday morning) are invisible to flow-volume rules; recall is 0. FTP-Patator flow recall is 0.025.
- **C ≈ B on this dataset**, as expected: with network flows only and no inventory, the identity, endpoint, application and database agents and the benign-context suppression have nothing to work with.
- **Timestamp assumption:** 1,248,754 of 2,300,656 flows (54 %) had hours 1–7 interpreted as PM (see [DATASETS.md](DATASETS.md)).

This is the first and only run on these days, and the rules were **not** changed after seeing it. Recalibrating `NET-PORT-SCAN` on Monday traffic would be a reasonable next step. Because its need was discovered from the test days, though, any such run must be reported as a post-hoc second iteration, not as a clean held-out result.

## 4. MSCAD — flow classification only

Run `EVAL-MSCAD-20261030-065503-785D` · 128,799 rows · 66 features · `StratifiedGroupKFold` (5 folds, `random_state=0`), with identical feature rows grouped together · median imputation fitted inside each fold.

| Model | Accuracy | Macro precision | Macro recall | **Macro F1** |
|---|---|---|---|---|
| Majority class | 0.687 | 0.115 | 0.167 | 0.136 |
| Decision tree | 0.998 | 0.797 | 0.805 | 0.800 |
| Random forest | 0.998 | 0.844 | 0.800 | **0.816** |

Per-class F1 (random forest): Brute_Force 0.999 · Normal 0.998 · Port_Scan 0.992 · HTTP_DDoS 0.949 · ICMP_Flood 0.810 (45 rows) · Web_Crwling 0.150 (28 rows).

Data quality found in the file: 36,768 exact duplicate feature rows, 4 duplicate groups with conflicting labels, no missing or non-finite values.

Accuracy is close to 1 because the classes are imbalanced (69 % Brute_Force). Macro F1 is the honest summary, and it is held down by the two tiny classes. MSCAD.csv has no time column, so no chronological split was possible, and flow-level scores like these are usually optimistic. These are baseline classifiers and do **not** test CyberCortex's correlation, agents or graph.
