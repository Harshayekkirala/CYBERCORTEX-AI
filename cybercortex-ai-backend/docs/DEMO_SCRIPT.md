# Demo script (about 10 minutes)

## Before the demo

```bash
cd cybercortex-ai-backend
rm -f data/cybercortex.db*                 # optional: clean start
.venv/bin/cybercortex demo                 # seed 7: ~17.7k events, analysis stored
.venv/bin/cybercortex evaluate synthetic --store                 # held-out seeds 201–205
.venv/bin/cybercortex evaluate synthetic --seeds 101,102,103 --store   # dev seeds, for comparison
.venv/bin/cybercortex evaluate mscad --store
.venv/bin/cybercortex serve
# second terminal
cd ../cybercortex-ai-frontend && npm run dev   # open http://localhost:5173
```

Check that the sidebar shows **Backend connected** and the yellow **SYNTHETIC DATA** badge.

Incident IDs are derived from the data, so with seed 7 the flagship incident is **INC-978FA1**. If you used another seed, open the top Critical incident instead.

## 1. Data and provenance (1 min) — *Data Sources & Imports*

- Show the active dataset card: event count, time range, generator version, licence, file hashes, injected quality issues.
- Scroll to **Import jobs**: per-source rows read / accepted / rejected / duplicates. Click `auth.csv` to show the rejected rows with their reasons.
- Point out the CIC-IDS2017 and MSCAD panels: public data stays separate and is never joined to the synthetic organisation. MSCAD is classification-only because the CSV has no timestamps or addresses.

## 2. From events to an incident (2 min) — *Security Events*, *Dashboard*

- Security Events: the pipeline strip (collection → correlation counts), then search `user:m.ortiz`. Open an event: the **Normalized** tab against the **Raw record** tab shows that the original is kept unchanged.
- Dashboard: 48 rule alerts became 7 open incidents, with 15 more suppressed as benign context. Mention that this reduction is always read together with recall (step 6).

## 3. The flagship incident (2 min) — *Incident Management → INC-978FA1*

- Risk 96, Critical/P1. The **Timeline** runs from VPN logon without MFA through discovery, LSASS access, lateral movement, service install, collection and exfiltration to encryption.
- **AI Agent Findings**: each finding names its agent, method, confidence basis and cited events.
- Change the status, add a note, then **Generate report** → export HTML. Notes and status are stored in the backend.

## 4. Agents (1 min) — *Multi-Agent AI Center*

- Click **Run Investigation**. The backend re-runs rules → correlation → six agents → graph and records each agent run; the workflow then steps through those recorded outputs.
- Open an agent's execution history to show inputs, outputs and duration.

## 5. Graph, path and explanation (2 min)

- *Knowledge Graph*: filter to INC-978FA1, then to the relationship `USER_AUTHENTICATED_TO_HOST`. Click an edge: evidence events, method, basis and provenance.
- *Attack Path Analysis*: nine observed stages. Transitions are labelled **observed** (shared entity or direct connection) or **inferred** (correlation only), and each says that order is not causality. Hypothetical next steps appear only where the topology allows them.
- *Explainable AI*: observations (log facts with event IDs), inferences (agent conclusions with basis) and benign context are shown in separate columns. Point out the uncertainty list. Optionally submit a rubric score.

## 6. Evidence that it works (2 min) — *Research Evaluation*

- Open the held-out synthetic run: A (rules) F1 0.255, B (correlation) 0.473, C (full) 0.971, with the two ablations. C cuts 246 alerts to 34 incidents while recall drops from 1.00 to 0.944.
- Be explicit about the two missed scenarios and why (see [LIMITATIONS.md](LIMITATIONS.md)), and about the co-design threat: held-out seeds come from the same generator.
- Show the CIC-IDS2017 and MSCAD runs as external, narrower checks (see [RESULTS.md](RESULTS.md)).

## 7. Case study (optional) — *Case Study Walkthrough*

Step through the Change Healthcare–inspired scenario as the system reconstructed it, with the risk score after each step taken from a prefix replay. Say clearly that it is *inspired by* public reporting, not a reconstruction of the real incident.

## Likely questions

- **Is this real attack data?** No. It is synthetic and inert, with a fictional organisation and documentation IP ranges. CIC-IDS2017 is the real-traffic check.
- **Is the LLM making the decisions?** No. Agents are deterministic code. The optional LLM only rewrites the summary, and its output is rejected unless every statement cites incident events.
- **Why is synthetic F1 so high?** The generator and detectors were designed together. Treat it as an upper bound; see LIMITATIONS.md.
