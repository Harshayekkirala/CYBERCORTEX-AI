"""Case-study walkthrough of the Change Healthcare–inspired synthetic scenario, built from what the system actually
reconstructed. The risk shown after each step comes from re-running the full pipeline on the events seen up to
that step (chronological replay), not from authored numbers."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.agents.base import EventIndex
from app.analysis import analyze
from app.services import indicators, load_events

DISCLAIMER = ("Synthetic scenario inspired by the publicly reported pattern of the 2024 Change Healthcare ransomware incident "
              "(remote access without MFA → lateral movement → data staging → encryption). It is not a reconstruction of the real "
              "incident and contains no real data; all records are generated and inert.")
_cache: dict[tuple, dict] = {}


def _flagship(s: Session, did: str) -> m.Incident | None:
    cands = [i for i in s.scalars(select(m.Incident).where(m.Incident.dataset_id == did, m.Incident.suppressed.is_(False)))
             if "T1133" in i.techniques and ("T1486" in i.techniques or "T1490" in i.techniques)]
    return max(cands, key=lambda i: len(i.techniques)) if cands else None


def build_case_study(s: Session, did: str) -> dict:
    inc = _flagship(s, did)
    if inc is None:
        return {"available": False, "disclaimer": DISCLAIMER,
                "reason": "The active dataset has no incident containing both remote access without MFA and impact-stage behaviour. Generate a synthetic dataset to see the case study."}
    key = (did, inc.run_id, inc.incident_id)
    if key in _cache:
        return _cache[key]
    path = (inc.explanation or {}).get("path", {})
    stages = path.get("stages", [])
    findings = list(s.scalars(select(m.Finding).where(m.Finding.incident_id == inc.incident_id)))
    events = load_events(s, did)
    ds = s.get(m.Dataset, did)
    inds = indicators(s)
    index = EventIndex(events)
    first_ids = {st["id"]: st["evidence"][0] for st in stages if st["evidence"]}
    steps = []
    for k, st in enumerate(stages, 1):
        until = datetime.fromisoformat(st["end"].replace("Z", "")) if st.get("end") else None
        prefix = [e for e in index.events if until is None or e["timestamp"] <= until]
        res = analyze(prefix, did, ds.inventory or {}, inds, mode="full")
        risk, sev, inc_id = 0, None, None
        for ai in res.predicted:
            if first_ids.get(st["id"]) in set(ai.all_event_ids):
                risk, sev, inc_id = ai.ctx.triage.get("risk_score", 0), ai.ctx.triage.get("severity"), ai.incident_id
                break
        ev = set(st["evidence"])
        f = next((f for f in findings if ev & set(f.evidence_event_ids) and not any(l == "kind: benign_context" for l in f.limitations)
                  and f.agent_name not in ("triage", "investigation")), None)
        steps.append({"id": k, "phase": "Detection", "title": f"{st['tactic']}: {st['label']}", "tactic": st["tactic"], "techniques": st["mitre"],
                      "description": st["description"], "eventIds": st["evidence"][:6], "time": st["timestamp"], "assets": st["assets"],
                      "agent": f.agent_name if f else None, "agentOutput": f.summary if f else None, "risk": risk, "severity": sev,
                      "incidentAtThisPoint": inc_id, "riskBasis": "full pipeline re-run on events up to this stage"})
    tri = (inc.explanation or {}).get("triage", {})
    n = len(steps)
    tail = [
        {"phase": "Correlation", "title": "Incident correlation", "description": f"{len(inc.alert_ids)} alerts joined into {inc.incident_id} by: " +
         ", ".join(sorted({b.get('rule', '') for b in inc.correlation_basis})), "agent": "triage", "agentOutput": next((f.summary for f in findings if f.agent_name == "triage"), None)},
        {"phase": "Investigation", "title": "Multi-agent investigation", "description": f"{len(findings)} findings from {len({f.agent_name for f in findings})} agents on a shared incident context.",
         "agent": "intel", "agentOutput": next((f.summary for f in findings if f.agent_name == "intel"), "No threat-intel matches.")},
        {"phase": "Investigation", "title": "Attack-path reconstruction", "description": f"{n} observed stages; {sum(t['basis'] == 'observed' for t in path.get('transitions', []))} observed and "
         f"{sum(t['basis'] == 'inferred' for t in path.get('transitions', []))} inferred transitions; {len(path.get('hypotheses', []))} topology-based hypotheses.",
         "agent": "investigation", "agentOutput": next((f.summary for f in findings if f.agent_name == "investigation"), None)},
        {"phase": "Reporting", "title": "Evidence-based incident report", "description": "Generate the report from the Reports page (JSON and printable HTML).", "agent": "investigation", "agentOutput": None},
    ]
    for j, t in enumerate(tail, n + 1):
        steps.append({"id": j, "eventIds": [], "risk": inc.risk_score, "severity": inc.severity, **t})
    out = {"available": True, "disclaimer": DISCLAIMER, "incidentId": inc.incident_id, "title": inc.title, "finalRisk": inc.risk_score,
           "severity": inc.severity, "scoring": tri.get("method"), "steps": steps}
    _cache[key] = out
    return out
