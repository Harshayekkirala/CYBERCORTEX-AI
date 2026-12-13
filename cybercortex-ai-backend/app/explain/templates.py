"""Deterministic, evidence-referenced explanations (default engine; no model involved).

Every statement carries the event IDs it rests on. Observations (what the logs show), inferences (what the
correlation/agents concluded, with their basis) and recommendations (defensive next steps) are kept separate.
Contribution weights are each suspicious finding's share of total finding confidence: a transparent heuristic,
NOT a feature attribution such as SHAP or LIME.
"""
from __future__ import annotations

from app import reference

METHOD = "template-evidence-v1"


def build_explanation(ctx, alerts) -> dict:
    tri, inv = ctx.triage or {}, ctx.investigation or {}
    suspicious = [f for f in ctx.findings if f.kind == "suspicious"]
    benign = [f for f in ctx.findings if f.kind == "benign_context"]
    observations = [{"text": o["text"], "event_ids": o["event_ids"]} for o in inv.get("observations", [])]
    if not observations:
        observations = [{"text": a.description, "event_ids": a.event_ids[:8]} for a in alerts]
    inferences = [{"text": f"{f.summary} (method: {f.rule_or_method}; confidence basis: {f.confidence_basis})", "event_ids": f.evidence_event_ids[:8],
                   "agent": f.agent_name, "basis": "agent analysis"} for f in suspicious]
    inferences += [{"text": i["text"], "event_ids": i.get("event_ids", []), "agent": "correlation", "basis": i["basis"]} for i in inv.get("inferences", [])]
    context = [{"text": f.summary, "event_ids": f.evidence_event_ids[:8], "agent": f.agent_name} for f in benign]
    total = sum(f.confidence_score for f in suspicious) or 1
    contributions = sorted(({"factor": f.finding_type.replace("_", " ").capitalize(), "weight": round(100 * f.confidence_score / total, 1),
                             "eventId": f.evidence_event_ids[0] if f.evidence_event_ids else None, "detail": f.summary, "agent": f.agent_name}
                            for f in suspicious), key=lambda c: -c["weight"])
    why = [f"{f.summary} [{', '.join(f.evidence_event_ids[:3])}]" for f in sorted(suspicious, key=lambda f: -f.confidence_score)[:5]]
    if not why:
        why = [f"{a.rule_name}: {a.description} [{', '.join(a.event_ids[:3])}]" for a in alerts[:5]]
    techniques = [reference.technique(t) | {"description": f"{reference.technique(t)['tactic']} — {reference.technique(t)['url']}"}
                  for t in tri.get("techniques", []) if t in reference.techniques()]
    tactics = [s["tactic"] for s in inv.get("path", {}).get("stages", [])]
    if tri.get("suppressed"):
        summary = (f"{ctx.incident_id} is suppressed (risk {tri['risk_score']}/100): {tri['suppression_reason']}. "
                   f"{len(alerts)} rule alert(s) remain visible for audit.")
    else:
        top = sorted(tri.get("factors", []), key=lambda x: -x["weight"] * x["score"])[:3]
        summary = (f"{ctx.incident_id} is rated {tri.get('severity', 'n/a').lower()} (risk {tri.get('risk_score', '?')}/100, priority {tri.get('priority', '?')}). "
                   f"Main drivers: " + "; ".join(f"{x['name'].lower()} — {x['detail']}" for x in top) + ". "
                   + (f"Observed stage sequence: {' → '.join(dict.fromkeys(tactics))}. " if tactics else "")
                   + f"{len(suspicious)} suspicious finding(s) from {len({f.agent_name for f in suspicious})} agent(s)"
                   + (f"; {len(benign)} benign-context finding(s) considered." if benign else "."))
    uncertainty = list(dict.fromkeys([l for f in suspicious for l in f.limitations] + inv.get("missing_evidence", []) +
                                     (["Severity floor applied: " + tri["severity_floor_applied"]] if tri.get("severity_floor_applied") else [])))[:12]
    cited = [e for o in observations for e in o["event_ids"]] + [e for i in inferences for e in i["event_ids"]] + [c["eventId"] for c in contributions if c["eventId"]]
    return {
        "incidentId": ctx.incident_id, "method": METHOD, "summary": summary, "whyFlagged": why, "observations": observations,
        "inferences": inferences, "benignContext": context, "recommendations": inv.get("recommendations", []), "contributions": contributions,
        "riskFactors": [{"name": f["name"], "score": f["score"], "detail": f["detail"], "weight": f["weight"]} for f in tri.get("factors", [])],
        "riskScore": tri.get("risk_score", 0), "confidence": tri.get("confidence", 0), "uncertainty": uncertainty, "techniques": techniques,
        "scoringMethod": tri.get("method"), "citedEventIds": list(dict.fromkeys(cited)),
        "disclaimer": "Valid evidence references show that cited events exist and belong to the incident; they do not by themselves prove the reasoning is correct. "
                      "Contribution weights are finding-confidence shares (heuristic), not model feature attributions.",
    }
