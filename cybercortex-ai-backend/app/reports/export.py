"""Investigation report: JSON snapshot + printable, self-contained HTML (all values HTML-escaped)."""
from __future__ import annotations

import html
from datetime import datetime, timezone

from app import models as m
from app import reference
from app.views import SOURCE_LABEL, iso, technique_view


def build_report(report_id: str, author: str, ds: m.Dataset, inc: m.Incident, events: dict[str, m.Event], findings: list[m.Finding], notes: list[m.Note]) -> dict:
    tmpl = (inc.explanation or {}).get("template", {})
    path = (inc.explanation or {}).get("path", {})
    classification = "SYNTHETIC DEMONSTRATION DATA" if ds.kind == "synthetic" else f"PUBLIC DATASET ({ds.name}) — network telemetry only"
    corr = []
    for eid in inc.event_ids[:200]:
        e = events.get(eid)
        if e:
            corr.append({"id": eid, "timestamp": iso(e.timestamp), "source": SOURCE_LABEL.get(e.source_type, e.source_type), "type": e.event_type,
                         "device": e.host_id or (e.observed_attributes or {}).get("enrichment", {}).get("src_host"), "description": e.description})
    return {
        "reportId": report_id, "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"), "author": author, "status": "Draft",
        "dataClassification": classification, "incidentId": inc.incident_id, "title": inc.title, "severity": inc.severity, "riskScore": inc.risk_score,
        "priority": inc.priority, "detectionTime": iso(inc.detected_at), "incidentStatus": inc.status, "assignee": inc.assignee,
        "executiveSummary": f"{tmpl.get('summary', '')} {inc.summary}".strip(),
        "suppressed": inc.suppressed, "suppressionReason": inc.suppression_reason,
        "affectedAssets": inc.affected_assets, "correlatedEvents": corr, "correlatedEventsTotal": len(inc.event_ids),
        "observations": tmpl.get("observations", []), "inferences": tmpl.get("inferences", []), "benignContext": tmpl.get("benignContext", []),
        "agentFindings": [{"agent": f.agent_name, "type": f.finding_type, "finding": f.summary, "confidence": f.confidence_score, "basis": f.confidence_basis,
                           "evidence": f.evidence_event_ids[:10], "limitations": [l for l in f.limitations if not l.startswith("kind: ")]} for f in findings],
        "mitre": [{"id": t["id"], "name": t["name"], "tactic": t["tactic"], "url": t["url"]} for t in (technique_view(x) for x in inc.techniques)],
        "attackPath": [{"tactic": s["tactic"], "observed": True, "techniques": s["mitre"], "time": s["timestamp"], "assets": s["assets"], "evidence": s["evidence"][:6]}
                       for s in path.get("stages", [])],
        "transitions": path.get("transitions", []), "hypotheses": path.get("hypotheses", []),
        "riskAssessment": [{"factor": f["name"], "score": f["score"], "detail": f["detail"]} for f in inc.score_factors],
        "recommendations": inc.recommendations, "missingEvidence": (inc.explanation or {}).get("missing_evidence", []),
        "uncertainty": tmpl.get("uncertainty", []),
        "analystNotes": [{"author": n.author, "text": n.text, "createdAt": iso(n.created_at)} for n in notes],
        "provenance": {"dataset": ds.id, "datasetName": ds.name, "analysisRun": inc.run_id, "explanationMethod": tmpl.get("method"),
                       "attackMapping": reference.attack()["version"], "detectionRules": reference.rules_config()["version"],
                       "correlationRules": reference.correlation_config()["version"], "license": ds.license, "citation": ds.citation},
        "disclaimer": "Recommendations are advisory; CyberCortex AI performs no automatic containment. Observations are what the logs show; inferences are "
                      "conclusions of correlation rules and agents and carry their stated basis. Valid evidence references do not by themselves prove the reasoning is correct.",
    }


def _e(x) -> str:
    return html.escape("" if x is None else str(x))


def _table(head: list[str], rows: list[list]) -> str:
    if not rows:
        return "<p class='muted'>None.</p>"
    return ("<table><thead><tr>" + "".join(f"<th>{_e(h)}</th>" for h in head) + "</tr></thead><tbody>" +
            "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")


def render_html(r: dict) -> str:
    sec = []

    def section(n, title, body):
        sec.append(f"<section><h2><span>{n:02d}</span> {_e(title)}</h2>{body}</section>")

    section(1, "Incident", _table(["Incident", "Severity", "Risk", "Priority", "Detected", "Status", "Analyst"],
                                  [[r["incidentId"], r["severity"], f"{r['riskScore']}/100", r["priority"], r["detectionTime"], r["incidentStatus"], r["assignee"]]]))
    section(2, "Executive summary", f"<p>{_e(r['executiveSummary'])}</p>" + (f"<p class='note'>Suppressed: {_e(r['suppressionReason'])}</p>" if r["suppressed"] else ""))
    section(3, "Observations (what the logs show)", "<ul>" + "".join(f"<li>{_e(o['text'])} <code>{_e(', '.join(o['event_ids'][:6]))}</code></li>" for o in r["observations"]) + "</ul>")
    section(4, "Inferences (conclusions and their basis)", "<ul>" + "".join(f"<li>[{_e(i.get('basis'))}] {_e(i['text'])} <code>{_e(', '.join(i.get('event_ids', [])[:6]))}</code></li>" for i in r["inferences"]) + "</ul>")
    if r["benignContext"]:
        section(5, "Benign context considered", "<ul>" + "".join(f"<li>{_e(b['text'])}</li>" for b in r["benignContext"]) + "</ul>")
    section(6, "Attack path (time-ordered)", _table(["Time", "Tactic", "Techniques", "Assets", "Evidence"], [[s["time"], s["tactic"], ", ".join(s["techniques"]), ", ".join(s["assets"]), ", ".join(s["evidence"])] for s in r["attackPath"]])
            + _table(["From", "To", "Basis", "Reasoning"], [[t["from"], t["to"], t["basis"], t["reasoning"]] for t in r["transitions"]]))
    if r["hypotheses"]:
        section(7, "Hypothetical next steps (topology-based, not observed)", _table(["Tactic", "Technique", "Likelihood", "Targets", "Rationale"],
                                                                                    [[h["tactic"], h["technique"], h["likelihood"], ", ".join(h["targets"]), h["rationale"]] for h in r["hypotheses"]]))
    section(8, "Agent findings", _table(["Agent", "Finding", "Confidence", "Basis"], [[f["agent"], f["finding"], f"{f['confidence']}%", f["basis"]] for f in r["agentFindings"]]))
    section(9, "MITRE ATT&CK mapping", _table(["Technique", "Name", "Tactic"], [[t["id"], t["name"], t["tactic"]] for t in r["mitre"]]))
    section(10, "Risk assessment (heuristic factors)", _table(["Factor", "Score /10", "Detail"], [[f["factor"], f["score"], f["detail"]] for f in r["riskAssessment"]]))
    section(11, "Recommendations (advisory)", _table(["Priority", "Action", "Rationale"], [[x["priority"], x["action"], x["rationale"]] for x in r["recommendations"]]))
    section(12, "Missing evidence and limitations", "<ul>" + "".join(f"<li>{_e(x)}</li>" for x in r["missingEvidence"] + r["uncertainty"]) + "</ul>")
    section(13, f"Correlated events ({r['correlatedEventsTotal']})", _table(["Event", "Time", "Source", "Type", "Device", "Description"],
                                                                            [[e["id"], e["timestamp"], e["source"], e["type"], e["device"], e["description"]] for e in r["correlatedEvents"][:80]]))
    section(14, "Analyst notes", "<ul>" + "".join(f"<li>{_e(n['text'])} — {_e(n['author'])}, {_e(n['createdAt'])}</li>" for n in r["analystNotes"]) + "</ul>" if r["analystNotes"] else "<p class='muted'>No analyst notes.</p>")
    p = r["provenance"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(r['reportId'])} — {_e(r['incidentId'])}</title>
<style>
body{{font-family:Arial,Helvetica,sans-serif;color:#1b2430;margin:0;background:#fff}} main{{max-width:960px;margin:0 auto;padding:32px 24px}}
header{{border-bottom:2px solid #0f2236;padding-bottom:12px;margin-bottom:16px}} .label{{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#5a6878}}
h1{{font-size:22px;margin:6px 0}} h2{{font-size:15px;border-bottom:1px solid #d4dbe3;padding-bottom:4px;margin-top:26px}} h2 span{{color:#0e7490;font-family:monospace;margin-right:6px}}
table{{border-collapse:collapse;width:100%;font-size:12px;margin:6px 0}} th,td{{border:1px solid #d4dbe3;padding:4px 6px;text-align:left;vertical-align:top}} th{{background:#f1f5f9}}
code{{font-size:11px;color:#0e7490}} .badge{{display:inline-block;border:1px solid #b45309;color:#b45309;padding:2px 8px;border-radius:4px;font-size:11px}}
.muted{{color:#5a6878}} .note{{background:#fff7ed;border:1px solid #fed7aa;padding:6px 8px}} footer{{margin-top:28px;font-size:11px;color:#5a6878;border-top:1px solid #d4dbe3;padding-top:8px}}
section{{break-inside:avoid}} @media print{{main{{padding:0}}}}
</style></head><body><main>
<header><div class="label">CyberCortex AI · Investigation report</div><h1>{_e(r['title'])}</h1>
<div class="muted">{_e(r['reportId'])} · generated {_e(r['generatedAt'])} · {_e(r['author'])} · <span class="badge">{_e(r['dataClassification'])}</span></div></header>
{''.join(sec)}
<footer>{_e(r['disclaimer'])}<br>Provenance: dataset {_e(p['dataset'])} ({_e(p['datasetName'])}); analysis run {_e(p['analysisRun'])}; explanation {_e(p['explanationMethod'])};
{_e(p['attackMapping'])}; {_e(p['detectionRules'])}; {_e(p['correlationRules'])}.{(' Licence: ' + _e(p['license'])) if p.get('license') else ''}</footer>
</main></body></html>"""
