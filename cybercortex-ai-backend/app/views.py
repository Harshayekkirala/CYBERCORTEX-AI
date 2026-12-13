"""Map database rows onto the response shapes used by the existing React frontend (src/types/index.ts).

Field names follow the frontend's camelCase contract. Extra fields are additive.
"""
from __future__ import annotations

from datetime import datetime

from app import models as m
from app import reference
from app.agents.coordinator import ALL_AGENTS

SOURCE_LABEL = {"authentication": "Authentication", "network": "Network", "endpoint": "Endpoint", "application": "Application", "database": "Database"}
SOURCE_KEY = {v: k for k, v in SOURCE_LABEL.items()}
AGENT_META = {a.name: a for a in ALL_AGENTS}


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat(timespec="milliseconds") + "Z" if dt else None


def technique_view(tid: str) -> dict:
    t = reference.techniques().get(tid)
    if not t:
        return {"id": tid, "name": "Not in mapping file", "tactic": "Unknown", "description": "", "url": None}
    return {"id": t["id"], "name": t["name"], "tactic": t["tactic"], "description": f"{t['tactic']} technique — see {t['url']}", "url": t["url"]}


def event_view(e: m.Event, a: m.EventAnnotation | None) -> dict:
    enr = (e.observed_attributes or {}).get("enrichment", {})
    device = e.host_id or enr.get("src_host") or enr.get("client_host") or enr.get("dst_host")
    return {
        "id": e.event_id, "timestamp": iso(e.timestamp), "source": SOURCE_LABEL.get(e.source_type, e.source_type), "eventType": e.event_type.replace("_", " "),
        "rawEventType": e.event_type, "severity": a.severity if a else "Low", "status": a.status if a else "Informational",
        "username": e.user_id, "sourceIp": e.source_ip, "destinationIp": e.destination_ip, "sourcePort": e.source_port, "destinationPort": e.destination_port,
        "device": device, "deviceFromInventory": bool(device and not e.host_id), "description": e.description,
        "correlation": a.correlation if a else "Uncorrelated", "incidentId": a.incident_id if a else None, "mitre": a.technique if a else None,
        "alertIds": a.alert_ids if a else [], "datasetId": e.dataset_id, "action": e.action, "outcome": e.outcome, "assetId": e.asset_id,
    }


def normalized_view(e: m.Event) -> dict:
    return {"event_id": e.event_id, "timestamp_utc": iso(e.timestamp), "source_type": e.source_type, "event_type": e.event_type, "user_id": e.user_id,
            "host_id": e.host_id, "source_ip": e.source_ip, "destination_ip": e.destination_ip, "source_port": e.source_port,
            "destination_port": e.destination_port, "action": e.action, "outcome": e.outcome, "asset_id": e.asset_id,
            "observed_attributes": e.observed_attributes, "dataset_id": e.dataset_id, "provenance": e.provenance,
            "original_record_reference": e.original_record_reference}


def alert_view(a: m.Alert, inc: m.Incident | None) -> dict:
    if inc is None:
        status = "Active"
    elif inc.suppressed:
        status = "Suppressed"
    elif inc.status in ("Resolved", "Closed", "Contained"):
        status = "Mitigated"
    else:
        status = "Escalated"
    return {"id": a.alert_id, "title": a.rule_name, "category": a.category, "severity": a.severity, "confidence": a.confidence,
            "riskScore": inc.risk_score if inc else None, "affectedSystems": a.entities.get("hosts", []), "detectedAt": iso(a.first_seen),
            "mitre": a.techniques, "evidence": [{"eventId": e, "summary": ""} for e in a.event_ids[:12]], "evidenceCount": len(a.event_ids),
            "status": status, "incidentId": inc.incident_id if inc else None, "description": a.description, "detector": a.rule_id,
            "suppressionReason": inc.suppression_reason if inc and inc.suppressed else None, "entities": a.entities}


def incident_summary(i: m.Incident) -> dict:
    return {"id": i.incident_id, "title": i.title, "category": i.category, "severity": i.severity, "status": i.status, "riskScore": i.risk_score,
            "confidence": i.confidence, "priority": i.priority, "primaryAsset": i.primary_asset, "affectedAssets": i.affected_assets,
            "assignee": i.assignee, "detectedAt": iso(i.detected_at), "updatedAt": iso(i.updated_at), "firstSeen": iso(i.first_seen), "lastSeen": iso(i.last_seen),
            "mitre": i.techniques, "eventCount": len(i.event_ids), "supportingEventCount": len(i.supporting_event_ids), "alertCount": len(i.alert_ids),
            "suppressed": i.suppressed, "suppressionReason": i.suppression_reason, "datasetId": i.dataset_id}


def finding_view(f: m.Finding) -> dict:
    kind = next((l.split(": ", 1)[1] for l in f.limitations if l.startswith("kind: ")), "suspicious")
    return {"findingId": f.finding_id, "agentId": f.agent_name, "agentName": AGENT_META[f.agent_name].title if f.agent_name in AGENT_META else f.agent_name,
            "findingType": f.finding_type, "finding": f.summary, "summary": f.summary, "confidence": f.confidence_score, "confidenceBasis": f.confidence_basis,
            "evidenceRefs": f.evidence_event_ids, "affectedEntities": f.affected_entities, "method": f.rule_or_method,
            "limitations": [l for l in f.limitations if not l.startswith("kind: ")], "attackMappings": f.attack_mappings, "kind": kind}


def incident_detail(i: m.Incident, events: dict[str, m.Event], findings: list[m.Finding], runs: list[m.AgentRun], notes: list[m.Note],
                    history: list[m.IncidentHistory]) -> dict:
    tmpl = (i.explanation or {}).get("template", {})
    timeline = []
    for eid in i.event_ids + i.supporting_event_ids:
        e = events.get(eid)
        if e:
            timeline.append({"time": iso(e.timestamp), "title": e.event_type.replace("_", " "), "detail": e.description,
                             "kind": "event" if eid in i.event_ids else "evidence", "eventId": eid})
    timeline = sorted(timeline, key=lambda t: t["time"])
    if len(timeline) > 150:  # keep the timeline readable: collapse long runs of identical event types (e.g. mass renames)
        out, run = [], []
        for t in timeline + [None]:
            if t and run and t["title"] == run[0]["title"]:
                run.append(t)
                continue
            if run:
                out += run[:3] + ([{**run[-1], "title": f"{run[0]['title']} ×{len(run) - 3} more", "detail": f"{len(run) - 3} similar events collapsed; last: {run[-1]['detail']}"}] if len(run) > 3 else [])
            run = [t] if t else []
        timeline = out
    timeline.append({"time": iso(i.detected_at), "title": "Incident opened by correlation", "detail": f"{len(i.alert_ids)} alert(s) correlated; rules: " +
                     ", ".join(sorted({b.get('rule', '') for b in i.correlation_basis})) if i.correlation_basis else f"{len(i.alert_ids)} alert(s)", "kind": "detection"})
    for r in runs:
        timeline.append({"time": iso(r.started_at), "title": f"{AGENT_META.get(r.agent_name).title if r.agent_name in AGENT_META else r.agent_name} run",
                         "detail": f"{r.status}: {len(r.outputs.get('finding_ids', []))} finding(s) in {r.duration_ms:.0f} ms", "kind": "agent"})
    for h in history:
        timeline.append({"time": iso(h.at), "title": f"{h.field} changed", "detail": f"{h.old_value} → {h.new_value} by {h.author}", "kind": "analyst"})
    for n in notes:
        timeline.append({"time": iso(n.created_at), "title": "Analyst note", "detail": n.text[:200], "kind": "analyst"})
    timeline.sort(key=lambda t: t["time"] or "")
    evidence = []
    for f in findings:
        fv = finding_view(f)
        if fv["kind"] != "suspicious":
            continue
        e = events.get(f.evidence_event_ids[0]) if f.evidence_event_ids else None
        evidence.append({"id": f.finding_id, "title": f.finding_type.replace("_", " ").capitalize(), "detail": f.summary, "eventId": f.evidence_event_ids[0] if f.evidence_event_ids else None,
                         "type": {"authentication": "Authentication", "network": "Network Flow", "endpoint": "Process", "database": "Log", "application": "Log"}.get(e.source_type if e else "", "Log"),
                         "weight": round(next((c["weight"] for c in tmpl.get("contributions", []) if c.get("detail") == f.summary), 0) / 100, 3),
                         "eventCount": len(f.evidence_event_ids), "agent": f.agent_name})
    return {
        **incident_summary(i),
        "description": i.summary, "eventIds": i.event_ids, "supportingEventIds": i.supporting_event_ids, "timeline": timeline, "evidence": evidence,
        "entities": i.entities, "agentFindings": [finding_view(f) for f in findings], "recommendations": i.recommendations,
        "riskFactors": [{"name": f["name"], "score": f["score"], "detail": f["detail"], "weight": f.get("weight")} for f in i.score_factors],
        "whyFlagged": tmpl.get("whyFlagged", []), "uncertainty": tmpl.get("uncertainty", []), "correlationBasis": i.correlation_basis,
        "scoring": (i.explanation or {}).get("triage", {}), "missingEvidence": (i.explanation or {}).get("missing_evidence", []),
        "agentNotes": (i.explanation or {}).get("notes", []),
        "notes": [{"id": n.id, "incidentId": n.incident_id, "author": n.author, "text": n.text, "createdAt": iso(n.created_at)} for n in notes],
    }


def attack_path_view(i: m.Incident) -> dict:
    p = (i.explanation or {}).get("path", {})
    stages = [{"id": s["id"], "order": s["order"], "tactic": s["tactic"], "label": s["label"], "mitre": s["mitre"], "timestamp": s["timestamp"], "end": s.get("end"),
               "assets": s["assets"], "entities": s["entities"], "risk": s["risk"], "evidence": s["evidence"], "evidenceCount": s.get("evidence_count", len(s["evidence"])),
               "observed": True, "basis": s["basis"], "description": s["description"], "confidenceBasis": s["confidence_basis"], "missingEvidence": s["missing_evidence"]}
              for s in p.get("stages", [])]
    preds = [{"tactic": h["tactic"], "technique": h["technique"], "likelihood": h["likelihood"], "rationale": h["rationale"], "watchFor": h["watch_for"],
              "targets": h["targets"], "ruleId": h["rule_id"], "basis": h["basis"]} for h in p.get("hypotheses", [])]
    return {"incidentId": i.incident_id, "title": i.title, "stages": stages, "transitions": p.get("transitions", []), "predictions": preds,
            "pathEdges": p.get("path_edges", []), "limitations": p.get("limitations", []),
            "note": "Stages are ordered by time. 'observed' transitions share an entity or a direct connection; 'inferred' transitions rely on correlation rules. "
                    "Temporal order alone does not prove causality. Hypothetical next steps come only from the inventory topology and are not observed evidence."}


def explanation_view(i: m.Incident) -> dict:
    t = dict((i.explanation or {}).get("template", {}))
    t.setdefault("incidentId", i.incident_id)
    t["techniques"] = [technique_view(x) for x in i.techniques]
    return t


def agent_views(runs: list[m.AgentRun], findings_by_agent: dict[str, int], latest_summary: dict[str, str], focus: str | None = None) -> list[dict]:
    by_agent: dict[str, list[m.AgentRun]] = {}
    for r in runs:
        by_agent.setdefault(r.agent_name, []).append(r)
    out = []
    for a in ALL_AGENTS:
        rs = sorted(by_agent.get(a.name, []), key=lambda r: (r.started_at, r.incident_id == focus), reverse=True)
        failed = any(r.status == "Failed" for r in rs[:6])
        out.append({"id": a.name, "name": a.title, "role": a.role, "description": a.description, "capabilities": a.capabilities, "dataSources": a.data_sources,
                    "status": "Offline" if failed else ("Active" if rs else "Idle"), "assignedIncident": rs[0].incident_id if rs else None,
                    "currentTask": latest_summary.get(a.name) or ("Waiting for an analysis run" if not rs else f"Last analysed {rs[0].incident_id}"),
                    "lastExecution": iso(rs[0].started_at) if rs else None, "findingsCount": findings_by_agent.get(a.name, 0),
                    "executions": [{"id": r.id, "incidentId": r.incident_id, "startedAt": iso(r.started_at), "durationMs": r.duration_ms,
                                    "summary": ", ".join(r.outputs.get("finding_types", [])) or "no findings", "evidenceRefs": r.outputs.get("finding_ids", []),
                                    "findings": r.outputs.get("finding_types", []), "outcome": "Failed" if r.status == "Failed" else ("Escalated" if r.outputs.get("suspicious") else "Completed" if r.outputs.get("finding_ids") else "No Findings"),
                                    "inputs": r.inputs, "error": r.error} for r in rs[:40]]})
    return out


def report_meta(r: m.Report) -> dict:
    return {"id": r.report_id, "incidentId": r.incident_id, "title": r.title, "generatedAt": iso(r.generated_at), "author": r.author, "status": r.status, "severity": r.severity}


def indicator_view(i: m.Indicator, related: list[str]) -> dict:
    return {"id": i.id, "type": i.ioc_type, "value": i.value, "confidence": i.confidence, "severity": i.severity, "source": i.source, "feedVersion": i.feed_version,
            "demo": i.demo, "firstSeen": iso(i.first_seen), "lastSeen": iso(i.last_seen), "tags": i.tags, "mitre": i.techniques, "relatedIncidents": related,
            "description": i.description}


def dataset_view(d: m.Dataset, counts: dict) -> dict:
    return {"id": d.id, "name": d.name, "kind": d.kind, "mode": d.mode, "description": d.description, "sourceUrl": d.source_url, "version": d.version,
            "license": d.license, "citation": d.citation, "seed": d.seed, "fileHashes": d.file_hashes, "capabilities": d.capabilities, "notes": d.notes,
            "status": d.status, "createdAt": iso(d.created_at), **counts}


def job_view(j: m.ImportJob) -> dict:
    return {"id": j.id, "datasetId": j.dataset_id, "filename": j.filename, "sourceType": j.source_type, "adapter": j.adapter, "fileSha256": j.file_sha256,
            "status": j.status, "totalRows": j.total_rows, "accepted": j.accepted, "rejected": j.rejected, "duplicates": j.duplicates, "summary": j.summary,
            "columnMapping": j.column_mapping, "startedAt": iso(j.started_at), "finishedAt": iso(j.finished_at)}
