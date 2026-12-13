"""Time-ordered attack-path reconstruction.

Stages are built from events that carry an ATT&CK mapping (from rule alerts or agent findings), ordered by
time - not by the canonical tactic order. Transitions between stages are labelled:
  * observed  - the two stages share an entity named in both events, or an event directly connects them;
  * inferred  - the stages are linked only through an explicit correlation/graph rule.
Temporal order is reported as such; it is not presented as proof of causality.
Hypothetical next steps come only from data/reference/hypothesis_model.json and the dataset's inventory topology.
"""
from __future__ import annotations

from datetime import timedelta

from app import reference
from app.agents.base import IncidentContext, attr
from app.ingest.canonical import event_entities

# Which event types can evidence a technique (keeps a finding's mapping from spilling onto its context events).
COMPAT = {
    "T1110.001": {"auth_failure"}, "T1110.003": {"auth_failure"},
    "T1078": {"auth_success", "db_query"}, "T1078.002": {"auth_success", "process_start"}, "T1133": {"auth_success"},
    "T1021": {"auth_success", "network_flow"}, "T1021.001": {"auth_success", "network_flow"}, "T1021.002": {"auth_success", "network_flow"},
    "T1098": {"group_membership_add"}, "T1087.002": {"ldap_search"}, "T1003.001": {"process_access"},
    "T1059.001": {"process_start"}, "T1569.002": {"service_install"}, "T1570": {"file_create"}, "T1560.001": {"file_create"},
    "T1213": {"db_query", "bulk_export"}, "T1048": {"network_flow"}, "T1490": {"process_start"}, "T1486": {"file_rename", "file_create"},
    "T1046": {"network_flow"}, "T1071.001": {"network_flow"}, "T1595": {"network_flow"}, "T1498": {"network_flow"}, "T1499": {"network_flow"},
}
SEV_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
TACTIC_RISK = {"Impact": "Critical", "Exfiltration": "Critical", "Credential Access": "High", "Lateral Movement": "High", "Collection": "High",
               "Privilege Escalation": "High", "Persistence": "Medium", "Execution": "High", "Initial Access": "Medium", "Discovery": "Medium",
               "Reconnaissance": "Low", "Command and Control": "High"}


def _compatible(tid: str, ev: dict) -> bool:
    allowed = COMPAT.get(tid)
    return allowed is None or ev["event_type"] in allowed


def event_techniques(ctx: IncidentContext) -> tuple[dict[str, set], dict[str, str]]:
    """Map event_id -> techniques, and event_id -> highest alert severity."""
    tech: dict[str, set] = {}
    sev: dict[str, str] = {}
    by_id = ctx.index.by_id
    for a in ctx.alerts:
        for eid in a.event_ids:
            ev = by_id.get(eid)
            if not ev:
                continue
            for t in a.techniques:
                if _compatible(t, ev):
                    tech.setdefault(eid, set()).add(t)
            if SEV_RANK[a.severity] > SEV_RANK.get(sev.get(eid, "Low"), 0) or eid not in sev:
                sev[eid] = a.severity
    for f in ctx.findings:
        if f.kind != "suspicious":
            continue
        for mp in f.attack_mappings:
            t = mp["technique"]
            targets = [e for e in f.evidence_event_ids if e in by_id and _compatible(t, by_id[e])]
            for eid in targets:
                tech.setdefault(eid, set()).add(t)
    # A parent technique is redundant when a sub-technique of it is present on the same event
    for eid, ts in tech.items():
        tech[eid] = {t for t in ts if not any(o.startswith(t + ".") for o in ts)}
    return tech, sev


def ip_entity(ctx: IncidentContext, ip: str | None) -> str | None:
    return ctx.entity_of_ip(ip) if ip else None


def action_edges(ctx: IncidentContext, ev: dict) -> list[tuple[str, str]]:
    """Directed entity -> entity moves that an event directly observes."""
    et, out = ev["event_type"], []
    if ev["source_type"] == "network" and ev["source_ip"] and ev["destination_ip"]:
        out.append((ip_entity(ctx, ev["source_ip"]), ip_entity(ctx, ev["destination_ip"])))
    elif ev["source_type"] == "authentication" and ev["source_ip"] and ev["host_id"] and et != "kerberos_tgs":
        out.append((ip_entity(ctx, ev["source_ip"]), f"host:{ev['host_id']}"))
    elif ev["source_type"] == "database" and ev["source_ip"] and ev["host_id"]:
        out.append((ip_entity(ctx, ev["source_ip"]), f"host:{ev['host_id']}"))
    elif ev["source_type"] == "application" and ev["source_ip"]:
        dst = (attr(ev, "enrichment") or {}).get("dst_host")
        if dst:
            out.append((ip_entity(ctx, ev["source_ip"]), f"host:{dst}"))
    elif ev["source_type"] == "endpoint" and attr(ev, "remote_source_host") and ev["host_id"]:
        out.append((f"host:{attr(ev, 'remote_source_host')}", f"host:{ev['host_id']}"))
    return [(a, b) for a, b in out if a and b and a != b]


def locus(ev: dict) -> str | None:
    enr = attr(ev, "enrichment") or {}
    return ev["host_id"] or enr.get("src_host") or enr.get("client_host") or (f"ip:{ev['source_ip']}" if ev["source_ip"] else None)


def build_attack_path(ctx: IncidentContext) -> dict:
    tech, sev = event_techniques(ctx)
    by_id = ctx.index.by_id
    scope = set(ctx.event_ids) | set(ctx.supporting_event_ids)
    mapped = sorted((by_id[e] for e in scope if e in tech and e in by_id), key=lambda e: (e["timestamp"], e["event_id"]))
    stages: list[dict] = []
    for ev in mapped:
        techs = sorted(tech[ev["event_id"]])
        tactics = sorted({reference.tactic_of(t) for t in techs}, key=reference.tactic_index)
        tactic = tactics[-1]
        loc = locus(ev)
        cur = stages[-1] if stages else None
        gap = ev["timestamp"] - cur["end"] if cur else None
        if cur and cur["tactic"] == tactic and ((cur["locus"] == loc and gap <= timedelta(hours=2)) or gap <= timedelta(minutes=30)):
            cur["events"].append(ev)
            cur["techniques"] |= set(techs)
            cur["end"] = ev["timestamp"]
        else:
            stages.append({"tactic": tactic, "techniques": set(techs), "start": ev["timestamp"], "end": ev["timestamp"], "events": [ev], "locus": loc})

    out_stages, transitions, edges = [], [], []
    for i, st in enumerate(stages):
        ents = {"users": set(), "hosts": set(), "ips": set()}
        for ev in st["events"]:
            for k, v in event_entities(ev).items():
                ents[k] |= v
            for e in action_edges(ctx, ev):
                if e not in edges:
                    edges.append(e)
        risk = max((sev.get(ev["event_id"], TACTIC_RISK.get(st["tactic"], "Medium")) for ev in st["events"]), key=lambda s: SEV_RANK[s])
        techs = sorted(st["techniques"])
        descs = []
        for ev in st["events"]:
            if ev["description"] not in descs:
                descs.append(ev["description"])
        missing = []
        if st["tactic"] in ("Exfiltration",):
            missing.append("Transfer contents are not observable (encrypted channel); volume and destination only.")
        if st["tactic"] in ("Credential Access",) and not any(e["event_type"] == "auth_success" for e in ctx.index.all(st["end"], st["end"] + timedelta(hours=24)) if e["user_id"] in ents["users"]):
            missing.append("No logon by a different account using the dumped credentials is directly observed.")
        out_stages.append({
            "id": f"{ctx.incident_id}-S{i + 1:02d}", "order": i + 1, "tactic": st["tactic"],
            "label": reference.technique(next((t for t in techs if reference.tactic_of(t) == st["tactic"]), techs[0]))["name"].split(":")[0], "mitre": techs, "timestamp": st["start"], "end": st["end"],
            "assets": sorted(ents["hosts"]), "entities": {k: sorted(v) for k, v in ents.items()}, "risk": risk,
            "evidence": [ev["event_id"] for ev in st["events"]][:60], "evidence_count": len(st["events"]), "observed": True, "basis": "observed",
            "description": " ".join(descs[:3]) + (f" (+{len(descs) - 3} similar)" if len(descs) > 3 else ""),
            "confidence_basis": f"{len(st['events'])} event(s) mapped to {', '.join(techs)} by rule/agent mappings in {reference.attack()['version']}.",
            "missing_evidence": missing,
        })
    for a, b in zip(out_stages, out_stages[1:]):
        shared = (set(a["entities"]["users"]) & set(b["entities"]["users"])) | (set(a["entities"]["hosts"]) & set(b["entities"]["hosts"]))
        a_ents = set(a["entities"]["hosts"]) | set(a["entities"]["ips"])
        b_ents = set(b["entities"]["hosts"]) | set(b["entities"]["ips"])
        direct = [e for e in edges if e[0].split(":", 1)[1] in a_ents and e[1].split(":", 1)[1] in b_ents]
        gap = b["timestamp"] - a["end"]
        if shared or direct:
            basis = "observed"
            why = (f"Shared entity {sorted(shared)[0]} appears in both stages" if shared else f"Direct connection {direct[0][0]} → {direct[0][1]} observed")
        else:
            basis = "inferred"
            rules = sorted({c.get("rule", "") for c in ctx.correlation_basis if c.get("rule")})
            why = "Linked only through correlation" + (f" ({', '.join(rules)})" if rules else "") + "; no shared entity between the two stages"
        transitions.append({"from": a["id"], "to": b["id"], "basis": basis, "gap_minutes": round(gap.total_seconds() / 60, 1),
                            "reasoning": why + f"; {gap.total_seconds() / 3600:.1f} h later. Temporal order does not by itself establish causality."})
    hyps = hypotheses(ctx, out_stages)
    limitations = []
    if not any(s["tactic"] == "Initial Access" for s in out_stages) and out_stages:
        limitations.append("No initial-access stage observed; the entry point is unknown.")
    if not ctx.inventory.get("topology_rules"):
        limitations.append("No asset topology in this dataset, so no hypothetical next steps are generated.")
    return {"incident_id": ctx.incident_id, "stages": out_stages, "transitions": transitions,
            "path_edges": [list(e) for e in edges], "hypotheses": hyps, "limitations": limitations}


# ------------------------------------------------------------------ hypothesis model
def reachable(inventory: dict, src: str) -> set[str]:
    assets = {a["hostname"]: a for a in inventory.get("assets", [])}
    out = set()
    for r in inventory.get("topology_rules", []):
        src_ok = src in r.get("from", []) or (r.get("from_role") and r["from_role"] in assets.get(src, {}).get("roles", []))
        if not src_ok:
            continue
        to = r["to"]
        if to == "all_servers":
            out |= {h for h, a in assets.items() if a["kind"] in ("Server", "Database", "Web App")}
        else:
            out |= set(to)
    return out - {src}


def hypotheses(ctx: IncidentContext, stages: list[dict]) -> list[dict]:
    inv = ctx.inventory
    if not inv.get("topology_rules") or not stages:
        return []
    model = reference.hypothesis_model()
    tactics = {s["tactic"] for s in stages}
    last = stages[-1]["tactic"]
    touched = {h for s in stages for h in s["assets"]}
    assets = {a["hostname"]: a for a in inv.get("assets", [])}
    users = {u for s in stages for u in s["entities"]["users"]}
    out = []
    for r in model["rules"]:
        if last not in r["after_tactics"] and not (set(r["after_tactics"]) & tactics and r["precondition"] == "collection_without_egress"):
            continue
        sources, targets, likely = sorted(touched), [], False
        pre = r["precondition"]
        if pre == "helpdesk_admin_access" and ("admin.helpdesk" in users or "Credential Access" in tactics):
            targets = sorted(set(inv.get("helpdesk_admin_hosts", [])) - touched)
            likely = "admin.helpdesk" in users
        elif pre == "topology_reaches_database":
            reach = set().union(*(reachable(inv, h) for h in touched)) if touched else set()
            targets = sorted(h for h in reach - touched if assets.get(h, {}).get("kind") == "Database")
        elif pre == "collection_without_egress" and "Collection" in tactics and "Exfiltration" not in tactics:
            targets = sorted(h for h, a in assets.items() if "egress_sensor" in a.get("roles", []))
            sources = sorted({h for s in stages if s["tactic"] == "Collection" for h in s["assets"]})
            likely = True
        elif pre == "topology_reaches_backup":
            reach = set().union(*(reachable(inv, h) for h in touched)) if touched else set()
            backups = {h for h, a in assets.items() if "backup" in a.get("roles", [])}
            targets = sorted((reach & backups) - touched)
        if not targets:
            continue
        fill = {"targets": ", ".join(targets[:6]), "sources": ", ".join(sources[:6])}
        out.append({"rule_id": r["id"], "tactic": r["next"]["tactic"], "technique": r["next"]["technique"],
                    "likelihood": "Likely" if likely else "Possible", "targets": targets,
                    "rationale": r["rationale"].format(**fill), "watch_for": [w.format(**fill) for w in r["watch_for"]],
                    "basis": "hypothetical (topology/precondition model)"})
    return out
