"""Knowledge graph built from analysed incidents, stored in SQLite (system of record) and optionally mirrored to Neo4j.

Every edge carries: basis (observed | enriched | inferred | inventory | rule | agent), method, evidence event IDs,
first/last timestamps and dataset provenance. Node and edge IDs are deterministic and writes are upserts that
union evidence, so re-ingesting the same analysis is idempotent.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime

from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app import models as m
from app import reference
from app.agents.base import attr
from app.ingest.canonical import is_internal

MAX_EVENTS_PER_ITEM = 10  # representative event nodes per alert/finding; full evidence stays on edges


def edge_key(dataset_id: str, src: str, rel: str, dst: str, method: str) -> str:
    return hashlib.sha1(f"{dataset_id}|{src}|{rel}|{dst}|{method}".encode()).hexdigest()[:20]


class GraphBuilder:
    def __init__(self, dataset_id: str, inventory: dict, run_id: str):
        self.ds, self.run = dataset_id, run_id
        self.assets = {a["hostname"]: a for a in inventory.get("assets", [])}
        self.ip_host = {a["ip"]: a["hostname"] for a in inventory.get("assets", [])}
        self.nodes: dict[str, dict] = {}
        self.edges: dict[str, dict] = {}
        self.members: set[tuple[str, str, str]] = set()

    # ------------------------------------------------------------ primitives
    def node(self, nid: str, ntype: str, label: str, props: dict | None = None, t: datetime | None = None, incident: str | None = None) -> str:
        n = self.nodes.get(nid)
        if n is None:
            n = self.nodes[nid] = {"node_id": nid, "dataset_id": self.ds, "node_type": ntype, "label": label, "props": dict(props or {}), "first_seen": t, "last_seen": t}
        else:
            n["props"].update(props or {})
            if t:
                n["first_seen"] = min(filter(None, [n["first_seen"], t]))
                n["last_seen"] = max(filter(None, [n["last_seen"], t]))
        if incident:
            self.members.add((nid, incident, "node"))
        return nid

    def edge(self, src: str, rel: str, dst: str, basis: str, method: str, evidence: list[str], t: datetime | None, incident: str | None = None) -> None:
        eid = edge_key(self.ds, src, rel, dst, method)
        e = self.edges.get(eid)
        if e is None:
            e = self.edges[eid] = {"edge_id": eid, "dataset_id": self.ds, "source": src, "target": dst, "rel_type": rel, "basis": basis, "method": method,
                                   "evidence_event_ids": [], "first_seen": t, "last_seen": t,
                                   "provenance": {"dataset_id": self.ds, "analysis_run": self.run, "built_by": "app.graph.store"}}
        for ev in evidence:
            if ev not in e["evidence_event_ids"]:
                e["evidence_event_ids"].append(ev)
        if t:
            e["first_seen"] = min(filter(None, [e["first_seen"], t]))
            e["last_seen"] = max(filter(None, [e["last_seen"], t]))
        if incident:
            self.members.add((eid, incident, "edge"))

    def host(self, h: str, t, inc) -> str:
        a = self.assets.get(h, {})
        nid = self.node(f"host:{h}", "Device", h, {"Hostname": h, "Kind": a.get("kind", "Unknown"), "Criticality": a.get("criticality", "—"), "IP": a.get("ip", "—")}, t, inc)
        if a.get("service"):
            aid = self.node(f"asset:{a['service']}", "Asset", a["service"], {"Service": a["service"], "Owner": a.get("owner", "—"), "Criticality": a.get("criticality", "—")}, None, inc)
            self.edge(nid, "HOST_HOSTS_ASSET", aid, "inventory", "inventory asset registry", [], None, inc)
        return nid

    def ip_node(self, ip: str, t, inc) -> str:
        if ip in self.ip_host:
            return self.host(self.ip_host[ip], t, inc)
        return self.node(f"ip:{ip}", "IP", ip, {"Address": ip, "Scope": "Internal" if is_internal(ip) else "External"}, t, inc)

    # ------------------------------------------------------------ incident content
    def add_incident(self, inc_row: dict, alerts, findings, events_by_id: dict, basis: list[dict]) -> None:
        iid = inc_row["incident_id"]
        inc_node = self.node(f"incident:{iid}", "Incident", iid, {"Title": inc_row["title"], "Severity": inc_row["severity"], "Status": inc_row["status"],
                                                                 "Risk score": str(inc_row["risk_score"]), "Category": inc_row["category"],
                                                                 "Suppressed": "yes" if inc_row["suppressed"] else "no"}, inc_row["first_seen"], iid)
        rep: set[str] = set()
        for a in alerts:
            rep |= set(a.event_ids[:MAX_EVENTS_PER_ITEM])
        for f in findings:
            rep |= set(f.evidence_event_ids[:MAX_EVENTS_PER_ITEM])
        supporting = set(inc_row["supporting_event_ids"])
        for eid in sorted(rep):
            ev = events_by_id.get(eid)
            if ev:
                self.add_event(ev, iid, "agent_evidence_expansion" if eid in supporting else "correlation:" + ",".join(sorted({b["rule"] for b in basis}) or ["single alert"]))
        # entity-to-entity relationships over *all* incident events (full evidence lists)
        for eid in list(inc_row["event_ids"]) + list(supporting):
            ev = events_by_id.get(eid)
            if ev:
                self.add_relations(ev, iid)
        for a in alerts:
            an = self.node(f"alert:{a.alert_id}", "Alert", a.rule_name, {"Alert ID": a.alert_id, "Rule": a.rule_id, "Category": a.category, "Severity": a.severity,
                                                                         "Confidence": f"{a.confidence}%"}, a.detected_at, iid)
            for eid in a.event_ids[:MAX_EVENTS_PER_ITEM]:
                if f"event:{eid}" in self.nodes:
                    self.edge(f"event:{eid}", "EVENT_TRIGGERED_ALERT", an, "rule", f"detection rule {a.rule_id}", [eid], a.detected_at, iid)
            self.edge(an, "ALERT_PART_OF_INCIDENT", inc_node, "inferred", "correlation engine", a.event_ids[:MAX_EVENTS_PER_ITEM], a.detected_at, iid)
        for b in basis:
            if len(b.get("alerts", [])) == 2:
                x, y = b["alerts"]
                self.edge(f"alert:{x}", "ALERT_CORRELATED_WITH", f"alert:{y}", "inferred", f"{b['rule']} ({b.get('key', '')})", [], None, iid)
        for f in findings:
            fn = self.node(f"finding:{f.finding_id}", "Finding", f.finding_type.replace("_", " "), {"Agent": f.agent_name, "Kind": f.kind,
                                                                                                    "Confidence": f"{f.confidence_score}%", "Summary": f.summary[:300]}, None, iid)
            self.edge(fn, "FINDING_PART_OF_INCIDENT", inc_node, "agent", f"{f.agent_name} agent", [], None, iid)
            for eid in f.evidence_event_ids[:MAX_EVENTS_PER_ITEM]:
                if f"event:{eid}" in self.nodes:
                    self.edge(fn, "FINDING_SUPPORTED_BY_EVENT", f"event:{eid}", "agent", f.rule_or_method, [eid], events_by_id[eid]["timestamp"], iid)
            for mp in f.attack_mappings:
                t = reference.technique(mp["technique"])
                tn = self.node(f"technique:{t['id']}", "Technique", t["id"], {"Name": t["name"], "Tactic": t["tactic"], "Reference": t["url"]}, None, iid)
                self.edge(fn, "FINDING_MAPPED_TO_TECHNIQUE", tn, "inferred", mp["justification"], f.evidence_event_ids[:MAX_EVENTS_PER_ITEM], None, iid)

    def add_event(self, ev: dict, iid: str, method: str) -> None:
        eid, t = ev["event_id"], ev["timestamp"]
        en = self.node(f"event:{eid}", "Event", ev["event_type"].replace("_", " "), {"Event ID": eid, "Source": ev["source_type"], "Time": t.isoformat() + "Z",
                                                                                    "Description": ev["description"][:200]}, t, iid)
        self.edge(en, "EVENT_PART_OF_INCIDENT", f"incident:{iid}", "inferred", method, [eid], t, iid)
        enr = attr(ev, "enrichment") or {}
        if ev["host_id"]:
            self.edge(en, "EVENT_OCCURRED_ON_HOST", self.host(ev["host_id"], t, iid), "observed", f"{ev['source_type']} log host field", [eid], t, iid)
        for k in ("src_host", "client_host"):
            if enr.get(k):
                self.edge(en, "EVENT_OCCURRED_ON_HOST", self.host(enr[k], t, iid), "enriched", enr.get("method", "inventory lookup"), [eid], t, iid)
        if ev["user_id"]:
            un = self.node(f"user:{ev['user_id']}", "User", ev["user_id"], {"Account": ev["user_id"]}, t, iid)
            self.edge(en, "EVENT_INVOLVES_USER", un, "observed", f"{ev['source_type']} log user field", [eid], t, iid)
        for ip in (ev["source_ip"], ev["destination_ip"]):
            if ip and ip not in self.ip_host:
                self.edge(en, "EVENT_INVOLVES_IP", self.ip_node(ip, t, iid), "observed", f"{ev['source_type']} log address field", [eid], t, iid)

    def add_relations(self, ev: dict, iid: str) -> None:
        eid, t, st = ev["event_id"], ev["timestamp"], ev["source_type"]
        if st == "authentication" and ev["event_type"] == "auth_success" and ev["user_id"] and ev["host_id"]:
            un = self.node(f"user:{ev['user_id']}", "User", ev["user_id"], {"Account": ev["user_id"]}, t, iid)
            self.edge(un, "USER_AUTHENTICATED_TO_HOST", self.host(ev["host_id"], t, iid), "observed", "successful logon event", [eid], t, iid)
        elif st == "network" and ev["source_ip"] and ev["destination_ip"]:
            src = self.ip_node(ev["source_ip"], t, iid)
            dst = self.ip_node(ev["destination_ip"], t, iid)
            rel = "HOST_CONNECTED_TO_HOST" if dst.startswith("host:") else "HOST_CONNECTED_TO_IP"
            basis = "enriched" if src.startswith("host:") or dst.startswith("host:") else "observed"
            self.edge(src, rel, dst, basis, "network flow" + (" (hosts resolved from inventory)" if basis == "enriched" else ""), [eid], t, iid)
        elif st == "database" and ev["source_ip"] and ev["host_id"]:
            self.edge(self.ip_node(ev["source_ip"], t, iid), "HOST_QUERIED_DATABASE", self.host(ev["host_id"], t, iid), "observed", "database audit record", [eid], t, iid)
        elif st == "endpoint" and attr(ev, "remote_source_host") and ev["host_id"]:
            self.edge(self.host(attr(ev, "remote_source_host"), t, iid), "HOST_ACTED_ON_HOST", self.host(ev["host_id"], t, iid), "observed",
                      "endpoint telemetry remote-origin field", [eid], t, iid)

    # ------------------------------------------------------------ persistence (idempotent upsert)
    def upsert(self, s: Session) -> dict:
        existing_nodes = {n.node_id: n for n in s.scalars(select(m.GraphNode).where(m.GraphNode.node_id.in_(list(self.nodes))))} if self.nodes else {}
        new_nodes = []
        for nid, n in self.nodes.items():
            cur = existing_nodes.get(nid)
            if cur is None:
                new_nodes.append(n)
            else:
                cur.props = {**cur.props, **n["props"]}
                cur.first_seen = min(filter(None, [cur.first_seen, n["first_seen"]]), default=None)
                cur.last_seen = max(filter(None, [cur.last_seen, n["last_seen"]]), default=None)
        if new_nodes:
            s.execute(insert(m.GraphNode), new_nodes)
        existing_edges = {e.edge_id: e for e in s.scalars(select(m.GraphEdge).where(m.GraphEdge.edge_id.in_(list(self.edges))))} if self.edges else {}
        new_edges = []
        for eid, e in self.edges.items():
            cur = existing_edges.get(eid)
            if cur is None:
                new_edges.append(e)
            else:
                cur.evidence_event_ids = list(dict.fromkeys(list(cur.evidence_event_ids) + e["evidence_event_ids"]))
                cur.first_seen = min(filter(None, [cur.first_seen, e["first_seen"]]), default=None)
                cur.last_seen = max(filter(None, [cur.last_seen, e["last_seen"]]), default=None)
        if new_edges:
            s.execute(insert(m.GraphEdge), new_edges)
        have = {(r.item_id, r.incident_id) for r in s.scalars(select(m.GraphMembership).where(m.GraphMembership.incident_id.in_({x[1] for x in self.members})))} if self.members else set()
        rows = [{"item_id": a, "incident_id": b, "kind": c} for a, b, c in self.members if (a, b) not in have]
        if rows:
            s.execute(insert(m.GraphMembership), rows)
        s.flush()
        return {"nodes": len(self.nodes), "edges": len(self.edges), "new_nodes": len(new_nodes), "new_edges": len(new_edges)}


def clear_graph(s: Session, dataset_id: str) -> None:
    node_ids = select(m.GraphNode.node_id).where(m.GraphNode.dataset_id == dataset_id)
    edge_ids = select(m.GraphEdge.edge_id).where(m.GraphEdge.dataset_id == dataset_id)
    s.execute(delete(m.GraphMembership).where(m.GraphMembership.item_id.in_(node_ids) | m.GraphMembership.item_id.in_(edge_ids)))
    s.execute(delete(m.GraphEdge).where(m.GraphEdge.dataset_id == dataset_id))
    s.execute(delete(m.GraphNode).where(m.GraphNode.dataset_id == dataset_id))


def query_graph(s: Session, dataset_id: str, incident_id: str | None = None, node_types: list[str] | None = None, rel_types: list[str] | None = None,
                start: datetime | None = None, end: datetime | None = None, limit: int = 1500) -> dict:
    """Bounded graph query. Filters: incident, node types, relationship types, time range (on edge timestamps)."""
    eq = select(m.GraphEdge).where(m.GraphEdge.dataset_id == dataset_id)
    if incident_id:
        eq = eq.where(m.GraphEdge.edge_id.in_(select(m.GraphMembership.item_id).where(m.GraphMembership.incident_id == incident_id)))
    if rel_types:
        eq = eq.where(m.GraphEdge.rel_type.in_(rel_types))
    if start:
        eq = eq.where((m.GraphEdge.last_seen.is_(None)) | (m.GraphEdge.last_seen >= start))
    if end:
        eq = eq.where((m.GraphEdge.first_seen.is_(None)) | (m.GraphEdge.first_seen <= end))
    edges = list(s.scalars(eq.limit(limit * 4)))
    ids = {e.source for e in edges} | {e.target for e in edges}
    if incident_id:
        ids |= set(s.scalars(select(m.GraphMembership.item_id).where(m.GraphMembership.incident_id == incident_id, m.GraphMembership.kind == "node")))
    nq = select(m.GraphNode).where(m.GraphNode.node_id.in_(ids)) if ids else select(m.GraphNode).where(m.GraphNode.dataset_id == dataset_id).limit(limit)
    if node_types:
        nq = nq.where(m.GraphNode.node_type.in_(node_types))
    nodes = list(s.scalars(nq.limit(limit)))
    keep = {n.node_id for n in nodes}
    edges = [e for e in edges if e.source in keep and e.target in keep]
    inc_of = defaultdict(list)
    for item, inc in s.execute(select(m.GraphMembership.item_id, m.GraphMembership.incident_id).where(m.GraphMembership.item_id.in_(keep))):
        inc_of[item].append(inc)
    return {"nodes": nodes, "edges": edges, "incidents": inc_of, "truncated": len(nodes) >= limit}
