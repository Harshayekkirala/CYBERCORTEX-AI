"""Event correlation (baseline B) and graph reasoning (full system).

Alerts are linked when they share a user, host or IP within a key-specific window, or when they match an
ordered-behaviour sequence rule. Hub entities, shared/service accounts on their own, and common external
addresses never link alerts by themselves (see data/reference/correlation_rules.json).
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app import reference
from app.agents.base import EventIndex, attr
from app.detect.rules import AlertDraft
from app.ingest.canonical import event_entities, is_internal


@dataclass
class Exclusions:
    hubs: set[str]
    common_external_ips: set[str]
    shared_accounts: list[re.Pattern]

    def shared(self, user: str) -> bool:
        return any(p.match(user) for p in self.shared_accounts)


@dataclass
class IncidentDraft:
    incident_id: str
    alerts: list[AlertDraft]
    basis: list[dict] = field(default_factory=list)

    @property
    def event_ids(self) -> list[str]:
        seen = {}
        for a in self.alerts:
            for e in a.event_ids:
                seen.setdefault(e, None)
        return list(seen)

    @property
    def first_seen(self) -> datetime:
        return min(a.first_seen for a in self.alerts)

    @property
    def last_seen(self) -> datetime:
        return max(a.last_seen for a in self.alerts)

    @property
    def detected_at(self) -> datetime:
        return min(a.detected_at for a in self.alerts)


def incident_id_for(dataset_id: str, alerts: list[AlertDraft]) -> str:
    seed = min(alerts, key=lambda a: (a.detected_at, a.alert_id)).alert_id
    return "INC-" + hashlib.sha1(f"{dataset_id}|{seed}".encode()).hexdigest()[:6].upper()


def compute_exclusions(index: EventIndex, cfg: dict | None = None) -> Exclusions:
    cfg = cfg or reference.correlation_config()
    ex = cfg["exclusions"]
    counts: Counter = Counter()
    peers: dict[str, set] = defaultdict(set)
    for e in index.events:
        ents = event_entities(e)
        for k, pre in (("users", "user"), ("hosts", "host"), ("ips", "ip")):
            for v in ents[k]:
                counts[f"{pre}:{v}"] += 1
        if e["source_type"] == "network" and e["destination_ip"] and not is_internal(e["destination_ip"]) and is_internal(e["source_ip"]):
            peers[e["destination_ip"]].add(e["source_ip"])
    n = max(1, len(index.events))
    hubs = {k for k, c in counts.items() if c / n > ex["hub_event_fraction"]}
    common = {ip for ip, p in peers.items() if len(p) >= ex["common_external_ip_min_internal_peers"]}
    return Exclusions(hubs, common, [re.compile(p) for p in ex["shared_account_patterns"]])


def alert_keys(a: AlertDraft, ex: Exclusions) -> tuple[dict[str, set], set]:
    strong = {"user": set(), "host": set(), "ip": set()}
    weak = set()
    for u in a.entities.get("users", []):
        if f"user:{u}" in ex.hubs:
            continue
        (weak.add(u) if ex.shared(u) else strong["user"].add(u))
    for h in a.entities.get("hosts", []):
        if f"host:{h}" not in ex.hubs:
            strong["host"].add(h)
    for ip in a.entities.get("ips", []):
        if f"ip:{ip}" in ex.hubs or ip in ex.common_external_ips:
            continue
        strong["ip"].add(ip)
    return strong, weak


class _UF:
    def __init__(self, n):
        self.p = list(range(n))

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        self.p[self.find(a)] = self.find(b)


def _gap(a: AlertDraft, b: AlertDraft) -> timedelta:
    return max(timedelta(0), max(a.first_seen, b.first_seen) - min(a.last_seen, b.last_seen))


def correlate(alerts: list[AlertDraft], index: EventIndex, dataset_id: str, cfg: dict | None = None, ex: Exclusions | None = None) -> list[IncidentDraft]:
    cfg = cfg or reference.correlation_config()
    ex = ex or compute_exclusions(index, cfg)
    alerts = sorted(alerts, key=lambda a: (a.first_seen, a.alert_id))
    keys = [alert_keys(a, ex) for a in alerts]
    win = {k: timedelta(hours=v["window_hours"]) for k, v in cfg["link_keys"].items()}
    seqs = cfg["sequence_rules"]
    uf = _UF(len(alerts))
    basis: list[tuple[int, int, dict]] = []
    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            a, b = alerts[i], alerts[j]
            gap = _gap(a, b)
            if gap > timedelta(hours=36):
                continue
            (sa, wa), (sb, wb) = keys[i], keys[j]
            link = None
            for kt in ("host", "user", "ip"):
                shared = sa[kt] & sb[kt]
                if shared and gap <= win[kt]:
                    link = {"rule": f"shared_{kt}", "key": f"{kt}:{sorted(shared)[0]}", "gap_minutes": round(gap.total_seconds() / 60, 1)}
                    break
            if link is None:  # a shared/service account alone never links; sequence rules may use it with a shared host
                for r in seqs:
                    first, then = (a, b) if a.first_seen <= b.first_seen else (b, a)
                    kf, kt_ = (sa, sb) if first is a else (sb, sa)
                    if first.rule_id in r["first"] and then.rule_id in r["then"] and gap <= timedelta(hours=r["max_gap_hours"]):
                        for kt in r["shared"]:
                            shared = kf[kt] & kt_[kt]
                            if not shared and kt == "user" and sa["host"] & sb["host"]:
                                shared = wa & wb
                            if shared:
                                link = {"rule": r["id"], "key": f"{kt}:{sorted(shared)[0]}", "gap_minutes": round(gap.total_seconds() / 60, 1), "description": r["description"]}
                                break
                    if link:
                        break
            if link:
                uf.union(i, j)
                basis.append((i, j, {**link, "alerts": [a.alert_id, b.alert_id]}))
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(alerts)):
        groups[uf.find(i)].append(i)
    out = []
    for root, idx in groups.items():
        als = [alerts[i] for i in idx]
        ids = set(idx)
        out.append(IncidentDraft(incident_id_for(dataset_id, als), als, [b for i, j, b in basis if i in ids and j in ids]))
    return sorted(out, key=lambda d: d.first_seen)


# ------------------------------------------------------------------ graph reasoning
def build_entity_graph(index: EventIndex, inventory: dict) -> dict[str, dict[str, list]]:
    """Directly observed entity relationships with timestamps: user–host logons, host/ip connections, client→db/app."""
    ip_host = {a["ip"]: a["hostname"] for a in inventory.get("assets", [])}

    def ent(ip):
        return f"host:{ip_host[ip]}" if ip in ip_host else f"ip:{ip}"

    g: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))

    def add(a, b, t):
        if a and b and a != b:
            g[a][b].append(t)
            g[b][a].append(t)

    for e in index.events:
        t, st = e["timestamp"], e["source_type"]
        if st == "authentication" and e["event_type"] == "auth_success" and e["host_id"]:
            if e["user_id"]:
                add(f"user:{e['user_id']}", f"host:{e['host_id']}", t)
            if e["source_ip"]:
                add(ent(e["source_ip"]), f"host:{e['host_id']}", t)
        elif st == "network" and e["source_ip"] and e["destination_ip"]:
            add(ent(e["source_ip"]), ent(e["destination_ip"]), t)
        elif st == "database" and e["source_ip"] and e["host_id"]:
            add(ent(e["source_ip"]), f"host:{e['host_id']}", t)
        elif st == "endpoint" and attr(e, "remote_source_host") and e["host_id"]:
            add(f"host:{attr(e, 'remote_source_host')}", f"host:{e['host_id']}", t)
    return g


def _opening_tactic(d: IncidentDraft) -> int | None:
    """Tactic index of the incident's earliest alert (ATT&CK tactics are not a strict sequence, so only the
    opening move is compared: a later incident that *starts* earlier in the kill chain looks like a new attack)."""
    first = min(d.alerts, key=lambda a: (a.first_seen, a.alert_id))
    idx = [reference.tactic_index(reference.tactic_of(t)) for t in first.techniques if t in reference.techniques()]
    return min(idx) if idx else None


HOST_ACCESS_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}


@dataclass
class Roles:
    """Actor/target entities of an incident, with first/last times each entity was used in that role."""

    actor_first: dict[str, datetime] = field(default_factory=dict)
    touched_last: dict[str, datetime] = field(default_factory=dict)  # actor or target
    users: dict[str, tuple[datetime, datetime]] = field(default_factory=dict)


def incident_roles(event_ids, index: EventIndex, inventory: dict, ex: Exclusions) -> Roles:
    ip_host = {a["ip"]: a["hostname"] for a in inventory.get("assets", [])}

    def ent(ip):
        return f"host:{ip_host[ip]}" if ip in ip_host else f"ip:{ip}"

    r = Roles()

    def actor(e, t):
        if e:
            r.actor_first[e] = min(r.actor_first.get(e, t), t)
            r.touched_last[e] = max(r.touched_last.get(e, t), t)

    def target(e, t):
        if e:
            r.touched_last[e] = max(r.touched_last.get(e, t), t)

    for eid in event_ids:
        ev = index.by_id.get(eid)
        if not ev:
            continue
        t, st = ev["timestamp"], ev["source_type"]
        # Failed logons do not show control of an account (sprays touch many bystander accounts), so they are excluded.
        if ev["user_id"] and not ex.shared(ev["user_id"]) and ev["event_type"] not in ("auth_failure", "account_lockout"):
            a, b = r.users.get(ev["user_id"], (t, t))
            r.users[ev["user_id"]] = (min(a, t), max(b, t))
        # Only *host access* (logons, remote-admin sessions, remote service creation) makes a host a potential foothold.
        # Using an application on a server or querying a database does not.
        if st == "network":
            actor(ent(ev["source_ip"]) if ev["source_ip"] else None, t)
            if ev["destination_port"] in HOST_ACCESS_PORTS and ev["destination_ip"] and is_internal(ev["destination_ip"]):
                target(ent(ev["destination_ip"]), t)
        elif st == "authentication":
            actor(ent(ev["source_ip"]) if ev["source_ip"] else None, t)
            if ev["event_type"] == "auth_success":
                target(f"host:{ev['host_id']}" if ev["host_id"] else None, t)
        elif st in ("database", "application"):
            actor(ent(ev["source_ip"]) if ev["source_ip"] else None, t)
        elif st == "endpoint":
            actor(f"host:{ev['host_id']}" if ev["host_id"] else None, t)
            if attr(ev, "remote_source_host"):
                actor(f"host:{attr(ev, 'remote_source_host')}", t)
    return r


def graph_merge(drafts: list[IncidentDraft], graph: dict, ex: Exclusions, dataset_id: str, roles_of, cfg: dict | None = None) -> list[IncidentDraft]:
    """Merge incidents that form an attacker progression in the relationship graph:
      * pivot: an entity touched (as actor or target) by the earlier incident acts as a source in the later one
        within `pivot_window_hours`, or
      * account continuity: the same non-shared, non-hub account appears in both within `account_continuity_hours`;
    and the later incident does not move backwards in tactic order. Hubs, shared accounts and common external
    addresses never qualify. `roles_of(draft)` returns its Roles."""
    cfg = (cfg or reference.correlation_config())["graph_reasoning"]
    horizon = timedelta(hours=cfg["horizon_hours"])
    pivot_win = timedelta(hours=cfg["pivot_window_hours"])
    account_win = timedelta(hours=cfg["account_continuity_hours"])
    hub_deg = cfg["hub_degree"]
    drafts = sorted(drafts, key=lambda d: d.first_seen)

    def ok_pivot(e):
        # Pivots are judged by the entity's degree in the observed relationship graph (how many peers it logs on to /
        # connects with), not by how often it appears in events: an application server named in every app audit
        # record is not a hub of host-to-host activity.
        kind, _, v = e.partition(":")
        return len(graph.get(e, {})) <= hub_deg and not (kind == "ip" and v in ex.common_external_ips)

    def ok_user(e):
        return e not in ex.hubs and len(graph.get(e, {})) <= hub_deg

    roles = [roles_of(d) for d in drafts]
    uf = _UF(len(drafts))
    reasons: list[tuple[int, int, dict]] = []
    for i in range(len(drafts)):
        for j in range(i + 1, len(drafts)):
            a, b = drafts[i], drafts[j]
            if b.first_seen - a.last_seen > horizon:
                continue
            ta, tb = _opening_tactic(a), _opening_tactic(b)
            if cfg["require_tactic_progression"] and ta is not None and tb is not None and tb < ta:
                continue
            ra, rb = roles[i], roles[j]
            why = None
            for e, t_act in sorted(rb.actor_first.items(), key=lambda x: x[1]):
                t_touch = ra.touched_last.get(e)
                if t_touch and ok_pivot(e) and timedelta(0) <= t_act - t_touch <= pivot_win:
                    why = {"rule": "graph_pivot", "key": e, "detail": f"{e} was reached in the earlier incident and acts as a source in the later one"}
                    break
            if why is None:
                for u, (fa, la) in ra.users.items():
                    if u in rb.users and ok_user(f"user:{u}") and rb.users[u][0] - la <= account_win:
                        why = {"rule": "graph_account_continuity", "key": f"user:{u}", "detail": f"account {u} is active in both incidents"}
                        break
            if why:
                uf.union(i, j)
                reasons.append((i, j, {**why, "gap_minutes": round(max(0, (b.first_seen - a.last_seen).total_seconds()) / 60, 1),
                                       "alerts": [a.alerts[0].alert_id, b.alerts[0].alert_id]}))
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(drafts)):
        groups[uf.find(i)].append(i)
    out = []
    for idx in groups.values():
        if len(idx) == 1:
            out.append(drafts[idx[0]])
            continue
        als = [a for i in idx for a in drafts[i].alerts]
        ids = set(idx)
        basis = [b for i in idx for b in drafts[i].basis] + [r for i, j, r in reasons if i in ids and j in ids]
        out.append(IncidentDraft(incident_id_for(dataset_id, als), als, basis))
    return sorted(out, key=lambda d: d.first_seen)
