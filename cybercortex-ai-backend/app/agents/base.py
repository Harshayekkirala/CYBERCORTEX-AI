"""Agent framework: event index, shared incident context (blackboard) and the structured Finding."""
from __future__ import annotations

import bisect
import hashlib
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

from app import reference
from app.ingest.canonical import event_entities, is_internal


@dataclass
class Finding:
    agent_name: str
    finding_type: str
    summary: str
    evidence_event_ids: list[str]
    affected_entities: list[str]
    rule_or_method: str
    confidence_score: int
    confidence_basis: str
    limitations: list[str] = field(default_factory=list)
    attack_mappings: list[dict] = field(default_factory=list)  # [{"technique": id, "justification": str}]
    kind: str = "suspicious"  # suspicious | benign_context | informational
    expands_evidence: bool = False  # True when the evidence includes events that no rule alerted on
    incident_id: str = ""

    @property
    def finding_id(self) -> str:
        key = f"{self.incident_id}|{self.agent_name}|{self.finding_type}|{'|'.join(sorted(self.evidence_event_ids))}"
        return "FND-" + hashlib.sha1(key.encode()).hexdigest()[:10].upper()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["finding_id"] = self.finding_id
        return d


def mapping(tid: str, why: str) -> dict:
    reference.technique(tid)  # refuse identifiers that are not in the versioned mapping file
    return {"technique": tid, "justification": why}


class EventIndex:
    """In-memory, time-sorted index over a dataset's canonical events (built once per analysis run)."""

    def __init__(self, events: list[dict]):
        self.events = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
        self.by_id = {e["event_id"]: e for e in self.events}
        self.by_user, self.by_host, self.by_ip = defaultdict(list), defaultdict(list), defaultdict(list)
        for e in self.events:
            ents = event_entities(e)
            for u in ents["users"]:
                self.by_user[u].append(e)
            for h in ents["hosts"]:
                self.by_host[h].append(e)
            for ip in ents["ips"]:
                self.by_ip[ip].append(e)
        self._times = {}
        self.start = self.events[0]["timestamp"] if self.events else None
        self.end = self.events[-1]["timestamp"] if self.events else None

    def _slice(self, lst: list[dict], start: datetime | None, end: datetime | None) -> list[dict]:
        key = id(lst)
        times = self._times.get(key)
        if times is None:
            times = self._times[key] = [e["timestamp"] for e in lst]
        lo = 0 if start is None else bisect.bisect_left(times, start)
        hi = len(lst) if end is None else bisect.bisect_right(times, end)
        return lst[lo:hi]

    def user(self, u, start=None, end=None):
        return self._slice(self.by_user.get(u, []), start, end)

    def host(self, h, start=None, end=None):
        return self._slice(self.by_host.get(h, []), start, end)

    def ip(self, i, start=None, end=None):
        return self._slice(self.by_ip.get(i, []), start, end)

    def all(self, start=None, end=None):
        return self._slice(self.events, start, end)


@dataclass
class IncidentContext:
    """Shared blackboard for one incident. Agents read the incident scope and post findings and notes."""

    incident_id: str
    alerts: list  # AlertDraft
    event_ids: list[str]
    index: EventIndex
    inventory: dict
    indicators: list[dict]
    first_seen: datetime
    last_seen: datetime
    correlation_basis: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    supporting_event_ids: set = field(default_factory=set)
    notes: list[dict] = field(default_factory=list)  # messages between agents (shown in the UI as the shared context log)
    triage: dict = field(default_factory=dict)
    investigation: dict = field(default_factory=dict)

    # ------------------------------------------------------------ derived scope
    @property
    def events(self) -> list[dict]:
        return [self.index.by_id[i] for i in self.event_ids if i in self.index.by_id]

    def entities(self) -> dict[str, set]:
        out = {"users": set(), "hosts": set(), "ips": set()}
        for e in self.events:
            for k, v in event_entities(e).items():
                out[k] |= v
        return out

    def window(self, before_h: float = 2, after_h: float = 1) -> tuple[datetime, datetime]:
        return self.first_seen - timedelta(hours=before_h), self.last_seen + timedelta(hours=after_h)

    # ------------------------------------------------------------ inventory helpers
    @property
    def assets(self) -> dict:
        return {a["hostname"]: a for a in self.inventory.get("assets", [])}

    @property
    def users(self) -> dict:
        return {u["user_id"]: u for u in self.inventory.get("users", [])}

    def host_of_ip(self, ip: str | None) -> str | None:
        for a in self.inventory.get("assets", []):
            if a["ip"] == ip:
                return a["hostname"]
        return None

    def entity_of_ip(self, ip: str) -> str:
        h = self.host_of_ip(ip)
        return f"host:{h}" if h else f"ip:{ip}"

    # ------------------------------------------------------------ blackboard writes
    def post(self, f: Finding) -> Finding:
        f.incident_id = self.incident_id
        known = set(self.event_ids)
        extra = [e for e in f.evidence_event_ids if e not in known]
        if extra:
            f.expands_evidence = True
            self.supporting_event_ids |= set(extra)
        if not any(x.finding_id == f.finding_id for x in self.findings):
            self.findings.append(f)
        return f

    def note(self, agent: str, text: str, refs: list[str] | None = None) -> None:
        self.notes.append({"agent": agent, "text": text, "refs": refs or []})

    def findings_of(self, kind: str | None = None, agent: str | None = None) -> list[Finding]:
        return [f for f in self.findings if (kind is None or f.kind == kind) and (agent is None or f.agent_name == agent)]


class Agent:
    name = "agent"
    title = "Agent"
    role = ""
    description = ""
    data_sources: list[str] = []
    capabilities: list[str] = []

    def run(self, ctx: IncidentContext) -> list[Finding]:
        raise NotImplementedError


def attr(e: dict, k: str, default=None):
    return (e.get("observed_attributes") or {}).get(k, default)


def enr(e: dict, k: str):
    return (attr(e, "enrichment") or {}).get(k)


def external(ip: str | None) -> bool:
    return bool(ip) and not is_internal(ip)


def fmt_gb(n: float) -> str:
    return f"{n / 1e9:.2f} GB" if n >= 1e8 else f"{n / 1e6:.1f} MB"
