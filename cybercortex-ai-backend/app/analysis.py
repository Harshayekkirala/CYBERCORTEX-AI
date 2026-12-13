"""End-to-end analysis pipeline, usable with or without the database.

Modes (used by the API and by the research evaluation):
  rules        A  every rule alert is its own incident prediction (no correlation, no agents)
  correlation  B  correlation rules only (no agent fusion, no graph reasoning)
  full         C  correlation -> six agents (fusion, benign-context suppression, evidence expansion)
                  -> graph reasoning over non-suppressed incidents -> agents re-run on merged incidents
  no_graph        C without graph reasoning (ablation)
  no_fusion       C without agent fusion: graph reasoning applied to B incidents (ablation)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from app.agents.base import EventIndex, IncidentContext
from app.agents.coordinator import ALL_AGENTS, CoordinatorResult, run_agents
from app.correlate.engine import IncidentDraft, build_entity_graph, compute_exclusions, correlate, graph_merge, incident_id_for, incident_roles
from app.detect.rules import AlertDraft, RuleEngine
from app.paths.attack_path import build_attack_path

MODES = ("rules", "correlation", "full", "no_graph", "no_fusion")
SEV_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


@dataclass
class AnalysedIncident:
    draft: IncidentDraft
    ctx: IncidentContext
    runs: CoordinatorResult | None = None

    @property
    def incident_id(self) -> str:
        return self.draft.incident_id

    @property
    def suppressed(self) -> bool:
        return bool(self.ctx.triage.get("suppressed"))

    @property
    def all_event_ids(self) -> list[str]:
        return list(dict.fromkeys(self.draft.event_ids + sorted(self.ctx.supporting_event_ids)))

    @property
    def severity(self) -> str:
        if self.ctx.triage:
            return self.ctx.triage["severity"]
        return max((a.severity for a in self.draft.alerts), key=lambda s: SEV_RANK[s])


@dataclass
class AnalysisResult:
    mode: str
    alerts: list[AlertDraft]
    incidents: list[AnalysedIncident]
    timings: dict = field(default_factory=dict)

    @property
    def predicted(self) -> list[AnalysedIncident]:
        """Incidents counted as positive predictions (suppressed incidents are negatives)."""
        return [i for i in self.incidents if not i.suppressed]


def _context(d: IncidentDraft, index: EventIndex, inventory: dict, indicators: list[dict]) -> IncidentContext:
    return IncidentContext(d.incident_id, d.alerts, d.event_ids, index, inventory, indicators, d.first_seen, d.last_seen, list(d.basis))


def analyze(events: list[dict], dataset_id: str, inventory: dict | None = None, indicators: list[dict] | None = None,
            mode: str = "full", index: EventIndex | None = None, rules_config: dict | None = None) -> AnalysisResult:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    inventory, indicators = inventory or {}, indicators or []
    t = {}
    t0 = time.perf_counter()
    index = index or EventIndex(events)
    t["index_s"] = time.perf_counter() - t0
    t1 = time.perf_counter()
    alerts = RuleEngine(rules_config).run(index.events)
    t["rules_s"] = time.perf_counter() - t1

    if mode == "rules":
        incs = []
        for a in alerts:
            d = IncidentDraft(incident_id_for(dataset_id, [a]), [a])
            ctx = _context(d, index, inventory, indicators)
            ctx.investigation = {"path": build_attack_path(ctx)}
            incs.append(AnalysedIncident(d, ctx))
        t["total_s"] = time.perf_counter() - t0
        return AnalysisResult(mode, alerts, incs, t)

    t2 = time.perf_counter()
    ex = compute_exclusions(index)
    drafts = correlate(alerts, index, dataset_id, ex=ex)
    t["correlation_s"] = time.perf_counter() - t2

    if mode in ("correlation", "no_fusion"):
        if mode == "no_fusion":
            t3 = time.perf_counter()
            graph = build_entity_graph(index, inventory)
            drafts = graph_merge(drafts, graph, ex, dataset_id, lambda d: incident_roles(d.event_ids, index, inventory, ex))
            t["graph_s"] = time.perf_counter() - t3
        incs = []
        for d in drafts:
            ctx = _context(d, index, inventory, indicators)
            ctx.investigation = {"path": build_attack_path(ctx)}
            incs.append(AnalysedIncident(d, ctx))
        t["total_s"] = time.perf_counter() - t0
        return AnalysisResult(mode, alerts, incs, t)

    # full / no_graph
    t3 = time.perf_counter()
    analysed = []
    for d in drafts:
        ctx = _context(d, index, inventory, indicators)
        runs = run_agents(ctx, ALL_AGENTS)
        analysed.append(AnalysedIncident(d, ctx, runs))
    t["agents_s"] = time.perf_counter() - t3
    if mode == "full":
        t4 = time.perf_counter()
        graph = build_entity_graph(index, inventory)
        active = [a for a in analysed if not a.suppressed]
        by_id = {a.incident_id: a for a in active}
        merged = graph_merge([a.draft for a in active], graph, ex, dataset_id,
                             lambda d: incident_roles(list(d.event_ids) + sorted(by_id[d.incident_id].ctx.supporting_event_ids), index, inventory, ex))
        t["graph_s"] = time.perf_counter() - t4
        t5 = time.perf_counter()
        final = [a for a in analysed if a.suppressed]
        for d in merged:
            if d.incident_id in by_id and len(d.alerts) == len(by_id[d.incident_id].draft.alerts):
                final.append(by_id[d.incident_id])
                continue
            ctx = _context(d, index, inventory, indicators)
            final.append(AnalysedIncident(d, ctx, run_agents(ctx, ALL_AGENTS)))
        t["agents_rerun_s"] = time.perf_counter() - t5
        analysed = sorted(final, key=lambda a: a.draft.first_seen)
    t["total_s"] = time.perf_counter() - t0
    return AnalysisResult(mode, alerts, analysed, t)
