"""Coordinator: runs the six agents over one shared incident context and records each run."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.agents.base import Agent, IncidentContext
from app.agents.endpoint import EndpointAgent
from app.agents.identity import IdentityAgent
from app.agents.intel import ThreatIntelAgent
from app.agents.investigation import InvestigationAgent
from app.agents.network import NetworkAgent
from app.agents.triage import TriageAgent

# Specialist agents read the shared scope independently; triage then fuses their findings; investigation
# builds the narrative from the fused context. Order matters only for the last two.
SPECIALISTS: list[Agent] = [IdentityAgent(), NetworkAgent(), EndpointAgent(), ThreatIntelAgent()]
FUSION: list[Agent] = [TriageAgent(), InvestigationAgent()]
ALL_AGENTS: list[Agent] = SPECIALISTS + FUSION


@dataclass
class AgentRunRecord:
    agent_name: str
    status: str
    started_at: datetime
    finished_at: datetime
    duration_ms: float
    inputs: dict
    outputs: dict
    error: str | None = None


@dataclass
class CoordinatorResult:
    runs: list[AgentRunRecord] = field(default_factory=list)


def run_agents(ctx: IncidentContext, agents: list[Agent] | None = None) -> CoordinatorResult:
    res = CoordinatorResult()
    for agent in agents or ALL_AGENTS:
        started = datetime.now(timezone.utc)
        t0 = time.perf_counter()
        before = len(ctx.findings)
        inputs = {"incident_id": ctx.incident_id, "alert_ids": [a.alert_id for a in ctx.alerts], "event_count": len(ctx.event_ids),
                  "supporting_event_count": len(ctx.supporting_event_ids), "prior_findings": before}
        try:
            agent.run(ctx)
            status, err = "Completed", None
        except Exception as e:  # an agent failure must not stop the others; it is recorded and shown
            status, err = "Failed", f"{type(e).__name__}: {e}"
            ctx.note(agent.name, f"Agent failed: {err}")
        new = ctx.findings[before:]
        res.runs.append(AgentRunRecord(agent.name, status, started, datetime.now(timezone.utc), round((time.perf_counter() - t0) * 1000, 2), inputs,
                                       {"finding_ids": [f.finding_id for f in new], "finding_types": [f.finding_type for f in new],
                                        "suspicious": sum(f.kind == "suspicious" for f in new), "benign_context": sum(f.kind == "benign_context" for f in new)}, err))
    return res
