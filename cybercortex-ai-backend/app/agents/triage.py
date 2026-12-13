"""Triage Agent: combines findings, explains severity through explicit scoring factors, and suppresses incidents
whose every alert is explained by documented benign context.

Scores are a documented heuristic, not a calibrated probability. Weights and tier mappings are fixed here so
the explanation can show exactly how the number was produced.
"""
from __future__ import annotations

import re

from app import reference
from app.agents.base import Agent, Finding, IncidentContext, attr, external

TIER = {"Tier 0": 10, "Tier 1": 8, "Tier 2": 5, "Tier 3": 3}
TACTIC_DEPTH = {"Reconnaissance": 2, "Initial Access": 4, "Execution": 5, "Persistence": 5, "Privilege Escalation": 6, "Defense Evasion": 5,
                "Credential Access": 7, "Discovery": 4, "Lateral Movement": 7, "Collection": 7, "Command and Control": 6, "Exfiltration": 9, "Impact": 10}
WEIGHTS = {"Asset criticality": 0.20, "Attack-stage depth": 0.20, "Stage breadth": 0.15, "Privilege level": 0.10,
           "Data exposure": 0.15, "Corroboration": 0.10, "Threat-intel match": 0.10}


SEV_ORDER = ["Low", "Medium", "High", "Critical"]


def severity_of(score: float) -> str:
    return "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 40 else "Low"


class TriageAgent(Agent):
    name, title, role = "triage", "Triage Agent", "Prioritisation"
    description = "Combines all findings into a risk score with explicit factors, sets severity and priority, and suppresses incidents fully explained by documented benign context."
    data_sources = ["Authentication", "Network", "Endpoint", "Application", "Database"]
    capabilities = ["Weighted factor scoring", "Benign-context suppression", "Priority assignment"]

    def run(self, ctx: IncidentContext) -> list[Finding]:
        by_id = ctx.index.by_id
        benign = ctx.findings_of("benign_context")
        explained_events = {e for f in benign for e in f.evidence_event_ids}

        def explained(ids):
            ids = [i for i in ids if i in by_id]
            return bool(ids) and sum(i in explained_events for i in ids) / len(ids) >= 0.5

        alerts_explained = [a for a in ctx.alerts if explained(a.event_ids)]
        suspicious = [f for f in ctx.findings_of("suspicious") if not explained(f.evidence_event_ids)]
        explained_frac = len(alerts_explained) / max(1, len(ctx.alerts))

        # ---- factors (0-10)
        ents = ctx.entities()
        for f in suspicious:
            for e in f.affected_entities:
                kind, _, val = e.partition(":")
                if kind == "host":
                    ents["hosts"].add(val)
                elif kind == "user":
                    ents["users"].add(val)
        tiers = [(TIER.get(ctx.assets.get(h, {}).get("criticality"), 4), h) for h in ents["hosts"]]
        crit, crit_host = max(tiers) if tiers else (4, None)
        techs = {t for a in ctx.alerts if a not in alerts_explained for t in a.techniques} | {m["technique"] for f in suspicious for m in f.attack_mappings}
        tactics = {reference.tactic_of(t) for t in techs if t in reference.techniques()}
        depth = max((TACTIC_DEPTH.get(t, 3) for t in tactics), default=1)
        breadth = min(10, 2 * len(tactics))
        users = ctx.users
        svc = re.compile(reference.rules_config()["service_account_pattern"])
        priv_accts = sorted(u for u in ents["users"] if users.get(u, {}).get("privileged") or svc.match(u) or u.startswith("adm") or u == "admin.helpdesk")
        priv = 8 if priv_accts else 3
        egress = sum(attr(by_id[e], "bytes_out") or 0 for f in suspicious if f.finding_type == "large_transfer_unknown_destination"
                     for e in f.evidence_event_ids if e in by_id and external(by_id[e]["destination_ip"]))
        rows = max((attr(e, "rows") or 0 for e in ctx.events if e["source_type"] == "database" and (attr(e, "enrichment") or {}).get("table_sensitive")), default=0)
        exposure = 10 if egress >= 1e9 else 8 if egress >= 1e8 else 7 if rows >= 50_000 else 4 if rows >= 5_000 else 1
        agents = {f.agent_name for f in suspicious}
        sources = {by_id[e]["source_type"] for f in suspicious for e in f.evidence_event_ids if e in by_id} | {by_id[e]["source_type"] for e in ctx.event_ids if e in by_id}
        corro = min(10, 2 * len(agents) + len(sources))
        intel = [f for f in ctx.findings if f.finding_type == "indicator_match"]
        intel_score = min(10, max((f.confidence_score / 10 for f in intel), default=0))
        factors = [
            ("Asset criticality", crit, f"Highest-tier asset involved: {crit_host} ({ctx.assets.get(crit_host, {}).get('criticality', 'unknown tier')})" if crit_host else "No inventory asset identified"),
            ("Attack-stage depth", depth, f"Deepest tactic reached: {max(tactics, key=lambda t: TACTIC_DEPTH.get(t, 0)) if tactics else 'none'}"),
            ("Stage breadth", breadth, f"{len(tactics)} distinct ATT&CK tactic(s): {', '.join(sorted(tactics, key=reference.tactic_index)) or 'none'}"),
            ("Privilege level", priv, f"Privileged/service/shared accounts: {', '.join(priv_accts)}" if priv_accts else "Standard user accounts only"),
            ("Data exposure", exposure, (f"{egress / 1e9:.2f} GB to non-allow-listed external addresses" if egress else f"Largest sensitive-table read: {rows:,} rows" if rows else "No data-access or egress evidence")),
            ("Corroboration", corro, f"{len(agents)} agent(s) with unexplained suspicious findings across {len(sources)} log source(s)"),
            ("Threat-intel match", round(intel_score, 1), f"{len(intel)} indicator match(es)" + (" (demonstration feed)" if any('Demonstration' in ' '.join(f.limitations) for f in intel) else "")),
        ]
        raw = sum(WEIGHTS[n] * s for n, s, _ in factors) * 10
        benign_penalty = 0.8 * explained_frac if not suspicious else 0.3 * explained_frac
        score = round(raw * (1 - benign_penalty))
        suppressed = bool(ctx.alerts) and len(alerts_explained) == len(ctx.alerts) and not suspicious
        conf = min(95, 45 + 8 * len(agents) + 4 * len(sources) + (5 if intel else 0)) - (20 if explained_frac > 0.5 else 0)
        sev = "Low" if suppressed else severity_of(score)
        floor = None
        if not suppressed and tactics & {"Impact", "Exfiltration"} and SEV_ORDER.index(sev) < SEV_ORDER.index("High"):
            floor, sev = sev, "High"  # documented floor: unexplained impact/exfiltration behaviour is never below High
        priority = {"Critical": "P1", "High": "P2", "Medium": "P3", "Low": "P4"}[sev]
        reason = None
        if suppressed:
            reason = "All alerts are explained by documented benign context: " + "; ".join(sorted({f.finding_type.replace('_', ' ') for f in benign}))
        ctx.triage = {"risk_score": score, "severity": sev, "priority": priority, "confidence": max(20, conf), "suppressed": suppressed,
                      "suppression_reason": reason, "explained_alert_fraction": round(explained_frac, 2),
                      "severity_floor_applied": f"raised from {floor} because impact/exfiltration behaviour is unexplained" if floor else None,
                      "factors": [{"name": n, "score": round(s, 1), "weight": WEIGHTS[n], "detail": d} for n, s, d in factors],
                      "method": "weighted factor sum ×10, reduced by the share of alerts explained by benign context (documented heuristic, not calibrated)",
                      "tactics": sorted(tactics, key=reference.tactic_index), "techniques": sorted(techs)}
        summary = (f"Suppressed: {reason}." if suppressed else
                   f"Risk {score}/100 → {sev} ({priority}). Main drivers: " + ", ".join(f"{n.lower()} {s:.0f}/10" for n, s, _ in sorted(factors, key=lambda x: -WEIGHTS[x[0]] * x[1])[:3]) + ".")
        f = Finding(self.name, "triage_assessment", summary, [i for a in ctx.alerts for i in a.event_ids][:40],
                    [f"host:{crit_host}"] if crit_host else [], "weighted factor scoring (see factors)", ctx.triage["confidence"],
                    "Heuristic: more independent agents and log sources with unexplained suspicious findings increase confidence; benign explanations reduce it.",
                    ["Weights are fixed by design, not learned or calibrated."] + ([f"{len(alerts_explained)} of {len(ctx.alerts)} alert(s) explained by benign context."] if alerts_explained else []),
                    kind="informational")
        ctx.post(f)
        ctx.note(self.name, summary)
        return [f]
