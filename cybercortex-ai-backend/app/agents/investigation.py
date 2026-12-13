"""Investigation Agent: structured narrative, evidence-supported stages, missing evidence, defensive next steps."""
from __future__ import annotations

from app import reference
from app.agents.base import Agent, Finding, IncidentContext
from app.paths.attack_path import build_attack_path

CATEGORY_RULES = [
    (lambda t, k: bool({"T1486", "T1490"} & t), "Ransomware"),
    (lambda t, k: "Exfiltration" in k, "Data exfiltration"),
    (lambda t, k: "Credential Access" in k and "Lateral Movement" in k, "Credential compromise"),
    (lambda t, k: "Lateral Movement" in k, "Lateral movement"),
    (lambda t, k: bool({"T1098", "T1078.002"} & t), "Privilege misuse"),
    (lambda t, k: any(x.startswith("T1110") for x in t), "Brute force"),
    (lambda t, k: "T1003.001" in t, "Credential compromise"),
    (lambda t, k: "T1046" in t, "Network scanning"),
    (lambda t, k: "Collection" in k, "Sensitive data access"),
    (lambda t, k: bool({"T1133", "T1078"} & t), "Suspicious access"),
]

RECS = {
    "Initial Access": ("Immediate", "Confirm with {users} whether the remote session(s) from {ips} were theirs and review every session from those addresses.",
                       "Entry point of the observed activity."),
    "Credential Access": ("Immediate", "Treat credentials used or cached on {hosts} as exposed; plan resets for {users} and any account with sessions there.",
                          "Credential-access behaviour observed."),
    "Discovery": ("Short-term", "Review directory and service queries made by {users} from {hosts} to scope what was enumerated.", "Reconnaissance precedes targeting."),
    "Lateral Movement": ("Immediate", "Review logons and SMB/RDP sessions by {users} to {hosts} and confirm whether each was authorised.", "Movement between hosts observed."),
    "Execution": ("Short-term", "Collect the process tree and binaries involved on {hosts} for analysis; check for persistence such as new services.", "Suspicious execution observed."),
    "Persistence": ("Short-term", "Review group-membership and account changes made by {users}; revert unauthorised changes through the change process.", "Persistence mechanism observed."),
    "Privilege Escalation": ("Immediate", "Review privileged sessions by {users} on {hosts} and validate them against approved changes.", "Privileged access used."),
    "Collection": ("Immediate", "Ask the data owners of {hosts} whether the volume read by {users} was expected; preserve database audit logs.", "Bulk access to sensitive data."),
    "Exfiltration": ("Immediate", "Review all egress from {hosts} to {ips}; preserve flow and proxy logs for the transfer window.", "Large transfer to an unknown destination."),
    "Impact": ("Immediate", "Decide on isolation of {hosts} (analyst decision; CyberCortex never acts automatically) and verify offline backup integrity before any restore.",
               "Impact-stage behaviour observed."),
}
LONG_TERM = {
    "T1133": ("Enforce MFA on remote-access gateways for every account; review documented exemptions.", "Initial access relied on a session without MFA."),
    "T1021.002": ("Restrict shared helpdesk/admin accounts from server-to-server logons (account tiering).", "Admin shares were reachable with a shared account."),
    "T1110.003": ("Add password-spray detection and conditional access on the VPN.", "Many accounts were attempted from one source."),
    "T1213": ("Introduce per-account query-volume limits and alerts on sensitive tables.", "Bulk reads were possible without a control."),
}


class InvestigationAgent(Agent):
    name, title, role = "investigation", "Investigation Agent", "Evidence synthesis"
    description = "Builds the time-ordered attack path, a structured narrative with cited events, the evidence that is missing, and defensive investigation steps."
    data_sources = ["Authentication", "Network", "Endpoint", "Application", "Database"]
    capabilities = ["Attack-path reconstruction", "Narrative with citations", "Missing-evidence analysis", "Defensive recommendations"]

    def run(self, ctx: IncidentContext) -> list[Finding]:
        path = build_attack_path(ctx)
        stages = path["stages"]
        techs = {t for s in stages for t in s["mitre"]} | set(ctx.triage.get("techniques", []))
        tactics = [s["tactic"] for s in stages]
        category = next((c for rule, c in CATEGORY_RULES if rule(techs, set(tactics))), "Suspicious activity")
        hosts = sorted({h for s in stages for h in s["assets"]})
        users = sorted({u for s in stages for u in s["entities"]["users"]})
        ips = sorted({i for s in stages for i in s["entities"]["ips"] if not i.startswith("10.")})
        if stages:
            first, last = stages[0], stages[-1]
            title = f"{category}: {first['tactic']} → {last['tactic']} across {len(hosts)} host(s)" if len(stages) > 1 else f"{category}: {first['label']} on {', '.join(first['assets'][:2]) or 'unknown host'}"
        else:
            title = f"{category}: correlated alerts without mapped stages"
        observations = [{"text": f"[{s['timestamp']:%Y-%m-%d %H:%M}] {s['tactic']} ({', '.join(s['mitre'])}): {s['description']}", "event_ids": s["evidence"][:8]} for s in stages]
        inferences = [{"text": t["reasoning"], "basis": t["basis"], "from": t["from"], "to": t["to"]} for t in path["transitions"]]
        inferences += [{"text": f"Alerts joined by {c['rule']} ({c.get('key', '')}).", "basis": "inferred", "event_ids": []} for c in ctx.correlation_basis[:6]]
        missing = [m for s in stages for m in s["missing_evidence"]] + path["limitations"]
        missing += [n["text"] for n in ctx.notes if "No endpoint telemetry" in n["text"] or "No network telemetry" in n["text"] or "No authentication telemetry" in n["text"]]
        recs, seen = [], set()
        fill = {"users": ", ".join(users[:4]) or "the accounts involved", "hosts": ", ".join(hosts[:5]) or "the affected hosts", "ips": ", ".join(ips[:4]) or "the external addresses involved"}
        for t in sorted(set(tactics), key=reference.tactic_index):
            if t in RECS and t not in seen:
                seen.add(t)
                pr, action, why = RECS[t]
                recs.append({"priority": pr, "action": action.format(**fill), "rationale": why})
        for t, (action, why) in LONG_TERM.items():
            if t in techs:
                recs.append({"priority": "Long-term", "action": action, "rationale": why})
        if ctx.triage.get("suppressed"):
            recs = [{"priority": "Long-term", "action": "Review the benign-context sources (tickets, allow-lists, schedules) periodically so suppression stays justified.",
                     "rationale": ctx.triage.get("suppression_reason") or ""}]
        span_h = (ctx.last_seen - ctx.first_seen).total_seconds() / 3600
        narrative = (f"{len(stages)} evidence-supported stage(s) over {span_h:.1f} h involving {len(hosts)} host(s) and {len(users)} account(s). "
                     + (" Sequence: " + " → ".join(tactics) + "." if tactics else "")
                     + f" {sum(1 for t in path['transitions'] if t['basis'] == 'observed')} transition(s) are supported by shared entities or direct connections;"
                     + f" {sum(1 for t in path['transitions'] if t['basis'] == 'inferred')} rely on correlation rules only.")
        ctx.investigation = {"category": category, "title": title, "path": path, "observations": observations, "inferences": inferences,
                             "missing_evidence": list(dict.fromkeys(missing)), "recommendations": recs, "narrative": narrative}
        evidence = [e for s in stages for e in s["evidence"][:5]]
        f = Finding(self.name, "incident_narrative", narrative, evidence or [a.event_ids[0] for a in ctx.alerts][:5],
                    [f"host:{h}" for h in hosts[:6]] + [f"user:{u}" for u in users[:4]], "time-ordered stage reconstruction + templates",
                    min(95, 50 + 5 * len(stages)), "Increases with the number of evidence-supported stages; transitions relying only on correlation are listed as inferences.",
                    list(dict.fromkeys(missing))[:6], [], kind="informational")
        ctx.post(f)
        ctx.note(self.name, f"Path: {' → '.join(tactics) or 'no mapped stages'}; {len(path['hypotheses'])} topology-based hypothesis(es).", evidence[:6])
        return [f]
