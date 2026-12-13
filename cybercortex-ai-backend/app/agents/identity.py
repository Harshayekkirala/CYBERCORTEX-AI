"""Identity Agent: login failures, unusual successful logins, new user-host associations, privileged activity."""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from app import reference
from app.agents.base import Agent, Finding, IncidentContext, attr, mapping

REMOTE_TYPES = {"network", "remote_interactive"}


class IdentityAgent(Agent):
    name, title, role = "identity", "Identity Agent", "Authentication analysis"
    description = "Analyses login failures, unusual successful logins, new user–host associations and privileged-account activity."
    data_sources = ["Authentication", "Application"]
    capabilities = ["Failure/success sequencing", "User–host baseline comparison", "Change-ticket and helpdesk context", "Service-account schedule checks"]

    def run(self, ctx: IncidentContext) -> list[Finding]:
        out: list[Finding] = []
        start, end = ctx.window(2, 1)
        ents = ctx.entities()
        users = ctx.users
        svc = re.compile(reference.rules_config()["service_account_pattern"])
        incident_events = ctx.events

        # 1) failures followed by success (per account and per source address)
        fails_by_src = defaultdict(list)
        for e in incident_events:
            if e["event_type"] == "auth_failure" and e["source_ip"]:
                fails_by_src[e["source_ip"]].append(e)
        for src, fails in fails_by_src.items():
            later = [x for x in ctx.index.ip(src, fails[0]["timestamp"], end) if x["event_type"] == "auth_success"]
            accounts = sorted({f["user_id"] for f in fails if f["user_id"]})
            if later:
                s = later[0]
                spray = len(accounts) >= 5
                out.append(Finding(self.name, "failures_then_success", f"{len(fails)} failed logons ({len(accounts)} account(s)) from {src}, then {s['user_id']} logged on successfully to {s['host_id']} at {s['timestamp']:%Y-%m-%d %H:%M}.",
                                   [f["event_id"] for f in fails] + [s["event_id"]], [f"ip:{src}", f"user:{s['user_id']}", f"host:{s['host_id']}"],
                                   "failure→success sequencing on shared source address", 85 if spray or len(fails) >= 10 else 70,
                                   "Same source address for the failures and the success; count of failures above the brute-force rule threshold.",
                                   ["A shared NAT or VPN egress could place unrelated users behind one address."],
                                   [mapping("T1110.003" if spray else "T1110.001", "failures across many accounts from one source" if spray else "repeated failures against one account"),
                                    mapping("T1078", "the guessed credential was then used for a valid logon")]))
            elif len(fails) >= 8:
                out.append(Finding(self.name, "failed_logon_burst", f"{len(fails)} failed logons from {src} across {len(accounts)} account(s); no subsequent success observed.",
                                   [f["event_id"] for f in fails], [f"ip:{src}"] + [f"user:{a}" for a in accounts[:5]], "failure counting", 55,
                                   "Failure volume only; no evidence that a credential was obtained.", ["Absence of a success may reflect missing logs."],
                                   [mapping("T1110.001", "repeated authentication failures")]))

        # 2) helpdesk password reset explains failures (benign context)
        for u in ents["users"]:
            resets = [x for x in ctx.index.all(start, end) if x["event_type"] == "password_reset" and attr(x, "object") == f"user:{u}"]
            if resets:
                fails = [x for x in ctx.index.user(u, start, resets[0]["timestamp"]) if x["event_type"] in ("auth_failure", "account_lockout")]
                if fails:
                    out.append(Finding(self.name, "helpdesk_reset_explains_failures", f"Failures for {u} ended in a lockout followed by a helpdesk password reset ({attr(resets[0], 'ticket')}) before the successful logon.",
                                       [x["event_id"] for x in fails] + [resets[0]["event_id"]], [f"user:{u}"], "helpdesk ticket correlation", 80,
                                       "Helpdesk reset for the same account between the failures and the success.",
                                       ["A social-engineered helpdesk reset would look identical; confirm the ticket with the user."], kind="benign_context"))

        # 3) remote access without MFA, with documented exemptions
        for e in incident_events:
            if e["event_type"] == "auth_success" and attr(e, "logon_type") in ("vpn", "portal") and attr(e, "mfa_used") == "no":
                u = e["user_id"]
                if "mfa_exempt" in users.get(u, {}).get("flags", []):
                    out.append(Finding(self.name, "documented_mfa_exemption", f"{u} has a documented MFA exemption in the inventory; the portal logon without MFA is expected for this account.",
                                       [e["event_id"]], [f"user:{u}"], "inventory exemption lookup", 75, "Exemption listed in the identity inventory.",
                                       ["Exemptions increase exposure; review whether it is still required."], kind="benign_context"))
                else:
                    prior_fp = {attr(x, "device_fingerprint") for x in ctx.index.user(u, None, e["timestamp"] - timedelta(seconds=1)) if attr(x, "device_fingerprint")}
                    fp = attr(e, "device_fingerprint")
                    new_fp = bool(fp) and fp not in prior_fp
                    out.append(Finding(self.name, "remote_access_without_mfa", f"{u} reached {e['host_id']} from {e['source_ip']} with no MFA challenge" + (f" using an unregistered device fingerprint ({fp})" if new_fp else "") + ".",
                                       [e["event_id"]], [f"user:{u}", f"ip:{e['source_ip']}", f"host:{e['host_id']}"], "MFA attribute check + device fingerprint history",
                                       75 if new_fp else 60, "No exemption on record" + ("; device fingerprint never seen for this account" if new_fp else ""),
                                       ["MFA status depends on the gateway reporting it correctly."], [mapping("T1133", "external remote-access service used without MFA")]))

        # 4) new user-host associations and unusual workstations (evidence expansion beyond rule alerts)
        for u in ents["users"]:
            if u not in users:
                continue
            history = {x["host_id"] for x in ctx.index.user(u, None, ctx.first_seen - timedelta(seconds=1)) if x["event_type"] == "auth_success"}
            new = [x for x in ctx.index.user(u, start, end) if x["event_type"] == "auth_success" and x["host_id"] and x["host_id"] not in history
                   and attr(x, "logon_type") in REMOTE_TYPES | {"interactive"}]
            seen, uniq = set(), []
            for x in new:
                if x["host_id"] not in seen:
                    seen.add(x["host_id"]); uniq.append(x)
            if len(uniq) >= 2 and ctx.index.start and ctx.first_seen - ctx.index.start > timedelta(hours=24):
                remote = any(attr(x, "logon_type") in REMOTE_TYPES for x in uniq)
                approved = self._change_window(ctx, u, uniq[0]["timestamp"])
                if approved:
                    out.append(Finding(self.name, "approved_maintenance_window", f"{u} logged on to {len(uniq)} new hosts inside approved change {attr(approved, 'ticket')} ({attr(approved, 'object')}).",
                                       [x["event_id"] for x in uniq] + [approved["event_id"]], [f"user:{u}"] + [f"host:{x['host_id']}" for x in uniq],
                                       "change-ticket correlation", 80, "Approved change opened by the same account shortly before the logons.",
                                       ["The ticket scope (hosts) is not machine-checked."], kind="benign_context"))
                else:
                    out.append(Finding(self.name, "new_user_host_associations", f"{u} logged on to {len(uniq)} hosts never used by this account before: {', '.join(x['host_id'] for x in uniq)}.",
                                       [x["event_id"] for x in uniq], [f"user:{u}"] + [f"host:{x['host_id']}" for x in uniq], "per-account host baseline (all prior events)",
                                       75 if len(uniq) >= 3 else 60, f"{len(uniq)} first-time hosts within the incident window; baseline covers {len(history)} previously used hosts.",
                                       ["Short baselines (first days of data) inflate novelty."],
                                       [mapping("T1021", "remote logons to new hosts")] if remote else [mapping("T1078", "valid account used on new hosts")]))
            ws = users[u].get("workstation")
            odd = [x for x in ctx.index.user(u, start, end) if x["event_type"] == "auth_success" and attr(x, "logon_type") == "interactive"
                   and x["host_id"] and x["host_id"] != ws and ctx.assets.get(x["host_id"], {}).get("kind") == "Workstation"]
            if ws and odd:
                owner = ctx.assets.get(odd[0]["host_id"], {}).get("primary_user")
                out.append(Finding(self.name, "logon_from_unusual_workstation", f"{u} logged on interactively at {odd[0]['host_id']}" + (f" (assigned to {owner})" if owner else "") + f" instead of {ws}.",
                                   [x["event_id"] for x in odd], [f"user:{u}", f"host:{odd[0]['host_id']}"], "inventory workstation assignment", 65,
                                   "Workstation assignment from the inventory differs from the logon host.", ["Shared or hot-desk workstations would also trigger this."],
                                   [mapping("T1078", "account used from a workstation it is not assigned to")]))

        # 5) privileged group changes: approved vs unapproved
        for e in ctx.index.all(start, end):
            if e["event_type"] != "group_membership_add" or e["event_id"] not in set(ctx.event_ids) | ctx.supporting_event_ids:
                continue
            member, group = attr(e, "member"), attr(e, "group")
            ticket = next((x for x in ctx.index.all(e["timestamp"] - timedelta(hours=3), e["timestamp"])
                           if x["event_type"] == "change_approved" and member and member in (attr(x, "object") or "")), None)
            if ticket:
                out.append(Finding(self.name, "approved_change", f"Adding {member} to '{group}' is covered by approved change {attr(ticket, 'ticket')}.",
                                   [e["event_id"], ticket["event_id"]], [f"user:{e['user_id']}", f"user:{member}"], "change-ticket correlation", 80,
                                   "Approved change referencing the member was logged before the group change.", ["Ticket content is not verified beyond the member name."],
                                   kind="benign_context"))
            else:
                follow = [x for x in ctx.index.user(member, e["timestamp"], e["timestamp"] + timedelta(hours=4)) if x["event_type"] == "auth_success" and attr(x, "logon_type") in REMOTE_TYPES]
                out.append(Finding(self.name, "unapproved_privileged_change", f"{e['user_id']} added {member} to privileged group '{group}' with no matching approved change" +
                                   (f"; {member} then logged on to {', '.join(sorted({x['host_id'] for x in follow}))}." if follow else "."),
                                   [e["event_id"]] + [x["event_id"] for x in follow], [f"user:{e['user_id']}", f"user:{member}"] + [f"host:{x['host_id']}" for x in follow],
                                   "change-ticket correlation + follow-on logons", 80 if follow else 65, "No change ticket mentioning the member in the preceding 3 hours.",
                                   ["Emergency changes may be ticketed after the fact."],
                                   [mapping("T1098", "privileged group membership added")] + ([mapping("T1078.002", "new privileges used for remote logons")] if follow else [])))

        # 6) bulk exports covered by an approved data request
        for e in incident_events:
            if e["event_type"] == "bulk_export" and attr(e, "ticket"):
                req = next((x for x in ctx.index.all(e["timestamp"] - timedelta(days=2), e["timestamp"])
                            if x["event_type"] == "data_request_approved" and attr(x, "ticket") == attr(e, "ticket")), None)
                if req:
                    out.append(Finding(self.name, "approved_data_request", f"{e['user_id']}'s export of {attr(e, 'records'):,} records references approved request {attr(e, 'ticket')} (approved by {req['user_id']}).",
                                       [e["event_id"], req["event_id"]], [f"user:{e['user_id']}"], "data-request ticket correlation", 80,
                                       "Ticket on the export matches an approval logged beforehand.", ["Approval scope (record count) is not verified."], kind="benign_context"))

        # 7) service accounts: interactive logons and activity outside the documented schedule / host
        for u in ents["users"]:
            info = users.get(u, {})
            if not (info.get("service_account") or svc.match(u)):
                continue
            inter = [x for x in ctx.index.user(u, start, end) if x["event_type"] == "auth_success" and attr(x, "logon_type") in ("interactive", "remote_interactive")]
            if inter:
                out.append(Finding(self.name, "service_account_interactive", f"Service account {u} was used for an interactive logon on {inter[0]['host_id']}.",
                                   [x["event_id"] for x in inter], [f"user:{u}", f"host:{inter[0]['host_id']}"], "logon-type check for service accounts", 75,
                                   "Service accounts should only authenticate non-interactively.", [], [mapping("T1078.002", "privileged service account used interactively")]))
            hours, home = set(info.get("schedule_hours_utc", [])), info.get("runs_on")
            acts = [x for x in ctx.events if x["user_id"] == u and x["source_type"] == "database"]
            if hours and acts:
                bad = [x for x in acts if x["timestamp"].hour not in hours or (home and (attr(x, "enrichment") or {}).get("client_host") not in (home, None))]
                good = [x for x in acts if x not in bad]
                if bad:
                    out.append(Finding(self.name, "off_schedule_service_activity", f"{u} queried {bad[0]['host_id']} at {bad[0]['timestamp']:%H:%M} from {(attr(bad[0], 'enrichment') or {}).get('client_host', bad[0]['source_ip'])}; its documented schedule is {sorted(hours)} UTC on {home}.",
                                       [x["event_id"] for x in bad], [f"user:{u}"], "inventory schedule and host check", 80, "Time and/or client host outside the documented job definition.",
                                       ["Ad-hoc reruns by operators would also appear off-schedule."], [mapping("T1078", "service-account credentials used outside the account's job")]))
                if good and not bad:
                    out.append(Finding(self.name, "in_schedule_service_activity", f"{u} activity matches its documented schedule ({sorted(hours)} UTC) and host ({home}).",
                                       [x["event_id"] for x in good], [f"user:{u}"], "inventory schedule and host check", 75, "Matches the job definition.",
                                       ["Volume is not checked against the schedule."], kind="benign_context"))
        for f in out:
            ctx.post(f)
        if out:
            ctx.note(self.name, f"Posted {len(out)} identity finding(s): " + ", ".join(sorted({f.finding_type for f in out})), [i for f in out for i in f.evidence_event_ids][:6])
        else:
            ctx.note(self.name, "No authentication telemetry in scope for this incident.")
        return out

    @staticmethod
    def _change_window(ctx, user, t):
        for x in ctx.index.user(user, t - timedelta(hours=2), t):
            if x["event_type"] == "change_approved":
                return x
        return None
