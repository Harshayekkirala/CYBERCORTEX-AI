"""Network Agent: scanning, unusual connections, outbound volume and suspicious connection sequences."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from statistics import median

from app.agents.base import Agent, Finding, IncidentContext, attr, external, fmt_gb, mapping
from app.ingest.canonical import is_internal

LATERAL_PORTS = {445: ("T1021.002", "SMB/admin shares"), 3389: ("T1021.001", "RDP")}


class NetworkAgent(Agent):
    name, title, role = "network", "Network Agent", "Traffic analysis"
    description = "Investigates scanning, unusual internal connections, outbound volume against host baselines and first-seen destinations."
    data_sources = ["Network"]
    capabilities = ["Scan characterisation", "Egress baseline comparison", "First-seen destination checks", "Internal connection novelty"]

    def run(self, ctx: IncidentContext) -> list[Finding]:
        out: list[Finding] = []
        start, end = ctx.window(1, 2)
        ents = ctx.entities()
        known_ext = ctx.inventory.get("known_external_destinations", {})
        scanners = set(ctx.inventory.get("authorized_scanners", []))
        flows_in_scope = [e for e in ctx.events if e["source_type"] == "network"]
        src_ips = {e["source_ip"] for e in flows_in_scope if e["source_ip"]}
        for h in ents["hosts"]:
            ip = ctx.assets.get(h, {}).get("ip")
            if ip:
                src_ips.add(ip)

        # 1) scanning characterisation
        for src in sorted(src_ips):
            flows = [x for x in ctx.index.ip(src, start, end) if x["source_type"] == "network" and x["source_ip"] == src]
            pairs = {(x["destination_ip"], x["destination_port"]) for x in flows}
            ports = {x["destination_port"] for x in flows}
            if len(pairs) >= 25 and len(ports) >= 10:
                host = ctx.host_of_ip(src)
                tiny = sum(1 for x in flows if (attr(x, "bytes_out") or 0) <= 100) / max(1, len(flows))
                if host in scanners:
                    out.append(Finding(self.name, "authorized_scanner", f"{host} ({src}) probed {len(pairs)} host:port pairs; it is the inventory's authorised vulnerability scanner.",
                                       [x["event_id"] for x in flows[:200]], [f"host:{host}"], "authorised-scanner inventory lookup", 85,
                                       "Source is listed as an authorised scanner.", ["A compromised scanner would look the same; confirm the scan schedule."], kind="benign_context"))
                else:
                    out.append(Finding(self.name, "network_scan", f"{src} probed {len(pairs)} host:port pairs across {len(ports)} ports; {tiny:.0%} of flows carried ≤100 bytes.",
                                       [x["event_id"] for x in flows[:200]], [ctx.entity_of_ip(src)], "distinct target/port counting", 75,
                                       "Breadth of targets with near-empty flows is characteristic of service discovery.", [],
                                       [mapping("T1046", "probing many ports and hosts")]))

        # 2) outbound volume vs baseline, first-seen destinations, allow-list
        for src in sorted(src_ips):
            ext = [x for x in ctx.index.ip(src, start, end) if x["source_type"] == "network" and x["source_ip"] == src and external(x["destination_ip"])]
            by_dst = defaultdict(list)
            for x in ext:
                by_dst[x["destination_ip"]].append(x)
            for dst, flows in by_dst.items():
                total = sum(attr(x, "bytes_out") or 0 for x in flows)
                if total < 50_000_000:
                    continue
                host = ctx.host_of_ip(src) or src
                if dst in known_ext:
                    out.append(Finding(self.name, "allowlisted_destination", f"{fmt_gb(total)} from {host} to {dst}, an allow-listed destination ({known_ext[dst]}).",
                                       [x["event_id"] for x in flows], [f"host:{host}", f"ip:{dst}"], "inventory allow-list lookup", 80,
                                       "Destination is a contracted/known service in the inventory.", ["Allow-listed services can still be abused for exfiltration."], kind="benign_context"))
                    continue
                prior = [x for x in ctx.index.ip(dst, None, flows[0]["timestamp"] - timedelta(seconds=1)) if x["source_type"] == "network"]
                daily = defaultdict(int)
                for x in ctx.index.ip(src, None, start):
                    if x["source_type"] == "network" and x["source_ip"] == src and external(x["destination_ip"]):
                        daily[x["timestamp"].date()] += attr(x, "bytes_out") or 0
                base = median(daily.values()) if daily else 0
                ratio = total / base if base else float("inf")
                out.append(Finding(self.name, "large_transfer_unknown_destination",
                                   f"{fmt_gb(total)} sent from {host} to {dst} in {len(flows)} flow(s); destination {'first seen in this window' if not prior else 'seen before'}; "
                                   + (f"{ratio:.0f}× the host's median daily egress ({fmt_gb(base)})." if base else "no prior egress baseline for this host."),
                                   [x["event_id"] for x in flows], [f"host:{host}", f"ip:{dst}"], "egress baseline + first-seen destination", 85 if not prior else 70,
                                   "Volume relative to the host's own history and novelty of the destination.",
                                   ["Encrypted payloads: content is not observable.", "Baseline is short in a 7-day dataset."],
                                   [mapping("T1048", "large transfer to an unknown external address")]))

        # 3) internal lateral connections (new host pairs vs history)
        for src in sorted(src_ips):
            if not is_internal(src):
                continue
            conns = [x for x in ctx.index.ip(src, start, end) if x["source_type"] == "network" and x["source_ip"] == src
                     and is_internal(x["destination_ip"]) and x["destination_port"] in LATERAL_PORTS]
            hist = {(x["destination_ip"], x["destination_port"]) for x in ctx.index.ip(src, None, start) if x["source_type"] == "network" and x["source_ip"] == src}
            new = [x for x in conns if (x["destination_ip"], x["destination_port"]) not in hist]
            targets = sorted({ctx.host_of_ip(x["destination_ip"]) or x["destination_ip"] for x in new})
            if len(targets) >= 2 and ctx.host_of_ip(src) not in scanners:
                change = self._approved_change_from(ctx, src, new[0]["timestamp"])
                if change:
                    out.append(Finding(self.name, "connections_during_approved_change", f"First-time connections from {ctx.host_of_ip(src) or src} to {', '.join(targets)} fall inside approved change {attr(change, 'ticket')} opened by {change['user_id']}.",
                                       [x["event_id"] for x in new] + [change["event_id"]], [ctx.entity_of_ip(src)] + [f"host:{t}" for t in targets], "change-ticket correlation", 75,
                                       "An account that logged on to the source host opened an approved change shortly before.", ["Ticket scope (hosts) is not machine-checked."], kind="benign_context"))
                    continue
                port = new[0]["destination_port"]
                tid, label = LATERAL_PORTS[port]
                out.append(Finding(self.name, "new_internal_connections", f"{ctx.host_of_ip(src) or src} opened first-time {label} connections to {len(targets)} hosts: {', '.join(targets)}.",
                                   [x["event_id"] for x in new], [ctx.entity_of_ip(src)] + [f"host:{t}" for t in targets], "source/destination pair novelty", 75,
                                   "Pairs never seen before the incident window.", ["Administrative tooling and patching create similar patterns."],
                                   [mapping(tid, f"remote service ({label}) connections to several internal hosts")]))
        if not flows_in_scope and not out:
            ctx.note(self.name, "No network telemetry linked to this incident; checked flows for incident hosts in the window.")
        else:
            ctx.note(self.name, f"Posted {len(out)} network finding(s).", [i for f in out for i in f.evidence_event_ids][:6])
        for f in out:
            ctx.post(f)
        return out

    @staticmethod
    def _approved_change_from(ctx, src_ip, t):
        """Approved change opened (within 2 h) by an account that authenticated from src_ip."""
        admins = {x["user_id"] for x in ctx.index.ip(src_ip, t - timedelta(hours=3), t + timedelta(minutes=30))
                  if x["source_type"] == "authentication" and x["source_ip"] == src_ip and x["user_id"]}
        for u in admins:
            for x in ctx.index.user(u, t - timedelta(hours=2), t):
                if x["event_type"] == "change_approved":
                    return x
        return None
