"""Individual alert rules (baseline A).

Every rule reads only canonical event fields (plus explicit enrichment). No rule reads ground-truth labels,
the inventory's context lists, or another rule's output. Thresholds come from data/reference/detection_rules.json.
Rules process events in timestamp order; `detected_at` is the time of the event that crossed the threshold,
which is what a streaming deployment would have seen.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app import reference
from app.ingest.canonical import event_entities, is_internal

CATEGORY = {
    "auth": "Suspicious authentication", "brute": "Brute-force login attempts", "cred": "Credential compromise",
    "priv": "Privilege escalation", "lateral": "Lateral movement", "net": "Unusual network connections",
    "endpoint": "Suspicious endpoint activity", "exfil": "Potential data exfiltration", "ransom": "Ransomware-related behavior",
}


@dataclass
class AlertDraft:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    techniques: list[str]
    event_ids: list[str]
    first_seen: datetime
    last_seen: datetime
    detected_at: datetime
    description: str
    confidence: int
    entities: dict = field(default_factory=dict)

    @property
    def alert_id(self) -> str:
        return "ALR-" + hashlib.sha1(f"{self.rule_id}|{'|'.join(sorted(self.event_ids))}".encode()).hexdigest()[:10].upper()


RULE_META = {
    # rule id: (name, category, severity, techniques, confidence heuristic)
    "AUTH-FAIL-BURST": ("Failed-login burst against one account", CATEGORY["brute"], "Medium", ["T1110.001"], 60),
    "AUTH-SPRAY": ("Failures across many accounts from one source", CATEGORY["brute"], "High", ["T1110.003"], 75),
    "AUTH-SUCCESS-AFTER-FAIL": ("Successful login after repeated failures", CATEGORY["cred"], "High", ["T1078"], 70),
    "AUTH-REMOTE-NO-MFA": ("Remote access without MFA", CATEGORY["auth"], "Medium", ["T1133"], 50),
    "AUTH-NEW-HOSTS": ("Account logs on to several hosts it has never used", CATEGORY["lateral"], "High", ["T1021"], 60),
    "AUTH-PRIV-GROUP-ADD": ("Member added to a privileged group", CATEGORY["priv"], "High", ["T1098"], 65),
    "AUTH-SVC-INTERACTIVE": ("Service account used for interactive logon", CATEGORY["priv"], "Medium", ["T1078.002"], 60),
    "NET-PORT-SCAN": ("Port scan pattern", CATEGORY["net"], "Medium", ["T1046"], 65),
    "NET-LARGE-OUTBOUND": ("Large outbound transfer to an external address", CATEGORY["exfil"], "High", ["T1048"], 55),
    "NET-SMB-FANOUT": ("SMB connections to many internal hosts", CATEGORY["lateral"], "High", ["T1021.002"], 70),
    "NET-SERVICE-BURST": ("Connection burst from one source to one service", CATEGORY["net"], "Medium", [], 55),
    "EP-ENCODED-PS": ("Encoded PowerShell command", CATEGORY["endpoint"], "High", ["T1059.001"], 75),
    "EP-SHADOW-DELETE": ("Volume shadow copies deleted", CATEGORY["ransom"], "Critical", ["T1490"], 90),
    "EP-MASS-RENAME": ("Mass file rename burst", CATEGORY["ransom"], "Critical", ["T1486"], 85),
    "EP-LSASS-ACCESS": ("LSASS memory access by unexpected process", CATEGORY["cred"], "Critical", ["T1003.001"], 85),
    "EP-REMOTE-SERVICE": ("Service created from a remote host", CATEGORY["endpoint"], "High", ["T1569.002"], 70),
    "EP-LARGE-ARCHIVE": ("Large archive created with an archiving utility", CATEGORY["exfil"], "Medium", ["T1560.001"], 55),
    "APP-BULK-EXPORT": ("Bulk export from a clinical/claims application", CATEGORY["exfil"], "Medium", ["T1213"], 50),
    "APP-LDAP-ENUM": ("Directory enumeration burst", CATEGORY["net"], "Medium", ["T1087.002"], 60),
    "DB-BULK-READ": ("Database read far above the account's baseline", CATEGORY["exfil"], "High", ["T1213"], 65),
}
# AUTH-NEW-HOSTS maps to the parent T1021 because the remote-logon protocol is not always observed.


def attr(ev: dict, key: str, default=None):
    return (ev.get("observed_attributes") or {}).get(key, default)


class RuleEngine:
    def __init__(self, config: dict | None = None):
        self.cfg = config or reference.rules_config()
        self.rc = self.cfg["rules"]
        self.svc = re.compile(self.cfg["service_account_pattern"])
        self.priv_groups = set(self.cfg["privileged_groups"])

    def enabled(self, rid: str) -> bool:
        return self.rc.get(rid, {}).get("enabled", False)

    def _alert(self, rid: str, events: list[dict], detected_at: datetime, desc: str, severity: str | None = None, techniques=None) -> AlertDraft:
        name, cat, sev, tech, conf = RULE_META[rid]
        ents = {"users": set(), "hosts": set(), "ips": set()}
        for e in events:
            for k, v in event_entities(e).items():
                ents[k] |= v
        return AlertDraft(rid, name, cat, severity or sev, techniques or tech, [e["event_id"] for e in events],
                          min(e["timestamp"] for e in events), max(e["timestamp"] for e in events), detected_at, desc, conf,
                          {k: sorted(v) for k, v in ents.items()})

    def run(self, events: list[dict]) -> list[AlertDraft]:
        events = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
        out: list[AlertDraft] = []
        for fn in (self._auth_bursts, self._auth_spray, self._success_after_fail, self._remote_no_mfa, self._new_hosts, self._priv_group,
                   self._svc_interactive, self._port_scan, self._large_outbound, self._smb_fanout, self._service_burst, self._endpoint_singletons,
                   self._mass_rename, self._app_rules, self._db_bulk):
            out.extend(fn(events))
        return sorted(out, key=lambda a: (a.detected_at, a.rule_id))

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _bursts(events: list[dict], key, window: timedelta):
        """Group events by key into bursts where consecutive events are at most `window` apart."""
        groups = defaultdict(list)
        for e in events:
            k = key(e)
            if k is None:
                continue
            g = groups[k]
            if g and e["timestamp"] - g[-1][-1]["timestamp"] <= window:
                g[-1].append(e)
            else:
                g.append([e])
        for k, bursts in groups.items():
            for b in bursts:
                yield k, b

    # ---------------------------------------------------------------- authentication
    def _auth_bursts(self, evs):
        if not self.enabled("AUTH-FAIL-BURST"):
            return []
        c = self.rc["AUTH-FAIL-BURST"]
        w = timedelta(minutes=c["window_min"])
        fails = [e for e in evs if e["event_type"] == "auth_failure" and e["user_id"]]
        out = []
        for user, burst in self._bursts(fails, lambda e: e["user_id"], w):
            # sliding window: find the first index where min_failures fall inside the window
            dq = deque()
            for e in burst:
                dq.append(e)
                while dq and e["timestamp"] - dq[0]["timestamp"] > w:
                    dq.popleft()
                if len(dq) >= c["min_failures"]:
                    out.append(self._alert("AUTH-FAIL-BURST", burst, e["timestamp"],
                                           f"{len(burst)} failed logons for {user} between {burst[0]['timestamp']:%H:%M} and {burst[-1]['timestamp']:%H:%M}"))
                    break
        return out

    def _auth_spray(self, evs):
        if not self.enabled("AUTH-SPRAY"):
            return []
        c = self.rc["AUTH-SPRAY"]
        w = timedelta(minutes=c["window_min"])
        fails = [e for e in evs if e["event_type"] == "auth_failure" and e["source_ip"]]
        out = []
        for ip, burst in self._bursts(fails, lambda e: e["source_ip"], w):
            users = {e["user_id"] for e in burst if e["user_id"]}
            if len(users) >= c["min_distinct_users"]:
                seen, det = set(), burst[-1]["timestamp"]
                for e in burst:
                    seen.add(e["user_id"])
                    if len(seen) >= c["min_distinct_users"]:
                        det = e["timestamp"]
                        break
                out.append(self._alert("AUTH-SPRAY", burst, det, f"{len(burst)} failures across {len(users)} accounts from {ip}"))
        return out

    def _success_after_fail(self, evs):
        if not self.enabled("AUTH-SUCCESS-AFTER-FAIL"):
            return []
        c = self.rc["AUTH-SUCCESS-AFTER-FAIL"]
        lb = timedelta(minutes=c["lookback_min"])
        by_user, by_ip = defaultdict(deque), defaultdict(deque)
        out = []
        for e in evs:
            if e["source_type"] != "authentication":
                continue
            if e["event_type"] == "auth_failure":
                if e["user_id"]:
                    by_user[e["user_id"]].append(e)
                if e["source_ip"]:
                    by_ip[e["source_ip"]].append(e)
            elif e["event_type"] == "auth_success":
                for dq, key in ((by_user, e["user_id"]), (by_ip, e["source_ip"])):
                    if not key:
                        continue
                    q = dq[key]
                    while q and e["timestamp"] - q[0]["timestamp"] > lb:
                        q.popleft()
                    if len(q) >= c["min_failures"]:
                        prior = list(q)
                        out.append(self._alert("AUTH-SUCCESS-AFTER-FAIL", prior + [e], e["timestamp"],
                                               f"{e['user_id']} logged on to {e['host_id']} from {e['source_ip']} after {len(prior)} failures in {c['lookback_min']} min"))
                        q.clear()
                        break
        return out

    def _remote_no_mfa(self, evs):
        if not self.enabled("AUTH-REMOTE-NO-MFA"):
            return []
        lt = set(self.rc["AUTH-REMOTE-NO-MFA"]["logon_types"])
        return [self._alert("AUTH-REMOTE-NO-MFA", [e], e["timestamp"], f"{e['user_id']} accessed {e['host_id']} ({attr(e, 'logon_type')}) from {e['source_ip']} without MFA")
                for e in evs if e["event_type"] == "auth_success" and attr(e, "logon_type") in lt and attr(e, "mfa_used") == "no"]

    def _new_hosts(self, evs):
        if not self.enabled("AUTH-NEW-HOSTS"):
            return []
        c = self.rc["AUTH-NEW-HOSTS"]
        w = timedelta(minutes=c["window_min"])
        if not evs:
            return []
        warm = evs[0]["timestamp"] + timedelta(hours=c["warmup_hours"])
        lt = set(c["logon_types"])
        history: dict[str, set] = defaultdict(set)
        recent: dict[str, deque] = defaultdict(deque)
        open_alert: dict[str, AlertDraft] = {}
        out = []
        for e in evs:
            if e["event_type"] != "auth_success" or attr(e, "logon_type") not in lt or not e["user_id"] or not e["host_id"]:
                continue
            u, h = e["user_id"], e["host_id"]
            new = h not in history[u]
            history[u].add(h)
            if not new or e["timestamp"] < warm:
                continue
            a = open_alert.get(u)
            if a is not None and e["timestamp"] - a.last_seen <= w:  # extend the open alert with further new hosts
                a.event_ids.append(e["event_id"])
                a.last_seen = e["timestamp"]
                a.entities["hosts"] = sorted(set(a.entities["hosts"]) | {h})
                continue
            q = recent[u]
            q.append(e)
            while q and e["timestamp"] - q[0]["timestamp"] > w:
                q.popleft()
            hosts = {x["host_id"] for x in q}
            if len(hosts) >= c["min_new_hosts"]:
                a = self._alert("AUTH-NEW-HOSTS", list(q), e["timestamp"],
                                f"{u} logged on to {len(hosts)} hosts it had not used before within {c['window_min']} min: {', '.join(sorted(hosts))}")
                open_alert[u] = a
                out.append(a)
                q.clear()
        return out

    def _priv_group(self, evs):
        if not self.enabled("AUTH-PRIV-GROUP-ADD"):
            return []
        return [self._alert("AUTH-PRIV-GROUP-ADD", [e], e["timestamp"], f"{e['user_id']} added {attr(e, 'member')} to privileged group '{attr(e, 'group')}'")
                for e in evs if e["event_type"] == "group_membership_add" and attr(e, "group") in self.priv_groups]

    def _svc_interactive(self, evs):
        if not self.enabled("AUTH-SVC-INTERACTIVE"):
            return []
        lt = set(self.rc["AUTH-SVC-INTERACTIVE"]["logon_types"])
        return [self._alert("AUTH-SVC-INTERACTIVE", [e], e["timestamp"], f"Service account {e['user_id']} used for {attr(e, 'logon_type')} logon on {e['host_id']}")
                for e in evs if e["event_type"] == "auth_success" and e["user_id"] and self.svc.match(e["user_id"]) and attr(e, "logon_type") in lt]

    # ---------------------------------------------------------------- network
    def _port_scan(self, evs):
        if not self.enabled("NET-PORT-SCAN"):
            return []
        c = self.rc["NET-PORT-SCAN"]
        w = timedelta(minutes=c["window_min"])
        flows = [e for e in evs if e["source_type"] == "network" and e["source_ip"] and e["destination_port"] is not None]
        out = []
        for ip, burst in self._bursts(flows, lambda e: e["source_ip"], w):
            pairs = {(e["destination_ip"], e["destination_port"]) for e in burst}
            ports = {e["destination_port"] for e in burst}
            if len(pairs) >= c["min_distinct_targets"] and len(ports) >= c["min_distinct_ports"]:
                seen, det = set(), burst[-1]["timestamp"]
                for e in burst:
                    seen.add((e["destination_ip"], e["destination_port"]))
                    if len(seen) >= c["min_distinct_targets"]:
                        det = e["timestamp"]
                        break
                out.append(self._alert("NET-PORT-SCAN", burst, det, f"{ip} probed {len(pairs)} host:port pairs ({len(ports)} distinct ports) in {len(burst)} flows"))
        return out

    def _large_outbound(self, evs):
        if not self.enabled("NET-LARGE-OUTBOUND"):
            return []
        c = self.rc["NET-LARGE-OUTBOUND"]
        w = timedelta(minutes=c["window_min"])
        flows = [e for e in evs if e["source_type"] == "network" and e["destination_ip"] and not is_internal(e["destination_ip"]) and (attr(e, "bytes_out") or 0) > 0]
        out = []
        for (src, dst), burst in self._bursts(flows, lambda e: (e["source_ip"], e["destination_ip"]), w):
            total, det = 0, None
            for e in burst:
                total += attr(e, "bytes_out", 0)
                if det is None and total >= c["min_bytes"]:
                    det = e["timestamp"]
            if det:
                out.append(self._alert("NET-LARGE-OUTBOUND", burst, det, f"{total / 1e9:.2f} GB sent from {src} to {dst} in {len(burst)} flow(s)"))
        return out

    def _smb_fanout(self, evs):
        if not self.enabled("NET-SMB-FANOUT"):
            return []
        c = self.rc["NET-SMB-FANOUT"]
        w = timedelta(minutes=c["window_min"])
        ports = set(c["ports"])
        flows = [e for e in evs if e["source_type"] == "network" and e["destination_port"] in ports and is_internal(e["destination_ip"])]
        out = []
        for src, burst in self._bursts(flows, lambda e: e["source_ip"], w):
            dsts = {e["destination_ip"] for e in burst}
            if len(dsts) >= c["min_hosts"]:
                seen, det = set(), burst[-1]["timestamp"]
                for e in burst:
                    seen.add(e["destination_ip"])
                    if len(seen) >= c["min_hosts"]:
                        det = e["timestamp"]
                        break
                out.append(self._alert("NET-SMB-FANOUT", burst, det, f"{src} opened SMB sessions to {len(dsts)} internal hosts within {c['window_min']} min"))
        return out

    def _service_burst(self, evs):
        """Many flows from one source to one destination service in a short window (brute force / DoS shape).
        Mapped to T1110 only for authentication services; other ports stay unmapped (no technique is assumed)."""
        if not self.enabled("NET-SERVICE-BURST"):
            return []
        c = self.rc["NET-SERVICE-BURST"]
        w = timedelta(minutes=c["window_min"])
        auth = set(c["auth_ports"])
        flows = [e for e in evs if e["source_type"] == "network" and e["source_ip"] and e["destination_ip"] and e["destination_port"] is not None]
        out = []
        for (src, dst, port), burst in self._bursts(flows, lambda e: (e["source_ip"], e["destination_ip"], e["destination_port"]), w):
            dq, det = deque(), None
            for e in burst:
                dq.append(e)
                while dq and e["timestamp"] - dq[0]["timestamp"] > w:
                    dq.popleft()
                if len(dq) >= c["min_flows"]:
                    det = e["timestamp"]
                    break
            if det:
                out.append(self._alert("NET-SERVICE-BURST", burst, det, f"{len(burst)} flows from {src} to {dst}:{port} (≥{c['min_flows']} within {c['window_min']} min)",
                                       techniques=["T1110"] if port in auth else []))
        return out

    # ---------------------------------------------------------------- endpoint
    SHADOW = re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+catalog", re.I)
    ENCODED = re.compile(r"powershell(\.exe)?\b.*\s-(e|enc|encodedcommand)\s", re.I)

    def _endpoint_singletons(self, evs):
        out = []
        lsass_ok = {p.lower() for p in self.rc["EP-LSASS-ACCESS"]["allowed_processes"]}
        arc = self.rc["EP-LARGE-ARCHIVE"]
        for e in evs:
            if e["source_type"] != "endpoint":
                continue
            cmd = attr(e, "command_line", "") or ""
            proc = (attr(e, "process_name", "") or "").lower()
            if e["event_type"] == "process_start":
                if self.enabled("EP-ENCODED-PS") and self.ENCODED.search(cmd + " "):
                    out.append(self._alert("EP-ENCODED-PS", [e], e["timestamp"], f"Encoded PowerShell on {e['host_id']} (parent {attr(e, 'parent_process')}) by {e['user_id']}"))
                if self.enabled("EP-SHADOW-DELETE") and self.SHADOW.search(cmd):
                    out.append(self._alert("EP-SHADOW-DELETE", [e], e["timestamp"], f"Shadow copies deleted on {e['host_id']}: {cmd}"))
            elif e["event_type"] == "process_access" and self.enabled("EP-LSASS-ACCESS"):
                if (attr(e, "target_process", "") or "").lower() == "lsass.exe" and proc not in lsass_ok:
                    out.append(self._alert("EP-LSASS-ACCESS", [e], e["timestamp"], f"{attr(e, 'process_name')} ({'signed' if attr(e, 'signed') else 'unsigned'}) read LSASS memory on {e['host_id']}"))
            elif e["event_type"] == "service_install" and self.enabled("EP-REMOTE-SERVICE") and attr(e, "remote_source_host"):
                out.append(self._alert("EP-REMOTE-SERVICE", [e], e["timestamp"], f"Service created on {e['host_id']} from {attr(e, 'remote_source_host')}"))
            elif e["event_type"] == "file_create" and self.enabled("EP-LARGE-ARCHIVE"):
                if proc in {t.lower() for t in arc["tools"]} and (attr(e, "file_size") or 0) >= arc["min_bytes"]:
                    out.append(self._alert("EP-LARGE-ARCHIVE", [e], e["timestamp"], f"{attr(e, 'process_name')} created {attr(e, 'file_path')} ({attr(e, 'file_size') / 1e6:.0f} MB) on {e['host_id']}"))
        return out

    def _mass_rename(self, evs):
        if not self.enabled("EP-MASS-RENAME"):
            return []
        c = self.rc["EP-MASS-RENAME"]
        w = timedelta(seconds=c["window_s"])
        ren = [e for e in evs if e["event_type"] == "file_rename" and e["host_id"]]
        out = []
        for host, burst in self._bursts(ren, lambda e: e["host_id"], w):
            if len(burst) >= c["min_renames"]:
                exts = {attr(e, "file_extension") for e in burst}
                out.append(self._alert("EP-MASS-RENAME", burst, burst[c["min_renames"] - 1]["timestamp"],
                                       f"{len(burst)} files renamed on {host} in {(burst[-1]['timestamp'] - burst[0]['timestamp']).total_seconds():.0f} s (extensions: {', '.join(sorted(x for x in exts if x))})"))
        return out

    # ---------------------------------------------------------------- application / database
    def _app_rules(self, evs):
        out = []
        if self.enabled("APP-BULK-EXPORT"):
            mn = self.rc["APP-BULK-EXPORT"]["min_records"]
            out += [self._alert("APP-BULK-EXPORT", [e], e["timestamp"], f"{e['user_id']} exported {attr(e, 'records'):,} records from {attr(e, 'app')}")
                    for e in evs if e["source_type"] == "application" and e["event_type"] == "bulk_export" and (attr(e, "records") or 0) >= mn]
        if self.enabled("APP-LDAP-ENUM"):
            c = self.rc["APP-LDAP-ENUM"]
            ld = [e for e in evs if e["event_type"] == "ldap_search" and e["user_id"]]
            for user, burst in self._bursts(ld, lambda e: e["user_id"], timedelta(minutes=c["window_min"])):
                total = sum(attr(e, "records", 0) for e in burst)
                if total >= c["min_objects"]:
                    run, det = 0, burst[-1]["timestamp"]
                    for e in burst:
                        run += attr(e, "records", 0)
                        if run >= c["min_objects"]:
                            det = e["timestamp"]
                            break
                    out.append(self._alert("APP-LDAP-ENUM", burst, det, f"{user} enumerated {total} directory objects in {len(burst)} queries"))
        return out

    def _db_bulk(self, evs):
        if not self.enabled("DB-BULK-READ"):
            return []
        c = self.rc["DB-BULK-READ"]
        baseline: dict[tuple, int] = {}
        out = []
        for e in evs:
            if e["event_type"] != "db_query":
                continue
            rows = attr(e, "rows") or 0
            key = (e["user_id"], e["source_ip"], attr(e, "table"))
            prior = baseline.get(key)
            limit = max(c["absolute_min_rows"], (prior or 0) * c["baseline_multiplier"])
            if rows >= limit:
                sens = (attr(e, "enrichment") or {}).get("table_sensitive")
                out.append(self._alert("DB-BULK-READ", [e], e["timestamp"],
                                       f"{e['user_id']} read {rows:,} rows from {e['host_id']}.{attr(e, 'table')} (previous max for this account/client/table: {prior if prior is not None else 'none'})",
                                       severity="High" if sens else "Medium"))
            baseline[key] = max(prior or 0, rows)
        return out
