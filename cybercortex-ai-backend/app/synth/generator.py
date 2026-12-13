"""Reproducible synthetic healthcare telemetry generator.

Produces linked authentication, network, endpoint, application and database logs for the fictional
"Northwind Health Services", plus separate ground truth. All attacker behaviour is represented by inert
log records only: no credential theft, exploitation, malware, encryption or exfiltration is performed.

The flagship scenario is *inspired by* the publicly reported shape of the 2024 Change Healthcare
ransomware incident (remote-access portal without MFA -> lateral movement -> data staging -> encryption).
It does not reconstruct the real incident and contains no real data.
"""
from __future__ import annotations

import csv
import hashlib
import json
import random
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.synth import org

GENERATOR_VERSION = "cc-synth-1.0"
SOURCES = ["auth", "network", "endpoint", "application", "database"]

DEV_SEEDS = [101, 102, 103]  # used to tune rule thresholds
HELDOUT_SEEDS = [201, 202, 203, 204, 205]  # evaluation only; never used for tuning
DEMO_SEED = 7


@dataclass
class Stage:
    name: str
    tactic: str
    techniques: list[str]
    refs: list[str] = field(default_factory=list)


@dataclass
class Scenario:
    id: str
    type: str
    variant: str
    name: str
    description: str
    malicious: bool = True
    stages: list[Stage] = field(default_factory=list)
    entities: dict = field(default_factory=lambda: {"users": set(), "hosts": set(), "ips": set()})
    relationships: set = field(default_factory=set)  # (rel_type, source, target)
    path_edges: list = field(default_factory=list)  # ordered (source_entity, target_entity)
    start: datetime | None = None
    end: datetime | None = None


class Generator:
    def __init__(self, seed: int, start: datetime | None = None, days: int = 7, scale: float = 1.0):
        self.seed = seed
        self.rng = random.Random(seed)
        self.start = start or datetime(2026, 10, 14, tzinfo=timezone.utc)
        self.days = days
        self.scale = scale
        self.records: dict[str, list[dict]] = {s: [] for s in SOURCES}
        self.scenarios: list[Scenario] = []
        self.benign_notes: list[dict] = []
        self._scenario: Scenario | None = None
        self._stage: Stage | None = None
        self.used_actors: set[str] = set()  # each named account is the victim/actor of at most one malicious scenario
        self._build_inventory()

    # ------------------------------------------------------------------ inventory
    def _build_inventory(self) -> None:
        self.assets: dict[str, dict] = {}
        for host, ip, kind, crit, service, owner, roles in org.ASSETS:
            self.assets[host] = {"hostname": host, "ip": ip, "kind": kind, "criticality": crit, "service": service, "owner": owner, "roles": list(roles)}
        self.users: dict[str, dict] = {}
        counters: dict[str, int] = {}
        for uid, name, dept, shift, flags in org.PEOPLE:
            prefix, net, service, owner = org.DEPARTMENTS[dept]
            counters[dept] = counters.get(dept, 0) + 1
            n = counters[dept]
            host = f"{prefix}-{100 + n:03d}" if dept != "finance" else f"{prefix}-{110 + n:03d}"
            ip = f"{net}.{100 + n}"
            self.assets[host] = {"hostname": host, "ip": ip, "kind": "Workstation", "criticality": "Tier 3" if dept != "security" else "Tier 2",
                                 "service": service, "owner": owner, "roles": ["workstation"], "primary_user": uid}
            self.users[uid] = {"user_id": uid, "display_name": name, "department": dept, "shift": shift, "workstation": host,
                               "privileged": "admin" in flags, "service_account": False, "flags": list(flags)}
            if "remote_worker" in flags:
                self.users[uid]["home_ip"] = self.rng.choice(org.REMOTE_WORKER_IPS)
        for acct, owner, desc in org.ADMIN_ACCOUNTS:
            self.users[acct] = {"user_id": acct, "display_name": desc, "department": "it", "shift": "day", "workstation": None,
                                "privileged": True, "service_account": False, "owner": owner, "flags": ["admin_account"]}
        for acct, (host, db, hours, desc) in org.SERVICE_ACCOUNTS.items():
            self.users[acct] = {"user_id": acct, "display_name": desc, "department": "it", "shift": "service", "workstation": None,
                                "privileged": acct in ("svc-backup",), "service_account": True, "runs_on": host, "db": db,
                                "schedule_hours_utc": hours, "flags": ["service_account"]}
        self.ip_to_host = {a["ip"]: h for h, a in self.assets.items()}
        self.people = [u for u in self.users.values() if not u["service_account"] and u["workstation"]]

    def ip(self, host: str) -> str:
        return self.assets[host]["ip"]

    def inventory(self) -> dict:
        return {
            "organization": "Northwind Health Services (fictional)",
            "timezone": "UTC (organisation local time is treated as UTC in this dataset)",
            "assets": list(self.assets.values()),
            "users": [{k: (sorted(v) if isinstance(v, set) else v) for k, v in u.items()} for u in self.users.values()],
            "privileged_groups": org.PRIVILEGED_GROUPS,
            "known_external_destinations": org.KNOWN_EXTERNAL,
            "authorized_scanners": [h for h, a in self.assets.items() if "authorized_scanner" in a["roles"]],
            "helpdesk_admin_hosts": org.HELPDESK_ADMIN_HOSTS,
            "topology_rules": org.TOPOLOGY_RULES,
            "database_tables": {db: [{"table": t, "sensitive": s} for t, s in tabs] for db, tabs in org.DB_TABLES.items()},
            "applications": org.APPS,
            "vpn_pool": "10.60.0.0/24",
        }

    # ------------------------------------------------------------------ ground-truth tagging
    @contextmanager
    def scenario(self, sc: Scenario):
        self._scenario = sc
        self.scenarios.append(sc)
        try:
            yield sc
        finally:
            self._scenario = None
            self._stage = None

    @contextmanager
    def stage(self, name: str, tactic: str, techniques: list[str]):
        st = Stage(name, tactic, techniques)
        assert self._scenario is not None
        self._scenario.stages.append(st)
        self._stage = st
        try:
            yield st
        finally:
            self._stage = None

    def _tag(self, rec: dict) -> dict:
        if self._scenario is not None:
            rec["_gt"] = (self._scenario.id, self._stage.name if self._stage else None, self._stage.techniques[0] if self._stage else None)
            sc = self._scenario
            sc.start = min(sc.start, rec["_t"]) if sc.start else rec["_t"]
            sc.end = max(sc.end, rec["_t"]) if sc.end else rec["_t"]
            if self._stage is not None:
                self._stage.refs.append(rec)
        return rec

    def rel(self, rel_type: str, a: str, b: str) -> None:
        if self._scenario is not None:
            self._scenario.relationships.add((rel_type, a, b))

    def edge(self, a: str, b: str) -> None:
        if self._scenario is not None and (not self._scenario.path_edges or self._scenario.path_edges[-1] != (a, b)) and a != b:
            if (a, b) not in self._scenario.path_edges:
                self._scenario.path_edges.append((a, b))

    def ent(self, kind: str, value: str | None) -> None:
        if self._scenario is not None and value:
            self._scenario.entities[kind].add(value)
            if kind == "users":
                self.used_actors.add(value)

    def pick_person(self, pool: list[dict]) -> dict:
        free = [p for p in pool if p["user_id"] not in self.used_actors]
        return self.rng.choice(free or pool)

    def entity_of_ip(self, ip: str) -> str:
        return f"host:{self.ip_to_host[ip]}" if ip in self.ip_to_host else f"ip:{ip}"

    # ------------------------------------------------------------------ emitters (raw, source-specific formats)
    def auth(self, t, user, src_ip, dst_host, logon_type, result="SUCCESS", reason="", mfa="na", event_name="logon", protocol="kerberos", **extra):
        rec = {"_t": t, "user": user, "src_ip": src_ip, "dst_host": dst_host, "logon_type": logon_type, "auth_protocol": protocol,
               "result": result, "failure_reason": reason, "mfa_used": mfa, "event_name": event_name,
               "group": extra.get("group", ""), "member": extra.get("member", ""), "device_fingerprint": extra.get("fingerprint", "")}
        self.records["auth"].append(self._tag(rec))
        return rec

    def net(self, t, src_ip, dst_ip, dport, app, bytes_out, bytes_in, dur_ms=None, action="ALLOW", proto="tcp", sport=None):
        rec = {"_t": t, "src_ip": src_ip, "src_port": sport or self.rng.randint(49152, 65535), "dst_ip": dst_ip, "dst_port": dport,
               "protocol": proto, "app_proto": app, "bytes_out": int(bytes_out), "bytes_in": int(bytes_in),
               "duration_ms": int(dur_ms if dur_ms is not None else self.rng.randint(40, 4000)), "action": action, "sensor": "EDGE-FW-01" if not dst_ip.startswith("10.") else "CORE-SW-TAP"}
        self.records["network"].append(self._tag(rec))
        return rec

    def ep(self, t, host, user, kind, proc=None, parent=None, cmd="", signed=True, sha=None, path="", ext="", target=None, access="", remote_from="", size=0):
        rec = {"_t": t, "host": host, "user": user, "event": {"kind": kind},
               "process": {"name": proc or "", "parent_name": parent or "", "command_line": cmd, "pid": self.rng.randint(1000, 65000), "signed": signed,
                           "sha256": sha or (hashlib.sha256(f"{proc}".encode()).hexdigest() if proc else "")},
               "file": {"path": path, "extension": ext, "size": size}, "target": {"process": target or "", "access": access}, "remote": {"source_host": remote_from}}
        self.records["endpoint"].append(self._tag(rec))
        return rec

    def app(self, t, app, user, client_ip, action, obj="", records=0, status="ok", http=200, ticket=""):
        rec = {"_t": t, "app": app, "user": user, "client_ip": client_ip, "action": action, "object": obj, "records": records,
               "status": status, "http_status": http, "ticket": ticket}
        self.records["application"].append(self._tag(rec))
        return rec

    def db(self, t, db_host, db_user, client_ip, stmt, table, rows, client_app="sqlcmd", status="OK"):
        rec = {"_t": t, "db_host": db_host, "db_user": db_user, "client_ip": client_ip, "client_app": client_app, "statement": stmt,
               "table_name": table, "rows_affected": int(rows), "duration_ms": max(5, int(rows / 400 + self.rng.randint(3, 80))), "status": status}
        self.records["database"].append(self._tag(rec))
        return rec

    # ------------------------------------------------------------------ helpers
    def day(self, d: int) -> datetime:
        return self.start + timedelta(days=d)

    def jitter(self, base: datetime, minutes: float) -> datetime:
        return base + timedelta(seconds=self.rng.uniform(0, minutes * 60))

    def rand_web_ip(self) -> str:
        return f"203.0.113.{self.rng.randint(30, 60)}"

    # ------------------------------------------------------------------ benign activity
    def benign(self) -> None:
        r = self.rng
        for d in range(self.days):
            day0 = self.day(d)
            weekday = day0.weekday() < 5
            for u in self.people:
                works = (r.random() < 0.93) if weekday else (u["department"] == "clinical" and r.random() < 0.5)
                if works:
                    self._person_day(u, day0)
            self._admin_day(d, day0, weekday)
            self._service_accounts_day(d, day0)
        self._benign_confusers()

    def _person_day(self, u: dict, day0: datetime) -> None:
        r = self.rng
        uid, ws = u["user_id"], u["workstation"]
        wip = self.ip(ws)
        start = day0 + timedelta(hours=20 if u["shift"] == "night" else 8, minutes=r.randint(-40, 45))
        end = start + timedelta(hours=r.uniform(7.5, 9.5))
        t = start
        if "remote_worker" in u["flags"] and r.random() < 0.4:
            self.auth(t, uid, u["home_ip"], "VPN-GW-01", "vpn", mfa="yes", protocol="radius")
            t += timedelta(minutes=1)
        if r.random() < 0.08:  # typo failures (benign; below brute-force thresholds)
            for _ in range(r.randint(1, 3)):
                self.auth(t, uid, wip, ws, "interactive", result="FAILURE", reason="bad_password")
                t += timedelta(seconds=r.randint(5, 40))
        self.auth(t, uid, wip, ws, "interactive")
        for _ in range(r.randint(3, 7)):
            self.auth(self.jitter(t, 240), uid, wip, r.choice(["DC-01", "DC-02"]), "network", event_name="tgs_request")
        span = (end - start).total_seconds() / 60
        dept = u["department"]
        for _ in range(r.randint(16, 34)):
            self.ep(self.jitter(start, span), ws, uid, "process_start", proc=r.choice(["outlook.exe", "chrome.exe", "winword.exe", "excel.exe", "teams.exe", "acrord32.exe"]), parent="explorer.exe")
        for _ in range(r.randint(3, 9)):
            self.ep(self.jitter(start, span), ws, uid, "file_create", proc="excel.exe", path=f"C:\\Users\\{uid}\\Documents\\work_{r.randint(1, 999)}.xlsx", ext="xlsx", size=r.randint(20_000, 900_000))
        for _ in range(r.randint(36, 66)):  # SaaS / web
            dst = r.choice(["192.0.2.10", "192.0.2.11", self.rand_web_ip(), self.rand_web_ip()])
            self.net(self.jitter(start, span), wip, dst, 443, "https", r.randint(2_000, 400_000), r.randint(10_000, 4_000_000))
        if dept == "clinical":
            for _ in range(r.randint(18, 40)):
                tt = self.jitter(start, span)
                self.app(tt, "EHR", uid, wip, "view_record", obj=f"patient/{r.randint(10000, 99999)}", records=1)
        elif dept in ("billing", "finance"):
            for _ in range(r.randint(12, 26)):
                tt = self.jitter(start, span)
                self.app(tt, "Claims", uid, wip, r.choice(["view_claim", "update_claim", "search_claims"]), obj="claims", records=r.randint(1, 40))
            for _ in range(r.randint(1, 3)):  # direct reporting queries establish per-user DB baselines
                self.db(self.jitter(start, span), "DB-CLAIMS-01", uid, wip, "SELECT", r.choice(["claims", "claim_lines", "providers"]), r.randint(5, 900), client_app="report-builder")
            for _ in range(r.randint(2, 6)):
                self.net(self.jitter(start, span), wip, self.ip("FS-CLAIMS-01"), 445, "smb", r.randint(5_000, 2_000_000), r.randint(5_000, 3_000_000))
        elif dept == "hr":
            for _ in range(r.randint(2, 5)):
                self.db(self.jitter(start, span), "DB-HR-02", uid, wip, "SELECT", r.choice(["employee_records", "departments"]), r.randint(1, 60), client_app="hr-portal")
        elif dept == "engineering":
            for _ in range(r.randint(1, 4)):
                self.net(self.jitter(start, span), wip, "192.0.2.30", 443, "https", r.randint(1_000_000, 60_000_000), r.randint(100_000, 5_000_000))
        self.auth(end, uid, wip, ws, "interactive", event_name="logoff")

    def _admin_day(self, d: int, day0: datetime, weekday: bool) -> None:
        r = self.rng
        if not weekday:
            return
        for adm, owner in (("adm-jokafor", "j.okafor"), ("adm-mhaddad", "m.haddad")):
            src = self.ip(self.users[owner]["workstation"])
            t = day0 + timedelta(hours=9, minutes=r.randint(0, 120))
            self.auth(t, adm, src, "JUMP-01", "remote_interactive", mfa="yes")
            for host in r.sample(["CLM-APP-04", "CLM-APP-05", "EHR-APP-02", "BKP-SRV-01", "FS-CLAIMS-01"], r.randint(1, 2)):
                tt = t + timedelta(minutes=r.randint(5, 200))
                self.auth(tt, adm, self.ip("JUMP-01"), host, "remote_interactive")
                self.net(tt, self.ip("JUMP-01"), self.ip(host), 3389, "rdp", r.randint(50_000, 900_000), r.randint(200_000, 4_000_000))
                self.ep(tt + timedelta(minutes=2), host, adm, "process_start", proc="powershell.exe", parent="explorer.exe", cmd="powershell.exe Get-Service | Where Status -eq 'Stopped'")
            if r.random() < 0.6:
                member = r.choice(self.people)["user_id"]
                tt = t + timedelta(minutes=r.randint(10, 90))
                ticket = f"CHG-{4000 + d * 10 + r.randint(0, 9)}"
                self.app(tt - timedelta(minutes=5), "ChangeMgmt", adm, self.ip("JUMP-01"), "change_approved", obj=f"group_membership:{member}", ticket=ticket)
                self.auth(tt, adm, self.ip("JUMP-01"), "DC-01", "network", event_name="group_member_added", group=r.choice(org.STANDARD_GROUPS), member=member)

    def _service_accounts_day(self, d: int, day0: datetime) -> None:
        r = self.rng
        # Nightly claims ETL (legitimate bulk access inside its schedule)
        t = day0 + timedelta(hours=1, minutes=r.randint(0, 20))
        for table in ("claims", "claim_lines"):
            rows = r.randint(180_000, 420_000)
            self.db(t, "DB-CLAIMS-01", "svc-claims-etl", self.ip("CLM-APP-04"), "SELECT", table, rows, client_app="etl-runner")
            self.net(t, self.ip("CLM-APP-04"), self.ip("DB-CLAIMS-01"), 1433, "tds", 40_000, rows * 900)
            t += timedelta(minutes=r.randint(10, 25))
        # Nightly backup: full reads, SMB pulls, and an offsite upload to the contracted provider
        t = day0 + timedelta(hours=2, minutes=r.randint(0, 15))
        for db_host, tables in org.DB_TABLES.items():
            for table, _ in tables:
                self.db(t, db_host, "svc-backup", self.ip("BKP-SRV-01"), "BACKUP", table, r.randint(50_000, 600_000), client_app="backup-agent")
                t += timedelta(minutes=r.randint(1, 4))
        self.net(t, self.ip("BKP-SRV-01"), self.ip("FS-CLAIMS-01"), 445, "smb", 100_000, r.randint(800_000_000, 2_000_000_000), dur_ms=900_000)
        self.net(t + timedelta(minutes=30), self.ip("BKP-SRV-01"), r.choice(["198.51.100.200", "198.51.100.201"]), 443, "https",
                 r.randint(2_000_000_000, 6_000_000_000), 400_000, dur_ms=2_400_000)
        # Daily revenue report
        self.db(day0 + timedelta(hours=6, minutes=r.randint(0, 30)), "DB-CLAIMS-01", "svc-reporting", self.ip("CLM-APP-05"), "SELECT", "claims", r.randint(5_000, 22_000), client_app="report-svc")
        # EHR application traffic around the clock
        for h in range(24):
            n = r.randint(2, 6) if 7 <= h <= 19 else r.randint(0, 2)
            for _ in range(n):
                tt = day0 + timedelta(hours=h, minutes=r.randint(0, 59))
                self.db(tt, "DB-EHR-01", "svc-ehr-app", self.ip("EHR-APP-02"), "SELECT", r.choice(["patient_records", "encounters", "prescriptions"]), r.randint(5, 400), client_app="ehr-app")
                self.net(tt, self.ip("EHR-APP-02"), self.ip("DB-EHR-01"), 1433, "tds", r.randint(2_000, 20_000), r.randint(20_000, 600_000))

    def _benign_confusers(self) -> None:
        """Legitimate activity designed to resemble attacks (documented in scenarios.json as benign)."""
        r = self.rng
        # 1. Authorised vulnerability scan (looks like a port scan)
        d = 1 + r.randint(0, 1)
        t = self.day(d) + timedelta(hours=22, minutes=r.randint(0, 20))
        targets = ["CLM-APP-04", "CLM-APP-05", "FS-CLAIMS-01", "EHR-APP-02", "PHARM-API-01", "PORTAL-WEB-01", "BKP-SRV-01", "JUMP-01"]
        for host in targets:
            for port in r.sample([21, 22, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 5985, 8080, 8443, 9200, 27017], 14):
                self.net(self.jitter(t, 40), self.ip("SEC-SCAN-01"), self.ip(host), port, "tcp-probe", 60, 0, dur_ms=3, action="ALLOW")
        self.benign_notes.append({"type": "authorized_vulnerability_scan", "start": t.isoformat(), "host": "SEC-SCAN-01",
                                  "note": "Scheduled authorised scan; resembles network service discovery."})
        # 2. Forgotten password -> lockout -> helpdesk reset -> success
        for _ in range(2):
            u = r.choice(self.people)
            d = r.randint(1, self.days - 1)
            t = self.day(d) + timedelta(hours=8, minutes=r.randint(0, 60))
            wip = self.ip(u["workstation"])
            for _ in range(r.randint(9, 13)):
                self.auth(t, u["user_id"], wip, u["workstation"], "interactive", result="FAILURE", reason="bad_password")
                t += timedelta(seconds=r.randint(20, 70))
            self.auth(t, u["user_id"], wip, "DC-01", "network", result="FAILURE", reason="account_locked", event_name="account_locked")
            t += timedelta(minutes=r.randint(8, 20))
            self.app(t, "Helpdesk", "m.haddad", self.ip("JUMP-01"), "password_reset", obj=f"user:{u['user_id']}", ticket=f"INC-HD-{r.randint(1000, 9999)}")
            t += timedelta(minutes=r.randint(2, 6))
            self.auth(t, u["user_id"], wip, u["workstation"], "interactive")
            self.benign_notes.append({"type": "forgotten_password_lockout", "user": u["user_id"], "start": t.isoformat(),
                                      "note": "Repeated failures then success, explained by a helpdesk password reset."})
        # 3. Privileged group change inside an approved change window
        d = r.randint(2, self.days - 2)
        t = self.day(d) + timedelta(hours=14, minutes=r.randint(0, 40))
        member = "m.haddad"
        self.app(t - timedelta(minutes=15), "ChangeMgmt", "adm-jokafor", self.ip("JUMP-01"), "change_approved", obj=f"group_membership:{member}:Backup Operators", ticket="CHG-7731")
        self.auth(t, "adm-jokafor", self.ip("JUMP-01"), "DC-01", "network", event_name="group_member_added", group="Backup Operators", member=member)
        self.benign_notes.append({"type": "approved_privileged_change", "ticket": "CHG-7731", "start": t.isoformat(),
                                  "note": "Privileged group change covered by an approved change ticket."})
        # 4. Patch window: admin logs on to several servers in an hour (looks like lateral movement)
        d = r.randint(2, self.days - 2)
        t = self.day(d) + timedelta(hours=18, minutes=r.randint(0, 30))
        self.app(t - timedelta(minutes=10), "ChangeMgmt", "adm-mhaddad", self.ip("JUMP-01"), "change_approved", obj="patching:servers", ticket="CHG-7790")
        for host in ["PHARM-API-01", "PORTAL-WEB-01", "CLM-APP-05", "EHR-APP-02", "SIEM-COL-01"]:
            t += timedelta(minutes=r.randint(4, 10))
            self.auth(t, "adm-mhaddad", self.ip("JUMP-01"), host, "remote_interactive")
            self.net(t, self.ip("JUMP-01"), self.ip(host), 3389, "rdp", 300_000, 2_000_000)
        self.benign_notes.append({"type": "approved_patch_window", "ticket": "CHG-7790", "note": "Admin logons to several servers during an approved patch window."})
        # 5. Approved quarterly finance export (legitimate bulk access)
        d = r.randint(1, self.days - 1)
        t = self.day(d) + timedelta(hours=10, minutes=r.randint(0, 60))
        self.app(t - timedelta(minutes=30), "ChangeMgmt", "adm-jokafor", self.ip("JUMP-01"), "data_request_approved", obj="export:claims:r.patel", ticket="DRQ-2209")
        self.app(t, "Claims", "r.patel", self.ip(self.users["r.patel"]["workstation"]), "bulk_export", obj="claims", records=r.randint(24_000, 40_000), ticket="DRQ-2209")
        self.benign_notes.append({"type": "approved_bulk_export", "ticket": "DRQ-2209", "note": "Finance quarterly export with an approved data request."})
        # 6. Remote worker on a new home/travel address (VPN with MFA)
        u = r.choice([p for p in self.people if "remote_worker" in p["flags"]])
        t = self.day(r.randint(2, self.days - 1)) + timedelta(hours=9)
        self.auth(t, u["user_id"], "203.0.113.31", "VPN-GW-01", "vpn", mfa="yes", protocol="radius")
        self.benign_notes.append({"type": "new_remote_address_with_mfa", "user": u["user_id"], "note": "VPN login from a new address, MFA satisfied."})
        # 7. MFA-exempt account (documented exemption) using the remote portal
        t = self.day(r.randint(1, self.days - 1)) + timedelta(hours=10)
        self.auth(t, "e.brennan", "203.0.113.24", "REMOTE-GW-01", "portal", mfa="no", protocol="saml")
        self.benign_notes.append({"type": "mfa_exempt_portal_login", "user": "e.brennan", "note": "Portal login without MFA by an account with a documented exemption."})

    # ------------------------------------------------------------------ attack scenarios (inert telemetry)
    def _new_scenario(self, type_: str, variant: str, name: str, desc: str) -> Scenario:
        idx = len([s for s in self.scenarios if s.malicious]) + 1
        return Scenario(id=f"S{self.seed}-{idx:02d}-{type_}", type=type_, variant=variant, name=name, description=desc)

    def sc_bruteforce(self, t: datetime, variant: str) -> None:
        r = self.rng
        ip = r.choice(org.ATTACKER_IPS)
        victim = self.pick_person([p for p in self.people if p["shift"] == "day"])
        vid = victim["user_id"]
        sc = self._new_scenario("bruteforce_success", variant, "Repeated failed logins followed by suspicious successful access",
                                f"{'Password spraying' if variant == 'spray' else 'Password guessing'} against the VPN from {ip}, followed by a successful login and post-authentication access.")
        with self.scenario(sc):
            self.ent("ips", ip); self.ent("hosts", "VPN-GW-01"); self.ent("users", vid)
            tech = "T1110.003" if variant == "spray" else "T1110.001"
            with self.stage("Repeated authentication failures", "Credential Access", [tech]):
                if variant == "spray":
                    targets = r.sample(self.people, min(len(self.people), r.randint(16, 24)))
                    for u in targets:
                        for _ in range(r.randint(1, 2)):
                            self.auth(t, u["user_id"], ip, "VPN-GW-01", "vpn", result="FAILURE", reason="bad_password", protocol="radius")
                            t += timedelta(seconds=r.randint(10, 70))
                else:
                    for _ in range(r.randint(14, 30)):
                        self.auth(t, vid, ip, "VPN-GW-01", "vpn", result="FAILURE", reason="bad_password", protocol="radius")
                        t += timedelta(seconds=r.randint(8, 35))
                self.edge(f"ip:{ip}", "host:VPN-GW-01")
            with self.stage("Successful access from the same source", "Initial Access", ["T1078"]):
                t += timedelta(seconds=r.randint(20, 120))
                self.auth(t, vid, ip, "VPN-GW-01", "vpn", mfa="no", protocol="radius")
                self.rel("USER_AUTHENTICATED_TO_HOST", vid, "VPN-GW-01")
            vpn_ip = f"10.60.0.{r.randint(20, 200)}"
            with self.stage("Post-authentication access to internal resources", "Collection", ["T1213"]):
                t += timedelta(minutes=r.randint(5, 25))
                self.app(t, "Claims", vid, vpn_ip, "search_claims", obj="claims", records=r.randint(40, 300))
                self.app(t + timedelta(minutes=4), "Claims", vid, vpn_ip, "bulk_export", obj="claims", records=r.randint(6_000, 15_000))
                self.net(t + timedelta(minutes=2), vpn_ip, self.ip("FS-CLAIMS-01"), 445, "smb", 80_000, r.randint(50_000_000, 300_000_000))
                self.ent("hosts", "FS-CLAIMS-01"); self.ent("ips", vpn_ip)
                self.rel("HOST_CONNECTED_TO_IP", "FS-CLAIMS-01", vpn_ip)
                # Only observable moves are path edges: the VPN gateway's address assignment is not logged.
                self.edge(f"ip:{vpn_ip}", f"host:{org.APPS['Claims']}")
                self.edge(f"ip:{vpn_ip}", "host:FS-CLAIMS-01")

    def sc_compromised_account(self, t: datetime, variant: str) -> None:
        r = self.rng
        victim = self.pick_person([p for p in self.people if p["department"] in ("billing", "clinical", "hr")])
        vid = victim["user_id"]
        other_ws = r.choice([p["workstation"] for p in self.people if p["workstation"] != victim["workstation"] and p["department"] != "it"])
        src_ip = self.ip(other_ws)
        targets = r.sample(["CLM-APP-05", "FS-CLAIMS-01", "EHR-APP-02", "PHARM-API-01", "BKP-SRV-01", "CLM-APP-04"], r.randint(3, 5))
        sc = self._new_scenario("compromised_account", variant, "Compromised-account activity across multiple hosts",
                                f"{vid}'s credentials used from {other_ws} (not the user's workstation), followed by directory enumeration and logons to {len(targets)} servers.")
        with self.scenario(sc):
            self.ent("users", vid); self.ent("hosts", other_ws)
            with self.stage("Logon from an unusual workstation", "Initial Access", ["T1078"]):
                self.auth(t, vid, src_ip, other_ws, "interactive")
                self.rel("USER_AUTHENTICATED_TO_HOST", vid, other_ws)
            with self.stage("Directory enumeration", "Discovery", ["T1087.002"]):
                t += timedelta(minutes=r.randint(5, 20))
                for _ in range(r.randint(3, 6)):
                    self.app(t, "Directory", vid, src_ip, "ldap_search", obj="(objectClass=user)", records=r.randint(40, 90))
                    t += timedelta(seconds=r.randint(20, 60))
                self.edge(f"host:{other_ws}", "host:DC-01")
            proto = "rdp" if variant == "rdp" else "smb"
            with self.stage("Logons to multiple servers", "Lateral Movement", ["T1021.001" if variant == "rdp" else "T1021.002"]):
                for host in targets:
                    t += timedelta(minutes=r.randint(2, 9))
                    self.auth(t, vid, src_ip, host, "remote_interactive" if variant == "rdp" else "network", protocol="ntlm")
                    self.net(t, src_ip, self.ip(host), 3389 if variant == "rdp" else 445, proto, r.randint(20_000, 400_000), r.randint(20_000, 2_000_000))
                    self.ent("hosts", host)
                    self.rel("USER_AUTHENTICATED_TO_HOST", vid, host)
                    self.rel("HOST_CONNECTED_TO_HOST", other_ws, host)
                    self.edge(f"host:{other_ws}", f"host:{host}")

    def sc_privileged(self, t: datetime, variant: str) -> None:
        r = self.rng
        if variant == "group_add":
            member = self.pick_person([p for p in self.people if not p["privileged"]])["user_id"]
            sc = self._new_scenario("privileged_activity", variant, "Unusual privileged activity",
                                    f"The shared helpdesk account adds {member} to Domain Admins outside any change window; {member} then logs on to the jump host and a domain controller.")
            with self.scenario(sc):
                self.ent("users", "admin.helpdesk"); self.ent("users", member); self.ent("hosts", "DC-01")
                with self.stage("Privileged group membership added", "Persistence", ["T1098"]):
                    self.auth(t, "admin.helpdesk", self.ip("JUMP-01"), "DC-01", "network", event_name="group_member_added", group="Domain Admins", member=member)
                    self.rel("USER_AUTHENTICATED_TO_HOST", "admin.helpdesk", "DC-01")
                    self.edge("host:JUMP-01", "host:DC-01")
                with self.stage("New privileges used", "Privilege Escalation", ["T1078.002"]):
                    ws = self.users[member]["workstation"]
                    t += timedelta(minutes=r.randint(10, 40))
                    self.auth(t, member, self.ip(ws), "JUMP-01", "remote_interactive")
                    self.auth(t + timedelta(minutes=3), member, self.ip("JUMP-01"), "DC-01", "remote_interactive")
                    self.ep(t + timedelta(minutes=5), "DC-01", member, "process_start", proc="powershell.exe", parent="explorer.exe", cmd="powershell.exe Get-ADGroupMember 'Domain Admins'")
                    self.ent("hosts", "JUMP-01"); self.ent("hosts", ws)
                    self.rel("USER_AUTHENTICATED_TO_HOST", member, "DC-01")
                    self.edge(f"host:{ws}", "host:JUMP-01")
                    self.edge("host:JUMP-01", "host:DC-01")
        else:  # service account used interactively on a workstation at night
            ws_user = self.pick_person(self.people)
            ws = ws_user["workstation"]
            sc = self._new_scenario("privileged_activity", variant, "Unusual privileged activity",
                                    f"Privileged service account svc-backup logs on interactively to workstation {ws} at night and launches a shell.")
            with self.scenario(sc):
                self.ent("users", "svc-backup"); self.ent("hosts", ws)
                with self.stage("Service account interactive logon", "Privilege Escalation", ["T1078.002"]):
                    self.auth(t, "svc-backup", self.ip(ws), ws, "interactive", protocol="ntlm")
                    self.rel("USER_AUTHENTICATED_TO_HOST", "svc-backup", ws)
                with self.stage("Shell launched under the service account", "Execution", ["T1059.001"]):
                    self.ep(t + timedelta(minutes=2), ws, "svc-backup", "process_start", proc="powershell.exe", parent="cmd.exe",
                            cmd="powershell.exe -NoProfile -EncodedCommand SQBFAFgA", signed=True)
                    self.ep(t + timedelta(minutes=4), ws, "svc-backup", "process_start", proc="net.exe", parent="powershell.exe", cmd="net group \"Domain Admins\" /domain")

    def sc_exfil(self, t: datetime, variant: str) -> None:
        r = self.rng
        if variant == "hr":
            actor = self.pick_person([p for p in self.people if p["department"] == "hr"])["user_id"]
            db, table, client = "DB-HR-02", "employee_records", self.users[actor]["workstation"]
        elif variant == "ehr":
            actor = self.pick_person([p for p in self.people if p["department"] == "clinical"])["user_id"]
            db, table, client = "DB-EHR-01", "patient_records", self.users[actor]["workstation"]
        else:
            actor, db, table, client = "svc-reporting", "DB-CLAIMS-01", "payments", "CLM-APP-05"
        cip = self.ip(client)
        dest = r.choice(org.ATTACKER_IPS)
        sc = self._new_scenario("db_exfiltration", variant, "Abnormal sensitive database access followed by outbound transfer",
                                f"{actor} reads an unusually large volume from {db}.{table}, an archive is staged on {client}, then a large transfer leaves for {dest}.")
        with self.scenario(sc):
            self.ent("users", actor); self.ent("hosts", db); self.ent("hosts", client); self.ent("ips", dest)
            rows = r.randint(90_000, 480_000)
            with self.stage("Bulk read of sensitive table", "Collection", ["T1213"]):
                self.db(t, db, actor, cip, "SELECT", table, rows, client_app="sqlcmd")
                self.net(t, cip, self.ip(db), 1433, "tds", 30_000, rows * 1100)
                self.rel("HOST_CONNECTED_TO_HOST", client, db)
                self.edge(f"host:{client}", f"host:{db}")
            size = int(rows * r.uniform(1500, 4000))
            with self.stage("Archive staged", "Collection", ["T1560.001"]):
                t += timedelta(minutes=r.randint(10, 40))
                self.ep(t, client, actor, "file_create", proc="7z.exe", parent="cmd.exe", cmd="7z.exe a -p export.7z C:\\Temp\\dump\\*",
                        path="C:\\Temp\\export.7z", ext="7z", size=size)
            with self.stage("Large outbound transfer", "Exfiltration", ["T1048"]):
                t += timedelta(minutes=r.randint(10, 60))
                for _ in range(r.randint(2, 4)):
                    self.net(t, cip, dest, 443, "https", size / 3, 80_000, dur_ms=r.randint(300_000, 900_000))
                    t += timedelta(minutes=r.randint(3, 12))
                self.rel("HOST_CONNECTED_TO_IP", client, dest)
                self.edge(f"host:{client}", f"ip:{dest}")

    def sc_ransomware(self, t: datetime, variant: str) -> None:
        r = self.rng
        if variant == "workstation":
            victim = self.pick_person([p for p in self.people if p["department"] in ("billing", "finance")])
            host, user = victim["workstation"], victim["user_id"]
        else:
            host, user = "CLM-APP-05", "admin.helpdesk"
        ip = r.choice(org.ATTACKER_IPS)
        sc = self._new_scenario("ransomware_like", variant, "Ransomware-like sequence (inert process and file telemetry)",
                                f"Suspicious execution on {host}, recovery inhibition, then mass file renames. Represented only by generated process and file records.")
        with self.scenario(sc):
            self.ent("hosts", host); self.ent("users", user)
            with self.stage("Suspicious execution", "Execution", ["T1059.001"]):
                if variant == "workstation":
                    self.ep(t, host, user, "process_start", proc="powershell.exe", parent="winword.exe", cmd="powershell.exe -nop -w hidden -EncodedCommand JABjAD0A")
                    self.net(t + timedelta(seconds=20), self.ip(host), ip, 443, "https", 3_000, 1_400_000)
                    self.ent("ips", ip)
                    self.rel("HOST_CONNECTED_TO_IP", host, ip)
                    self.edge(f"host:{host}", f"ip:{ip}")
                else:
                    src = "FS-CLAIMS-01"
                    self.auth(t, user, self.ip(src), host, "network", protocol="ntlm")
                    self.ep(t + timedelta(seconds=30), host, user, "service_install", proc="services.exe", cmd="sc create updsvc binPath= C:\\Windows\\updsvc.exe", remote_from=src)
                    self.ent("hosts", src)
                    self.rel("HOST_CONNECTED_TO_HOST", src, host)
                    self.edge(f"host:{src}", f"host:{host}")
            with self.stage("Recovery inhibition", "Impact", ["T1490"]):
                t += timedelta(minutes=r.randint(5, 30))
                self.ep(t, host, user, "process_start", proc="vssadmin.exe", parent="cmd.exe", cmd="vssadmin.exe delete shadows /all /quiet")
            with self.stage("Mass file modification", "Impact", ["T1486"]):
                t += timedelta(minutes=r.randint(1, 5))
                for i in range(r.randint(140, 260)):
                    self.ep(t + timedelta(milliseconds=i * r.randint(150, 400)), host, user, "file_rename", proc="updsvc.exe",
                            path=f"D:\\Shares\\docs\\file_{i:05d}.docx.lockd", ext="lockd", signed=False)
                self.ep(t + timedelta(minutes=2), host, user, "file_create", proc="updsvc.exe", path="D:\\Shares\\README_RESTORE.txt", ext="txt", signed=False, size=2_048)

    def sc_flagship(self, t: datetime) -> None:
        """Change Healthcare–inspired multi-stage chain (synthetic; not a reconstruction)."""
        r = self.rng
        ip, exfil = "203.0.113.77", "198.51.100.23"
        sc = self._new_scenario("healthcare_ransomware_chain", "flagship",
                                "Change Healthcare–inspired chain: remote portal access without MFA to encryption",
                                "Synthetic multi-stage scenario inspired by the publicly reported pattern of the 2024 Change Healthcare incident. Not a reconstruction; all records are generated.")
        gw, app4, fs, db = "REMOTE-GW-01", "CLM-APP-04", "FS-CLAIMS-01", "DB-CLAIMS-01"
        with self.scenario(sc):
            self.ent("ips", ip); self.ent("ips", exfil)
            for h in (gw, app4, fs, db):
                self.ent("hosts", h)
            for u in ("m.ortiz", "admin.helpdesk", "svc-claims-etl"):
                self.ent("users", u)
            with self.stage("Remote portal access without MFA", "Initial Access", ["T1133"]):
                self.auth(t, "m.ortiz", ip, gw, "portal", mfa="no", protocol="saml", fingerprint="fp-unregistered-91a2")
                self.rel("USER_AUTHENTICATED_TO_HOST", "m.ortiz", gw)
                self.edge(f"ip:{ip}", f"host:{gw}")
            with self.stage("Session on claims server", "Initial Access", ["T1078"]):
                t += timedelta(minutes=r.randint(10, 25))
                self.auth(t, "m.ortiz", self.ip(gw), app4, "remote_interactive", protocol="ntlm")
                self.net(t, self.ip(gw), self.ip(app4), 3389, "rdp", 400_000, 3_000_000)
                self.rel("USER_AUTHENTICATED_TO_HOST", "m.ortiz", app4)
                self.edge(f"host:{gw}", f"host:{app4}")
            with self.stage("Directory enumeration", "Discovery", ["T1087.002"]):
                t += timedelta(hours=r.uniform(1.5, 2.5))
                for _ in range(4):
                    self.app(t, "Directory", "m.ortiz", self.ip(app4), "ldap_search", obj="(objectCategory=group)", records=r.randint(45, 70))
                    t += timedelta(seconds=r.randint(30, 70))
                self.edge(f"host:{app4}", "host:DC-01")
            with self.stage("LSASS memory access", "Credential Access", ["T1003.001"]):
                t += timedelta(hours=r.uniform(6, 9))
                self.ep(t, app4, "m.ortiz", "process_access", proc="svchelper.exe", parent="cmd.exe", signed=False,
                        sha="e3b7c1d4f09a2b6c8e1f3a5d7c9b0e2f4a6c8d0e1f3b5a7c9d1e3f5a7b9c9a4f", target="lsass.exe", access="PROCESS_VM_READ")
            with self.stage("Admin-share fan-out with helpdesk account", "Lateral Movement", ["T1021.002"]):
                t += timedelta(hours=r.uniform(4, 6))
                for host in [fs, "CLM-APP-05", "BKP-SRV-01", "EHR-APP-02", "PHARM-API-01"]:
                    t += timedelta(minutes=r.randint(1, 3))
                    self.auth(t, "admin.helpdesk", self.ip(app4), host, "network", protocol="ntlm")
                    self.net(t, self.ip(app4), self.ip(host), 445, "smb", r.randint(30_000, 300_000), r.randint(30_000, 900_000))
                    self.ent("hosts", host)
                    self.rel("USER_AUTHENTICATED_TO_HOST", "admin.helpdesk", host)
                    self.rel("HOST_CONNECTED_TO_HOST", app4, host)
                    self.edge(f"host:{app4}", f"host:{host}")
            with self.stage("Remote service created on file server", "Execution", ["T1569.002"]):
                t += timedelta(minutes=r.randint(10, 30))
                self.ep(t, fs, "admin.helpdesk", "file_create", proc="system", path="C:\\Windows\\svcupd.exe", ext="exe", signed=False, remote_from=app4, size=880_000)
                self.ep(t + timedelta(seconds=40), fs, "admin.helpdesk", "service_install", proc="services.exe", cmd="sc create svcupd binPath= C:\\Windows\\svcupd.exe", remote_from=app4)
            with self.stage("Off-schedule bulk claims read", "Collection", ["T1213"]):
                t += timedelta(hours=r.uniform(3, 5))
                for table in ("claims", "payments"):
                    rows = r.randint(800_000, 1_900_000)
                    self.db(t, db, "svc-claims-etl", self.ip(fs), "SELECT", table, rows, client_app="sqlcmd")
                    self.net(t, self.ip(fs), self.ip(db), 1433, "tds", 40_000, rows * 1000)
                    t += timedelta(minutes=r.randint(5, 15))
                self.rel("HOST_CONNECTED_TO_HOST", fs, db)
                self.edge(f"host:{fs}", f"host:{db}")
            with self.stage("Data staged in archive", "Collection", ["T1560.001"]):
                t += timedelta(minutes=r.randint(20, 60))
                self.ep(t, fs, "admin.helpdesk", "file_create", proc="rar.exe", parent="cmd.exe", cmd="rar.exe a -hp claims_q3.rar D:\\stage\\*",
                        path="D:\\stage\\claims_q3.rar", ext="rar", size=4_200_000_000)
            with self.stage("Large outbound transfer", "Exfiltration", ["T1048"]):
                t += timedelta(hours=r.uniform(3, 5))
                for _ in range(4):
                    self.net(t, self.ip(fs), exfil, 443, "https", 1_050_000_000, 120_000, dur_ms=1_200_000)
                    t += timedelta(minutes=r.randint(15, 25))
                self.rel("HOST_CONNECTED_TO_IP", fs, exfil)
                self.edge(f"host:{fs}", f"ip:{exfil}")
            with self.stage("Shadow copies deleted", "Impact", ["T1490"]):
                t += timedelta(minutes=r.randint(8, 15))
                self.ep(t, fs, "admin.helpdesk", "process_start", proc="vssadmin.exe", parent="svcupd.exe", cmd="vssadmin.exe delete shadows /all /quiet")
            with self.stage("Mass file encryption pattern", "Impact", ["T1486"]):
                t += timedelta(minutes=r.randint(2, 6))
                for i in range(r.randint(220, 320)):
                    self.ep(t + timedelta(milliseconds=i * r.randint(120, 300)), fs, "admin.helpdesk", "file_rename", proc="svcupd.exe",
                            path=f"D:\\Shares\\claims\\batch_{i:05d}.pdf.lockd", ext="lockd", signed=False)
                self.ep(t + timedelta(minutes=2), fs, "admin.helpdesk", "file_create", proc="svcupd.exe", path="D:\\Shares\\HOW_TO_RECOVER.txt", ext="txt", signed=False, size=3_100)

    def attacks(self) -> None:
        r = self.rng
        # Flagship chain always present; start on day 2 or 3 during the morning
        self.sc_flagship(self.day(r.randint(2, 3)) + timedelta(hours=8, minutes=r.randint(10, 50)))
        plan = [
            (self.sc_bruteforce, r.choice(["guess", "spray"])),
            (self.sc_bruteforce, r.choice(["guess", "spray"])),
            (self.sc_compromised_account, r.choice(["smb", "rdp"])),
            (self.sc_privileged, r.choice(["group_add", "svc_interactive"])),
            (self.sc_exfil, r.choice(["hr", "ehr", "reporting"])),
            (self.sc_ransomware, r.choice(["workstation", "server"])),
        ]
        if r.random() < 0.5:
            plan.append((self.sc_exfil, r.choice(["hr", "ehr", "reporting"])))
        slots = r.sample(range(4, (self.days - 1) * 4), len(plan))  # 6-hour slots, avoiding day 0
        for (fn, variant), slot in zip(plan, slots):
            t = self.start + timedelta(hours=slot * 6 + r.uniform(0.5, 4.5))
            fn(t, variant)

    # ------------------------------------------------------------------ output
    def generate(self) -> None:
        self.benign()
        self.attacks()

    def write(self, out_dir: Path) -> dict:
        out_dir.mkdir(parents=True, exist_ok=True)
        refs: dict[int, str] = {}
        counts = {}
        gt_rows = []
        prefix = {"auth": "AUTH", "network": "NET", "endpoint": "EDR", "application": "APP", "database": "DB"}
        for src in SOURCES:
            recs = sorted(self.records[src], key=lambda x: x["_t"])
            for i, rec in enumerate(recs, 1):
                rid = f"{prefix[src]}-{self.seed}-{i:06d}"
                rec["_id"] = rid
                ref = f"{src}:{rid}"
                refs[id(rec)] = ref
                gt = rec.get("_gt")
                gt_rows.append({"record_ref": ref, "is_malicious": gt is not None, "label": "malicious" if gt else "benign",
                                "scenario_id": gt[0] if gt else "", "stage": gt[1] if gt else "", "technique": gt[2] if gt else ""})
            counts[src] = len(recs)
            self.records[src] = recs
        quality = self._write_sources(out_dir)
        (out_dir / "inventory.json").write_text(json.dumps(self.inventory(), indent=2))
        with open(out_dir / "ground_truth_events.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["record_ref", "label", "is_malicious", "scenario_id", "stage", "technique"])
            w.writeheader()
            w.writerows(gt_rows)
        incidents = []
        for sc in self.scenarios:
            incidents.append({
                "scenario_id": sc.id, "type": sc.type, "variant": sc.variant, "name": sc.name, "description": sc.description,
                "is_malicious": sc.malicious, "start": sc.start.isoformat() if sc.start else None, "end": sc.end.isoformat() if sc.end else None,
                "stages": [{"name": st.name, "tactic": st.tactic, "techniques": st.techniques, "record_refs": [refs[id(x)] for x in st.refs]} for st in sc.stages],
                "record_refs": [refs[id(x)] for st in sc.stages for x in st.refs],
                "entities": {k: sorted(v) for k, v in sc.entities.items()},
                "expected_relationships": [{"type": a, "source": b, "target": c} for a, b, c in sorted(sc.relationships)],
                "expected_path_edges": [list(e) for e in sc.path_edges],
            })
        (out_dir / "ground_truth_incidents.json").write_text(json.dumps(incidents, indent=2))
        (out_dir / "scenarios.json").write_text(json.dumps({
            "disclaimer": "Synthetic data for a fictional organisation. The flagship scenario is inspired by the publicly reported pattern of the 2024 Change Healthcare ransomware incident; it is not a reconstruction and contains no real data. Attack behaviour is represented only as inert log records.",
            "malicious_scenarios": [{k: v for k, v in i.items() if k in ("scenario_id", "type", "variant", "name", "description", "start", "end")} | {"stages": [s["name"] for s in i["stages"]]} for i in incidents],
            "benign_lookalikes": self.benign_notes,
        }, indent=2))
        (out_dir / "data_dictionary.md").write_text(DATA_DICTIONARY)
        files = {p.name: sha256_file(p) for p in sorted(out_dir.iterdir()) if p.is_file() and p.name != "manifest.json"}
        manifest = {
            "generator_version": GENERATOR_VERSION, "seed": self.seed, "start": self.start.isoformat(), "days": self.days,
            "split": "dev" if self.seed in DEV_SEEDS else "heldout" if self.seed in HELDOUT_SEEDS else "demo",
            "record_counts": counts, "total_records": sum(counts.values()), "malicious_records": sum(1 for g in gt_rows if g["is_malicious"]),
            "malicious_scenarios": len(incidents), "injected_quality_issues": quality, "files": files,
        }
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
        return manifest

    def _write_sources(self, out_dir: Path) -> dict:
        """Write each source in its own vendor-like format; inject a few documented quality issues."""
        r = random.Random(self.seed * 7 + 1)
        issues = {"duplicate_rows": 0, "malformed_rows": 0}

        def iso(t):
            return t.isoformat().replace("+00:00", "Z")

        # auth.csv — "YYYY-MM-DD HH:MM:SS" in UTC
        with open(out_dir / "auth.csv", "w", newline="") as fh:
            cols = ["record_id", "time", "user", "src_ip", "dst_host", "logon_type", "auth_protocol", "result", "failure_reason", "mfa_used",
                    "event_name", "group", "member", "device_fingerprint"]
            w = csv.writer(fh)
            w.writerow(cols)
            for rec in self.records["auth"]:
                w.writerow([rec["_id"], rec["_t"].strftime("%Y-%m-%d %H:%M:%S")] + [rec[c] for c in cols[2:]])
            w.writerow(["AUTH-BAD-1", "not-a-time", "x.user", "10.40.5.1", "WS-CLIN-101", "interactive", "kerberos", "SUCCESS", "", "na", "logon", "", "", ""])
            w.writerow(["AUTH-BAD-2", "", "", "", "", "", "", "", "", "", "", "", "", ""])
            issues["malformed_rows"] += 2
        # network.csv — epoch seconds; a few exact duplicate rows (log-shipper retransmission)
        with open(out_dir / "network.csv", "w", newline="") as fh:
            cols = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "app_proto", "bytes_out", "bytes_in", "duration_ms", "action", "sensor"]
            w = csv.writer(fh)
            w.writerow(["record_id", "start_time"] + cols)
            for rec in self.records["network"]:
                row = [rec["_id"], f"{rec['_t'].timestamp():.3f}"] + [rec[c] for c in cols]
                w.writerow(row)
                if r.random() < 0.003 and not rec.get("_gt"):
                    w.writerow(row)
                    issues["duplicate_rows"] += 1
        # endpoint.jsonl — nested JSON with ISO timestamps
        with open(out_dir / "endpoint.jsonl", "w") as fh:
            for rec in self.records["endpoint"]:
                fh.write(json.dumps({"id": rec["_id"], "@timestamp": iso(rec["_t"]), "host": {"name": rec["host"]}, "user": {"name": rec["user"]},
                                     "event": rec["event"], "process": rec["process"], "file": rec["file"], "target": rec["target"], "remote": rec["remote"]}) + "\n")
            fh.write('{"id": "EDR-BAD-1", "@timestamp": "2026-13-45T99:00:00Z", "host": {"name": "WS-X"}}\n')
            fh.write("{not valid json\n")
            issues["malformed_rows"] += 2
        # application.jsonl — ISO with offset
        with open(out_dir / "application.jsonl", "w") as fh:
            for rec in self.records["application"]:
                fh.write(json.dumps({"rid": rec["_id"], "ts": rec["_t"].isoformat(), **{k: rec[k] for k in ("app", "user", "client_ip", "action", "object", "records", "status", "http_status", "ticket")}}) + "\n")
        # database.csv — day-first timestamps with milliseconds
        with open(out_dir / "database.csv", "w", newline="") as fh:
            cols = ["db_host", "db_user", "client_ip", "client_app", "statement", "table_name", "rows_affected", "duration_ms", "status"]
            w = csv.writer(fh)
            w.writerow(["rec_id", "event_time"] + cols)
            for rec in self.records["database"]:
                w.writerow([rec["_id"], rec["_t"].strftime("%d/%m/%Y %H:%M:%S.") + f"{rec['_t'].microsecond // 1000:03d}"] + [rec[c] for c in cols])
        return issues


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_dataset(seed: int, out_root: Path, days: int = 7, start: datetime | None = None) -> tuple[Path, dict]:
    g = Generator(seed=seed, start=start, days=days)
    g.generate()
    out = out_root / f"synthetic-seed{seed}"
    manifest = g.write(out)
    return out, manifest


DATA_DICTIONARY = """# Synthetic healthcare telemetry — data dictionary

Fictional organisation: **Northwind Health Services**. All addresses are RFC 1918 (internal) or RFC 5737
documentation ranges (external); domains use `.example`. Organisation local time is treated as UTC.

Attack behaviour is represented only as **inert log records**. The flagship scenario is *inspired by* the
publicly reported pattern of the 2024 Change Healthcare ransomware incident; it is **not** a reconstruction.

## Files

| File | Format | Timestamp field | Notes |
|---|---|---|---|
| auth.csv | CSV | `time` — `YYYY-MM-DD HH:MM:SS` (UTC) | logons, failures, lockouts, Kerberos TGS, group changes |
| network.csv | CSV | `start_time` — Unix epoch seconds | flow records from the edge firewall / core tap; contains a few exact duplicate rows |
| endpoint.jsonl | JSON lines | `@timestamp` — ISO-8601 `Z` | process, file, service and process-access events |
| application.jsonl | JSON lines | `ts` — ISO-8601 with offset | EHR, Claims, Directory (LDAP), ChangeMgmt and Helpdesk audit logs |
| database.csv | CSV | `event_time` — `DD/MM/YYYY HH:MM:SS.mmm` (UTC, day first) | database audit log |
| inventory.json | JSON | — | assets, users, service-account schedules, allow-listed destinations, topology (CMDB context, **not** labels) |
| scenarios.json | JSON | — | descriptions of malicious scenarios and benign look-alike activity |
| ground_truth_events.csv | CSV | — | **evaluation only**: record-level labels (`record_ref` = `<source>:<record id>`) |
| ground_truth_incidents.json | JSON | — | **evaluation only**: scenario-level incidents, stages, expected relationships and path edges |
| manifest.json | JSON | — | seed, split, counts, injected quality issues, SHA-256 of every file |

Malformed rows are injected on purpose (`AUTH-BAD-*`, `EDR-BAD-*`, one invalid JSON line) to exercise rejected-row handling.

## auth.csv
`record_id`, `time`, `user`, `src_ip`, `dst_host`, `logon_type` (interactive, network, remote_interactive, vpn, portal),
`auth_protocol`, `result` (SUCCESS/FAILURE), `failure_reason`, `mfa_used` (yes/no/na), `event_name`
(logon, logoff, tgs_request, account_locked, group_member_added), `group`, `member`, `device_fingerprint`.

## network.csv
`record_id`, `start_time`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `app_proto`, `bytes_out`, `bytes_in`,
`duration_ms`, `action` (ALLOW/DENY), `sensor`. Flow records carry **no user or host name**; host names may be resolved
from `inventory.json` and are then stored as an explicit enrichment, never as an observed field.

## endpoint.jsonl
`id`, `@timestamp`, `host.name`, `user.name`, `event.kind` (process_start, process_access, file_create, file_rename,
service_install), `process.{name,parent_name,command_line,pid,signed,sha256}`, `file.{path,extension,size}`,
`target.{process,access}`, `remote.source_host`.

## application.jsonl
`rid`, `ts`, `app`, `user`, `client_ip`, `action`, `object`, `records`, `status`, `http_status`, `ticket`.

## database.csv
`rec_id`, `event_time`, `db_host`, `db_user`, `client_ip`, `client_app`, `statement` (SELECT, BACKUP, …), `table_name`,
`rows_affected`, `duration_ms`, `status`.

## Ground truth
* Event level: one row per record; `is_malicious`, `scenario_id`, `stage`, `technique`.
* Incident level: one object per malicious scenario with ordered `stages` (tactic, techniques, record refs),
  `entities`, `expected_relationships` (typed) and `expected_path_edges` (ordered entity → entity moves).
* Path-edge entities are `host:<name>` when the address belongs to an inventory asset, otherwise `ip:<address>`.

Seeds: development (rule tuning) 101–103; held-out (evaluation only) 201–205; demonstration 7.
"""
