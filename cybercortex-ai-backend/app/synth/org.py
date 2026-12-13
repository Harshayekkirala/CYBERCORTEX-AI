"""Fictional organisation "Northwind Health Services" used by the synthetic generator.

All IPs are RFC 1918 (internal) or RFC 5737 documentation ranges (external); domains use the
reserved .example TLD. Nothing here refers to a real system or person.
"""

ASSETS = [
    # hostname, ip, kind, criticality, service, owner, roles
    ("DC-01", "10.10.1.10", "Domain Controller", "Tier 0", "Active Directory", "Identity Ops", ["auth_hub"]),
    ("DC-02", "10.10.1.11", "Domain Controller", "Tier 0", "Active Directory", "Identity Ops", ["auth_hub"]),
    ("VPN-GW-01", "10.10.0.6", "Gateway", "Tier 1", "Corporate VPN", "Network Ops", ["gateway", "vpn"]),
    ("REMOTE-GW-01", "10.10.0.5", "Gateway", "Tier 1", "Remote Access Portal", "Network Ops", ["gateway", "remote_portal"]),
    ("EDGE-FW-01", "10.10.0.1", "Gateway", "Tier 1", "Perimeter Firewall", "Network Ops", ["gateway", "egress_sensor"]),
    ("JUMP-01", "10.10.2.5", "Server", "Tier 1", "Admin Jump Host", "IT Operations", ["admin"]),
    ("SEC-SCAN-01", "10.10.9.60", "Server", "Tier 2", "Vulnerability Scanner", "Security", ["authorized_scanner"]),
    ("SIEM-COL-01", "10.10.9.50", "Server", "Tier 1", "Log Collector", "Security", []),
    ("CLM-APP-04", "10.20.4.14", "Server", "Tier 1", "Claims Processing", "Revenue Cycle IT", []),
    ("CLM-APP-05", "10.20.4.15", "Server", "Tier 1", "Claims Processing", "Revenue Cycle IT", []),
    ("FS-CLAIMS-01", "10.20.5.21", "Server", "Tier 1", "Claims File Store", "Revenue Cycle IT", ["file_server"]),
    ("DB-CLAIMS-01", "10.20.6.31", "Database", "Tier 0", "Claims Database", "Data Platform", ["database"]),
    ("DB-HR-02", "10.20.6.42", "Database", "Tier 1", "HR Records", "Data Platform", ["database"]),
    ("DB-EHR-01", "10.20.6.50", "Database", "Tier 0", "EHR Database", "Data Platform", ["database"]),
    ("EHR-APP-02", "10.20.7.12", "Server", "Tier 0", "Electronic Health Records", "Clinical IT", []),
    ("PHARM-API-01", "10.20.7.33", "Web App", "Tier 1", "Pharmacy Eligibility API", "Clinical IT", []),
    ("PORTAL-WEB-01", "10.30.1.20", "Web App", "Tier 2", "Patient Portal", "Digital", []),
    ("BKP-SRV-01", "10.20.9.10", "Server", "Tier 1", "Backup Vault", "Infrastructure", ["backup"]),
]

DEPARTMENTS = {
    "clinical": ("WS-CLIN", "10.40.5", "Clinical Workstation", "Clinical IT"),
    "billing": ("WS-BILL", "10.40.6", "Billing Workstation", "Revenue Cycle IT"),
    "finance": ("FIN-WS", "10.40.2", "Finance Workstation", "Finance"),
    "hr": ("WS-HR", "10.40.4", "HR Workstation", "Human Resources"),
    "engineering": ("WS-ENG", "10.40.3", "Engineering Workstation", "Engineering"),
    "it": ("WS-ADM", "10.40.8", "IT Admin Workstation", "IT Operations"),
    "security": ("WS-SOC", "10.40.9", "SOC Analyst Workstation", "Security"),
}

# user id, display name, department, shift ("day" 08-17, "night" 20-05), extra flags
PEOPLE = [
    ("m.ortiz", "M. Ortiz", "billing", "day", []),
    ("r.patel", "R. Patel", "finance", "day", []),
    ("t.nguyen", "T. Nguyen", "clinical", "day", ["remote_worker"]),
    ("a.kowalski", "A. Kowalski", "clinical", "night", []),
    ("j.mensah", "J. Mensah", "clinical", "day", []),
    ("l.fischer", "L. Fischer", "engineering", "day", ["remote_worker"]),
    ("k.osei", "K. Osei", "hr", "day", []),
    ("d.silva", "D. Silva", "billing", "day", []),
    ("p.yamada", "P. Yamada", "engineering", "day", ["remote_worker"]),
    ("e.brennan", "E. Brennan", "finance", "day", ["mfa_exempt"]),
    ("s.ahmed", "S. Ahmed", "clinical", "day", []),
    ("c.romero", "C. Romero", "clinical", "night", []),
    ("h.kim", "H. Kim", "clinical", "day", []),
    ("b.okafor", "B. Okafor", "clinical", "day", []),
    ("n.ivanova", "N. Ivanova", "clinical", "night", []),
    ("f.dubois", "F. Dubois", "clinical", "day", []),
    ("g.rossi", "G. Rossi", "billing", "day", []),
    ("y.tanaka", "Y. Tanaka", "billing", "day", []),
    ("o.hansen", "O. Hansen", "billing", "day", ["remote_worker"]),
    ("i.novak", "I. Novak", "finance", "day", []),
    ("v.costa", "V. Costa", "hr", "day", []),
    ("w.zhang", "W. Zhang", "engineering", "day", []),
    ("q.murphy", "Q. Murphy", "engineering", "day", ["remote_worker"]),
    ("u.bauer", "U. Bauer", "clinical", "day", []),
    ("x.lopez", "X. Lopez", "clinical", "day", []),
    ("z.ali", "Z. Ali", "billing", "day", []),
    ("a.rivera", "A. Rivera", "security", "day", []),
    ("s.chen", "S. Chen", "security", "day", []),
    ("j.okafor", "J. Okafor", "it", "day", ["admin"]),
    ("m.haddad", "M. Haddad", "it", "day", ["admin"]),
]

# Privileged and service accounts (no workstation of their own)
ADMIN_ACCOUNTS = [
    ("adm-jokafor", "j.okafor", "Domain admin account for J. Okafor"),
    ("adm-mhaddad", "m.haddad", "Domain admin account for M. Haddad"),
    ("admin.helpdesk", None, "Shared helpdesk admin account (local admin on servers)"),
]

SERVICE_ACCOUNTS = {
    # account: (runs on host, target db host, schedule hours UTC, description)
    "svc-claims-etl": ("CLM-APP-04", "DB-CLAIMS-01", [1, 2], "Nightly claims ETL"),
    "svc-backup": ("BKP-SRV-01", None, [2, 3], "Nightly backup of databases and file stores"),
    "svc-reporting": ("CLM-APP-05", "DB-CLAIMS-01", [6], "Daily revenue report"),
    "svc-ehr-app": ("EHR-APP-02", "DB-EHR-01", list(range(24)), "EHR application database account"),
    "svc-scanner": ("SEC-SCAN-01", None, [22, 23], "Authorised weekly vulnerability scan"),
}

PRIVILEGED_GROUPS = ["Domain Admins", "Enterprise Admins", "Backup Operators"]
STANDARD_GROUPS = ["Claims-Analysts", "Clinical-Staff", "VPN-Users", "Finance-Reporting", "HR-Staff"]

DB_TABLES = {
    "DB-CLAIMS-01": [("claims", True), ("claim_lines", True), ("payments", True), ("providers", False), ("ref_codes", False)],
    "DB-HR-02": [("employee_records", True), ("payroll", True), ("departments", False)],
    "DB-EHR-01": [("patient_records", True), ("encounters", True), ("prescriptions", True), ("wards", False)],
}

# Legitimate external destinations (inventory allow-list): SaaS, offsite backup provider
KNOWN_EXTERNAL = {
    "198.51.100.200": "Offsite backup provider (contracted)",
    "198.51.100.201": "Offsite backup provider (contracted)",
    "192.0.2.10": "Email and collaboration SaaS",
    "192.0.2.11": "Email and collaboration SaaS",
    "192.0.2.20": "Software update CDN",
    "192.0.2.30": "Code hosting SaaS",
}

# Home / travel egress addresses used by remote workers (benign, documentation ranges)
REMOTE_WORKER_IPS = ["203.0.113.20", "203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24", "203.0.113.25"]

# Attacker infrastructure pool. Some of these appear in the demo intel feed, others do not.
ATTACKER_IPS = ["203.0.113.77", "203.0.113.140", "198.51.100.23", "198.51.100.88", "192.0.2.44",
                "203.0.113.151", "203.0.113.166", "198.51.100.57", "198.51.100.73", "192.0.2.97"]

APPS = {
    "EHR": "EHR-APP-02",
    "Claims": "CLM-APP-04",
    "PatientPortal": "PORTAL-WEB-01",
    "PharmacyAPI": "PHARM-API-01",
    "Directory": "DC-01",
    "ChangeMgmt": "JUMP-01",
    "Helpdesk": "JUMP-01",
}

# Network reachability used by the hypothesis model (who may open which service to whom).
TOPOLOGY_RULES = [
    {"from_role": "workstation", "to": ["FS-CLAIMS-01"], "service": "smb", "port": 445},
    {"from": ["CLM-APP-04", "CLM-APP-05"], "to": ["DB-CLAIMS-01", "FS-CLAIMS-01"], "service": "sql/smb", "port": 1433},
    {"from": ["EHR-APP-02"], "to": ["DB-EHR-01"], "service": "sql", "port": 1433},
    {"from": ["BKP-SRV-01"], "to": ["DB-CLAIMS-01", "DB-HR-02", "DB-EHR-01", "FS-CLAIMS-01"], "service": "backup", "port": 445},
    {"from": ["JUMP-01"], "to": "all_servers", "service": "rdp/smb", "port": 3389},
    {"from": ["FS-CLAIMS-01"], "to": ["DB-CLAIMS-01", "BKP-SRV-01", "CLM-APP-05"], "service": "smb/sql", "port": 445},
]

# Hosts where the shared helpdesk account has local administrator rights (admin-share reachable)
HELPDESK_ADMIN_HOSTS = ["CLM-APP-04", "CLM-APP-05", "FS-CLAIMS-01", "BKP-SRV-01", "EHR-APP-02", "PHARM-API-01"]
