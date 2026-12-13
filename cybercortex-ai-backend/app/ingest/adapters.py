"""Source adapters: read raw records and map them onto the canonical schema.

Adapters never invent identities, timestamps, addresses or relationships. Values that a source does not
provide stay None. Host names resolved from an inventory are stored only under
observed_attributes["enrichment"] together with the lookup method.
"""
from __future__ import annotations

import csv
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.ingest.canonical import parse_timestamp, to_int


@dataclass
class MapContext:
    dataset_id: str
    filename: str
    inventory: dict = field(default_factory=dict)

    def __post_init__(self):
        assets = self.inventory.get("assets", [])
        self.ip_to_host = {a["ip"]: a["hostname"] for a in assets}
        self.app_hosts = self.inventory.get("applications", {})
        self.sensitive = {(db, t["table"]): t["sensitive"] for db, ts in self.inventory.get("database_tables", {}).items() for t in ts}

    def enrich_ips(self, src: str | None, dst: str | None) -> dict:
        out = {}
        if src and src in self.ip_to_host:
            out["src_host"] = self.ip_to_host[src]
        if dst and dst in self.ip_to_host:
            out["dst_host"] = self.ip_to_host[dst]
        if out:
            out["method"] = "inventory_ip_lookup"
        return out


class Adapter:
    name = "base"
    source_type = ""
    label_fields: tuple[str, ...] = ()
    description = ""

    def read(self, path: Path) -> Iterator[tuple[int, dict | Exception]]:
        raise NotImplementedError

    def map(self, raw: dict, ctx: MapContext) -> dict:
        raise NotImplementedError

    def record_ref(self, raw: dict, row_number: int, ctx: MapContext) -> str:
        return f"{ctx.filename}#{row_number}"


def read_csv(path: Path, encoding: str = "utf-8") -> Iterator[tuple[int, dict | Exception]]:
    with open(path, newline="", encoding=encoding, errors="replace") as fh:
        reader = csv.reader(fh)
        header = [h.strip() for h in next(reader)]
        for i, row in enumerate(reader, start=2):
            if len(row) != len(header):
                yield i, ValueError(f"expected {len(header)} columns, found {len(row)}")
                continue
            yield i, dict(zip(header, row))


def read_jsonl(path: Path) -> Iterator[tuple[int, dict | Exception]]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                yield i, obj if isinstance(obj, dict) else ValueError("JSON line is not an object")
            except json.JSONDecodeError as e:
                yield i, ValueError(f"invalid JSON: {e.msg}")


def read_json_array(path: Path) -> Iterator[tuple[int, dict | Exception]]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        data = data.get("events") or data.get("records") or [data]
    for i, obj in enumerate(data, start=1):
        yield i, obj if isinstance(obj, dict) else ValueError("array element is not an object")


def fmt_bytes(n: Any) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


# ================================================================= synthetic healthcare sources
class SynthAuth(Adapter):
    name, source_type = "synthetic.auth", "authentication"
    description = "Synthetic authentication log (auth.csv)"
    EVENT_TYPES = {"logoff": "logoff", "tgs_request": "kerberos_tgs", "account_locked": "account_lockout", "group_member_added": "group_membership_add"}

    def read(self, path):
        return read_csv(path)

    def record_ref(self, raw, row_number, ctx):
        return f"auth:{raw['record_id']}"

    def map(self, raw, ctx):
        ev = raw["event_name"]
        et = self.EVENT_TYPES.get(ev) or ("auth_success" if raw["result"] == "SUCCESS" else "auth_failure")
        attrs = {k: raw[k] for k in ("logon_type", "auth_protocol", "mfa_used", "failure_reason", "group", "member", "device_fingerprint") if raw.get(k)}
        enr = ctx.enrich_ips(raw.get("src_ip"), None)
        if enr:
            attrs["enrichment"] = enr
        user, host, src = raw.get("user") or None, raw.get("dst_host") or None, raw.get("src_ip") or None
        if et == "group_membership_add":
            desc = f"{user} added {raw.get('member')} to group '{raw.get('group')}' on {host}"
        elif et == "auth_failure":
            desc = f"Failed {raw.get('logon_type')} logon for {user} to {host} from {src} ({raw.get('failure_reason') or 'unknown reason'})"
        elif et == "auth_success":
            mfa = {"yes": "MFA satisfied", "no": "no MFA", "na": "MFA not applicable"}.get(raw.get("mfa_used", ""), "")
            desc = f"{user} logged on to {host} ({raw.get('logon_type')}) from {src}; {mfa}"
        elif et == "account_lockout":
            desc = f"Account {user} locked out on {host}"
        elif et == "kerberos_tgs":
            desc = f"Kerberos service ticket requested by {user} from {src}"
        else:
            desc = f"{user} logged off from {host}"
        return {"timestamp": parse_timestamp(raw["time"], "%Y-%m-%d %H:%M:%S"), "source_type": self.source_type, "event_type": et,
                "user_id": user, "host_id": host, "source_ip": src, "destination_ip": None, "action": raw.get("logon_type"),
                "outcome": "success" if raw.get("result") == "SUCCESS" else "failure", "asset_id": host, "observed_attributes": attrs, "description": desc}


class SynthNetwork(Adapter):
    name, source_type = "synthetic.network", "network"
    description = "Synthetic flow log (network.csv)"

    def read(self, path):
        return read_csv(path)

    def record_ref(self, raw, row_number, ctx):
        return f"network:{raw['record_id']}"

    def map(self, raw, ctx):
        src, dst = raw.get("src_ip") or None, raw.get("dst_ip") or None
        attrs = {"protocol": raw.get("protocol"), "app_proto": raw.get("app_proto"), "bytes_out": to_int(raw.get("bytes_out")),
                 "bytes_in": to_int(raw.get("bytes_in")), "duration_ms": to_int(raw.get("duration_ms")), "sensor": raw.get("sensor")}
        enr = ctx.enrich_ips(src, dst)
        if enr:
            attrs["enrichment"] = enr
        denied = raw.get("action") == "DENY"
        dport = to_int(raw.get("dst_port"))
        desc = (f"{attrs['app_proto']}/{dport} {enr.get('src_host', src)} → {enr.get('dst_host', dst)}: "
                f"{fmt_bytes(attrs['bytes_out'])} out, {fmt_bytes(attrs['bytes_in'])} in{' (denied)' if denied else ''}")
        return {"timestamp": parse_timestamp(raw["start_time"], "epoch"), "source_type": self.source_type,
                "event_type": "network_flow_denied" if denied else "network_flow", "user_id": None, "host_id": None,
                "source_ip": src, "destination_ip": dst, "source_port": to_int(raw.get("src_port")), "destination_port": dport,
                "action": raw.get("app_proto"), "outcome": "failure" if denied else "success", "asset_id": enr.get("dst_host"),
                "observed_attributes": attrs, "description": desc}


class SynthEndpoint(Adapter):
    name, source_type = "synthetic.endpoint", "endpoint"
    description = "Synthetic EDR telemetry (endpoint.jsonl)"

    def read(self, path):
        return read_jsonl(path)

    def record_ref(self, raw, row_number, ctx):
        return f"endpoint:{raw['id']}"

    def map(self, raw, ctx):
        proc, f, tgt = raw.get("process", {}), raw.get("file", {}), raw.get("target", {})
        kind = raw["event"]["kind"]
        host, user = raw["host"]["name"], (raw.get("user") or {}).get("name")
        attrs = {"process_name": proc.get("name"), "parent_process": proc.get("parent_name"), "command_line": proc.get("command_line"),
                 "pid": proc.get("pid"), "signed": proc.get("signed"), "sha256": proc.get("sha256"), "file_path": f.get("path"),
                 "file_extension": f.get("extension"), "file_size": f.get("size"), "target_process": tgt.get("process"),
                 "access": tgt.get("access"), "remote_source_host": (raw.get("remote") or {}).get("source_host")}
        attrs = {k: v for k, v in attrs.items() if v not in (None, "", 0)}
        if kind == "process_start":
            desc = f"{proc.get('name')} started by {proc.get('parent_name') or 'unknown parent'} on {host}" + (f": {proc.get('command_line')}" if proc.get("command_line") else "")
        elif kind == "process_access":
            desc = f"{proc.get('name')} ({'signed' if proc.get('signed') else 'unsigned'}) opened {tgt.get('process')} with {tgt.get('access')} on {host}"
        elif kind in ("file_create", "file_rename"):
            desc = f"{proc.get('name') or 'process'} {'created' if kind == 'file_create' else 'renamed'} {f.get('path')} on {host}" + (f" ({fmt_bytes(f.get('size'))})" if f.get("size") else "")
        elif kind == "service_install":
            desc = f"Service installed on {host}" + (f" from {attrs.get('remote_source_host')}" if attrs.get("remote_source_host") else "") + f": {proc.get('command_line', '')}"
        else:
            desc = f"{kind} on {host}"
        return {"timestamp": parse_timestamp(raw["@timestamp"]), "source_type": self.source_type, "event_type": kind, "user_id": user,
                "host_id": host, "action": proc.get("name") or kind, "outcome": "success", "asset_id": host, "observed_attributes": attrs, "description": desc}


class SynthApplication(Adapter):
    name, source_type = "synthetic.application", "application"
    description = "Synthetic application audit log (application.jsonl)"

    def read(self, path):
        return read_jsonl(path)

    def record_ref(self, raw, row_number, ctx):
        return f"application:{raw['rid']}"

    def map(self, raw, ctx):
        client = raw.get("client_ip") or None
        attrs = {k: raw.get(k) for k in ("app", "object", "records", "http_status", "ticket", "status") if raw.get(k) not in (None, "")}
        enr = ctx.enrich_ips(client, None)
        app_host = ctx.app_hosts.get(raw.get("app"))
        if enr.get("src_host"):
            enr["client_host"] = enr.pop("src_host")
        if app_host:
            enr["dst_host"] = app_host
            enr["method"] = "inventory_ip_lookup+application_registry"
        if enr:
            attrs["enrichment"] = enr
        recs = raw.get("records") or 0
        desc = f"{raw.get('app')}: {raw.get('user')} {raw.get('action').replace('_', ' ')}" + (f" {raw.get('object')}" if raw.get("object") else "") + \
               (f" ({recs:,} records)" if recs and recs > 1 else "") + (f" [ticket {raw.get('ticket')}]" if raw.get("ticket") else "")
        return {"timestamp": parse_timestamp(raw["ts"]), "source_type": self.source_type, "event_type": raw.get("action"),
                "user_id": raw.get("user") or None, "host_id": None, "source_ip": client, "action": raw.get("action"),
                "outcome": "success" if raw.get("status") == "ok" else "failure", "asset_id": app_host, "observed_attributes": attrs, "description": desc}


class SynthDatabase(Adapter):
    name, source_type = "synthetic.database", "database"
    description = "Synthetic database audit log (database.csv)"

    def read(self, path):
        return read_csv(path)

    def record_ref(self, raw, row_number, ctx):
        return f"database:{raw['rec_id']}"

    def map(self, raw, ctx):
        db, table, client = raw.get("db_host"), raw.get("table_name"), raw.get("client_ip") or None
        rows = to_int(raw.get("rows_affected"))
        attrs = {"statement": raw.get("statement"), "table": table, "rows": rows, "duration_ms": to_int(raw.get("duration_ms")),
                 "client_app": raw.get("client_app"), "status": raw.get("status")}
        enr = ctx.enrich_ips(client, None)
        if enr.get("src_host"):
            enr["client_host"] = enr.pop("src_host")
        if (db, table) in ctx.sensitive:
            enr["table_sensitive"] = ctx.sensitive[(db, table)]
            enr.setdefault("method", "inventory_ip_lookup")
        if enr:
            attrs["enrichment"] = enr
        stmt = (raw.get("statement") or "").upper()
        et = {"SELECT": "db_query", "BACKUP": "db_backup"}.get(stmt, f"db_{stmt.lower() or 'statement'}")
        desc = f"{raw.get('db_user')} ran {stmt} on {db}.{table} from {enr.get('client_host', client)}: {rows:,} rows"
        return {"timestamp": parse_timestamp(raw["event_time"], "%d/%m/%Y %H:%M:%S.%f"), "source_type": self.source_type, "event_type": et,
                "user_id": raw.get("db_user") or None, "host_id": db, "source_ip": client, "action": stmt,
                "outcome": "success" if raw.get("status") == "OK" else "failure", "asset_id": db, "observed_attributes": attrs, "description": desc}


SYNTHETIC_FILES = {"auth.csv": SynthAuth, "network.csv": SynthNetwork, "endpoint.jsonl": SynthEndpoint,
                   "application.jsonl": SynthApplication, "database.csv": SynthDatabase}


# ================================================================= generic uploads with column mapping
class MappedAdapter(Adapter):
    """CSV / JSON upload with an explicit column mapping supplied by the user.

    mapping keys: timestamp (required), source_type (fixed value), event_type (column) or event_type_value,
    user_id, host_id, source_ip, destination_ip, source_port, destination_port, action, outcome, asset_id,
    record_id; plus timestamp_format ("auto" | "epoch" | "epoch_ms" | strptime pattern), tz_offset_hours,
    dayfirst, and label_column (moved to the evaluation store, never stored on the event).
    """

    name = "mapped"

    def __init__(self, mapping: dict, fmt: str):
        self.mapping = mapping
        self.fmt = fmt
        self.source_type = mapping.get("source_type", "network")
        self.label_fields = (mapping["label_column"],) if mapping.get("label_column") else ()
        missing = [k for k in ("timestamp",) if not mapping.get(k)]
        if missing:
            raise ValueError(f"column mapping is missing required keys: {missing}")
        if not (mapping.get("event_type") or mapping.get("event_type_value")):
            raise ValueError("column mapping needs 'event_type' (a column) or 'event_type_value' (a constant)")

    def read(self, path):
        if self.fmt == "csv":
            return read_csv(path)
        if self.fmt == "jsonl":
            return read_jsonl(path)
        return read_json_array(path)

    def record_ref(self, raw, row_number, ctx):
        rid = self.mapping.get("record_id")
        return f"{ctx.filename}:{raw.get(rid)}" if rid and raw.get(rid) else f"{ctx.filename}#{row_number}"

    def map(self, raw, ctx):
        m = self.mapping

        def col(key):
            c = m.get(key)
            v = raw.get(c) if c else None
            return None if v in ("", None) else v

        mapped_cols = {v for k, v in m.items() if isinstance(v, str) and k not in ("source_type", "event_type_value", "timestamp_format")}
        attrs = {k: v for k, v in raw.items() if k not in mapped_cols and v not in ("", None)}
        src, dst = col("source_ip"), col("destination_ip")
        enr = ctx.enrich_ips(src, dst)
        if enr:
            attrs["enrichment"] = enr
        et = col("event_type") or m.get("event_type_value")
        ts = parse_timestamp(col("timestamp"), m.get("timestamp_format", "auto"), float(m.get("tz_offset_hours", 0)), bool(m.get("dayfirst", False)))
        return {"timestamp": ts, "source_type": self.source_type, "event_type": str(et), "user_id": col("user_id"), "host_id": col("host_id"),
                "source_ip": src, "destination_ip": dst, "source_port": to_int(col("source_port")), "destination_port": to_int(col("destination_port")),
                "action": col("action"), "outcome": col("outcome"), "asset_id": col("asset_id"), "observed_attributes": attrs,
                "description": f"{et}" + (f" by {col('user_id')}" if col("user_id") else "") + (f" on {col('host_id')}" if col("host_id") else "") +
                               (f" {src} → {dst}" if src or dst else "")}
