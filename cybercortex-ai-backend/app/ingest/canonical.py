"""Canonical event schema and normalisation helpers."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import BaseModel, Field, field_validator

SOURCE_TYPES = ("authentication", "network", "endpoint", "application", "database")


class CanonicalEvent(BaseModel):
    """One normalised security event. Missing values stay None; nothing is inferred into these fields."""

    event_id: str
    timestamp: datetime
    source_type: str
    event_type: str = Field(min_length=1, max_length=60)
    user_id: str | None = None
    host_id: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    action: str | None = None
    outcome: str | None = None  # success | failure | unknown
    asset_id: str | None = None
    observed_attributes: dict[str, Any] = Field(default_factory=dict)
    dataset_id: str
    provenance: dict[str, Any]
    original_record_reference: str
    content_hash: str
    description: str = ""

    @field_validator("timestamp")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware (normalise to UTC before validation)")
        v = v.astimezone(timezone.utc)
        if not (datetime(1990, 1, 1, tzinfo=timezone.utc) <= v <= datetime(2100, 1, 1, tzinfo=timezone.utc)):
            raise ValueError(f"timestamp {v.isoformat()} outside plausible range")
        return v

    @field_validator("source_type")
    @classmethod
    def _source(cls, v: str) -> str:
        if v not in SOURCE_TYPES:
            raise ValueError(f"source_type must be one of {SOURCE_TYPES}")
        return v

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        if v in (None, ""):
            return None
        ipaddress.ip_address(v)  # raises ValueError on malformed addresses
        return v

    @field_validator("user_id", "host_id", "action", "asset_id")
    @classmethod
    def _blank(cls, v: str | None) -> str | None:
        return None if v is None or str(v).strip() == "" else str(v).strip()

    @field_validator("outcome")
    @classmethod
    def _outcome(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.lower()
        return v if v in ("success", "failure", "unknown") else "unknown"


def stable_hash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()


def make_event_id(dataset_id: str, content_hash: str) -> str:
    return "EVT-" + hashlib.sha1(f"{dataset_id}|{content_hash}".encode()).hexdigest()[:12].upper()


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]


def is_internal(ip: str | None) -> bool:
    """RFC 1918 / loopback / link-local only. (ipaddress.is_private also covers the RFC 5737
    documentation ranges, which this project uses for *external* addresses.)"""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in INTERNAL_NETS if n.version == addr.version)


# ---------------------------------------------------------------- timestamp normalisation
def parse_timestamp(value: Any, fmt: str = "auto", tz_offset_hours: float = 0.0, dayfirst: bool = False) -> datetime:
    """Normalise a timestamp to aware UTC.

    fmt: "auto" (ISO-8601), "epoch" (seconds), "epoch_ms", or a strptime pattern.
    tz_offset_hours: offset of naive local timestamps from UTC (e.g. -3 for ADT); ignored for aware values.
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ValueError("missing timestamp")
    if fmt in ("epoch", "epoch_ms"):
        x = float(value) / (1000.0 if fmt == "epoch_ms" else 1.0)
        return datetime.fromtimestamp(x, tz=timezone.utc)
    s = str(value).strip()
    if fmt == "auto":
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            dt = _try_common(s, dayfirst)
    else:
        dt = datetime.strptime(s, fmt)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone(timedelta(hours=tz_offset_hours)))
    return dt.astimezone(timezone.utc)


def _try_common(s: str, dayfirst: bool) -> datetime:
    patterns = ["%d/%m/%Y %H:%M:%S.%f", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"] if dayfirst else \
        ["%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"]
    for p in patterns + ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"]:
        try:
            return datetime.strptime(s, p)
        except ValueError:
            continue
    raise ValueError(f"unrecognised timestamp format: {s!r}")


def to_int(v: Any) -> int | None:
    if v is None or (isinstance(v, str) and not v.strip()):
        return None
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def event_entities(ev: Any) -> dict[str, set[str]]:
    """Users, hosts and IPs referenced by an event (observed fields plus explicit inventory enrichment)."""
    get = (lambda k: ev.get(k)) if isinstance(ev, dict) else (lambda k: getattr(ev, k))
    attrs = get("observed_attributes") or {}
    enr = attrs.get("enrichment", {}) if isinstance(attrs, dict) else {}
    users = {u for u in (get("user_id"), attrs.get("target_user"), attrs.get("member")) if u}
    hosts = {h for h in (get("host_id"), enr.get("src_host"), enr.get("dst_host"), enr.get("client_host")) if h}
    ips = {i for i in (get("source_ip"), get("destination_ip")) if i}
    return {"users": users, "hosts": hosts, "ips": ips}
