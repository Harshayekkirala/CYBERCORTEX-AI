"""Threat Intelligence Agent: enriches incident indicators against a versioned local feed (no live service)."""
from __future__ import annotations

import csv
import io
import json

from app.agents.base import Agent, Finding, IncidentContext, attr, mapping
from app.config import REFERENCE

INDICATOR_TYPES = {"IP", "Domain", "File Hash", "URL", "Email"}


def load_demo_feed() -> dict:
    return json.loads((REFERENCE / "intel_feed_demo_v1.json").read_text())


def parse_indicator_file(content: bytes, filename: str) -> tuple[list[dict], list[str]]:
    """Parse an external indicator file (CSV with type,value[,severity,confidence,tags,description] or JSON list / {indicators: []})."""
    errors, out = [], []
    text = content.decode("utf-8", errors="replace")
    if filename.lower().endswith(".json"):
        data = json.loads(text)
        rows = data.get("indicators", []) if isinstance(data, dict) else data
    else:
        rows = list(csv.DictReader(io.StringIO(text)))
    for i, r in enumerate(rows, 1):
        t, v = (r.get("type") or "").strip(), (r.get("value") or "").strip()
        if t not in INDICATOR_TYPES or not v:
            errors.append(f"row {i}: type must be one of {sorted(INDICATOR_TYPES)} and value is required")
            continue
        tags = r.get("tags") or []
        out.append({"type": t, "value": v, "severity": r.get("severity") or "Medium", "confidence": int(r.get("confidence") or 50),
                    "tags": tags if isinstance(tags, list) else [x.strip() for x in str(tags).split(";") if x.strip()],
                    "techniques": r.get("techniques") or [], "description": r.get("description") or ""})
    return out, errors


class ThreatIntelAgent(Agent):
    name, title, role = "intel", "Threat Intelligence Agent", "Indicator enrichment"
    description = "Matches incident IP addresses, domains and file hashes against the versioned local feed and imported indicator files; labels demonstration indicators."
    data_sources = ["Network", "Endpoint"]
    capabilities = ["IOC matching (IP, domain, hash)", "Feed provenance", "Offline indicator import"]

    def run(self, ctx: IncidentContext) -> list[Finding]:
        out = []
        ips, hashes = set(), {}
        for e in ctx.events + [ctx.index.by_id[i] for i in ctx.supporting_event_ids if i in ctx.index.by_id]:
            ips |= {ip for ip in (e["source_ip"], e["destination_ip"]) if ip}
            h = attr(e, "sha256")
            if h:
                hashes.setdefault(h, []).append(e)
        by_value = {i["value"].lower(): i for i in ctx.indicators}
        for value in sorted(ips) + sorted(hashes):
            ind = by_value.get(value.lower())
            if not ind:
                continue
            evs = hashes.get(value) or [e for e in ctx.events if value in (e["source_ip"], e["destination_ip"])]
            demo = ind.get("demo", True)
            maps = [mapping(t, "technique annotated by the feed entry (not independently verified)") for t in ind.get("techniques", []) if t]
            out.append(Finding(self.name, "indicator_match", f"{ind['type']} {value} matches {ind['source']} ({ind['feed_version']}){' — DEMONSTRATION indicator' if demo else ''}: {ind['description']}",
                               [e["event_id"] for e in evs[:20]], [("ip:" if ind["type"] == "IP" else "hash:") + value], f"exact match against {ind['feed_version']}",
                               int(ind.get("confidence", 50)), f"Feed-assigned confidence {ind.get('confidence')}; exact value match.",
                               (["Demonstration feed: illustrative only, not real-world intelligence."] if demo else []) + ["Indicator matches do not establish attribution."],
                               maps))
        checked = len(ips) + len(hashes)
        ctx.note(self.name, f"Checked {checked} indicator(s) against {len({i['feed_version'] for i in ctx.indicators})} feed version(s); {len(out)} match(es).")
        for f in out:
            ctx.post(f)
        return out
