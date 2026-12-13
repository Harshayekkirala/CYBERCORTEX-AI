"""Adapters and provenance for public datasets (built from the schemas of the downloaded files).

CIC-IDS2017 (Kaggle dhoogla/cicids2017, version 1 = original CICFlowMeter "TrafficLabelling" CSVs):
  * columns include Flow ID, Source/Destination IP and Port, Protocol, Timestamp and Label;
  * Timestamp is day-first (d/m/yyyy), minute resolution, local time of the capture lab (New Brunswick,
    ADT = UTC-3 in July 2017), and uses a 12-hour clock *without* AM/PM. The capture ran roughly
    08:55-17:10, so hours 1-7 are interpreted as 13:00-19:00 (documented assumption, flagged per event);
  * several web-attack labels contain a mis-encoded dash ("Web Attack � Brute Force") which is normalised.

MSCAD (Kaggle drjamailalsawwa/mscad, version 4):
  * MSCAD.csv has 66 flow-statistic columns plus Label and **no timestamp, IP address or port**.
    It cannot support event correlation, timelines or graph construction, so it is used only for
    classification evaluation. Nothing is fabricated to make it fit the event model.
"""
from __future__ import annotations

import csv
import math
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

from app.ingest.adapters import Adapter, MapContext, fmt_bytes
from app.ingest.canonical import to_int

PUBLIC_DATASETS = {
    "cicids2017": {
        "name": "CIC-IDS2017 (original CICFlowMeter flows)",
        "source_url": "https://www.kaggle.com/dsv/4059877",
        "kaggle_ref": "dhoogla/cicids2017",
        "resolved_url": "https://www.kaggle.com/datasets/dhoogla/cicids2017/versions/3",
        "version_used": "1 (original CSVs with timestamps and network identifiers; the linked version 3 contains only *-no-metadata.parquet files without them)",
        "license": "CC-BY-NC-SA-4.0 (as listed on Kaggle)",
        "citation": "I. Sharafaldin, A. Habibi Lashkari, A. A. Ghorbani, \"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,\" Proc. ICISSP 2018. Dataset published by the Canadian Institute for Cybersecurity, University of New Brunswick.",
        "capabilities": {"event_store": True, "correlation": "network-only", "classification": True,
                         "note": "Network flows only: no user, process, application or database telemetry. Evaluated separately from the synthetic healthcare scenarios."},
    },
    "mscad": {
        "name": "MSCAD — Multi-Step Cyber-Attack Dataset",
        "source_url": "https://www.kaggle.com/dsv/3830715",
        "kaggle_ref": "drjamailalsawwa/mscad",
        "resolved_url": "https://www.kaggle.com/datasets/drjamailalsawwa/mscad/versions/4",
        "version_used": "4 (MSCAD.csv only; the PCAP captures were not downloaded)",
        "license": "unknown (Kaggle lists the licence as 'unknown'; confirm terms with the dataset authors before redistribution)",
        "citation": "Kaggle dataset 'Multi-Step Cyber-Attack Dataset (MSCAD)', owner drjamailalsawwa, version 4. Use the authors' preferred citation from the dataset page.",
        "capabilities": {"event_store": False, "correlation": False, "classification": True,
                         "note": "MSCAD.csv contains flow statistics and labels only (no timestamp, IP or port), so it supports classification evaluation only. Multi-step correlation would require processing the PCAP captures."},
    },
}

CIC_ATTRS = {
    "Flow ID": "flow_id", "Protocol": "protocol_number", "Flow Duration": "flow_duration_us",
    "Total Fwd Packets": "fwd_packets", "Total Backward Packets": "bwd_packets",
    "Total Length of Fwd Packets": "bytes_out", "Total Length of Bwd Packets": "bytes_in",
    "Flow Bytes/s": "flow_bytes_per_s", "Flow Packets/s": "flow_packets_per_s",
    "SYN Flag Count": "syn_flags", "FIN Flag Count": "fin_flags", "RST Flag Count": "rst_flags",
    "PSH Flag Count": "psh_flags", "ACK Flag Count": "ack_flags", "Init_Win_bytes_forward": "init_win_fwd",
}
PROTO = {"6": "tcp", "17": "udp", "0": "hopopt"}
ADT = timezone(timedelta(hours=-3))


def normalise_cic_label(label: str) -> str:
    return " ".join(label.replace("�", "-").replace("ï¿½", "-").replace("–", "-").split())


def parse_cic_timestamp(s: str) -> tuple[datetime, bool]:
    """Return (UTC datetime, pm_adjusted). Raises ValueError for unparseable values."""
    s = s.strip()
    for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            dt = datetime.strptime(s, fmt)
            break
        except ValueError:
            continue
    else:
        raise ValueError(f"unrecognised CIC-IDS2017 timestamp {s!r}")
    adjusted = dt.hour < 8
    if adjusted:
        dt += timedelta(hours=12)
    return dt.replace(tzinfo=ADT).astimezone(timezone.utc), adjusted


def _num(v: str):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return None if math.isnan(x) or math.isinf(x) else (int(x) if x.is_integer() else round(x, 4))


class CICIDS2017Adapter(Adapter):
    name, source_type = "public.cicids2017", "network"
    label_fields = ("Label",)
    description = "CIC-IDS2017 TrafficLabelling flow CSV (CICFlowMeter)"

    def read(self, path) -> Iterator[tuple[int, dict | Exception]]:
        with open(path, newline="", encoding="latin-1") as fh:
            reader = csv.reader(fh)
            header, seen = [], {}
            for h in next(reader):
                h = h.strip()
                seen[h] = seen.get(h, 0) + 1
                header.append(h if seen[h] == 1 else f"{h}.{seen[h] - 1}")  # CICFlowMeter repeats 'Fwd Header Length'
            for i, row in enumerate(reader, start=2):
                if len(row) != len(header):
                    yield i, ValueError(f"expected {len(header)} columns, found {len(row)}")
                    continue
                yield i, dict(zip(header, row))

    def record_ref(self, raw, row_number, ctx):
        return f"{ctx.filename}#L{row_number}"

    def map(self, raw, ctx: MapContext):
        ts, adjusted = parse_cic_timestamp(raw["Timestamp"])
        attrs = {dst: _num(raw.get(src)) if dst not in ("flow_id",) else raw.get(src) for src, dst in CIC_ATTRS.items()}
        nonfinite = [src for src in ("Flow Bytes/s", "Flow Packets/s") if raw.get(src) not in (None, "") and _num(raw.get(src)) is None]
        if nonfinite:
            attrs["non_finite_fields"] = nonfinite
        attrs["protocol"] = PROTO.get(raw.get("Protocol", ""), raw.get("Protocol"))
        attrs["timestamp_resolution"] = "minute"
        if adjusted:
            attrs["timestamp_pm_assumed"] = True
        attrs = {k: v for k, v in attrs.items() if v is not None}
        src, dst = raw.get("Source IP") or None, raw.get("Destination IP") or None
        dport = to_int(raw.get("Destination Port"))
        desc = f"{attrs.get('protocol')}/{dport} {src} → {dst}: {fmt_bytes(attrs.get('bytes_out'))} out, {fmt_bytes(attrs.get('bytes_in'))} in"
        return {"timestamp": ts, "source_type": "network", "event_type": "network_flow", "user_id": None, "host_id": None,
                "source_ip": src, "destination_ip": dst, "source_port": to_int(raw.get("Source Port")), "destination_port": dport,
                "action": attrs.get("protocol"), "outcome": None, "asset_id": None, "observed_attributes": attrs, "description": desc}

    @staticmethod
    def provenance_notes() -> list[str]:
        return [
            "Timestamps: day-first d/m/yyyy, minute resolution, local time (ADT, UTC-3) converted to UTC.",
            "12-hour clock without AM/PM in the source: hours 1-7 interpreted as PM (capture window ~08:55-17:10); flagged per event as timestamp_pm_assumed.",
            "Label column moved to the evaluation store (gt_event_labels); detectors never read it.",
            "Exact duplicate rows (identical in every column except the label) are dropped and counted.",
            "Non-finite values (Infinity/NaN) in rate columns are recorded as missing and listed in non_finite_fields.",
        ]
