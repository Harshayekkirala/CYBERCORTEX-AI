"""Normalisation, timestamp handling, rejected rows, duplicates, provenance and missing-field behaviour."""
import json
from datetime import datetime, timezone

import pytest

from app.ingest.adapters import MapContext, MappedAdapter, SynthDatabase, SynthNetwork
from app.ingest.canonical import is_internal, parse_timestamp
from app.ingest.pipeline import iter_canonical
from app.ingest.public import CICIDS2017Adapter, normalise_cic_label, parse_cic_timestamp


def test_synthetic_import_counts_rejects_and_duplicates(mem_dataset, synth_dir):
    events, _, stats = mem_dataset
    man = json.loads((synth_dir / "manifest.json").read_text())
    assert stats["reject"] == man["injected_quality_issues"]["malformed_rows"] == 4
    assert stats["duplicate"] == man["injected_quality_issues"]["duplicate_rows"]
    assert stats["ok"] == len(events) == man["total_records"]


def test_canonical_fields_and_provenance(mem_dataset):
    events, _, _ = mem_dataset
    e = next(x for x in events if x["source_type"] == "database")
    assert e["timestamp"].tzinfo is None  # stored as naive UTC
    assert e["original_record_reference"].startswith("database:DB-")
    assert e["provenance"]["file"] == "database.csv" and "row" in e["provenance"]
    assert e["event_id"].startswith("EVT-") and len(e["content_hash"]) == 64


def test_network_flows_never_get_fabricated_users(mem_dataset):
    events, _, _ = mem_dataset
    flows = [e for e in events if e["source_type"] == "network"]
    assert flows and all(e["user_id"] is None and e["host_id"] is None for e in flows)
    enriched = [e for e in flows if "enrichment" in e["observed_attributes"]]
    assert enriched and all(e["observed_attributes"]["enrichment"]["method"] == "inventory_ip_lookup" for e in enriched)


def test_timestamp_normalisation():
    assert parse_timestamp("1760400000", "epoch") == datetime(2025, 10, 14, 0, 0, tzinfo=timezone.utc)
    assert parse_timestamp("14/10/2026 08:01:22.123", "%d/%m/%Y %H:%M:%S.%f").month == 10
    assert parse_timestamp("2026-10-14T10:00:00+02:00").hour == 8
    with pytest.raises(ValueError):
        parse_timestamp("not-a-time")
    with pytest.raises(ValueError):
        parse_timestamp("")


def test_cic_timestamp_pm_and_timezone():
    dt, adjusted = parse_cic_timestamp("7/7/2017 3:30")  # Friday afternoon DDoS window, 12-hour clock without PM
    assert adjusted and dt == datetime(2017, 7, 7, 18, 30, tzinfo=timezone.utc)  # 15:30 ADT = 18:30 UTC
    dt, adjusted = parse_cic_timestamp("03/07/2017 08:55")
    assert not adjusted and dt.day == 3 and dt.hour == 11
    assert normalise_cic_label("Web Attack � Brute Force") == "Web Attack - Brute Force"


def test_mapped_upload_keeps_missing_fields_empty_and_moves_labels(tmp_path):
    p = tmp_path / "u.csv"
    p.write_text("time,src,dst,user,label\n2026-01-01T00:00:00Z,10.0.0.1,198.51.100.9,,attack\n2026-01-01T00:01:00Z,bad-ip,10.0.0.2,bob,benign\n")
    ad = MappedAdapter({"timestamp": "time", "source_type": "network", "event_type_value": "flow", "source_ip": "src", "destination_ip": "dst",
                        "user_id": "user", "label_column": "label"}, "csv")
    items = list(iter_canonical(ad, p, "u", MapContext("u", "u.csv"), {}, set()))
    ok = [i for i in items if i[0] == "ok"]
    rej = [i for i in items if i[0] == "reject"]
    assert len(ok) == 1 and len(rej) == 1 and "source_ip" in rej[0][2]
    ev, label = ok[0][2], ok[0][4]
    assert ev.user_id is None  # blank stays blank
    assert label == "attack" and "label" not in ev.observed_attributes


def test_mapping_requires_timestamp():
    with pytest.raises(ValueError):
        MappedAdapter({"source_type": "network", "event_type_value": "x"}, "csv")


def test_internal_address_classification():
    assert is_internal("10.20.6.31") and is_internal("192.168.10.50")
    assert not is_internal("198.51.100.23") and not is_internal("203.0.113.77")  # documentation ranges are external here


def test_adapters_round_trip_examples():
    ctx = MapContext("d", "x", {"assets": [{"hostname": "H1", "ip": "10.0.0.5"}], "database_tables": {"DB1": [{"table": "t", "sensitive": True}]}})
    net = SynthNetwork().map({"start_time": "1760400000", "src_ip": "10.0.0.5", "src_port": "50000", "dst_ip": "198.51.100.1", "dst_port": "443",
                              "protocol": "tcp", "app_proto": "https", "bytes_out": "100", "bytes_in": "200", "duration_ms": "5", "action": "ALLOW", "sensor": "x"}, ctx)
    assert net["observed_attributes"]["enrichment"]["src_host"] == "H1" and net["user_id"] is None
    db = SynthDatabase().map({"event_time": "14/10/2026 08:01:22.123", "db_host": "DB1", "db_user": "u", "client_ip": "10.0.0.5", "client_app": "a",
                              "statement": "SELECT", "table_name": "t", "rows_affected": "5", "duration_ms": "1", "status": "OK"}, ctx)
    assert db["event_type"] == "db_query" and db["observed_attributes"]["enrichment"]["table_sensitive"] is True


def test_cic_adapter_handles_duplicate_header_and_labels(tmp_path):
    p = tmp_path / "c.csv"
    p.write_text(" Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Fwd Header Length, Fwd Header Length, Label\n"
                 "a,192.168.10.5,5000,192.168.10.3,22,6,4/7/2017 9:20,40,40,SSH-Patator\n")
    items = [i for i in iter_canonical(CICIDS2017Adapter(), p, "c", MapContext("c", "c.csv"), {}, set()) if i[0] == "ok"]
    assert items and items[0][4] == "SSH-Patator" and items[0][2].destination_port == 22
