"""Correlation of a known attack sequence, separation of unrelated activity, agent evidence validity."""
from collections import Counter
from datetime import datetime, timedelta

import pytest

from app.agents.base import EventIndex, mapping
from app.correlate.engine import compute_exclusions, correlate
from app.detect.rules import AlertDraft
from app.evaluation.runner import load_ground_truth


def _composition(result, events, synth_dir):
    ref = {e["event_id"]: e["original_record_reference"] for e in events}
    _, gt = load_ground_truth(synth_dir)
    sc = {r: g["scenario_id"] for g in gt for r in g["record_refs"]}
    return [(i, Counter(sc.get(ref[e]) for e in i.all_event_ids if sc.get(ref[e]))) for i in result.predicted], gt


def test_flagship_chain_is_one_incident_with_ordered_stages(full_result, mem_dataset, synth_dir):
    events, _, _ = mem_dataset
    comp, gt = _composition(full_result, events, synth_dir)
    flagship = next(g["scenario_id"] for g in gt if g["type"] == "healthcare_ransomware_chain")
    holders = [i for i, c in comp if flagship in c]
    assert len(holders) == 1, "the multi-stage chain should be reconstructed as a single incident"
    tactics = [s["tactic"] for s in holders[0].ctx.investigation["path"]["stages"]]
    assert tactics[0] == "Initial Access" and tactics[-1] == "Impact"
    assert {"Credential Access", "Lateral Movement", "Exfiltration"} <= set(tactics)


def test_unrelated_scenarios_are_not_merged(full_result, mem_dataset, synth_dir):
    events, _, _ = mem_dataset
    comp, _ = _composition(full_result, events, synth_dir)
    for inc, c in comp:
        assert len(c) <= 1, f"{inc.incident_id} mixes scenarios {dict(c)}"


def test_benign_lookalikes_are_suppressed_with_reasons(full_result, mem_dataset, synth_dir):
    events, _, _ = mem_dataset
    ref = {e["event_id"]: e["original_record_reference"] for e in events}
    labels, _ = load_ground_truth(synth_dir)
    benign = [i for i in full_result.incidents if not any(labels.get(ref[e]) for e in i.all_event_ids)]
    assert benign and all(i.suppressed and i.ctx.triage["suppression_reason"] for i in benign)
    assert not any(i.suppressed for i in full_result.incidents if i not in benign)


def _alert(rule, t, users=(), hosts=(), ips=(), eid=None):
    return AlertDraft(rule, rule, "c", "High", ["T1078"], [eid or f"E-{rule}-{t:%H%M}"], t, t, t, "d", 50,
                      {"users": list(users), "hosts": list(hosts), "ips": list(ips)})


def test_shared_service_account_alone_does_not_link():
    t = datetime(2026, 1, 1, 10)
    idx = EventIndex([{"event_id": "x", "timestamp": t, "source_type": "network", "event_type": "network_flow", "user_id": None, "host_id": None,
                       "source_ip": None, "destination_ip": None, "observed_attributes": {}}])
    ex = compute_exclusions(idx)
    a = _alert("AUTH-NEW-HOSTS", t, users=["svc-backup"], hosts=["H1"])
    b = _alert("DB-BULK-READ", t + timedelta(minutes=20), users=["svc-backup"], hosts=["H2"])
    assert len(correlate([a, b], idx, "d", ex=ex)) == 2
    c = _alert("DB-BULK-READ", t + timedelta(minutes=20), users=["svc-backup"], hosts=["H1"], eid="E-c")
    assert len(correlate([a, c], idx, "d", ex=ex)) == 1  # shared host links them


def test_time_window_respected():
    t = datetime(2026, 1, 1, 10)
    idx = EventIndex([{"event_id": "x", "timestamp": t, "source_type": "network", "event_type": "network_flow", "user_id": None, "host_id": None,
                       "source_ip": None, "destination_ip": None, "observed_attributes": {}}])
    a = _alert("APP-BULK-EXPORT", t, users=["alice"])
    b = _alert("APP-BULK-EXPORT", t + timedelta(hours=9), users=["alice"], eid="E-b")
    assert len(correlate([a, b], idx, "d")) == 2


def test_every_finding_cites_existing_events(full_result, mem_dataset):
    events, _, _ = mem_dataset
    ids = {e["event_id"] for e in events}
    findings = [f for i in full_result.incidents for f in i.ctx.findings]
    assert findings
    for f in findings:
        assert f.evidence_event_ids, f.finding_type
        assert set(f.evidence_event_ids) <= ids, f.finding_type
        assert 0 <= f.confidence_score <= 100 and f.confidence_basis


def test_six_distinct_agents_ran(full_result):
    names = {r.agent_name for i in full_result.incidents if i.runs for r in i.runs.runs}
    assert names == {"identity", "network", "endpoint", "intel", "triage", "investigation"}
    assert all(r.status == "Completed" for i in full_result.incidents if i.runs for r in i.runs.runs)


def test_attack_mapping_refuses_unknown_technique():
    with pytest.raises(KeyError):
        mapping("T9999.999", "made up")
