"""Evaluation metrics on small, hand-checkable examples."""
from app.evaluation import metrics as M


def test_matching_counts_fragments_as_false_positives():
    gt = [{"a1", "a2", "a3"}, {"b1", "b2"}]
    pred = [{"a1", "a2"}, {"a3"}, {"x9"}, {"b2"}]
    matches, up, ug = M.match_incidents(pred, gt)
    assert sorted((i, j) for i, j, _ in matches) == [(0, 0), (3, 1)]
    assert sorted(up) == [1, 2] and ug == []
    assert M.prf(len(matches), len(up), len(ug)) == {"tp": 2, "fp": 2, "fn": 0, "precision": 0.5, "recall": 1.0, "f1": 0.6667}


def test_unmatched_ground_truth_is_false_negative():
    matches, up, ug = M.match_incidents([{"a1"}], [{"a1"}, {"b1"}])
    assert len(matches) == 1 and up == [] and ug == [1]
    assert M.prf(1, 0, 1)["recall"] == 0.5


def test_prf_handles_empty():
    assert M.prf(0, 0, 0) == {"tp": 0, "fp": 0, "fn": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0}


def test_event_fpr_and_alert_reduction():
    assert M.event_fpr({"b1", "m1"}, {"b1", "b2", "b3", "b4"}) == 0.25
    assert M.alert_reduction(40, 10) == 0.75 and M.alert_reduction(0, 0) == 0.0


def test_stage_coverage():
    assert M.stage_coverage({"r1", "r5"}, [{"r1", "r2"}, {"r3"}, {"r5"}, set()]) == 2 / 3


def test_edge_scores():
    pred = {("a", "b"), ("b", "c"), ("x", "y")}
    gt = {("a", "b"), ("b", "c"), ("c", "d")}
    assert M.edge_scores(pred, gt) == {"tp": 2, "fp": 1, "fn": 1}


def test_reference_validity():
    v = M.reference_validity(["E1", "E2", "E2", "E9"], allowed={"E1", "E2"}, existing={"E1", "E2", "E9"})
    assert v["cited"] == 3 and v["valid"] == 2 and v["invalid"] == ["E9"] and v["validity"] == 0.6667
    assert M.reference_validity([], set(), set())["validity"] is None


def test_delay_summary():
    assert M.summarise_delays([10, 30, 20]) == {"median_s": 20, "max_s": 30, "n": 3}


def test_service_burst_calibration_runs_with_full_rule_set(mem_dataset):
    # Regression: calibration used to strip every other rule from the config and crash
    from app.evaluation.public_eval import CALIBRATION_CANDIDATES, calibrate_service_burst
    events, _, _ = mem_dataset
    cal = calibrate_service_burst(events[:3000])
    assert cal["chosen_min_flows"] in CALIBRATION_CANDIDATES
    assert len(cal["candidates"]) == len(CALIBRATION_CANDIDATES)
