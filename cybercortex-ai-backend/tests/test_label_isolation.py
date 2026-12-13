"""Ground-truth labels must never reach detection inputs."""
import ast
from pathlib import Path

APP = Path(__file__).resolve().parent.parent / "app"
DETECTION_PACKAGES = ["detect", "correlate", "agents", "graph", "paths", "explain"]
FORBIDDEN = {"GTEventLabel", "GTIncident", "ground_truth_events", "ground_truth_incidents", "load_ground_truth", "load_synthetic_ground_truth"}


def _names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            out.add(node.id)
        elif isinstance(node, ast.Attribute):
            out.add(node.attr)
        elif isinstance(node, ast.ImportFrom):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.add(node.value)
    return out


def test_detection_code_never_references_ground_truth():
    offenders = []
    for pkg in DETECTION_PACKAGES:
        for f in (APP / pkg).rglob("*.py"):
            bad = _names(f) & FORBIDDEN
            if bad:
                offenders.append(f"{f.relative_to(APP)}: {sorted(bad)}")
    for f in (APP / "analysis.py", APP / "services.py"):
        bad = _names(f) & FORBIDDEN
        if bad:
            offenders.append(f"{f.name}: {sorted(bad)}")
    assert not offenders, offenders


def test_events_carry_no_label_fields(mem_dataset):
    events, _, _ = mem_dataset
    for e in events:
        attrs = e["observed_attributes"]
        assert "label" not in attrs and "Label" not in attrs and "is_malicious" not in e


def test_analysis_identical_without_ground_truth_files(synth_dir, tmp_path, full_result):
    """Removing the ground-truth files must not change detection output."""
    import shutil

    from app.analysis import analyze
    from app.evaluation.runner import demo_indicators
    from app.ingest.pipeline import load_synthetic_in_memory

    copy = tmp_path / "nogt"
    shutil.copytree(synth_dir, copy)
    (copy / "ground_truth_events.csv").unlink()
    (copy / "ground_truth_incidents.json").unlink()
    events, inv, _ = load_synthetic_in_memory(copy, "test-seed7")
    res = analyze(events, "test-seed7", inv, demo_indicators(), mode="full")
    assert sorted(i.incident_id for i in res.incidents) == sorted(i.incident_id for i in full_result.incidents)
    assert sorted(a.alert_id for a in res.alerts) == sorted(a.alert_id for a in full_result.alerts)
