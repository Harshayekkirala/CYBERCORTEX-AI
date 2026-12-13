import os
import tempfile
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="cybercortex-tests-"))
os.environ["CC_DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
os.environ["CC_SYNTHETIC_DIR"] = str(_TMP / "synthetic")
os.environ["CC_EVALUATION_DIR"] = str(_TMP / "evaluation")
os.environ["CC_UPLOAD_DIR"] = str(_TMP / "uploads")
os.environ.pop("CC_LLM_BASE_URL", None)


@pytest.fixture(scope="session")
def synth_dir():
    from app.synth.generator import generate_dataset
    out, _ = generate_dataset(7, _TMP / "synthetic")
    return out


@pytest.fixture(scope="session")
def mem_dataset(synth_dir):
    from app.ingest.pipeline import load_synthetic_in_memory
    events, inventory, stats = load_synthetic_in_memory(synth_dir, "test-seed7")
    return events, inventory, stats


@pytest.fixture(scope="session")
def full_result(mem_dataset):
    from app.analysis import analyze
    from app.evaluation.runner import demo_indicators
    events, inventory, _ = mem_dataset
    return analyze(events, "test-seed7", inventory, demo_indicators(), mode="full")


@pytest.fixture(scope="session")
def db_dataset(synth_dir):
    from app.db import init_db, session_scope
    from app.ingest.pipeline import import_synthetic
    from app.services import run_analysis, seed_demo_feed, set_active_dataset
    init_db()
    with session_scope() as s:
        seed_demo_feed(s)
        ds = import_synthetic(s, synth_dir, dataset_id="test-db-seed7")
        set_active_dataset(s, ds.id)
    with session_scope() as s:
        run_analysis(s, "test-db-seed7")
    return "test-db-seed7"
