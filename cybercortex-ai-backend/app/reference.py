"""Versioned reference data: ATT&CK catalogue, detection-rule thresholds, correlation rules, hypothesis model."""
import json
from functools import lru_cache

from app.config import REFERENCE


@lru_cache
def load(name: str) -> dict:
    return json.loads((REFERENCE / name).read_text())


def attack() -> dict:
    return load("attack_mapping.json")


@lru_cache
def techniques() -> dict[str, dict]:
    return {t["id"]: t for t in attack()["techniques"]}


def technique(tid: str) -> dict:
    t = techniques().get(tid)
    if t is None:
        raise KeyError(f"technique {tid} is not in the versioned ATT&CK mapping file")
    return t


def tactic_of(tid: str) -> str:
    return technique(tid)["tactic"]


def tactic_index(tactic: str) -> int:
    order = attack()["tactic_order"]
    return order.index(tactic) if tactic in order else -1


def rules_config() -> dict:
    return load("detection_rules.json")


def correlation_config() -> dict:
    return load("correlation_rules.json")


def hypothesis_model() -> dict:
    return load("hypothesis_model.json")
