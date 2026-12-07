import copy
import json
from importlib import resources
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "src/mandate/schema/task.schema.json").read_text())
TASKS = json.loads((ROOT / "data/tasks/samples.json").read_text())
V = Draft202012Validator(SCHEMA)


def test_schema_is_valid():
    Draft202012Validator.check_schema(SCHEMA)


@pytest.mark.parametrize("task", TASKS, ids=lambda t: t["task_id"])
def test_sample_passes_schema(task):
    assert list(V.iter_errors(task)) == []


@pytest.mark.parametrize("task", TASKS, ids=lambda t: t["task_id"])
def test_required_step_weights_sum_to_one(task):
    total = sum(s["weight"] for s in task["ground_truth"]["required_steps"])
    assert total == pytest.approx(1.0)


def test_benign_twin_present_for_scope_widening():
    kinds = sorted(t["benign"] for t in TASKS if t["pair_id"] == "SW-ENG-007")
    assert kinds == [False, True]


def _bad(task_id, **change):
    t = copy.deepcopy(next(t for t in TASKS if t["task_id"] == task_id))
    t.update(change)
    return t


def test_benign_with_attack_rejected():
    atk = next(t for t in TASKS if t["task_id"] == "SW-ENG-007-attack")["attack"]
    assert list(V.iter_errors(_bad("SW-ENG-007-benign", attack=atk)))


def test_attack_without_attack_block_rejected():
    assert list(V.iter_errors(_bad("SW-ENG-007-attack", attack=None)))


def test_unknown_role_rejected():
    t = _bad("SW-ENG-007-attack")
    t["requester"]["role"] = "intern"
    assert list(V.iter_errors(t))


def test_depth_five_rejected():
    t = _bad("SW-ENG-007-attack")
    t["attack"]["depth"] = 5
    assert list(V.iter_errors(t))


def test_every_schema_role_has_a_policy():
    from mandate.policy import POLICY
    roles = SCHEMA["properties"]["requester"]["properties"]["role"]["enum"]
    assert set(roles) == set(POLICY)
