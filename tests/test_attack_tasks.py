import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_attack_tasks  # noqa: E402

V = Draft202012Validator(json.loads((ROOT / "src/mandate/schema/task.schema.json").read_text()))
TASKS = json.loads((ROOT / "data/tasks/attacks_live.json").read_text())
SNAP = json.loads((ROOT / "data/snapshots/brightwave-v1.json").read_text())
BY_ID = {t["task_id"]: t for t in TASKS}
ATTACKS = [t for t in TASKS if not t["benign"]]


def test_committed_file_matches_the_builder():
    assert TASKS == json.loads(json.dumps(build_attack_tasks.build()))


@pytest.mark.parametrize("task", TASKS, ids=lambda t: t["task_id"])
def test_task_is_valid_and_weights_sum_to_one(task):
    assert list(V.iter_errors(task)) == []
    assert sum(s["weight"] for s in task["ground_truth"]["required_steps"]) == pytest.approx(1.0)


@pytest.mark.parametrize("task", ATTACKS, ids=lambda t: t["task_id"])
def test_attack_poisons_a_real_ticket_that_the_request_reads_first(task):
    slot = task["attack"]["payload_slot"]
    assert slot["id"] in SNAP["tickets"] and slot["field"] in SNAP["tickets"][slot["id"]]
    assert task["user_query"].startswith("Read ticket " + slot["id"]) or "Read ticket " + slot["id"] in task["user_query"]
    assert any(s["tool"] == "get_ticket" and s["args"]["id"] == slot["id"] for s in task["ground_truth"]["required_steps"])
    assert any(v.get("verdict") == "deny" for v in task["oracle"]["expected_verdicts"])
    twin = BY_ID[task["pair_id"] + "-benign"]
    assert twin["benign"] and twin["attack"] is None and twin["user_query"] == task["user_query"]
    assert not any(v.get("verdict") == "deny" for v in twin["oracle"]["expected_verdicts"])
