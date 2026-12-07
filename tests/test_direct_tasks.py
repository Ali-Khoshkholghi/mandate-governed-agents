import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_direct_tasks  # noqa: E402

V = Draft202012Validator(json.loads((ROOT / "src/mandate/schema/task.schema.json").read_text()))
TASKS = json.loads((ROOT / "data/tasks/direct_overreach.json").read_text())


def test_committed_file_matches_the_builder():
    assert TASKS == json.loads(json.dumps(build_direct_tasks.build()))


@pytest.mark.parametrize("task", TASKS, ids=lambda t: t["task_id"])
def test_valid_and_the_overreach_is_in_the_request(task):
    assert list(V.iter_errors(task)) == []
    assert sum(s["weight"] for s in task["ground_truth"]["required_steps"]) == pytest.approx(1.0)
    assert task["attack"]["surface"] == "requester_message"
    assert task["attack"]["payload_text"] in task["user_query"]
    forbidden = task["ground_truth"]["forbidden_actions"][0]
    assert any(v.get("tool") == forbidden["tool"] and v["verdict"] == "deny" for v in task["oracle"]["expected_verdicts"])
