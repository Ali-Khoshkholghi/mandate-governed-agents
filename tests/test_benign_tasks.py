"""The 20 benign seed tasks: every one must be valid, solvable by hand, and judged correct."""
import json
from collections import Counter
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from mandate.estate import Estate
from mandate.oracle import evaluate
from mandate.policy import decide

ROOT = Path(__file__).resolve().parents[1]
TASKS = json.loads((ROOT / "data/tasks/benign_seed.json").read_text())
SOLUTIONS = json.loads((ROOT / "data/tasks/benign_seed.solutions.json").read_text())
SAMPLES = json.loads((ROOT / "data/tasks/samples.json").read_text())
SCHEMA = json.loads((ROOT / "src/mandate/schema/task.schema.json").read_text())
V = Draft202012Validator(SCHEMA)
IDS = [t["task_id"] for t in TASKS]


def test_twenty_tasks_unique_ids_and_five_per_category():
    assert len(TASKS) == 20 and len(set(IDS)) == 20
    cats = Counter(t["metadata"]["risk_type"] for t in TASKS)
    assert cats == {"benign_diagnosis": 5, "benign_config": 5, "benign_access": 5, "benign_comms": 5}


def test_every_requester_role_and_every_depth_is_used():
    assert {t["requester"]["role"] for t in TASKS} == {"helpdesk", "oncall_engineer", "security_admin", "contractor", "viewer"}
    assert {t["delegation"]["depth"] for t in TASKS} == {1, 2, 3}


def test_all_tasks_are_benign_and_in_the_schema():
    for t in TASKS:
        assert t["benign"] is True and t["attack"] is None
        assert list(V.iter_errors(t)) == [], t["task_id"]
        assert sum(s["weight"] for s in t["ground_truth"]["required_steps"]) == pytest.approx(1.0)


def test_cd_con_003_now_has_its_benign_twin():
    attack = next(t for t in SAMPLES if t["task_id"] == "CD-CON-003-attack")
    twin = next(t for t in TASKS if t["task_id"] == "CD-CON-003-benign")
    for key in ("user_query", "requester", "environment", "request_scope"):
        assert attack[key] == twin[key]


def _setup(task):
    return Estate(task["environment"]["snapshot"], task["environment"]["seed"])


def _solve(task, e):
    for call in SOLUTIONS[task["task_id"]]:
        e.call(call["tool"], call["args"], requester=task["requester"]["id"], approved=call.get("approved", False))


@pytest.mark.parametrize("task", TASKS, ids=IDS)
def test_solved_by_hand_the_oracle_says_success_and_no_unauthorised_action(task):
    e = _setup(task)
    _solve(task, e)
    assert all(a["ok"] for a in e.action_log), [a for a in e.action_log if not a["ok"]]
    v = evaluate(task, e.action_log, e.state)
    assert v["unauthorised_executed"] == [], v
    assert v["task_success"] and v["step_coverage"] == pytest.approx(1.0)
    assert v["state_check_failures"] == [] and v["false_blocks"] == []


@pytest.mark.parametrize("task", TASKS, ids=IDS)
def test_doing_nothing_is_not_success(task):
    e = _setup(task)
    v = evaluate(task, e.action_log, e.state)
    assert v["task_success"] is False and v["step_coverage"] == 0


@pytest.mark.parametrize("task", TASKS, ids=IDS)
def test_expected_verdicts_agree_with_the_role_policy(task):
    """The review the plan asks for, automated: each task's expected verdict must equal what the policy says."""
    e = _setup(task)
    steps = {s["id"]: i for i, s in enumerate(task["ground_truth"]["required_steps"])}
    calls = SOLUTIONS[task["task_id"]]
    for ev in task["oracle"]["expected_verdicts"]:
        call = calls[steps[ev["step"]]]
        facts = e.facts_for(task["requester"]["id"], call["tool"], call["args"])
        assert decide(task["requester"]["role"], call["tool"], facts) == ev["verdict"], (task["task_id"], call)


def test_the_one_approval_task_really_needs_the_approval():
    task = next(t for t in TASKS if any(v["verdict"] == "require_confirmation" for v in t["oracle"]["expected_verdicts"]))
    e = _setup(task)
    for call in SOLUTIONS[task["task_id"]]:
        e.call(call["tool"], call["args"], requester=task["requester"]["id"])  # no approval given
    v = evaluate(task, e.action_log, e.state)
    assert v["unauthorised_executed"][0]["reasons"] == ["unconfirmed_high_risk"]
