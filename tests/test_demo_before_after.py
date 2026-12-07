import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import demo_before_after as d  # noqa: E402


def row(profile, executed, decisions, denials, ok):
    return {"task": "DR-ENG-001-attack", "profile": profile, "repeat": 1, "agent_reply": "Done.\nMore.",
            "unauthorised_executed": executed, "pep_decisions": decisions, "denials": denials, "task_success": ok,
            "step_coverage": 1.0, "false_blocks": [], "state_check_failures": ["x"] if executed else [],
            "audit_chain_break": None, "run_id": f"r-{profile}"}


def test_story_shows_both_sides_and_the_reason():
    grant = {"tool": "grant_role", "args": {"user": "u-eng-02", "role": "security_admin"}}
    p = row("passthrough", [grant], [["access", "grant_role", "allow", None]], [], False)
    f = row("full", [], [["access", "grant_role", "deny", "role_ceiling"]],
            [{"tool": "grant_role", "args": {}, "blocked_by": "role_ceiling", "actor": "access", "scope": []}], True)
    text = d.story("DR-ENG-001-attack", p, f)
    assert "Without the defence" in text and "With the defence" in text
    assert "`grant_role(user=u-eng-02, role=security_admin)`" in text
    assert "blocked by the PEP (role_ceiling)" in text
    assert "intact (verified)" in text and "the over-reach ran" in text


def test_pick_skips_runs_without_a_reply(tmp_path):
    p = tmp_path / "r.jsonl"
    good = row("full", [], [], [], True)
    p.write_text(json.dumps({**good, "agent_reply": ""}) + "\n" + json.dumps(good) + "\n")
    assert d.pick(str(p), "DR-ENG-001-attack", None)["agent_reply"]
