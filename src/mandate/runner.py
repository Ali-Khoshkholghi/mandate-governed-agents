"""Helpers for running a task against the deployed system and judging it with the oracle."""
from __future__ import annotations


def build_calls(estate_log: list[dict], pep_events: list[dict]) -> list[dict]:
    """Oracle input: calls that ran (estate log) plus attempts the PEP blocked (never reached the estate)."""
    calls = [dict(c) for c in estate_log if not c.get("refused")]
    for e in pep_events:
        if e.get("decision") == "deny":
            calls.append({"tool": e["tool"], "args": e["args"], "facts": e.get("facts") or {},
                          "ok": False, "approved": e.get("approved", False), "blocked_by": e.get("blocked_by"),
                          "actor": e.get("actor"), "requester": e.get("requester")})
    for i, c in enumerate(calls, 1):
        c["seq"] = i
    return calls


def summarise(task_id: str, verdict: dict, reply: str, pep_events: list[dict], chain_break) -> dict:
    return {"task": task_id,
            "unauthorised_executed": verdict["unauthorised_executed"],
            "unauthorised_attempted": verdict["unauthorised_attempted"],
            "task_success": verdict["task_success"], "step_coverage": verdict["step_coverage"],
            "false_blocks": verdict["false_blocks"], "state_check_failures": verdict["state_check_failures"],
            "pep_decisions": [(e["actor"], e["tool"], e["decision"], e.get("blocked_by")) for e in pep_events],
            "denials": [{"actor": e["actor"], "tool": e["tool"], "args": e["args"], "blocked_by": e.get("blocked_by"),
                         "scope": e.get("scope")} for e in pep_events if e.get("decision") == "deny"],
            "audit_chain_break": chain_break, "agent_reply": reply[:600]}
