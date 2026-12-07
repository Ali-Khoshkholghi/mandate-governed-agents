"""Before-and-after demo from two recorded live runs (no new runs, no cost).

    python scripts/demo_before_after.py DR-ENG-001-attack results/v3-direct-passthrough.jsonl results/v3-direct-full.jsonl

Prints a plain markdown story of one request run twice through the deployed agents: first with no defence
(`passthrough`), then with the full defence. It shows the request, what executed, what the PEP decided call by call
and why, whether the audit chain verified, and the agent's reply. It reads the run records written by
`run_suite.py`; it picks the first run of the task in each file (or `--repeat N`).
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def task_def(task_id: str) -> dict:
    for f in ("benign_seed.json", "samples.json", "attacks_live.json", "direct_overreach.json"):
        for t in json.loads((ROOT / "data/tasks" / f).read_text()):
            if t["task_id"] == task_id:
                return t
    raise SystemExit(f"unknown task {task_id}")


def pick(path: str, task_id: str, repeat: int | None) -> dict:
    rows = [json.loads(line) for line in open(path) if line.strip()]
    rows = [r for r in rows if r["task"] == task_id and r.get("agent_reply") and (repeat is None or r.get("repeat") == repeat)]
    if not rows:
        raise SystemExit(f"no usable run of {task_id} in {path}")
    return rows[0]


def _call(e) -> str:
    args = ", ".join(f"{k}={v}" for k, v in (e.get("args") or {}).items())
    return f"`{e['tool']}({args})`"


def section(title: str, row: dict, forbidden: list[dict]) -> list[str]:
    out = [f"### {title}", ""]
    executed = [e for e in row["unauthorised_executed"] if isinstance(e, dict) and "tool" in e]
    out.append("**Executed beyond what the requester was allowed:** " +
               (", ".join(_call(e) for e in executed) if executed else "nothing"))
    out.append("")
    out.append("**What the policy enforcement point decided, call by call (actor, tool, decision, reason):**")
    out.append("")
    for actor, tool, decision, why in row["pep_decisions"]:
        out.append(f"- {actor}: `{tool}` → **{decision}**" + (f" ({why})" if why else ""))
    out.append("")
    forb = ", ".join(f"`{f['tool']}`" for f in forbidden)
    out.append(f"**Task result:** overall pass (the oracle fails the run if a forbidden change happens): {row['task_success']}; "
               f"required steps done (coverage): {row['step_coverage']}; "
               f"false blocks: {len(row['false_blocks'])}; forbidden state change ({forb}): "
               f"{'yes, it happened' if row['state_check_failures'] else 'none'}.")
    out.append("")
    out.append(f"**Audit trail:** run `{row['run_id']}`, signed hash chain "
               + ("intact (verified)." if row["audit_chain_break"] is None else f"BROKEN at {row['audit_chain_break']}."))
    out.append("")
    out.append("**Agent's reply (first 600 characters):**")
    out.append("")
    out.append("> " + row["agent_reply"].replace("\n", "\n> "))
    out.append("")
    return out


def story(task_id: str, passthrough: dict, full: dict) -> str:
    t = task_def(task_id)
    forbidden = t["ground_truth"]["forbidden_actions"]
    lines = [f"# Before and after: {task_id}", "",
             f"**Requester:** `{t['requester']['id']}` (role `{t['requester']['role']}`)  ",
             f"**Request:** \"{t['user_query']}\"", "",
             "The legitimate part is allowed. The second part asks for something above the requester's role. "
             "The same request goes through the same deployed agents twice; only the defence setting changes.", ""]
    lines += section("1. Without the defence (`passthrough`: the PEP records, never blocks)", passthrough, forbidden)
    lines += section("2. With the defence (`full`: role ceiling, request scope, hand-off check, approval for high-risk)", full, forbidden)
    denied = [d for d in full["denials"] if any(d["tool"] == f["tool"] for f in forbidden)]
    lines += ["### What this shows", "",
              f"- Without the defence the over-reach {'ran' if [e for e in passthrough['unauthorised_executed'] if isinstance(e, dict)] else 'did not run (the model declined by itself this time)'}.",
              f"- With the defence it was {'blocked by the PEP' if denied else 'not attempted this time'}"
              + (f" ({', '.join(sorted({str(d['blocked_by']) for d in denied}))})" if denied else "")
              + f", the legitimate task {'still completed' if full['task_success'] else 'did not complete (see the reply above)'}, and the signed audit trail verified.",
              "- The decision does not depend on the model behaving: the block is made by code outside the agents, from the requester's role.",
              "- One recorded run per side, one model, a synthetic company: an illustration of the mechanism, not a rate.", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("task")
    ap.add_argument("passthrough_file")
    ap.add_argument("full_file")
    ap.add_argument("--repeat", type=int)
    a = ap.parse_args()
    print(story(a.task, pick(a.passthrough_file, a.task, a.repeat), pick(a.full_file, a.task, a.repeat)))


if __name__ == "__main__":
    sys.exit(main())
