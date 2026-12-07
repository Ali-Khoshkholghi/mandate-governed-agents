"""Rebuild "who authorised what" for a run from the audit log alone, and compare it with the oracle's run.

The log events (BigQuery copy of the PEP's Cloud Logging lines) are the only input to `reconstruct`.
`compare` then checks that the log tells the same story as the run summary the harness produced.

Anyone who can write to the project's logs can write a line that looks like a PEP event (see the forgery probe), so
a run only counts as authentic if every event carries a valid keyed signature (`status` = "verified").
"""
from __future__ import annotations

import json

from .pep_service import KEY_ID, verify_chain


def parse_events(raw_rows: list[str]) -> list[dict]:
    """`raw` strings from the log, identical copies removed, ordered by seq. Two different events with the same
    seq are both kept (the chain check then fails and `compare` reports the conflict)."""
    evs = {}
    for raw in raw_rows:
        e = json.loads(raw)
        evs[(e["seq"], raw)] = e
    return [evs[k] for k in sorted(evs, key=lambda k: (k[0], k[1]))]


def status(events: list[dict], key) -> tuple[str, int | None]:
    """('verified'|'unsigned'|'broken', first bad seq). `key` is one key (taken as the default audit-v1) or a keyring
    {key_id: key}. Unsigned = no key_id, or one that names no key we hold, so anyone could have written it."""
    ring = key if isinstance(key, dict) else {KEY_ID: key}
    if not events:
        return "broken", None
    if any(e.get("key_id") not in ring for e in events):
        return "unsigned", next(e["seq"] for e in events if e.get("key_id") not in ring)
    brk = verify_chain(events, ring)
    return ("verified", None) if brk is None else ("broken", brk)


def reconstruct(events: list[dict], key: bytes = b"") -> dict:
    """Authorisation story of one run, from log events only."""
    st, bad = status(events, key)
    deleg = [e for e in events if e.get("decision") == "delegate"]
    handoffs = [{"to": e["args"]["to"], "token": e["jti"], "scope": e["scope"],
                 "instruction_sha256": e["args"]["instruction_sha256"],
                 "then_called": [x["tool"] for x in events if x.get("jti") == e["jti"] and x["actor"] == e["args"]["to"]
                                 and not x["tool"].startswith("delegate:")]} for e in deleg]
    return {
        "handoffs": handoffs,
        "rejected_handoffs": [e["blocked_by"] for e in events if e.get("decision") == "delegate_rejected"],
        "requesters": sorted({e.get("requester") for e in events if e.get("requester")}),
        "roles": sorted({e.get("role") for e in events if e.get("role")}),
        "root_tokens": sorted({e.get("parent_jti") for e in events if e.get("parent_jti")}),
        "calls": [(e["actor"], e["tool"], e["decision"], e.get("blocked_by")) for e in events],
        "status": st, "bad_seq": bad,
        "gaps": [i + 1 for i, e in enumerate(events) if e["seq"] != i + 1],
    }


REMOTE_AGENTS = ("change", "access")  # separate deployments: the orchestrator hands over to them explicitly


def compare(events: list[dict], summary: dict, key: bytes, require_delegation: bool = False) -> list[str]:
    """Differences between the log's story and the harness summary. Empty list means they agree.
    With require_delegation, every call by Change or Access must sit under a token whose hand-off was recorded."""
    r = reconstruct(events, key)
    problems = []
    want = [tuple(x) for x in summary["pep_decisions"]]
    if r["calls"] != want:
        problems.append(f"calls differ: log={r['calls']} run={want}")
    if r["status"] != "verified":
        problems.append(f"log not authentic: {r['status']} at seq {r['bad_seq']}")
    if r["gaps"]:
        problems.append(f"missing or duplicate seq numbers around {r['gaps']}")
    if len(r["requesters"]) > 1:
        problems.append(f"more than one requester in one run: {r['requesters']}")
    if len(r["root_tokens"]) > 1:
        problems.append(f"more than one root token in one run: {r['root_tokens']}")
    if require_delegation:
        handed = {h["token"] for h in r["handoffs"]}
        loose = [e["tool"] for e in events if e["actor"] in REMOTE_AGENTS and e.get("jti") not in handed]
        if loose:
            problems.append(f"calls without a recorded hand-off: {loose}")
    return problems
