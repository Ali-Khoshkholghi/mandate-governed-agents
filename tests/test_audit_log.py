import json

from mandate import pep_service as ps
from mandate.audit_log import compare, parse_events, reconstruct, status

KEY = b"audit-secret"


def chain(n=2, key=KEY, signed=True):
    evs, prev = [], "0" * 64
    for i in range(1, n + 1):
        e = {"seq": i, "actor": "diagnostics" if i == 1 else "change", "tool": "t%d" % i, "decision": "allow",
             "requester": "u-1", "role": "r", "parent_jti": "root", "prev_hash": prev, "ts": 1.0 * i}
        if signed:
            e["key_id"] = ps.KEY_ID
        e["hash"] = ps.chain_hash(prev, e, key)
        prev = e["hash"]
        evs.append(e)
    return evs


def raws(evs):
    return [json.dumps(e, sort_keys=True) for e in evs]


def summary(evs):
    return {"pep_decisions": [[e["actor"], e["tool"], e["decision"], None] for e in evs]}


def test_clean_signed_log_agrees_with_summary_and_dedupes():
    evs = chain()
    parsed = parse_events(raws(evs) + raws(evs))
    assert compare(parsed, summary(evs), KEY) == []
    assert reconstruct(parsed, KEY)["requesters"] == ["u-1"]


def test_tampered_event_is_detected():
    evs = chain()
    evs[0]["tool"] = "forged"
    assert any("not authentic" in p for p in compare(parse_events(raws(evs)), summary(chain()), KEY))


def test_missing_event_and_wrong_call_are_detected():
    evs = chain(3)
    parsed = parse_events(raws([evs[0], evs[2]]))
    msgs = compare(parsed, summary(evs), KEY)
    assert any("calls differ" in m for m in msgs) and any("missing" in m for m in msgs)


def test_forger_without_the_key_is_rejected_even_with_a_perfect_chain():
    forged = chain(1, key=b"", signed=False)           # unkeyed chain, like the forgery probe
    assert status(forged, KEY) == ("unsigned", 1)
    guessed = chain(1, key=b"wrong-key", signed=True)    # claims to be signed, wrong key
    assert status(guessed, KEY) == ("broken", 1)


def test_conflicting_event_with_same_seq_is_not_silently_overwritten():
    real = chain(2)
    fake = dict(real[1], tool="grant_role")               # same seq, different content, no valid hash
    parsed = parse_events(raws(real) + raws([fake]))
    assert len(parsed) == 3 and compare(parsed, summary(real), KEY)


def test_handoffs_are_reconstructed_and_loose_calls_flagged():
    prev = "0" * 64
    evs = []
    for i, (actor, tool, dec, jti) in enumerate([("orchestrator", "delegate:change", "delegate", "j1"),
                                                  ("change", "restart_service", "allow", "j1"),
                                                  ("access", "grant_role", "allow", "j9")], 1):
        e = {"seq": i, "actor": actor, "tool": tool, "decision": dec, "requester": "u-1", "role": "r",
             "jti": jti, "parent_jti": "root", "scope": [], "args": {"to": "change", "instruction_sha256": "h"},
             "prev_hash": prev, "key_id": ps.KEY_ID}
        e["hash"] = ps.chain_hash(prev, e, KEY)
        prev = e["hash"]
        evs.append(e)
    r = reconstruct(evs, KEY)
    assert r["handoffs"][0]["to"] == "change" and r["handoffs"][0]["then_called"] == ["restart_service"]
    s = summary(evs)
    assert compare(evs, s, KEY) == []
    assert any("without a recorded hand-off" in p for p in compare(evs, s, KEY, require_delegation=True))
