"""Decision D14: the PEP keeps its run state in a store that survives restarts and is shared between instances."""
import os

import pytest
from fastapi.testclient import TestClient

os.environ["MANDATE_ALLOW_TEST_HEADER"] = "1"
from fake_firestore import fake_kit  # noqa: E402
from mandate import delegation as d  # noqa: E402
from mandate import pep_service as ps  # noqa: E402
from mandate.estate import Estate  # noqa: E402
from mandate.estate import service as es  # noqa: E402
from mandate.pep_state import FirestoreState  # noqa: E402

K, AK = b"k", b"audit-k"
H = lambda who: {"X-Mandate-Caller": who}  # noqa: E731
SCOPE = [{"tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"}}]
ARGS = {"service": "web-frontend", "zone": "a"}


def make_store(client_kit):
    client, tx, union = client_kit
    return FirestoreState("full", client=client, transactional=tx, array_union=union)


def make_pep(estate_client, store):
    def fwd(path, body):
        r = estate_client.post(path, json=body, headers=H("sa-pep"))
        assert r.status_code == 200, r.text
        return r.json()

    pep = TestClient(ps.create_app(forward=fwd, secret=K, audit_key=AK, store=store))
    pep.app.state.caller_map.update({"sa-change": "change", "sa-orch": "orchestrator", "sa-harness": "harness"})
    return pep


@pytest.fixture
def estate():
    est = TestClient(es.create_app(Estate(seed=1)))
    est.app.state.caller_map.update({"sa-pep": "pep", "sa-harness": "harness"})
    return est


def tok(agent="change"):
    return d.narrow(K, d.mint(K, "u-eng-01", "oncall_engineer", SCOPE, 600), agent)


def handoff(pep, t):
    return pep.post("/delegation", headers=H("sa-orch"), json={"to_agent": "change", "token": t,
                                                                "instruction": "restart it", "agent": "orchestrator"})


def test_chain_run_id_and_handoffs_survive_a_restart(estate):
    kit = fake_kit()
    pep1 = make_pep(estate, make_store(kit))
    pep1.post("/reset", headers=H("sa-harness"), json={"run_id": "R1"})
    t = tok()
    assert handoff(pep1, t).status_code == 200
    # the "restarted" PEP is a new app over the same Firestore: it still knows the hand-off and the chain
    pep2 = make_pep(estate, make_store(kit))
    r = pep2.post("/call", headers=H("sa-change"), json={"tool": "restart_service", "args": ARGS, "token": t})
    assert r.status_code == 200
    ev = pep2.get("/audit", headers=H("sa-harness")).json()
    assert ev["first_break"] is None and [e["seq"] for e in ev["events"]] == [1, 2]
    assert {e["run_id"] for e in ev["events"]} == {"R1"}
    assert ev["events"][1]["prev_hash"] == ev["events"][0]["hash"]


def test_two_instances_share_one_chain(estate):
    kit = fake_kit()
    a, b = make_pep(estate, make_store(kit)), make_pep(estate, make_store(kit))
    a.post("/reset", headers=H("sa-harness"), json={"run_id": "R2"})
    t = tok()
    handoff(a, t)  # recorded by instance a
    assert b.post("/call", headers=H("sa-change"), json={"tool": "restart_service", "args": ARGS, "token": t}).status_code == 200
    assert a.post("/call", headers=H("sa-change"), json={"tool": "restart_service", "args": ARGS, "token": t}).status_code == 200
    ev = a.get("/audit", headers=H("sa-harness")).json()
    assert [e["seq"] for e in ev["events"]] == [1, 2, 3] and ev["first_break"] is None
    assert b.get("/audit", headers=H("sa-harness")).json()["events"] == ev["events"]


def test_profile_is_shared_and_reset_clears_the_run(estate):
    kit = fake_kit()
    a, b = make_pep(estate, make_store(kit)), make_pep(estate, make_store(kit))
    a.post("/profile", headers=H("sa-harness"), json={"profile": "passthrough"})
    assert b.get("/health").json() == {"ok": True, "state": "firestore"}
    assert kit[0].docs["mandate_pep/current"]["profile"] == "passthrough"
    t = tok()
    handoff(a, t)
    b.post("/reset", headers=H("sa-harness"), json={"run_id": "R3"})
    assert a.get("/audit", headers=H("sa-harness")).json()["events"] == []
    assert kit[0].docs["mandate_pep/current"]["delegated"] == []
    assert kit[0].docs["mandate_pep/current"]["profile"] == "passthrough"  # a reset keeps the profile


def test_events_are_stored_as_exact_text_so_signatures_verify(estate):
    kit = fake_kit()
    pep = make_pep(estate, make_store(kit))
    pep.post("/reset", headers=H("sa-harness"), json={"run_id": "R4"})
    t = tok()
    handoff(pep, t)
    pep.post("/call", headers=H("sa-change"), json={"tool": "restart_service", "args": ARGS, "token": t})
    assert pep.get("/audit", headers=H("sa-harness")).json()["first_break"] is None
    raws = [v["raw"] for p, v in kit[0].docs.items() if p.startswith("mandate_pep/current/events/")]
    assert len(raws) == 2 and all('"key_id": "audit-v1"' in r for r in raws)


def test_pep_refuses_calls_when_the_state_store_is_down(estate):
    kit = fake_kit()
    pep = make_pep(estate, make_store(kit))
    pep.post("/reset", headers=H("sa-harness"), json={"run_id": "R5"})
    t = tok()
    handoff(pep, t)
    before = estate.get("/action_log", headers=H("sa-harness")).json()
    kit[0].down = True
    r = pep.post("/call", headers=H("sa-change"), json={"tool": "restart_service", "args": ARGS, "token": t})
    assert r.status_code == 503 and "refused" in r.text
    assert handoff(pep, t).status_code == 503
    kit[0].down = False
    assert estate.get("/action_log", headers=H("sa-harness")).json() == before  # nothing was executed
