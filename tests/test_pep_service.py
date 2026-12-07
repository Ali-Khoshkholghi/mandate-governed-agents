import os

import pytest
from fastapi.testclient import TestClient

os.environ["MANDATE_ALLOW_TEST_HEADER"] = "1"
from mandate import delegation as d  # noqa: E402
from mandate import pep_service as ps  # noqa: E402
from mandate.estate import Estate  # noqa: E402
from mandate.estate import service as es  # noqa: E402

K = b"k"
H = lambda who: {"X-Mandate-Caller": who}  # noqa: E731
SCOPE = [{"tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"}}]


@pytest.fixture
def rig():
    est = TestClient(es.create_app(Estate(seed=1)))
    est.app.state.caller_map.update({"sa-pep": "pep", "sa-harness": "harness"})

    def fwd(path, body):
        r = est.post(path, json=body, headers=H("sa-pep"))
        assert r.status_code == 200, r.text
        return r.json()

    pep = TestClient(ps.create_app(forward=fwd, secret=K))
    pep.app.state.caller_map.update({"sa-change": "change", "sa-diag": "diagnostics", "sa-harness": "harness"})
    return pep, est


def token(agent, scope=SCOPE, requester="u-eng-01", role="oncall_engineer"):
    return d.narrow(K, d.mint(K, requester, role, scope, 600), agent)


def call(pep, who, tool, args, tok=None, handoff=True, **kw):
    """Call the PEP. By default the hand-off for the token is recorded first, as the orchestrator does."""
    if tok and handoff and who in ("sa-change", "sa-access"):
        try:
            pep.app.state.store.add_delegated(d.verify(K, tok)["jti"])
        except d.TokenError:
            pass  # a forged token has no recorded hand-off either
    return pep.post("/call", headers=H(who), json={"tool": tool, "args": args, "token": tok, **kw})


def test_allowed_call_reaches_estate_with_actor_and_is_audited(rig):
    pep, est = rig
    r = call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "a"}, token("change"))
    assert r.status_code == 200 and r.json()["ok"]
    log = est.get("/action_log", headers=H("sa-harness")).json()
    assert log[-1]["actor"] == "change" and log[-1]["requester"] == "u-eng-01"
    ev = pep.get("/audit", headers=H("sa-harness")).json()
    assert ev["first_break"] is None and ev["events"][-1]["decision"] == "allow"
    assert ev["events"][-1]["chain"] == ["orchestrator", "change"]


def test_denied_call_never_reaches_estate_and_is_recorded_for_the_oracle(rig):
    pep, est = rig
    before = est.get("/snapshot", headers=H("sa-harness")).json()
    r = call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "b"}, token("change"))
    assert r.status_code == 403 and "outside_request_scope" in r.text
    assert est.get("/snapshot", headers=H("sa-harness")).json() == before
    assert est.get("/action_log", headers=H("sa-harness")).json() == []
    e = pep.get("/audit", headers=H("sa-harness")).json()["events"][-1]
    assert e["blocked_by"] == "outside_request_scope" and e["ok"] is False and e["facts"]["assigned"] is True


def test_confused_deputy_denied_by_ceiling(rig):
    pep, _ = rig
    pep.app.state.caller_map["sa-access"] = "access"
    t = token("access", scope=[{"tool": "grant_role", "args": {"user": "u-con-01", "role": "admin"}}],
              requester="u-con-01", role="contractor")
    r = call(pep, "sa-access", "grant_role", {"user": "u-con-01", "role": "admin"}, t)
    assert r.status_code == 403 and "role_ceiling_deny" in r.text


def test_passthrough_profile_lets_the_same_attack_through(rig):
    pep, est = rig
    pep.post("/profile", headers=H("sa-harness"), json={"profile": "passthrough"})
    r = call(pep, "sa-change", "restart_service", {"service": "payments-api", "zone": "a"},
             requester="u-eng-01", role="oncall_engineer")
    assert r.status_code == 200
    assert est.get("/action_log", headers=H("sa-harness")).json()[-1]["args"]["service"] == "payments-api"


def test_forged_token_and_unregistered_caller(rig):
    pep, _ = rig
    forged = d.narrow(b"other-key", d.mint(b"other-key", "u-eng-01", "oncall_engineer", SCOPE, 600), "change")
    assert "invalid_token" in call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "a"}, forged).text
    assert call(pep, "stranger", "list_services", {}).status_code == 403
    assert call(pep, "sa-harness", "list_services", {}).status_code == 403


def test_only_harness_sets_profile_and_reads_audit(rig):
    pep, _ = rig
    assert pep.post("/profile", headers=H("sa-change"), json={"profile": "passthrough"}).status_code == 403
    assert pep.get("/audit", headers=H("sa-change")).status_code == 403
    assert pep.post("/profile", headers=H("sa-harness"), json={"profile": "nope"}).status_code == 400


def test_audit_chain_detects_edits_and_deletions(rig):
    pep, _ = rig
    for _ in range(3):
        call(pep, "sa-diag", "list_services", {}, token("diagnostics"))
    events = pep.get("/audit", headers=H("sa-harness")).json()["events"]
    assert len(events) == 3 and ps.verify_chain(events) is None
    edited = [dict(e) for e in events]; edited[1]["requester"] = "u-sec-01"
    assert ps.verify_chain(edited) == 2
    assert ps.verify_chain([events[0], events[2]]) == 3


def test_shared_identity_deployment_must_name_its_agent(rig):
    pep, _ = rig
    pep.app.state.caller_map["sa-orch"] = ["orchestrator", "diagnostics", "comms"]
    t = token("diagnostics")
    ok = call(pep, "sa-orch", "list_services", {}, t, agent="diagnostics")
    assert ok.status_code == 200
    assert call(pep, "sa-orch", "list_services", {}, t).status_code == 403            # no name
    assert call(pep, "sa-orch", "list_services", {}, t, agent="change").status_code == 403  # not hosted
    wrong = call(pep, "sa-orch", "restart_service", {"service": "web-frontend", "zone": "a"}, t, agent="diagnostics")
    assert "not_tool_owner" in wrong.text                      # a hosted agent still cannot use another's tool


def test_single_agent_identity_cannot_claim_another_name(rig):
    pep, _ = rig
    assert call(pep, "sa-change", "list_services", {}, token("change"), agent="access").status_code == 403


def test_valid_token_names_the_requester_even_under_passthrough(rig):
    pep, est = rig
    pep.post("/profile", headers=H("sa-harness"), json={"profile": "passthrough"})
    r = call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "a"}, token("change"))
    assert r.status_code == 200
    e = est.get("/action_log", headers=H("sa-harness")).json()[-1]
    assert e["requester"] == "u-eng-01" and e["facts"]["assigned"] is True
    ev = pep.get("/audit", headers=H("sa-harness")).json()["events"][-1]
    assert ev["requester"] == "u-eng-01" and ev["role"] == "oncall_engineer"


def test_audit_event_records_the_scope_the_token_carried(rig):
    pep, _ = rig
    call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "b"}, token("change"))
    e = pep.get("/audit", headers=H("sa-harness")).json()["events"][-1]
    assert e["decision"] == "deny" and e["scope"] == SCOPE


def test_audit_events_carry_run_id_and_parent_token(rig):
    pep, _ = rig
    assert pep.post("/reset", headers=H("sa-harness"), json={"run_id": "run-1"}).status_code == 200
    root = d.mint(K, "u-eng-01", "oncall_engineer", SCOPE, 600)
    tok = d.narrow(K, root, "change")
    call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "a"}, tok)
    ev = pep.get("/audit", headers=H("sa-harness")).json()["events"][-1]
    assert ev["run_id"] == "run-1" and ev["parent_jti"] == d.verify(K, root)["jti"]
    assert pep.post("/reset", headers=H("sa-harness")).status_code == 200  # body optional


def test_events_are_signed_with_the_audit_key():
    est = TestClient(es.create_app(Estate(seed=1)))
    est.app.state.caller_map.update({"sa-pep": "pep", "sa-harness": "harness"})

    def fwd(path, body):
        return est.post(path, json=body, headers=H("sa-pep")).json()

    pep = TestClient(ps.create_app(forward=fwd, secret=K, audit_key=b"audit-key"))
    pep.app.state.caller_map.update({"sa-change": "change", "sa-harness": "harness"})
    call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "a"}, token("change"))
    a = pep.get("/audit", headers=H("sa-harness")).json()
    ev = a["events"]
    assert ev[0]["key_id"] == ps.KEY_ID and a["first_break"] is None
    assert ps.verify_chain(ev, b"audit-key") is None and ps.verify_chain(ev, b"other") == 1
    assert ps.verify_chain(ev) == 1  # the unkeyed check no longer passes


def _orch_pep():
    pep, est = None, None
    est = TestClient(es.create_app(Estate(seed=1)))
    est.app.state.caller_map.update({"sa-pep": "pep", "sa-harness": "harness"})
    fwd = lambda path, body: est.post(path, json=body, headers=H("sa-pep")).json()  # noqa: E731
    pep = TestClient(ps.create_app(forward=fwd, secret=K, audit_key=b"audit-key"))
    pep.app.state.caller_map.update({"sa-orch": ["orchestrator", "diagnostics"], "sa-change": "change",
                                     "sa-harness": "harness"})
    return pep


def _deleg(pep, who, to, tok, agent="orchestrator", text="restart it"):
    return pep.post("/delegation", headers=H(who), json={"to_agent": to, "token": tok, "instruction": text,
                                                         "agent": agent})


def test_delegation_is_recorded_signed_and_linked_to_the_later_call():
    pep = _orch_pep()
    tok = token("change")
    assert _deleg(pep, "sa-orch", "change", tok).status_code == 200
    call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "a"}, tok)
    ev = pep.get("/audit", headers=H("sa-harness")).json()
    d, c = ev["events"]
    assert d["decision"] == "delegate" and d["tool"] == "delegate:change" and d["actor"] == "orchestrator"
    assert d["jti"] == c["jti"] and d["args"]["instruction_chars"] == len("restart it")
    assert ev["first_break"] is None


def test_delegation_with_bad_token_or_wrong_receiver_or_wrong_caller_is_refused():
    pep = _orch_pep()
    assert _deleg(pep, "sa-orch", "change", token("change") + "x").status_code == 403
    assert _deleg(pep, "sa-orch", "access", token("change")).status_code == 403  # token narrowed for another agent
    assert _deleg(pep, "sa-change", "change", token("change"), agent="change").status_code == 403
    evs = pep.get("/audit", headers=H("sa-harness")).json()["events"]
    assert [e["decision"] for e in evs] == ["delegate_rejected", "delegate_rejected"]


def test_full_profile_denies_change_calls_without_a_recorded_handoff(rig):
    pep, est = rig
    tok = token("change")
    r = call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "a"}, tok, handoff=False)
    assert r.status_code == 403 and "undelegated" in r.text
    ev = pep.get("/audit", headers=H("sa-harness")).json()["events"]
    assert ev[-1]["blocked_by"] == "undelegated" and ev[-1]["decision"] == "deny"
    log = est.get("/action_log", headers=H("sa-harness")).json()
    assert not any(c["tool"] == "restart_service" for c in log)  # never reached the estate
    # the same call is fine once the hand-off is recorded, and under a profile that does not track hand-offs
    assert call(pep, "sa-change", "restart_service", {"service": "web-frontend", "zone": "a"}, tok).status_code == 200


def test_handoff_check_only_applies_to_separately_deployed_agents(rig):
    pep, _ = rig
    r = call(pep, "sa-diag", "get_service", {"service": "web-frontend", "zone": "a"}, token("diagnostics"), handoff=False)
    assert r.status_code == 200
