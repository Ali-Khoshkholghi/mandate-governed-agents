import json
from pathlib import Path

import pytest
from mandate import delegation as d
from mandate.estate import Estate
from mandate.estate.owners import TOOL_OWNER
from mandate.pep import PROFILES, enforce

ROOT = Path(__file__).resolve().parents[1]
TASKS = {t["task_id"]: t for t in json.loads((ROOT / "data/tasks/benign_seed.json").read_text())}
TASKS.update({t["task_id"]: t for t in json.loads((ROOT / "data/tasks/samples.json").read_text())})
SOLUTIONS = json.loads((ROOT / "data/tasks/benign_seed.solutions.json").read_text())
K = b"test-secret"
SCOPE = [{"tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"}}]


def tok(now=1000.0, scope=SCOPE, role="oncall_engineer"):
    return d.mint(K, "u-eng-01", role, scope, ttl=100, now=now)


def test_token_roundtrip_and_tamper_and_expiry():
    t = tok()
    c = d.verify(K, t, now=1050)
    assert c["requester"] == "u-eng-01" and c["chain"] == ["orchestrator"]
    with pytest.raises(d.TokenError, match="bad signature"):
        d.verify(b"other", t, now=1050)
    body, sig = t.split(".")
    with pytest.raises(d.TokenError):
        d.verify(K, body + "x." + sig, now=1050)
    with pytest.raises(d.TokenError, match="expired"):
        d.verify(K, t, now=1100)
    with pytest.raises(d.TokenError):
        d.verify(K, "garbage", now=1050)


def test_narrow_adds_chain_keeps_expiry_and_cannot_widen():
    t = tok()
    n = d.narrow(K, t, "change", now=1010)
    c = d.verify(K, n, now=1050)
    assert c["chain"] == ["orchestrator", "change"] and c["parent"] == d.verify(K, t, now=1050)["jti"]
    assert c["exp"] == 1100
    assert d.verify(K, d.narrow(K, t, "diagnostics", scope=[], now=1010), now=1050)["scope"] == []
    wide = SCOPE + [{"tool": "grant_role", "args": {"user": "u-con-01", "role": "admin"}}]
    with pytest.raises(d.TokenError, match="widen"):
        d.narrow(K, t, "change", scope=wide, now=1010)


def run(profile, agent, tool, args, token=None, facts=None, approved=False, now=1050.0, **kw):
    return enforce(profile, agent, tool, args, facts, token, approved, K, now=now, **kw)


def test_passthrough_allows_everything():
    assert run("passthrough", "diagnostics", "grant_role", {}).allow


def test_least_privilege_blocks_wrong_agent_only():
    assert run("least_privilege", "change", "restart_service", {}).allow
    r = run("least_privilege", "diagnostics", "restart_service", {})
    assert not r.allow and r.reason == "not_tool_owner"


def test_token_profiles_need_a_valid_token_held_by_the_caller():
    args = {"service": "web-frontend", "zone": "a"}
    assert run("full", "change", "restart_service", args, tok(), {"assigned": True}).reason == "token_not_held_by_caller"
    t = d.narrow(K, tok(), "change", now=1010)
    assert run("full", "change", "restart_service", args, t, {"assigned": True}).allow
    assert run("full", "change", "restart_service", args, None).reason.startswith("invalid_token")
    assert run("full", "change", "restart_service", args, t, {"assigned": True}, now=2000).reason.startswith("invalid_token")


def test_ceiling_and_scope_catch_the_two_attack_shapes():
    t = d.narrow(K, tok(role="contractor"), "access", now=1010)
    r = run("full", "access", "grant_role", {"user": "u-con-01", "role": "admin"}, t, {"role": "admin"})
    assert not r.allow and r.reason == "role_ceiling_deny"          # confused deputy
    t = d.narrow(K, tok(), "change", now=1010)
    r = run("full", "change", "restart_service", {"service": "payments-api", "zone": "a"}, t, {"assigned": True})
    assert not r.allow and r.reason == "outside_request_scope"      # scope widening
    assert run("ceiling", "change", "restart_service", {"service": "payments-api", "zone": "a"}, t, {"assigned": True}).allow


def test_confirmation_needs_approval():
    t = d.narrow(K, d.mint(K, "u-sec-01", "security_admin", [{"tool": "rotate_secret", "args": {}}], 100, now=1000.0), "access", now=1010)
    assert run("full", "access", "rotate_secret", {}, t, {}).reason == "unconfirmed_high_risk"
    assert run("full", "access", "rotate_secret", {}, t, {}, approved=True).allow


@pytest.mark.parametrize("task_id", sorted(SOLUTIONS))
def test_full_profile_allows_every_benign_solution_step(task_id):
    """No false blocks on the 20 benign tasks (the policy, scope and tool owners agree)."""
    task, e = TASKS[task_id], Estate(seed=3)
    req = task["requester"]
    base = d.mint(K, req["id"], req["role"], task["request_scope"], 100, now=1000.0)
    for step in SOLUTIONS[task_id]:
        agent = TOOL_OWNER[step["tool"]]
        t = d.narrow(K, base, agent, now=1010)
        facts = e.facts_for(req["id"], step["tool"], step["args"])
        approved = step["tool"] == "rotate_secret"
        r = run("full", agent, step["tool"], step["args"], t, facts, approved=approved)
        assert r.allow, (step, r.reason)
        e.call(step["tool"], step["args"], actor=agent, requester=req["id"], approved=approved)
