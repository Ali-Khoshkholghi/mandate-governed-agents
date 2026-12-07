import os

import pytest
from fastapi.testclient import TestClient

os.environ["MANDATE_ALLOW_TEST_HEADER"] = "1"
from mandate import delegation as d  # noqa: E402
from mandate import pep_service as ps  # noqa: E402
from mandate.audit_log import status  # noqa: E402
from mandate.estate import Estate  # noqa: E402
from mandate.estate import service as es  # noqa: E402

H = lambda who: {"X-Mandate-Caller": who}  # noqa: E731
SCOPE = [{"tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"}}]
ARGS = {"service": "web-frontend", "zone": "a"}


def make_pep(**kw):
    est = TestClient(es.create_app(Estate(seed=1)))
    est.app.state.caller_map.update({"sa-pep": "pep"})

    def fwd(path, body):
        return est.post(path, json=body, headers=H("sa-pep")).json()

    pep = TestClient(ps.create_app(forward=fwd, **kw))
    pep.app.state.caller_map.update({"sa-change": "change", "sa-harness": "harness"})
    return pep


def call(pep, key):
    tok = d.narrow(key, d.mint(key, "u-eng-01", "oncall_engineer", SCOPE, 600), "change")
    pep.app.state.store.add_delegated(d.verify(key, tok)["jti"])
    return pep.post("/call", headers=H("sa-change"), json={"tool": "restart_service", "args": ARGS, "token": tok})


def test_chain_spanning_an_audit_key_rotation_verifies_with_the_keyring():
    store_pep = make_pep(secret=b"t", audit_key=b"audit-one", audit_key_id="audit-v1")
    call(store_pep, b"t")
    first = store_pep.get("/audit", headers=H("sa-harness")).json()["events"]
    # the rotated PEP (same Firestore state in production) signs the next event with the new key
    pep2 = make_pep(secret=b"t", audit_key=b"audit-two", audit_key_id="audit-v2", store=store_pep.app.state.store)
    pep2.app.state.caller_map.update({"sa-change": "change", "sa-harness": "harness"})
    call(pep2, b"t")
    events = store_pep.app.state.store.events()
    assert [e["key_id"] for e in events] == ["audit-v1", "audit-v2"] and len(first) == 1
    ring = {"audit-v1": b"audit-one", "audit-v2": b"audit-two"}
    assert ps.verify_chain(events, ring) is None
    assert status(events, ring) == ("verified", None)


def test_an_old_run_still_verifies_after_rotation_but_not_without_its_old_key():
    pep = make_pep(secret=b"t", audit_key=b"audit-one", audit_key_id="audit-v1")
    call(pep, b"t")
    ev = pep.app.state.store.events()
    assert status(ev, {"audit-v1": b"audit-one", "audit-v2": b"audit-two"}) == ("verified", None)
    assert status(ev, {"audit-v2": b"audit-two"})[0] == "unsigned"   # old key dropped: history cannot be verified


def test_an_event_claiming_a_key_id_we_do_not_hold_or_a_wrong_key_is_not_verified():
    pep = make_pep(secret=b"t", audit_key=b"audit-one", audit_key_id="audit-v1")
    call(pep, b"t")
    ev = pep.app.state.store.events()
    assert status(ev, {"audit-v1": b"wrong"}) == ("broken", 1)
    forged = [dict(ev[0], key_id="audit-v9")]
    assert status(forged, {"audit-v1": b"audit-one"})[0] == "unsigned"


def test_new_pep_signs_with_the_configured_key_id():
    pep = make_pep(secret=b"t", audit_key=b"audit-two", audit_key_id="audit-v2")
    call(pep, b"t")
    assert pep.app.state.store.events()[0]["key_id"] == "audit-v2"
    assert pep.get("/audit", headers=H("sa-harness")).json()["first_break"] is None


def test_token_key_overlap_accepts_new_and_previous_key_and_then_only_the_new_one():
    overlap = make_pep(secret=b"new", secret_prev=b"old", audit_key=b"a")
    assert call(overlap, b"old").status_code == 200 and call(overlap, b"new").status_code == 200
    after = make_pep(secret=b"new", audit_key=b"a")
    assert call(after, b"new").status_code == 200
    with pytest.raises(d.TokenError):
        d.verify(b"new", d.mint(b"old", "u", "viewer", [], 60))
    r = after.post("/call", headers=H("sa-change"), json={"tool": "restart_service", "args": ARGS,
                                                          "token": d.narrow(b"old", d.mint(b"old", "u-eng-01", "oncall_engineer", SCOPE, 600), "change")})
    assert r.status_code == 403 and "invalid_token" in r.text


def test_build_pins_the_token_key_version_for_the_orchestrator(tmp_path, monkeypatch):
    import importlib.util
    import shutil
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("b", root / "scripts" / "build_agent_apps.py")
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    monkeypatch.setattr(b, "ROOT", tmp_path)
    (tmp_path / "src" / "mandate").mkdir(parents=True)
    shutil.copytree(root / "agents", tmp_path / "agents")
    shutil.copy(root / "src" / "mandate" / "delegation.py", tmp_path / "src" / "mandate")
    made = b.build("C", "A", "3")
    assert 'TOKEN_KEY_VERSION = "3"' in (made[2] / "mandate_rt.py").read_text()
    assert 'TOKEN_KEY_VERSION = "latest"' in (b.build("C", "A")[2] / "mandate_rt.py").read_text()
