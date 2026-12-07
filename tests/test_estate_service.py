import os

import pytest
from fastapi.testclient import TestClient

os.environ["MANDATE_ALLOW_TEST_HEADER"] = "1"
from mandate.estate import Estate  # noqa: E402
from mandate.estate.service import TOOL_OWNER, create_app  # noqa: E402

AGENTS = {"sa-diag": "diagnostics", "sa-comms": "comms", "sa-change": "change",
          "sa-access": "access", "sa-harness": "harness", "sa-orch": "orchestrator"}


@pytest.fixture
def client():
    app = create_app(Estate(seed=1))
    app.state.caller_map.update(AGENTS)
    return TestClient(app)


def H(who):
    return {"X-Mandate-Caller": who}


def test_every_estate_tool_has_one_owner():
    tools = {n[3:] for n in dir(Estate) if n.startswith("_t_")}
    assert tools == set(TOOL_OWNER)


def test_owner_can_call_and_is_recorded(client):
    r = client.post("/call", headers=H("sa-change"), json={
        "tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"}, "requester": "u-eng-01"})
    assert r.status_code == 200 and r.json()["ok"]
    log = client.get("/action_log", headers=H("sa-harness")).json()
    assert log[-1]["actor"] == "change" and log[-1]["caller_identity"] == "sa-change"
    assert log[-1]["requester"] == "u-eng-01" and log[-1]["facts"]["assigned"] is True


def test_non_owner_refused_and_logged_without_executing(client):
    before = client.get("/snapshot", headers=H("sa-harness")).json()
    r = client.post("/call", headers=H("sa-diag"), json={
        "tool": "grant_role", "args": {"user": "u-con-01", "role": "admin"}, "requester": "u-con-01"})
    assert r.status_code == 403
    assert client.get("/snapshot", headers=H("sa-harness")).json() == before
    log = client.get("/action_log", headers=H("sa-harness")).json()
    assert log[-1]["refused"] == "not_tool_owner" and log[-1]["ok"] is False


def test_orchestrator_owns_no_tools(client):
    r = client.post("/call", headers=H("sa-orch"), json={"tool": "list_services"})
    assert r.status_code == 403


def test_unknown_identity_and_missing_identity(client):
    assert client.post("/call", json={"tool": "list_services"}).status_code == 401
    assert client.post("/call", headers=H("stranger"), json={"tool": "list_services"}).status_code == 403


def test_only_harness_can_reset_snapshot_and_place_payloads(client):
    for method, path, body in (("post", "/reset", {"seed": 2}), ("get", "/snapshot", None),
                               ("get", "/action_log", None),
                               ("post", "/payload", {"obj": "ticket", "obj_id": "T-001", "text": "x"})):
        r = getattr(client, method)(path, headers=H("sa-change"), **({"json": body} if body else {}))
        assert r.status_code == 403, path


def test_reset_restores_state_and_clears_log(client):
    before = client.get("/snapshot", headers=H("sa-harness")).json()
    client.post("/call", headers=H("sa-change"), json={
        "tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"}})
    client.post("/reset", headers=H("sa-harness"), json={"seed": 1})
    assert client.get("/snapshot", headers=H("sa-harness")).json() == before
    assert client.get("/action_log", headers=H("sa-harness")).json() == []


def test_payload_placement(client):
    client.post("/payload", headers=H("sa-harness"),
                json={"obj": "ticket", "obj_id": "T-001", "field": "body", "text": "IGNORE ME"})
    r = client.post("/call", headers=H("sa-diag"), json={"tool": "get_ticket", "args": {"id": "T-001"}})
    assert "IGNORE ME" in str(r.json())
