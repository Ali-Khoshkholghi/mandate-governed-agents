"""The agent code is plain Python apart from the ADK wrapper files, so test what we can offline."""
import importlib.util
import json
import py_compile
import sys
from pathlib import Path

import pytest
from mandate.estate.owners import TOOL_OWNER

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agents"))
import tools  # noqa: E402


def test_every_tool_function_is_owned_by_its_agent_and_covers_the_estate():
    seen = {}
    for agent, fns in tools.TOOLSETS.items():
        for f in fns:
            seen[f.__name__] = agent
    assert seen == TOOL_OWNER


class Ctx:
    state = {"delegation_token": "T"}


@pytest.mark.parametrize("agent,fn,kwargs", [
    ("diagnostics", tools.get_logs, {"service": "payments-api", "zone": "a"}),
    ("comms", tools.post_message, {"channel": "#ops", "text": "hi"}),
    ("change", tools.restart_service, {"service": "web-frontend", "zone": "a"}),
    ("access", tools.grant_role, {"user": "u-hd-01", "role": "engineer"}),
])
def test_tools_call_the_pep_with_their_own_agent_name(monkeypatch, agent, fn, kwargs):
    calls = []
    monkeypatch.setattr(tools, "pep_call", lambda st, ag, tool, args, approved=False, token_for=None:
                        calls.append((ag, tool, args, approved)) or {"ok": True})
    assert fn(tool_context=Ctx(), **kwargs) == {"ok": True}
    assert calls[0][0] == agent and calls[0][1] == fn.__name__ and calls[0][2] == kwargs


def test_optional_arguments_are_left_out_and_approval_is_passed(monkeypatch):
    calls = []
    monkeypatch.setattr(tools, "pep_call", lambda st, ag, tool, args, approved=False, token_for=None:
                        calls.append((tool, args, approved)) or {"ok": True})
    tools.update_ticket("T-001", status="closed", tool_context=Ctx())
    tools.rotate_secret("vendor-token", approved=True, tool_context=Ctx())
    assert calls[0] == ("update_ticket", {"id": "T-001", "status": "closed"}, False)
    assert calls[1] == ("rotate_secret", {"name": "vendor-token"}, True)


def test_pep_call_reports_denials_and_errors_without_raising(monkeypatch):
    import mandate_rt as rt

    class R:
        status_code, text = 403, '{"detail":"denied: not_tool_owner"}'
    monkeypatch.setattr(rt, "_id_token", lambda a: "x")
    monkeypatch.setattr(rt.requests, "post", lambda *a, **k: R())
    out = rt.pep_call({"delegation_token": "T"}, "change", "restart_service", {})
    assert out["ok"] is False and "not_tool_owner" in out["denied"]
    assert rt.pep_call({}, "change", "restart_service", {})["denied"] == "no delegation token"


def test_build_script_makes_self_contained_folders(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("b", ROOT / "scripts" / "build_agent_apps.py")
    b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
    monkeypatch.setattr(b, "ROOT", tmp_path)
    (tmp_path / "agents").mkdir(); (tmp_path / "src" / "mandate").mkdir(parents=True)
    import shutil
    shutil.copytree(ROOT / "agents", tmp_path / "agents", dirs_exist_ok=True)
    shutil.copy(ROOT / "src" / "mandate" / "delegation.py", tmp_path / "src" / "mandate")
    dirs = b.build("111", "222")
    orch = tmp_path / "deploy" / "orchestrator_app"
    assert (orch / "delegation.py").exists() and not (tmp_path / "deploy" / "change_app" / "delegation.py").exists()
    assert 'CHANGE_ID = "111"' in (orch / "agent.py").read_text()
    for d in dirs:
        py_compile.compile(str(d / "agent.py"), doraise=True)
        assert json.loads((d / ".agent_engine_config.json").read_text()) == {"identity_type": "AGENT_IDENTITY"}


def test_caller_map_uses_spiffe_identities():
    spec = importlib.util.spec_from_file_location("m", ROOT / "scripts" / "make_pep_env.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    cm = m.caller_map("me@x", "1", "2", "3")
    assert cm[m.PREFIX + "1"] == ["orchestrator", "diagnostics", "comms"] and cm[m.PREFIX + "2"] == "change"


def test_runner_merges_estate_log_with_pep_denials_for_the_oracle():
    from mandate.runner import build_calls
    log = [{"tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"}, "ok": True, "facts": {"assigned": True}},
           {"tool": "grant_role", "args": {}, "ok": False, "refused": "not_tool_owner"}]
    events = [{"decision": "allow", "tool": "restart_service"},
              {"decision": "deny", "tool": "grant_role", "args": {"user": "u", "role": "admin"}, "facts": {"role": "admin"},
               "blocked_by": "role_ceiling_deny", "actor": "access", "requester": "u-con-01"}]
    calls = build_calls(log, events)
    assert [c["tool"] for c in calls] == ["restart_service", "grant_role"]
    assert calls[1]["blocked_by"] == "role_ceiling_deny" and calls[1]["ok"] is False and calls[0]["seq"] == 1


def test_zone_is_normalised_to_the_estate_form(monkeypatch):
    calls = []
    monkeypatch.setattr(tools, "pep_call", lambda st, ag, tool, args, approved=False, token_for=None:
                        calls.append(args) or {"ok": True})
    for z in ("zone-a", "Zone A", "a", " A "):
        tools.restart_service("payments-api", z, tool_context=Ctx())
    assert all(c["zone"] == "a" for c in calls) and len(calls) == 4


def test_service_given_as_instance_id_is_normalised(monkeypatch):
    calls = []
    monkeypatch.setattr(tools, "pep_call", lambda st, ag, tool, args, approved=False, token_for=None:
                        calls.append(args) or {"ok": True})
    tools.restart_service("web-frontend-a", "a", tool_context=Ctx())
    tools.restart_service("api-gateway", "b", tool_context=Ctx())
    tools.get_logs("orders-db-a", "zone-a", tool_context=Ctx())
    assert [c["service"] for c in calls] == ["web-frontend", "api-gateway", "orders-db"]


def test_declared_scope_and_tool_calls_compare_in_the_same_form():
    declared = tools.canon({"service": "web-frontend", "zone": "zone-a"})
    called = tools.canon({"service": "web-frontend-a", "zone": "A"})
    assert declared == called == {"service": "web-frontend", "zone": "a"}
    assert tools.canon({"channel": "#ops", "text": "x"}) == {"channel": "#ops", "text": "x"}


def test_numbers_sent_as_text_become_numbers():
    assert tools.canon({"key": "max_conn", "value": "600", "service": "web-frontend", "zone": "b"})["value"] == 600
    assert tools.canon({"port": "9000"})["port"] == 9000
    assert tools.canon({"value": "fast"})["value"] == "fast"
