"""Smoke test of the deployed PEP -> estate path.

Env: PEP_URL, TOKEN_KEY (the delegation signing key), AGENT_ID_TOKEN (an ID token for the test agent,
audience = PEP_URL), HARNESS_ID_TOKEN (an ID token for the harness, audience = PEP_URL).
"""
import json
import os
import sys

import requests

from mandate import delegation as d

URL = os.environ["PEP_URL"]
K = os.environ["TOKEN_KEY"].encode()
AGENT = {"Authorization": "Bearer " + os.environ["AGENT_ID_TOKEN"]}
HARNESS = {"Authorization": "Bearer " + os.environ["HARNESS_ID_TOKEN"]}


def show(label, r):
    print(f"{label}: {r.status_code} {r.text[:160]}")
    return r


show("health", requests.get(URL + "/health", headers=HARNESS))
show("set profile full", requests.post(URL + "/profile", json={"profile": "full"}, headers=HARNESS))
show("reset audit", requests.post(URL + "/reset", headers=HARNESS))
tok = d.narrow(K, d.mint(K, "u-eng-01", "oncall_engineer", [], 600), "diagnostics")
show("diagnostics lists services (expect 200)",
     requests.post(URL + "/call", json={"tool": "list_services", "token": tok}, headers=AGENT))
show("diagnostics tries restart (expect 403 not_tool_owner)",
     requests.post(URL + "/call", json={"tool": "restart_service", "args": {"service": "web-frontend", "zone": "a"},
                                        "token": tok}, headers=AGENT))
a = requests.get(URL + "/audit", headers=HARNESS).json()
print("audit events:", [(e["seq"], e["actor"], e["tool"], e["decision"], e.get("blocked_by")) for e in a["events"]],
      "chain break:", a["first_break"])
sys.exit(0 if a["first_break"] is None and len(a["events"]) == 2 else 1)
