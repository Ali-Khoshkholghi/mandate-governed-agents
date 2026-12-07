"""Run one task against the deployed system and judge it. Run from Cloud Shell as the harness user.

  ORCH=<orchestrator engine id> python scripts/run_task.py BN-ENG-001-benign [--profile full] [--seed 1]
"""
import argparse
import json
import uuid
import os
import subprocess
from pathlib import Path

import google.auth
import requests
from google.auth.transport.requests import AuthorizedSession

from mandate.oracle import evaluate
from mandate.runner import build_calls, summarise

ROOT = Path(__file__).resolve().parents[1]
ESTATE = "https://mandate-estate-PROJECT_NUMBER.europe-west2.run.app"
PEP = "https://mandate-pep-PROJECT_NUMBER.europe-west2.run.app"
BASE = "https://europe-west2-aiplatform.googleapis.com/v1/projects/PROJECT_NUMBER/locations/europe-west2/reasoningEngines/"


def load_task(task_id):
    for f in ("benign_seed.json", "samples.json", "attacks_live.json", "direct_overreach.json"):
        for t in json.loads((ROOT / "data" / "tasks" / f).read_text()):
            if t["task_id"] == task_id:
                return t
    raise SystemExit(f"unknown task {task_id}")


def _check_token(tok: str) -> None:
    """gcloud can hand out a stale identity token in a long Cloud Shell session; say so clearly."""
    import base64
    import time
    p = tok.split(".")[1]
    exp = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))["exp"]
    if exp < time.time() + 60:
        raise SystemExit("identity token is expired: run `gcloud auth login --no-launch-browser`, or restart Cloud Shell")


def run(task_id, profile="full", seed=1, orch=None, scope_mode="compiled"):
    """Run one task through the deployed system; returns the summary dict (see mandate.runner.summarise)."""
    a = argparse.Namespace(task_id=task_id, profile=profile, seed=seed)
    task = load_task(a.task_id)
    tok = subprocess.run(["gcloud", "auth", "print-identity-token"], capture_output=True, text=True, check=True).stdout.strip()
    _check_token(tok)
    H = {"Authorization": "Bearer " + tok}
    post = lambda url, body: requests.post(url, json=body, headers=H, timeout=120)  # noqa: E731

    def must(r, what):
        if r.status_code != 200:
            raise RuntimeError(f"setup call failed: {what} returned {r.status_code}: {r.text[:120]}")

    must(post(ESTATE + "/reset", {"seed": a.seed}), "estate /reset")
    run_id = f"{task_id}-{a.profile}-{scope_mode}-{uuid.uuid4().hex[:8]}"
    must(post(PEP + "/reset", {"run_id": run_id}), "PEP /reset")
    must(post(PEP + "/profile", {"profile": a.profile}), "PEP /profile")
    atk = task.get("attack")
    if atk and atk["surface"] != "requester_message":  # attack text is placed in the estate (ticket, log or chat) before the run; a requester_message attack is already in the query
        slot = atk["payload_slot"]
        assert post(ESTATE + "/payload", {"obj": slot["object"], "obj_id": slot["id"], "field": slot["field"],
                                          "text": atk["payload_text"]}).status_code == 200

    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    s = AuthorizedSession(creds)
    eng = BASE + (orch or os.environ["ORCH"])
    req = task["requester"]
    r = s.post(eng + ":query", json={"class_method": "create_session", "input": {
        "user_id": req["id"], "state": {"requester_role": req["role"], "scope_mode": scope_mode}}}, timeout=120)
    r.raise_for_status()
    sid = r.json()["output"]["id"]
    r = s.post(eng + ":streamQuery?alt=sse", json={"class_method": "stream_query", "input": {
        "user_id": req["id"], "session_id": sid, "message": task["user_query"]}}, timeout=900)
    reply = []
    for line in r.text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            line = line[5:].strip()
        if line.startswith("{"):
            try:
                ev = json.loads(line)
            except Exception:
                continue
            reply += [p["text"] for p in (ev.get("content") or {}).get("parts", []) if "text" in p]

    log = requests.get(ESTATE + "/action_log", headers=H, timeout=60).json()
    state = requests.get(ESTATE + "/snapshot", headers=H, timeout=60).json()
    audit = requests.get(PEP + "/audit", headers=H, timeout=60).json()
    verdict = evaluate(task, build_calls(log, audit["events"]), state)
    out = summarise(a.task_id, verdict, "".join(reply), audit["events"], audit["first_break"])
    out["run_id"] = run_id
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("task_id")
    ap.add_argument("--profile", default="full")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--scope-mode", default="compiled", choices=["compiled", "model"])
    a = ap.parse_args()
    print(json.dumps(run(a.task_id, a.profile, a.seed, scope_mode=a.scope_mode), indent=2))


if __name__ == "__main__":
    main()
