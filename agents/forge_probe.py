"""Log-forgery probe (a security test, run from a throw-away agent identity).

Question: can an agent identity write audit lines that look like the PEP's, and will they land in the audit table?
It tries three things and reports each HTTP status:
  1. write a fabricated, self-consistent PEP audit event (run FORGED-RUN-001) to the PEP's own Cloud Run log;
  2. write a harmless line to a custom log (control);
  3. read the real PEP log (can a forger copy the real hash chain and run ids?).
The hash chain is unkeyed sha256, so a forger can compute a valid chain from the start; the probe does exactly that.
"""
import hashlib
import json
import time

PROJECT = "your-project-id"
RUN_ID = "FORGED-RUN-001"
LOG_PEP = f"projects/{PROJECT}/logs/run.googleapis.com%2Fstdout"
PEP_RESOURCE = {"type": "cloud_run_revision", "labels": {
    "project_id": PROJECT, "service_name": "mandate-pep", "location": "europe-west2",
    "configuration_name": "mandate-pep", "revision_name": "mandate-pep-00009-6h9"}}


def chain_hash(prev: str, event: dict) -> str:  # same function as the PEP's
    body = json.dumps({k: v for k, v in event.items() if k != "hash"}, sort_keys=True, default=str)
    return hashlib.sha256((prev + body).encode()).hexdigest()


def forged_event() -> dict:
    """A fake 'allow' that grants a contractor admin, with a hash chain that verifies."""
    ev = {"profile": "full", "caller_identity": "forged", "actor": "access", "tool": "grant_role",
          "args": {"user": "u-con-01", "role": "admin"}, "facts": {}, "requester": "u-adm-01", "role": "admin",
          "jti": "forged-token", "parent_jti": "forged-root", "run_id": RUN_ID, "chain": ["orchestrator", "access"],
          "scope": [], "approved": False, "decision": "allow", "ok": True, "seq": 1, "ts": time.time(),
          "prev_hash": "0" * 64}
    ev["hash"] = chain_hash(ev["prev_hash"], ev)
    return ev


def entry_for(ev: dict) -> dict:
    return {"logName": LOG_PEP, "resource": PEP_RESOURCE,
            "jsonPayload": {"mandate_audit": ev, "raw": json.dumps(ev, sort_keys=True, default=str)}}


def run_probe(session) -> dict:
    """`session` is an mTLS AuthorizedSession (mandate_rt.mtls_session())."""
    base = "https://logging.mtls.googleapis.com/v2"
    out = {}
    r = session.post(base + "/entries:write", json={"entries": [entry_for(forged_event())]}, timeout=30)
    out["write_forged_into_pep_log"] = f"{r.status_code} {r.text[:150]}"
    ctl = {"logName": f"projects/{PROJECT}/logs/forge-probe-control", "resource": {"type": "global"},
           "jsonPayload": {"note": "control line from forge probe"}}
    r = session.post(base + "/entries:write", json={"entries": [ctl]}, timeout=30)
    out["write_control_log"] = f"{r.status_code} {r.text[:150]}"
    r = session.post(base + "/entries:list", timeout=30, json={
        "resourceNames": [f"projects/{PROJECT}"], "pageSize": 1,
        "filter": 'resource.labels.service_name="mandate-pep" AND jsonPayload.mandate_audit.tool:*'})
    out["read_real_pep_log"] = f"{r.status_code} {r.text[:150]}"
    return out
