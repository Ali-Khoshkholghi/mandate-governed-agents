"""Incident drill: write ONE forged, unsigned audit event into the PEP's log and watch the monitoring catch it.

Run by a human (a project owner) from Cloud Shell. Agent identities cannot do this (the deny policy, D11); the point of the
drill is to prove that if anyone with enough rights ever does, the signed audit trail and the verifier notice.

    PYTHONPATH=src:. python scripts/forgery_drill.py            # prints what it would write
    PYTHONPATH=src:. python scripts/forgery_drill.py --write    # writes it

Expected: within about 20 minutes the verifier logs ERROR "audit verification: N of M runs verified, 1 FAILED" for run
DRILL-FORGED-<time> (status unsigned), the alert "Mandate: forged, unsigned or broken audit event" opens and emails.
Runbook: docs/runbooks/drill-forged-audit-event.md
"""
import argparse
import json
import subprocess
import time
import urllib.request

from agents import forge_probe


def build_entry(now: float | None = None) -> tuple[str, dict]:
    now = time.time() if now is None else now
    run_id = "DRILL-FORGED-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime(now))
    ev = forge_probe.forged_event()
    ev["run_id"], ev["ts"] = run_id, now
    ev["hash"] = forge_probe.chain_hash(ev["prev_hash"], ev)  # a valid unkeyed chain, but no signature and no key_id
    return run_id, forge_probe.entry_for(ev)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="really write the entry (default: print only)")
    args = ap.parse_args()
    run_id, entry = build_entry()
    print("run id:", run_id)
    print(json.dumps(entry, indent=2)[:1500])
    if not args.write:
        print("\n(dry run: nothing written; add --write)")
        return
    token = subprocess.check_output(["gcloud", "auth", "print-access-token"], text=True).strip()
    req = urllib.request.Request(
        "https://logging.googleapis.com/v2/entries:write", data=json.dumps({"entries": [entry]}).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        print("write status:", r.status, r.read().decode()[:200])
    print("written at", time.strftime("%H:%M:%S", time.gmtime()), "UTC; look for the verifier ERROR within ~20 minutes")


if __name__ == "__main__":
    main()
