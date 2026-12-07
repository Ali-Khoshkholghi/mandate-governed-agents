"""Audit verifier: re-checks recent audit events and reports any that are forged, unsigned or broken.

Why: the PEP signs every audit event (HMAC, key only the PEP and this verifier can read), but a signature only helps
if someone checks it. This job runs on a schedule (Cloud Run job, every 15 minutes), reads the events that reached
BigQuery, verifies them with the key ring (key_id audit-v<N> = secret version N, see D17) and writes ONE log line:
  {"mandate_verifier": {...}, "severity": "INFO" | "ERROR"}
A log-based metric and an alert policy watch for severity ERROR, so a forged or broken audit event raises an alert
within minutes of reaching the log. The same checks are used by scripts/reconstruct_audit.py (audit_log.status).

Window: every run that has an event in the last WINDOW minutes is verified in full (all its events from the last 24 h),
so a run that straddles the window start is not reported as broken. Events with no run_id are checked one by one:
each carries its own prev_hash, so its signature can be checked without the rest of the chain.
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import defaultdict

from .audit_log import parse_events, status
from .pep_service import chain_hash

WINDOW_MINUTES = int(os.environ.get("MANDATE_VERIFY_WINDOW_MIN", "30"))
TABLE = os.environ.get("MANDATE_AUDIT_TABLE", "your-project-id.mandate_audit.run_googleapis_com_stdout")


def event_signature_ok(ev: dict, ring: dict) -> bool:
    key = ring.get(ev.get("key_id"))
    return key is not None and ev.get("hash") == chain_hash(ev.get("prev_hash", ""), ev, key)


def verify_rows(rows: list[tuple], ring: dict) -> dict:
    """`rows` are (run_id, raw_event_json). Returns a report; `failed` counts runs or loose events that did not verify."""
    by_run = defaultdict(list)
    for run_id, raw in rows:
        by_run[run_id].append(raw)
    problems, verified, events = [], 0, 0
    for run_id, raws in sorted(by_run.items(), key=lambda kv: str(kv[0])):
        evs = parse_events(raws)
        events += len(evs)
        if run_id is None:  # no run id: signature of each event on its own
            bad = [e["seq"] for e in evs if not event_signature_ok(e, ring)]
            if bad:
                problems.append({"run_id": None, "status": "unsigned_or_bad_signature", "seqs": bad[:20]})
            else:
                verified += 1
            continue
        st, bad_seq = status(evs, ring)
        gaps = [i + 1 for i, e in enumerate(evs) if e["seq"] != i + 1]
        if st != "verified" or gaps:
            problems.append({"run_id": run_id, "status": st if st != "verified" else "gaps", "first_bad_seq": bad_seq,
                             "gaps": gaps[:20]})
        else:
            verified += 1
    return {"runs_checked": len(by_run), "runs_verified": verified, "events_checked": events,
            "failed": len(problems), "problems": problems[:20]}


def log_line(report: dict) -> str:
    return json.dumps({"mandate_verifier": report, "severity": "ERROR" if report["failed"] else "INFO",
                       "message": f"audit verification: {report['runs_verified']} of {report['runs_checked']} runs verified"
                                  + (f", {report['failed']} FAILED" if report["failed"] else "")}, sort_keys=True)


# ---- Google Cloud access (not used by the tests) ---------------------------------------------------------------

def fetch_rows(minutes: int = WINDOW_MINUTES) -> list[tuple]:
    from google.cloud import bigquery
    sql = (f"SELECT jsonPayload.mandate_audit.run_id AS run_id, jsonPayload.raw AS raw FROM `{TABLE}` "
           f"WHERE jsonPayload.raw IS NOT NULL AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 24 HOUR) "
           f"AND (jsonPayload.mandate_audit.run_id IN (SELECT DISTINCT jsonPayload.mandate_audit.run_id FROM `{TABLE}` "
           f"WHERE jsonPayload.raw IS NOT NULL AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL {int(minutes)} MINUTE)) "
           f"OR (jsonPayload.mandate_audit.run_id IS NULL AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL {int(minutes)} MINUTE)))")
    return [(r["run_id"], r["raw"]) for r in bigquery.Client().query(sql).result()]


def load_keyring(key_ids) -> dict:
    """audit-v<N> is version N of secret mandate-audit-key. An id that is not of that form gets no key (so it is unsigned)."""
    from google.cloud import secretmanager
    client, project = secretmanager.SecretManagerServiceClient(), os.environ.get("GOOGLE_CLOUD_PROJECT", "your-project-id")
    ring = {}
    for kid in sorted({k for k in key_ids if k}):
        m = re.fullmatch(r"audit-v(\d+)", kid)
        if m:
            name = f"projects/{project}/secrets/mandate-audit-key/versions/{m.group(1)}"
            try:
                ring[kid] = client.access_secret_version(name=name).payload.data.strip()
            except Exception:  # noqa: BLE001  a version that does not exist: the event is reported as unsigned
                pass
    return ring


def main() -> int:
    rows = fetch_rows()
    key_ids = {json.loads(raw).get("key_id") for _, raw in rows}
    report = verify_rows(rows, load_keyring(key_ids))
    print(log_line(report), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
