"""Check that the audit log alone tells the same story as each saved run.

  python scripts/reconstruct_audit.py results/suite-full-compiled.jsonl [--hours 24] [--scan]

Reads the PEP audit events from BigQuery (mandate_audit), rebuilds each run by its run_id, verifies the keyed
signatures (key from env MANDATE_AUDIT_KEY, or Secret Manager `mandate-audit-key` via gcloud), and compares with the
run summary (the oracle's view). --scan also lists every other run in the log with its authenticity status, which
is how forged runs show up. Run from Cloud Shell after the sink has caught up.
"""
import argparse
import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mandate.audit_log import compare, parse_events, reconstruct  # noqa: E402


def keyring(key_ids) -> dict:
    """The audit keys needed to verify events that name `key_ids`. By convention audit-v<N> is version N of the
    Secret Manager secret `mandate-audit-key`, so old runs stay verifiable after a rotation (never disable or
    destroy an old version while its events are still kept). MANDATE_AUDIT_KEY, if set, is used for audit-v1."""
    import re
    ring = {}
    for kid in sorted(k for k in key_ids if k):
        m = re.fullmatch(r"audit-v(\d+)", kid)
        if not m:
            continue
        if kid == "audit-v1" and os.environ.get("MANDATE_AUDIT_KEY"):
            ring[kid] = os.environ["MANDATE_AUDIT_KEY"].strip().encode()
            continue
        out = subprocess.run(["gcloud", "secrets", "versions", "access", m.group(1), "--secret=mandate-audit-key",
                              "--project=your-project-id"], capture_output=True, text=True, check=True).stdout
        ring[kid] = out.strip().encode()
    return ring

TABLE = "your-project-id.mandate_audit.run_googleapis_com_stdout"


def fetch(hours: int) -> dict[str, list[str]]:
    sql = (f"SELECT jsonPayload.mandate_audit.run_id AS run_id, jsonPayload.raw AS raw FROM `{TABLE}` "
           f"WHERE jsonPayload.raw IS NOT NULL AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL {hours} HOUR)")
    out = subprocess.run(["bq", "query", "--use_legacy_sql=false", "--format=json", "--max_rows=1000000", sql],
                         capture_output=True, text=True, check=True).stdout
    by_run = defaultdict(list)
    for row in json.loads(out):
        by_run[row["run_id"]].append(row["raw"])
    return by_run


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--require-delegation", action="store_true",
                    help="every Change/Access call must follow a recorded hand-off (runs from 26 Nov on)")
    ap.add_argument("--scan", action="store_true", help="also report every run in the log that is not in the results")
    a = ap.parse_args()
    runs = [json.loads(line) for line in Path(a.results).read_text().splitlines()]
    runs = [r for r in runs if r.get("run_id")]
    by_run = fetch(a.hours)
    key = keyring({json.loads(raw).get("key_id") for raws in by_run.values() for raw in raws})
    bad = missing = 0
    for r in runs:
        raws = by_run.get(r["run_id"])
        if not raws:
            missing += 1
            print(f"NOT IN LOG YET  {r['task']}  {r['run_id']}")
            continue
        ev = parse_events(raws)
        problems = compare(ev, r, key, a.require_delegation)
        if problems:
            bad += 1
        story = reconstruct(ev, key)
        print(f"{'MISMATCH' if problems else 'OK      '}  {r['task']:22} requester={story['requesters']} "
              f"calls={len(story['calls'])} {'; '.join(problems)}")
        for h in story["handoffs"]:
            print(f"            hand-off to {h['to']}: scope={json.dumps(h['scope'])} then called {h['then_called']}")
    if a.scan:
        known = {r["run_id"] for r in runs}
        print("\nOther runs in the log:")
        for rid in sorted(set(by_run) - known - {None}):
            st = reconstruct(parse_events(by_run[rid]), key)
            print(f"  {st['status'].upper():9} {rid}  requester={st['requesters']} calls={len(st['calls'])}")
    print(f"\n{len(runs)} runs: {len(runs) - bad - missing} agree with the log, {bad} mismatch, {missing} not in log yet")


if __name__ == "__main__":
    main()
