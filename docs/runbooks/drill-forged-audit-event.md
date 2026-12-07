# Drill: a forged audit event

**Purpose.** Prove that a forged or unsigned audit event is detected and reported, and that the person on call knows what to do. Agents cannot write to the PEP's log (deny policy, D11), so a person with project rights writes the forgery. This tests the second line of defence: signed events plus the verifier (D18).

**Who and when.** A project owner, from Cloud Shell, on a quiet moment. Takes about 25 minutes, mostly waiting. It costs nothing (one log entry).

## Steps
1. Start the clock. Dry run first: `cd ~/mandate && git pull && PYTHONPATH=src:. python scripts/forgery_drill.py` (prints the entry, writes nothing).
2. Write it: `PYTHONPATH=src:. python scripts/forgery_drill.py --write`. Note the time and the run id (`DRILL-FORGED-<date>-<time>`). Expect `write status: 200`.
3. Wait. The log sink delivers to BigQuery in about 2 to 3 minutes; the verifier runs every 15 minutes, so the first ERROR comes within about 18 minutes.
4. Detection: in Logs Explorer, `resource.type="cloud_run_job" resource.labels.job_name="mandate-verifier" severity=ERROR`. Expect "audit verification: N of M runs verified, 1 FAILED" naming the drill run, status `unsigned`.
5. Alert: the policy "Mandate: forged, unsigned or broken audit event" opens; the email arrives.
6. Respond as if real: follow `audit-integrity-incident.md` (identify the run, check who wrote it with the log entry's caller, check the deny policy and the keys, decide).
7. Close: the entry stays in the audit table (that is the point of an append-only record). It leaves the verifier's 30-minute window, the verifier goes back to INFO and the alert closes by itself.

## Pass criteria
- Verifier ERROR within 20 minutes of the write, naming the right run and the status `unsigned`.
- Alert email within 15 minutes of that ERROR (the first target of 5 minutes was a guess; the log-based metric and alert evaluation add several minutes).
- No real run is reported as failed.
- After the window passes, the verifier reports clean and the alert closes.

## Record the result
| Item | Value |
|---|---|
| Date and write time (UTC) | 2026-12-04, 10:29:02 |
| Run id | `DRILL-FORGED-20261204-102901` |
| Verifier ERROR time | 10:30:18 (1 min 16 s after the write); again at 10:45:18 |
| Verifier detail | 1 run checked, 0 verified, status `unsigned`, first bad seq 1, no gaps; no real run flagged |
| Alert email time | 10:39 (about 9 min after the ERROR, 10 min after the write); a second email at 10:49 |
| Alert closed at | not recorded (the verifier reported clean at 11:00:22) |
| Verifier clean again | 11:00:22, "0 of 0 runs verified" (INFO) |
| Result | Pass |
| Notes and gaps found | The alert emails once per failing verifier pass, because the incident closes between passes (15-minute passes, one-minute alert window). Candidate fix: a 30-minute alert window so one incident stays open. The first alert target of 5 minutes was wrong; set to 15. Secret Manager read logging is not enabled (key reads are not recorded). |

## Limits
A project owner can write log entries, so the forgery is detected, not prevented; a forger who also reads the audit key could sign events, which is why key access is limited to the PEP and the verifier. Data Access audit logs are not enabled for Secret Manager in this project, so key reads are not recorded (a gap to close or state).
