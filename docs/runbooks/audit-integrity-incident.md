# Runbook: the audit verifier reports a forged, unsigned or broken audit event

Alert: "Mandate: forged, unsigned or broken audit event" (Cloud Monitoring). It fires when the audit verifier
(Cloud Run job `mandate-verifier`, every 15 minutes) finds a run whose events do not verify.

## 1. Read what it found (2 minutes)
`gcloud logging read 'resource.type="cloud_run_job" AND resource.labels.job_name="mandate-verifier" AND severity=ERROR' --limit=3 --project=your-project-id --format='value(jsonPayload.mandate_verifier)'`
Each problem has a `run_id` and a status:
- `unsigned`: events with no key, or a `key_id` we hold no key for. Typical of a forged event (the forgery probe produces this).
- `broken`: a signature or the hash chain does not match: an event was edited, removed or reordered, or the wrong key was used.
- `gaps`: events are missing or duplicated in the sequence.
- `unsigned_or_bad_signature` with `run_id: null`: a loose event that does not verify on its own.

## 2. Decide whether it is real (5 minutes)
- Was a key rotated in the last hour (docs/runbooks/key-rotation.md)? A wrong `audit_key_id` shows as `unsigned`. Fix the id and re-run the job.
- Was the forgery probe run (`scripts/run_probe.py`)? Its event is expected to show as unsigned; that is the regression test passing.
- Otherwise treat it as real: someone or something wrote to or changed the audit log.

## 3. If real
1. Do not delete anything. Export the affected run: `uv run python scripts/reconstruct_audit.py <results file> --hours 24 --scan`.
2. Check who can write to the PEP log: the deny policy `deny-agent-log-writes` must still exist (`terraform plan` in `infra/bootstrap` shows drift) and the forgery probe must still be refused (403).
3. Check the project's audit log for who changed IAM or the deny policy (Cloud Audit Logs, `SetIamPolicy`, `denyPolicies`).
4. If the audit key may have leaked: rotate it (key-rotation.md, section A), keep the old version enabled, and treat events signed with the old key after the suspected leak date as unverified.
5. Record the incident in the decision log and the phase log: what was found, when, what was done.

## Limits
The verifier proves that events were written by something holding the audit key and were not altered afterwards. It
cannot prove that nothing bypassed the PEP, and it cannot detect events that were never written.
