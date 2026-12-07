# Runbook: rotating the audit key and the token key

Two keys, two different rules.

| Key | What it does | Rotation rule |
|---|---|---|
| Audit key (`mandate-audit-key`) | Signs every audit event (HMAC). Only the PEP can read it. | **Keyring.** New events use the new key; old events keep verifying with the old key. Never disable or destroy an old version while its events are kept. |
| Token key (`mandate-token-key`) | Signs delegation tokens (15 minutes at most). The orchestrator signs, the PEP verifies. | **Overlap.** The PEP accepts new and previous key for 20 minutes, then only the new one. No downtime. |

Convention: `key_id = audit-v<N>` means Secret Manager version N of `mandate-audit-key`. The offline checker
(`scripts/reconstruct_audit.py`) reads each event's `key_id`, fetches that version and verifies with it.

When to rotate: on a schedule (for example every 90 days), when someone who could read a key leaves, or on a
suspected leak (then also read the audit trail for unsigned or broken events first, and keep the old key).
Rotate between runs: the PEP's own `/audit` check knows only its current key, so a run that spans a rotation is
verified offline, not by `/audit`.

## A. Rotate the audit key (about 10 minutes)
1. Note the current version: `gcloud secrets versions list mandate-audit-key --project=your-project-id`. Say it is N.
2. Add a new random key as version N+1 (the value never touches a file or the repository):
   `openssl rand -hex 32 | tr -d '\n' | gcloud secrets versions add mandate-audit-key --data-file=- --project=your-project-id`
3. Pull request changing `infra/terraform/variables.tf` defaults (or a `terraform.tfvars`):
   `audit_key_version = "N+1"` and `audit_key_id = "audit-vN+1"`. Merge after the checks pass; the deploy workflow
   applies it and Cloud Run starts a new revision signing with the new key.
4. Check: run one task (`scripts/run_task.py BN-SEC-001-benign`); `audit_chain_break` must be null. Then
   `uv run python scripts/reconstruct_audit.py results/<file>.jsonl` must say `OK`, and a run from before the rotation
   (still in BigQuery) must also say `OK`.
5. Record the date, old and new version in the decision log. **Leave version N enabled.**

## B. Rotate the token key (about 60 minutes, no downtime)
**Why step 0 exists (found while planning the first rehearsal, 2026-12-07).** Until both ends are pinned, the PEP reads secret version `latest` when an instance *starts*, and the orchestrator reads `latest` once per process and caches it. Adding version M+1 while either is unpinned means a restart or scale-up on one side picks up M+1 while the other still holds M, and tokens are refused (`invalid_token`). So pin both ends to the current version first.
0. Note the current version M (`gcloud secrets versions list mandate-token-key --project=your-project-id`). Then:
   a. Pull request: `token_key_version = "M"` (replaces `latest`). Merge; the deploy workflow gives the PEP a new revision reading version M. Check that the new revision serves traffic (the release pipeline's serving-revision check does not run for Terraform applies, so run `gcloud run services describe mandate-pep --region=europe-west2 --format='value(status.traffic)'`).
   b. Redeploy the orchestrator pinned to M (command in step 3 below, with `--token-key-version M`). Check with a task.
1. Add version M+1 the same way as above (`openssl rand -hex 32 | tr -d '\n' | gcloud secrets versions add mandate-token-key --data-file=- --project=your-project-id`). Nothing changes yet: both ends are pinned to M.
2. Pull request: `token_key_version = "M+1"`, `token_key_prev_version = "M"`. Merge, wait for the deploy. The PEP now accepts both keys. The orchestrator still signs with M, which the PEP accepts as the previous key, so nothing fails. Check with a task.
3. Redeploy the orchestrator pinned to the new version, from Cloud Shell:
   `uv run python scripts/build_agent_apps.py --change-id CHANGE_ENGINE_ID --access-id ACCESS_ENGINE_ID --token-key-version M+1`
   then `uv run adk deploy agent_engine deploy/orchestrator_app --project=your-project-id --region=europe-west2 --agent_engine_id=ORCHESTRATOR_ENGINE_ID`
4. Check with a task. Then wait 20 minutes so every token signed with M has expired.
5. Pull request: `token_key_prev_version = ""`. Merge. Check with a task. Then disable version M:
   `gcloud secrets versions disable M --secret=mandate-token-key --project=your-project-id`.
   A token signed with another key is refused (assurance scenario AS-05, in CI; not re-run against the deployed PEP).
Roll back at any step by putting the previous values back (`token_key_version = "M"`, `token_key_prev_version = ""`) and redeploying the orchestrator pinned to M; version M stays enabled until step 5.

## If something goes wrong
- Tasks fail with `invalid_token` after step B2 or B3: the PEP does not accept the key the orchestrator signs with.
  Set `token_key_prev_version` to the key the orchestrator uses and apply again.
- `audit_chain_break` is not null after A3: check that `audit_key_id` matches the version number
  (`audit-v2` = version 2). Re-run the checker; a wrong id shows as `unsigned`, a wrong key as `broken`.
- Suspected leak of the audit key: rotate (A) at once, keep the old version enabled so history still verifies, and
  treat events signed with the old key after the suspected leak date as unverified.

## Limits
- Anyone who can read a version of the audit key can forge events that verify; that is why only the PEP's service
  account can read it, and why the pipeline's secret role cannot read values.
- Old key versions must be kept as long as the audit history is kept, so a leaked old key stays a risk for old events.
- Rotation of the audit key is a Terraform apply through the pipeline; the new value is created by a human in Secret
  Manager, never in Terraform state.

## Rehearsal record: token key rotation, 2026-12-07 (version 1 to version 2)
Run live by the project owner from Cloud Shell, with every change except the secret itself made by pull request. The check task each time was `BN-SEC-001-benign`, profile `full`, compiled scope (pass means `task_success` true and `audit_chain_break` null).

| Step | What | Time (UTC) | Result |
|---|---|---|---|
| 0 | Versions listed: only 1, enabled | 14:48 | as expected |
| 0a | PR #21 pinned the PEP to version 1 (plan: 1 change); revision 00028 serving 100%, env version `1` | 14:50 | pass |
| 0b | Orchestrator redeployed pinned to 1; check task | 15:00 | pass |
| 1 | Version 2 created (value never in a file or the repository) | 15:02 | version 2 enabled |
| 2 | PR #22: PEP current 2, previous 1 (plan: 1 change); revision 00029 serving 100%; check task with the orchestrator still signing with 1 | 15:04 to 15:10 | pass |
| 3 | Orchestrator redeployed pinned to 2; check task | 15:10 to 15:14 | pass |
| 4 | Waited more than 20 minutes (tokens last 15 minutes at most) | to 15:55 | |
| 5 | PR #23: previous key removed from the PEP (plan: 1 change); revision 00030 serving 100%; check task with the PEP accepting only version 2 | 15:56 to 16:14 | pass (proves the orchestrator signs with 2) |
| 6 | Version 1 disabled; check task again | 16:15 to 16:19 | pass |

Result: pass, no downtime, no failed task. Version 1 is disabled, not destroyed.
Findings:
- **The old runbook had a hazard** (found while planning): both ends read `latest`, so adding a version before pinning could leave the PEP and the orchestrator on different keys after a restart. Step 0 (pin both first) was added (PR #20) and used.
- A passing task while the PEP accepts both keys does not prove which key the orchestrator signs with; the proof is the pass after the previous key is dropped (step 5).
- Commands pasted with a prompt line, or run from the wrong directory, fail harmlessly; worth stating in the instructions: run from `~/mandate`.
Not rehearsed: a live check that a token signed with the old key is refused by the deployed PEP (assurance scenario AS-05 covers it in CI); rollback (the old key stayed enabled until step 6, so it was available but not needed).
