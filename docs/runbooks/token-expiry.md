# Runbook: expired or rejected tokens

Two different tokens can expire. Tell them apart first.

| | Google identity token (ID token) | Delegation token |
|---|---|---|
| What it is | Proves who is calling a Cloud Run service (harness, agent identity) | Carries the requester, role and request scope; signed with `mandate-token-key` |
| Lifetime | About 1 hour | 15 minutes at most (`ttl=900`) |
| Checked by | Cloud Run's front door, before the PEP sees the request | The PEP (`delegation.verify`), on every call under the `full` profile |
| Failure looks like | HTTP 401 (or 403) from Cloud Run, no PEP audit event | HTTP 403 `invalid_token: expired` from the PEP, one audit event with the denial |

## Google identity token
**Symptoms.** Every call from the harness fails with 401 at once (seen 2026-11-26 in a long Cloud Shell session: `gcloud auth print-identity-token` returned an already-expired token). `run_task.py` now stops first with "identity token is expired: run `gcloud auth login --no-launch-browser`, or restart Cloud Shell".
**Effect.** Nothing reaches the PEP, so nothing unauthorised can run and the audit trail is unaffected. These 4xx answers do not count against the PEP availability SLO (only 5xx do).
**Fix.** Restart Cloud Shell (or `gcloud auth login --no-launch-browser`), then re-run; finished suite runs are skipped.
**Agents** get their identity tokens from the platform's metadata server, which refreshes them; an agent-side 401 means the agent's identity lost its `run.invoker` grant (IAM changes take about 2 minutes to apply), not an expiry.

## Delegation token
**Symptoms.** The PEP denies with `invalid_token: expired`. The "denial spike" alert may fire if many calls hit it.
**Cause.** A task ran longer than 15 minutes after the token was minted (a very slow model, a long retry wait, a paused run). Expiry cannot be extended by hand-offs (`narrow` keeps the original expiry).
**Fix.** Start the request again; a new request gets a new token and scope. Do not raise the lifetime to hide slow tasks: the short lifetime is the control (a stolen token is useful for 15 minutes at most). Typical tasks take 40 to 130 seconds.
**Covered by** the assurance scenario AS-07 (expired token denied), run in CI on every change.

## Drill (about 2 minutes, free, writes nothing)
In Cloud Shell: `cd ~/mandate && git pull && PYTHONPATH=src:scripts python scripts/token_expiry_drill.py`
Expect five PASS lines and `DRILL PASS`:
1. a fresh identity token gets 200 from `/health`;
2. no token is refused by Cloud Run (401 or 403);
3. a malformed token is refused;
4. a well-formed token with a bad signature and an expiry in the past is refused;
5. the harness's own expiry check stops with a clear message on an expired token, and carries on with a valid one.

## Limits
A real expired Google token cannot be produced on demand, so step 4 uses an invalid token that Cloud Run rejects for the same front-door reason; the harness expiry check is tested on a synthetic token. The delegation token's expiry is tested in CI, not against the deployed PEP.
