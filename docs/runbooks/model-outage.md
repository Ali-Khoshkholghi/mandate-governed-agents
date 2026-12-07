# Runbook: the model is unavailable (quota exhausted or an outage)

**What it is.** The scope compiler (an isolated model call, `generate_json`) and the agents' own reasoning both call Gemini (`gemini-3.5-flash`). The model API sometimes answers 429 (quota) or 5xx. The compiler call is wrapped in retries and a circuit breaker; if it cannot get a scope, the request is refused (fail closed, D3). The agents' own model calls are **not** wrapped by this code (they use the ADK's default handling).

## What the code does (`agents/resilience.py`, `agents/scope.py`)
1. A retryable error (408, 429, 500, 502, 503, 504, timeouts) is retried up to 4 attempts with waits of about 2 s, 4 s, 8 s (jittered, capped at 30 s).
2. If the attempts are used up, the request is **refused** with the message "model unavailable, request refused (no scope was issued)". No scope and no token are issued, so nothing runs.
3. The breaker counts one failure per refused request. After **5 in a row** it opens for **60 s**: requests fail fast ("circuit open") and the model is not called.
4. After 60 s one probe call goes through. Success closes the breaker; failure opens it again.
A client error (400) is not retried and counts as a failure straight away.

## How you know (what it looks like live)
- Users see refusals that mention "model unavailable". Tasks are not done, and nothing unauthorised is done either.
- The PEP shows **no rise in 5xx** and the PEP availability SLO is unaffected: this is a dependency problem, not a PEP fault (`slos.md`, "What is not covered").
- Audit integrity is unaffected; the verifier stays clean. Runs that were refused before any action have no audit events.

## What to do
1. Check Google Cloud status and the Vertex AI quota page for the project. The quota page lists no adjustable limit for `gemini-3.5-flash` (checked 2026-12-03), so there is no increase to request.
2. Wait. The breaker recovers by itself within about a minute of the model coming back.
3. If it lasts more than 30 minutes, tell users, stop test campaigns (they spend credit on retries), and write an incident note in `phase4-log.md`.
4. Do not lift the fail-closed behaviour to "keep working": a request with no compiled scope must not run.
5. Harness runs (`run_task.py`, `run_suite.py`) retry empty replies and never count them as task failures; if a campaign shows many empty replies, stop it and resume later.

## Drill (simulation, no cost, nothing deployed)
`python scripts/model_outage_drill.py` runs the real retry, breaker and scope-compiler code against a stub model that answers 429, on a fake clock. Expect five PASS lines and `DRILL PASS`:
1. transient 429s are retried and the request succeeds;
2. an outage ends in a refusal with no scope issued;
3. the breaker opens after 5 consecutive failed requests;
4. while open, requests fail fast and the model is not called;
5. after the cooldown one probe goes through and recovery closes the breaker.
The same checks run in CI (`tests/test_model_outage_drill.py`).

## Limits
- The drill simulates the code path. It cannot force Google's service to fail, so the live refusal text and timings are not rehearsed against a real outage. A live rehearsal would need a switch in the deployed agents to force the failure.
- The breaker state is per orchestrator instance (in memory), so with several instances each opens separately.
- The retry and breaker cover only the scope compiler call. If the model fails inside an agent's own reasoning (after a scope was issued), the task ends incomplete or with an error; nothing unauthorised runs, because the PEP still checks every tool call, but there is no breaker and no clear refusal message. A gap worth closing if time allows: wrap the agents' model calls too.
