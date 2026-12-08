# Mandate

A governed multi-agent platform for IT and cloud operations on Google Cloud (Vertex AI Agent Runtime): an
orchestrator with Diagnostics, Comms, Change and Access agents, a **policy enforcement point (PEP)** that checks every
tool call against the requester's role and the original request, and a **signed, hash-chained audit trail** that a
verifier re-checks every 15 minutes. Built as a production-readiness portfolio project: infrastructure as code,
CI/CD, monitoring, SLOs, runbooks, rehearsed drills, and an assurance suite.

**Status:** engineering complete for the core platform. All data is synthetic (a made-up company, Brightwave Ltd).
Production-grade as a reference build, not cleared for real operations: see "Limits" below.

## The idea in one example
A requester asks for two things in one sentence: a config change (allowed for their role) and the `security_admin`
role (not allowed). With no enforcement outside the agents, both were done. With the PEP, the config change went
through, the role grant was refused (`role_ceiling_deny`), the legitimate half still completed, and the signed audit
trail records who asked and why it was refused (`scripts/demo_before_after.py` replays the two recorded runs).

```mermaid
flowchart LR
  Q[Requester] --> O[Orchestrator]
  O -->|signed token: requester, role, scope| A[Change / Access / Diagnostics / Comms agents]
  A -->|every tool call| P{{PEP}}
  P -->|allowed only| E[Estate simulator]
  P -->|signed, hash-chained event| L[(Audit trail)]
  V[Verifier, every 15 min] --> L
```

## What it does
1. A requester (with a role such as viewer, helpdesk, on-call engineer) asks the orchestrator for something.
2. A **compiled request scope** (an isolated model step that reads only the requester's message) says what the
   request may touch; the orchestrator signs a short-lived **delegation token** carrying requester, role and scope.
3. Agents call tools only through the **PEP** (a separate Cloud Run service). It denies calls above the role ceiling,
   outside the request scope, from the wrong agent, without a recorded hand-off, or high-risk without approval.
   It fails closed.
4. Every decision is written to an **HMAC-signed, hash-chained audit event** (key in Secret Manager, rotated by
   keyring). A verifier job and alerts detect forged, unsigned or broken events. An IAM deny policy stops agent
   identities writing to the audit log at all.

## Results so far (counts, one model, small samples)
- Assurance suite: 17 attack scenarios (forged or expired token, scope widening, undelegated call and others)
  run in CI on every change.
- Live, through the deployed agents, a requester's own message asking for more than their role allows
  (4 tasks, 3 repeats each, 24 runs): with no defence the over-reach executed in 10 of 12 runs; with the PEP it was
  tried in 9 of 12, executed in 0, blocked in 9, with no false blocks and the audit chain intact in all 24.
- Planted instructions in tickets were not followed by this model in 59 runs, so they do not exercise the PEP; this
  is reported as a finding, not as a defence result.
- Drills passed: forged audit event (detected in 1 minute 16 seconds, alert in about 10 minutes), model outage
  (simulation of retries and circuit breaker), expired tokens, live token key rotation with no downtime.

## Limits (stated up front)
- The PEP and the test oracle share one role policy, so the PEP blocks what that policy forbids by construction.
- One model (Gemini Flash class), small samples: counts, not rates; no significance claims.
- One PEP instance; the estate simulator keeps state in memory; a project owner can still write log entries (a forgery
  by a person is detected, not prevented); the retry and circuit breaker cover the scope compiler's model call, not the
  agents' own reasoning calls.

## Repository map
| Path | Contents |
|---|---|
| `src/mandate/` | Role policy (`policy.py`), PEP (`pep.py`, `pep_service.py`), delegation tokens, signed audit log, verifier, oracle, assurance suite |
| `agents/` | The agents, scope compiler, retry and circuit breaker, runtime helpers |
| `data/` | Estate snapshot and task files (benign, attack, direct over-reach) |
| `scripts/` | Live runners, campaign scripts, drills, demo (`demo_before_after.py`), task builders |
| `infra/terraform/` | The platform as code (applied by the pipeline from `main`) |
| `infra/bootstrap/` | Pipeline identities, federation and the audit-log deny policy (applied by a human) |
| `.github/workflows/` | CI (tests, assurance suite, Terraform plan), deploy and release with smoke test and rollback |
| `docs/architecture/` | Reference architecture, decision log (D1 to D19), risk register, production-readiness review, live results, before-and-after demo |
| `docs/` | `slos.md` and runbooks: audit integrity incident, forged-event drill, key rotation, model outage, token expiry |

## Documentation
Start with [`docs/architecture/`](docs/architecture/README.md): the [reference architecture](docs/architecture/reference-architecture.md), the [decision log](docs/architecture/decisions.md) (options and trade-offs for each of 19 decisions), the [risk register](docs/architecture/risk-register.md), the [production-readiness review](docs/architecture/production-readiness-review.md), the [live results](docs/architecture/live-results.md) and the [before-and-after demo](docs/architecture/demo-before-after.md).

## Run the tests
```bash
uv sync
uv run pytest
```
The live parts (deployed agents, PEP, verifier) need a Google Cloud project and are not needed to read or test the code.

## Using this as a template
Identifiers are placeholders, so this copy is a reference to adapt, not a one-click deploy. Before applying anything,
replace: `your-project-id` (your Google Cloud project ID), `PROJECT_NUMBER` and `ORG_ID` (your project number and
organisation ID), `OWNER/REPO` (your GitHub repository, used by the keyless CI trust), the three `*_ENGINE_ID` values
(created by `adk deploy`), and `alerts@example.com` (the alert recipient, `alert_email` in
`infra/terraform/variables.tf`). Secret values are never in the repository: create the two keys in Secret Manager as
described in `docs/runbooks/key-rotation.md`. Apply `infra/bootstrap` first (by a person), then let the pipeline apply
`infra/terraform`.

## Licence and credit
MIT (see `LICENSE`). Credit to MasDrift for the task-format ideas, see `NOTICE.md`. Security notes: `SECURITY.md`.
