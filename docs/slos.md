# Mandate: service level objectives (SLOs)

Status: proposed 2026-12-03 (decision D19 in the decision log). Targets are set from design and early measurements, not from months of history; review them after the first operating month. Traffic is low and bursty (demo and test runs), so percentages are noisy: read them with the request counts beside them.

## Why these objectives
Mandate sits in front of every agent action and **fails closed**: if the PEP is down or slow, actions are refused, never allowed unrecorded. So unavailability costs usefulness, not safety, and a 99.5% availability target is enough. Audit integrity is different: a broken or forged audit event is a security event, so it has no error budget.

## The objectives
| # | Objective | Target | Window | How it is measured | Alert |
|---|---|---|---|---|---|
| 1 | PEP availability: requests that are not server errors (5xx) | 99.5% (budget about 3.4 hours of errors per 28 days) | 28 days rolling | Cloud Monitoring request-based SLO on Cloud Run `request_count` (`monitoring_slo.tf`) | Burn rate above 10 over 1 hour, or above 2 over 6 hours (email); existing "PEP server errors" alert catches bursts |
| 2 | PEP latency: requests completed within 1 second | 95% | 28 days rolling | Cloud Monitoring SLO on Cloud Run `request_latencies` | Same burn-rate alerts. The median is about 0.3 s (Firestore adds 0.15 to 0.2 s per call) |
| 3 | Audit integrity: every run in the recent window verifies (signed, chained, no gaps) | 100%, no error budget | Every verifier pass (every 15 minutes) | `mandate-verifier` job, log-based metrics `mandate_verifier_runs` and `mandate_verifier_failures` | "Forged, unsigned or broken audit event" (email) at the first failure |
| 4 | Verifier freshness: the verifier completes a pass | At least one pass every 15 minutes; 99% of slots | 28 days rolling | `mandate_verifier_runs` | "Verifier silent" alert after 45 minutes without a pass |
| 5 | Governance quality: attack scenarios blocked and benign tasks not falsely blocked | 17 of 17 assurance scenarios pass on every change; 0 false blocks on the live benign check | Every pull request (suite); every release or on request (live check) | `python -m mandate.assurance` in CI; `run_task.py` against the deployed agents | CI fails the pull request |

## What is not covered
- **End-to-end task time** (about 40 to 130 seconds) is dominated by the model, not the PEP, so it has no SLO; it is reported in the production-readiness review.
- **Model availability** is a dependency outside our control. Retries, the circuit breaker and the fail-closed refusal (D3) limit its effect; a model outage shows as refused requests, not as PEP errors.
- **The estate** is a simulator with in-memory state at one instance (D14), so it has no objective.

## Error budget policy
- Budget for objective 1: 0.5% of requests, about 3.4 hours of continuous failure per 28 days.
- **More than 50% of a budget used:** no releases except fixes and reliability work until the rolling window recovers; review the cause.
- **Budget exhausted:** freeze all releases except the fix; write a short incident note in `phase4-log.md` or the incident log.
- **Any objective 3 failure:** follow `docs/runbooks/audit-integrity-incident.md`. There is no budget and no exception.
- A release that fails the serving-revision check or the smoke test is rolled back automatically (D16); that does not count against the budget unless users saw errors.

## Limits to state in the write-up
- One PEP instance (D14) means one instance restart is a visible blip; the availability target assumes that.
- A single error can trip the fast burn-rate alert when traffic is low.
- The verifier detects problems up to 15 minutes late plus about 2 to 3 minutes of BigQuery lag; objective 3 is a detection objective, not a prevention one (prevention is the deny policy, D11).
- Alert emails go to one address.
