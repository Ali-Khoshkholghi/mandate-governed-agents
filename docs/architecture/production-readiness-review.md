# Mandate: Production-Readiness Review

Status: draft 1. A checklist-style review of what is ready, what is partly ready and what blocks real use. Rating: **Ready** (built and evidenced), **Partial** (built, with a stated gap), **Gap** (not built), **Blocking** (must be closed before real production use). Evidence points to documents or logs. Ratings are the author's judgement; the reviewer for any real go-live should be someone other than the builder .

## Verdict
Mandate is **a production-grade reference build, not yet production-ready for real operations.** The control plane (enforcement, signed audit, verification, delivery, monitoring, drills) is built and evidenced. What blocks real use is mostly outside the code: a real policy owned by real role owners, a connector to a real system, high availability, and a few separation-of-duty controls. 

## 1. Security
| Area | Rating | Evidence | Gap or note |
|---|---|---|---|
| Requester identity travels with work (signed token, narrow-only) | Ready | CI scenarios AS-05 to AS-09; live runs | Token key rotated live without downtime (D17) |
| Enforcement on every call (role ceiling, request scope, hand-off, approval) | Ready | 17 of 17 scenarios in CI; live: 0 of 12 over-reach executed with PEP | Policy is hand-written and shared with the oracle: **independent policy review needed** (Blocking for real use) |
| Planted-instruction resistance | Partial | Scope compiled from the original message only (D10) | Not demonstrated live; model ignored plants in 59 runs |
| Agent identities and least privilege | Partial | Change and Access have own identities; estate runs with no roles | Orchestrator, Diagnostics, Comms share one identity (D2); agent name claimed, not verified |
| Secrets handling | Ready | Values never in Terraform state or repo; pipeline role cannot read values | Secret Manager Data Access logs not enabled (Gap, R4) |
| Key rotation | Ready (token), Partial (audit) | Token rehearsed live; audit key rotated to v2 and verified | Old audit key versions must stay enabled; a leaked old key stays a risk for old events |
| Keyless CI/CD | Ready | Workload Identity Federation; plan and apply identities separated; apply only from main | Apply identity can still change what the main stack manages; branch protection is a repository setting |
| Privileged-access separation | Gap | Owner can alter deny policy and read keys (stated limit) | Separate key custodian from admins (Blocking for audit claims at scale) |
| Public repository hygiene | Ready | Sanitised single-commit copy; literal-value checks passed | Re-check on every refresh of the public copy |

## 2. Audit and compliance
| Area | Rating | Evidence | Gap or note |
|---|---|---|---|
| Every decision recorded, signed, hash-chained | Ready | 20 of 20 benign and 24 of 24 over-reach runs verified | Records what the PEP saw, not what bypassed it |
| Agents cannot write the audit record | Ready | IAM deny; probe returns 403 | Owner-level forgery detected, not prevented |
| Independent verification | Ready | Verifier every 15 minutes; forged event detected in 1 min 16 s; real fault caught on day one | Detection delay up to about 15 to 18 minutes |
| "Who authorised what" reconstructable | Ready | Reconstruction from log alone, hand-offs included | Hand-offs to in-deployment agents inferred from token chain |
| Retention and data protection | Gap | None defined | Needs retention period, access policy, data-location position (R14) |
| Audit event lost after an allowed call | Partial | PEP returns 503 and logs error | That action may have run unrecorded (R9); write-ahead for high-risk tools |

## 3. Reliability and scalability
| Area | Rating | Evidence | Gap or note |
|---|---|---|---|
| Fail closed | Ready | State unreadable gives 503; model unavailable gives refusal; outage drill passed | |
| Durable state | Ready | Firestore chain head; survived forced revision | Estate is in memory (simulator) |
| High availability | Gap | One instance of PEP and estate | Second PEP instance and failover drill needed (Blocking for real use, R7) |
| Model resilience | Partial | Retry and breaker on the scope compiler | Agents' own model calls not wrapped; accepted limit (R8) |
| Quota | Partial | No adjustable quota listed; 429 bursts handled by retry | Real volume needs a quota plan |
| Load and capacity | Gap | PEP median about 0.3 s per call; no load test | Load test to find the real ceiling |
| Safe releases | Ready | Smoke test, serving-revision check, automatic rollback; incident found and fixed | No manual approval gate (Gap, R6) |
| Rebuild from code | Partial | Two Terraform stacks, plans report no differences | Full teardown and rebuild in a scratch project not done; agent engines deployed by hand |

## 4. Operations
| Area | Rating | Evidence | Gap or note |
|---|---|---|---|
| Monitoring and alerts | Ready | 5 alert policies, dashboard; alert email proven end to end | Single recipient (R17) |
| SLOs and error budget policy | Ready (defined) | Five objectives; two Cloud Monitoring SLOs applied | Targets not from history; check SLOs show data in the console |
| Runbooks | Partial | Audit incident, forged event, model outage, token expiry, key rotation | Release runbook still to write |
| Drills | Ready | Forged event, model outage, expired token, key rotation all run | Operators other than the builder have not run them |
| On-call and ownership | Gap | Roles defined in the operating model | Named people and rota needed |

## 5. Testing and quality
| Area | Rating | Evidence | Gap or note |
|---|---|---|---|
| Unit tests | Ready | 300 pass | |
| Assurance suite in CI | Ready | 16 attack scenarios plus a control, deterministic, no model | Covers the PEP code and simulator, not deployed agents |
| Live acceptance tests | Ready | 20 benign tasks pass with 0 false blocks; 24 over-reach runs; 59 plant runs | One model, three to five repeats |
| Open finding | Partial | One false block in 41 full-defence live runs: agent omitted the approval flag | Close, or state as a limit (R11) |
| Independent review | Gap | None | Peer review of the policy and a security review of the PEP before any real use |

## 6. Delivery and documentation
| Area | Rating | Evidence |
|---|---|---|
| Decision log (19 decisions, with options and consequences) | Ready | [decisions.md](decisions.md) |
| Reference architecture and risk register | Ready (draft 1) | This pack |
| Public repository with licence, notice, security policy | Ready | Public copy of the repository |
| Demo (recorded before-and-after pair) | Ready | [demo-before-after.md](demo-before-after.md) |

## 7. Blocking items before real production use
1. Independent review and sign-off of the role policy and risk tiers by the owners of the real roles.
2. A connector to a real (initially low-risk) system, with the assurance suite passing against it.
3. More than one PEP instance and a tested failover; a load test.
4. Audit key custody separate from platform administrators; Secret Manager Data Access logs on.
5. A manual approval step on production releases; the release runbook.
6. Approval binding for high-risk actions (one action, one time, one person).
7. Retention, access and data-location decisions for audit data and model calls.
8. Named people and an on-call rota; drills run by people other than the builder.

## 8. Review rule
Re-rate after each incident, policy change or platform change. The reviewer for a real go-live must differ from the author.
