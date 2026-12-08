# Mandate: Operating Model

Status: draft 1. Who owns what when a company runs Mandate, how work and incidents flow, and the rhythm of operation. Role names are generic; a small company merges roles (one person can hold several, except where separation is stated). Related: [rollout-roadmap.md](rollout-roadmap.md), [risk-register.md](risk-register.md), [../slos.md](../slos.md), runbooks in [../runbooks/](../runbooks/).

## 1. Principles
1. **Separate who changes policy, who runs the platform and who checks the evidence.** The audit is only worth trusting if its checker and key custodian are not the people it audits.
2. **Policy is data with an owner.** The role rules and tool risk tiers are changed through a reviewed pull request, never ad hoc.
3. **Fail closed, escalate fast.** A refused action is normal; an unexplained audit failure is an incident.
4. **Everything is a pull request:** code, Terraform, policy; the pipeline applies, humans approve.

## 2. Roles
| Role | Responsibility | Must not also be |
|---|---|---|
| **Product owner** | Which teams and tools get agents; accepts residual risk; decides gates ([rollout-roadmap.md](rollout-roadmap.md)) | |
| **Policy owner** | Writes and approves role rules, tool risk tiers, approval rules; owns the assurance scenarios for them | The sole reviewer of their own policy change |
| **Platform owner** (architect) | Architecture, decisions log, Terraform and pipeline, quality of releases, SLOs | Audit key custodian |
| **Operations on-call** | Alerts, runbooks, drills, release rollback, model-outage handling | |
| **Security lead** | Threat model, risk register, incident command for audit-integrity events, key rotation schedule, reviews every PEP, token, IAM and audit change | |
| **Audit key custodian** | Holds rights to read and rotate the audit key; reviews verifier results weekly | Platform admin with owner rights |
| **Compliance / data protection** | Data-location position, retention of audit data, access to evidence | |
| **Auditor (internal or external)** | Rebuilds "who authorised what" from the audit trail alone; checks the verifier history | Any role above |
| **Requesters** | Make requests within their role; report wrong refusals | |

## 3. RACI for the main activities
R = does the work, A = accountable (one only), C = consulted, I = informed.
| Activity | Product owner | Policy owner | Platform owner | On-call | Security lead | Key custodian | Auditor |
|---|---|---|---|---|---|---|---|
| Add a team or tool (rollout wave) | A | R | C | I | C | I | I |
| Change a role rule or risk tier | C | A/R | C | I | R (review) | I | I |
| Release a code change | I | I | A | R | C (security-touching) | I | I |
| Apply bootstrap (IAM, federation, deny policy) | I | I | A | I | R (approve) | I | I |
| Rotate token key | I | I | R | R | A | I | I |
| Rotate audit key | I | I | R | C | A | R | I |
| Respond to an alert (PEP errors, SLO burn) | I | I | C | A/R | I | I | I |
| Respond to an audit-integrity alert | I | I | C | R | A | R | C |
| Investigate a wrong refusal (false block) | C | A | C | R | I | I | I |
| Quarterly risk register review | C | C | R | C | A | I | C |
| Evidence request from an auditor | I | I | C | I | A | R | R |
| Accept a residual risk | A | C | C | I | C | I | I |

## 4. Change and release flow
1. Change proposed as a pull request; CI runs unit tests, the assurance suite (17 scenarios) and a read-only Terraform plan.
2. Security-touching change (PEP, token, IAM, audit): security lead reviews the diff; policy change: policy owner approves and new or changed scenarios are required.
3. Merge to main (branch protection: pull request and passing checks). Terraform changes apply through the apply identity; code changes release through `release.yml` (build, deploy, route traffic to the latest revision, smoke test, check the serving revision, automatic rollback).
4. Bootstrap-stack changes are applied by a human after the plan is read; the pipeline never changes its own permissions.
5. Agent engines are redeployed with ADK when agent code changes.
6. A production release needs a named approver.

## 5. Incident flow
| Class | Example | First responder | Incident lead | Runbook | Target |
|---|---|---|---|---|---|
| Audit integrity | "Forged, unsigned or broken audit event" alert | On-call | Security lead | `audit-integrity-incident.md` | Triage within 15 minutes of the alert; no error budget |
| PEP unavailable or slow | SLO burn alerts, 5xx alert | On-call | Platform owner | release rollback; [../slos.md](../slos.md) | Per error budget policy |
| Model outage | Refusals, 429 bursts | On-call | Platform owner | `model-outage.md` | Fail closed; communicate to requesters |
| Expired identity token | 401 at the front door | Requester or on-call | On-call | `token-expiry.md` | Minutes |
| Key suspected leaked | Custodian or security report | Security lead | Security lead | `key-rotation.md` | Rotate by overlap; keep old audit version enabled for verification |
| Bad release | Smoke test or serving-revision check fails | Pipeline (automatic rollback) | Platform owner | release rollback runbook | Rollback is automatic; review next day |
After any incident: short note in the log (what happened, detection time, fix, lesson), risk register row updated, runbook corrected. Examples already recorded: the traffic-pinning incident (found by the verifier) and the forgery drill (see [decisions.md](decisions.md), D16 and D18).

## 6. Operating rhythm
| When | What | Who |
|---|---|---|
| Daily | Glance at the dashboard and open alerts | On-call |
| Weekly | Verifier history reviewed; denials by reason and actor reviewed for false blocks and probing | Key custodian, policy owner, platform owner |
| Monthly | SLO review (first month: reset targets from history); policy review; dependency and preview-feature check | Platform owner, policy owner |
| Quarterly | Token key rotation rehearsal; forged-event and model-outage drills; risk register re-score; access review of everyone with owner or key rights | Security lead |
| After each incident or policy change | Re-score related risks; add or adjust assurance scenarios | Security lead, policy owner |

## 7. Access and separation
- Humans with project-owner or organisation rights can alter the deny policy and read keys; keep that group small, log its use, and keep the audit key custodian outside it where possible.
- Agents have no human-style access: each agent identity holds only what it was granted; agents cannot write logs.
- Pipeline identities: plan (read-only, any run) and apply (main only, narrow roles, cannot read secret values, cannot grant itself broad roles).
- Quarterly access review lists: owners, the deny-admin role holder, secret readers (PEP and verifier only), pipeline identities.
