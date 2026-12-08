# Mandate: Rollout Roadmap

Status: draft 1. How a company would take Mandate from this reference build to real operations: four stages, each with a purpose, scope, entry gate, exit criteria and what can be rolled back. It uses the risks in [risk-register.md](risk-register.md) (R-numbers). Durations are planning estimates for a small team, not commitments.

## Principles
1. **Observe before enforce.** Run the PEP in recording mode first (the `passthrough` profile already exists) so the audit shows what agents would have been blocked from, with no effect on work.
2. **Widen one thing at a time:** users, then tools, then risk tier of actions. Never two at once.
3. **Fail closed always.** A stage that needs the PEP to fail open is not ready.
4. **Every stage ends with a gate decision recorded in the decision log** (owner, evidence).
5. **The main limits go with every briefing** ([reference-architecture.md](reference-architecture.md), section 10).

## Stage 0: Readiness (about 4 to 6 weeks; the work before any real user)
Purpose: close the gaps that a reference build can carry but real operations cannot.
| Work item | Risk | Done when |
|---|---|---|
| Independent review of the role policy and the tool risk tiers by the people who own the real roles | R1 | Written sign-off; policy changes in the decision log |
| Replace the simulator with a connector layer to one real, low-risk system (for example a ticketing sandbox), behind the same PEP | R18 | Same assurance suite passes against the connector; three real actions replayed (D8 design) |
| Second PEP instance and a tested failover; load test to find the real ceiling | R7 | Failover drill passed; availability SLO measured over 28 days |
| Manual approval gate on production deploys | R6 | Workflow requires a named approver |
| Separate owner for the audit key; Secret Manager Data Access logs on; consider KMS signing | R4, R5 | Key reads are logged; owner differs from platform admins |
| Proper approval binding for high-risk actions (one action, one time, a person) | R11 | Replay scenario AS-12 extended and passing |
| Regional model endpoint or a documented data-location exception | R14 | Compliance sign-off |
| On-call rotation and a second alert recipient | R17 | Paging test passed |
**Exit gate:** all items done or explicitly accepted by the product owner with a reason; assurance suite green; [readiness review](production-readiness-review.md) has no "blocking" rows.

## Stage 1: Shadow mode (about 4 weeks)
Purpose: learn what real requests look like without any enforcement effect.
- **Scope:** one team (for example one helpdesk shift), read-only and low-risk tools only; PEP in recording mode; agents act only where the person would have been allowed anyway (humans stay the executors for anything else).
- **Measure:** denials the full profile would have issued; false blocks (denials of legitimate steps); request mix by role; time per request; audit verification pass rate.
- **Entry gate:** Stage 0 exit; the pilot team briefed; a rollback switch (agents off, humans continue) tested.
- **Exit criteria:** zero audit-integrity failures; would-be false-block rate agreed with the product owner (target to be set from the data, starting point 0 on required steps); every would-be block reviewed by a person and classed as correct, policy gap or agent error; policy updated for gaps.
- **Rollback:** switch the agents off. No state to undo (read-only).

## Stage 2: Limited release, enforcing (about 6 to 8 weeks)
Purpose: turn enforcement on for a small, willing group and add reversible writes.
- **Scope:** three to five teams; PEP in `full` profile; reversible writes allowed (restart, ticket update, message); high-risk actions (roles, secrets, firewall) still need a named human approval.
- **Measure:** the five SLOs ([../slos.md](../slos.md)), false-block rate, approval turnaround, incident count, user-reported problems.
- **Entry gate:** Stage 1 exit signed off; runbooks rehearsed by the on-call team (not only the builder): audit incident, model outage, key rotation, release rollback.
- **Exit criteria:** SLOs met for the full window; no unresolved audit-integrity incident; a live drill of a forged event and of a model outage passed by the operators; policy change process used at least once end to end; error budget not exhausted.
- **Rollback:** return the PEP to recording mode (profile switch, minutes) or switch agents off; the signed audit trail stays.

## Stage 3: General release (open-ended, in waves)
Purpose: all intended teams and the planned tool set.
- **Waves:** add teams and tools in waves of about two weeks; high-risk tools last, each with its own approval rule and its own assurance scenarios added first.
- **Operate:** monthly policy review, quarterly key rotation rehearsal (token key by overlap, D17), SLO review after the first operating month, risk register re-scored after each incident and policy change.
- **Gate for each wave:** the wave's tools have scenarios in the assurance suite; the policy owner has signed the role rules for them.
- **Rollback:** per wave (remove the tools or the team from the allow-list).

## Decision gates summary
| Gate | Decided by | Evidence |
|---|---|---|
| G0 Start shadow mode | Product owner, security lead | Stage 0 closed, readiness review |
| G1 Turn enforcement on | Product owner, security lead, operations | Shadow results, policy review, rehearsed runbooks |
| G2 General release | Steering group | Limited-release SLOs, drills, incident history |
| Each wave | Policy owner, product owner | New scenarios passing, role rules signed |

## What would stop or reverse a rollout
Any audit-integrity failure that is not explained and closed; a policy gap that allowed a forbidden action to execute; error budget exhausted (release freeze, [../slos.md](../slos.md)); loss of the audit key custody; a material change to the platform's preview features that breaks agent identity.

## Dependencies and assumptions
A product owner and a security lead exist and have time; the real roles can be written as policy; a low-risk real system is available for the connector; model quota is sufficient for the pilot volume (quota, not the PEP, limits throughput).
