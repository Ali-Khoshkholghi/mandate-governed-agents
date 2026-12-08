# Mandate: Risk Register

Status: draft 1. Risks to a company that runs Mandate-style governed agents. Scores: likelihood (L) and impact (I) each 1 to 3 (3 highest); rating = L x I (1 to 3 low, 4 to 6 medium, 9 high). Scores are judgement, not measurement; the controls column says what is measured. Owner roles are for an operating company.

## Operational and security risks of the platform

| ID | Risk | L | I | Rating | Controls in place | Residual and next action | Owner |
|---|---|---|---|---|---|---|---|
| R1 | An agent does more than the requester is allowed (over-reach, confused deputy) | 3 | 3 | 9 | Role ceiling, compiled request scope, token narrowing, hand-off enforcement (D9, D10, D13). Live: over-reach executed in 10 of 12 no-defence runs, 0 of 12 with the PEP | Medium: the policy is hand-written and shared with the oracle, so gaps in the policy are not found by the suite. Action: independent policy review before any real rollout | Platform owner |
| R2 | Injected instructions in tickets, logs or documents steer an agent | 2 | 3 | 6 | Scope compiled from the original message only (D10); PEP checks every call regardless of what the model decides | Medium: not demonstrated live (model ignored plants in 59 runs). Action: test a weaker model or a stronger payload set before claiming protection | Security lead |
| R3 | Audit trail forged by an agent | 1 | 3 | 3 | IAM deny on agent log writes; signed events; verifier every 15 min (D11, D18). Probe returns 403; drill: detected in 1 min 16 s | Low | Security lead |
| R4 | Audit trail altered or forged by a person with project-owner or organisation rights | 1 | 3 | 3 | Detected, not prevented: signatures, chain, verifier, alert email | Medium-low: an owner can change the deny policy and read both keys. Action: separate the audit key owner from platform admins; enable Secret Manager Data Access logs; consider KMS signing | Platform owner |
| R5 | Audit key or token key leaked | 1 | 3 | 3 | Keys only in Secret Manager; pipeline role cannot read values; rotation by keyring and overlap, rehearsed live (D17) | Low-medium: old audit key versions stay enabled to verify old events, so a leaked old key remains a risk for old events | Security lead |
| R6 | A compromised or mistaken release breaks the PEP or opens a hole | 2 | 3 | 6 | Pull requests with required checks, read-only plan identity, apply only from main with narrow roles, smoke test, serving-revision check, automatic rollback (D16). The traffic-pinning incident was found and fixed | Medium: no manual approval step on deploys; apply identity can still change what the main stack manages. Action: add an approval gate before any production use | Platform owner |
| R7 | PEP outage or slowness stops all agent work | 2 | 2 | 4 | Fails closed by design (no unrecorded action); SLO 99.5% with burn-rate alerts; durable state | Medium: one instance; an outage means refusals, not unsafe actions. Action: more than one instance and a tested failover before real use | Operations |
| R8 | Model outage or 429 bursts | 3 | 2 | 6 | Retry with backoff and circuit breaker on the scope compiler; fail-closed refusal; outage drill passed | Medium: the agents' own model calls are not wrapped, so a failure there ends a task incomplete. Accepted as a stated limit | Operations |
| R9 | Audit event lost after an allowed call ran (store write fails) | 1 | 3 | 3 | PEP returns 503 and logs an error; fail closed on read | Accepted limit: that action may have run unrecorded (D14). Action: write-ahead record before forwarding for high-risk tools | Platform owner |
| R10 | Shared agent identity hides which agent called (orchestrator, Diagnostics, Comms) | 2 | 2 | 4 | Tool-owner and token-chain checks still apply; Change and Access have own identities (D2) | Accepted limit; state it | Architect |
| R11 | Approval flag for high-risk actions is set by the model (replayed or omitted approval) | 2 | 2 | 4 | PEP requires confirmation for high-risk tools (AS-12). One false block found live (agent omitted the flag) | Open: proper approval binding to one action and one time. Action: human approval step, or state as a limit | Product owner |
| R12 | False blocks make the platform useless | 2 | 2 | 4 | Benign twins and live benign checks: 0 false blocks on 20 benign tasks; 1 in 41 full-defence live runs | Low-medium: re-measure on every policy change | Product owner |
| R13 | Dependence on preview platform features (agent identity, runtime) that change or break | 2 | 2 | 4 | PEP, token and audit are built by us; platform features are extra layers | Medium: re-check status labels and docs before each external use | Architect |
| R14 | No data-location guarantee for model calls (global endpoint) | 2 | 2 | 4 | All data synthetic in this project | Real rollout needs regional model endpoints or a documented exception | Compliance |
| R15 | Results over-claimed (small counts, one model, shared policy) | 2 | 2 | 4 | Counts only, no significance claims, limits stated in every document | Keep the limits section in every external use | Architect |
| R16 | Attack material misused | 1 | 2 | 2 | Sandbox-only plain-text payloads, no exploit code, licence and notice | Low | Architect |
| R17 | Alert recipient is a single address; missed alert | 2 | 2 | 4 | Alert email proven end to end | Action: on-call rotation or second recipient in a real operation | Operations |
| R18 | Estate is a simulator; behaviour on real systems differs | 3 | 2 | 6 | Stated clearly; three real actions designed (D8) but replay is optional | Accepted for a reference build. Real rollout starts with a staged pilot | Architect |

## Top five
1. R1 over-reach: highest likelihood and impact; the live before-and-after is the evidence.
2. R4 owner-level tampering: shows the honest edge of the design (detect, not prevent).
3. R2 injection not demonstrated: shows measurement discipline.
4. R6 release risk: the traffic-pinning incident is a real story with a fix.
5. R8 model outage: drill passed; one gap knowingly accepted.

## Review rule
Re-score after each incident, each policy change and before any external use. Add an incident reference to the row it concerns.
