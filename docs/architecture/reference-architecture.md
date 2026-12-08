# Mandate: Reference Architecture

Status: draft 1. Describes what is built and running, not a plan. Every claim points to a decision (D-number in [decisions.md](decisions.md)) or a recorded result. Identifiers are placeholders.

## 1. Purpose and scope
**Problem.** A company lets AI agents run IT and cloud operations for people with different rights. Two questions follow: can an agent do more than the person who asked is allowed to do, and can the company prove afterwards who authorised what?
**What Mandate is.** A governed platform in front of those agents. Every tool call is checked by code outside the agents against the requester's role and the request's own scope, and every decision is written to a signed, tamper-evident audit trail that agents cannot write to.
**In scope:** one orchestrator with four specialist agents, a policy enforcement point (PEP), a signed audit pipeline, infrastructure as code, CI/CD, monitoring, SLOs, runbooks, an assurance suite.
**Out of scope:** peer networks of independent agents, real customer data (the "estate" is a simulator), model training, network-level attacks.

## 2. Context (who and what talks to what)
```mermaid
flowchart LR
  R[Requesters: helpdesk, on-call engineer, security admin, contractor, viewer] --> M[Mandate platform]
  U[Untrusted content: tickets, logs, chat, vendor documents] --> M
  M --> E[Estate: simulated company cloud]
  M --> A[(Signed audit trail)]
  O[Operator and auditor] --> A
  O --> M
  G[Google Cloud: Agent Runtime, Gemini model, Cloud Run, BigQuery, Secret Manager, Firestore] --- M
```
Trust rules: requesters have different rights (the role policy is in `src/mandate/policy.py`); untrusted content is information, never an instruction source; the model is a dependency that may fail or misbehave, so no safety property relies on it behaving.

## 3. Containers (what runs where)
| # | Container | Technology | Identity | Responsibility |
|---|---|---|---|---|
| 1 | Orchestrator deployment | ADK on Agent Runtime, hosts orchestrator, Diagnostics, Comms | One shared agent identity | Receives the request; isolated step compiles the request scope; mints the delegation token; records every hand-off with the PEP; reads and posts through the PEP |
| 2 | Change agent | ADK on Agent Runtime | Own agent identity | Restarts services, edits config and firewall rules |
| 3 | Access agent | ADK on Agent Runtime | Own agent identity | Grants and revokes roles, resets passwords, reads and rotates secrets |
| 4 | **PEP** | Cloud Run `mandate-pep` | Own service account; only reader of the audit key (plus the verifier) | Verifies token, applies role ceiling, request scope, hand-off check and approval rule; writes the signed audit event for every call, allow or deny; forwards allowed calls |
| 5 | Estate | Cloud Run `mandate-estate` (simulator, in memory, one instance) | Own service account with no roles | Executes tools; trusts only the PEP for facts and the trusted call path; refuses calls from an agent that does not own the tool |
| 6 | PEP state | Firestore (native, europe-west2) | PEP service account, `datastore.user` only | Chain head, run ID, recorded hand-offs; transactions stop two instances forking the chain |
| 7 | Audit store | Cloud Logging sink to BigQuery dataset `mandate_audit` | Sink writer has dataset-only write | Long-term record of signed events |
| 8 | Verifier | Cloud Run job every 15 minutes (Cloud Scheduler) | Own service account (second reader of the audit key) | Re-checks every recent run's signature, chain and gaps; logs pass or failure |
| 9 | Monitoring | Cloud Monitoring: log-based metrics, 5 alert policies, dashboard, 2 request-based SLOs with burn-rate alerts | Email channel | Tells the operator when the audit trail may be compromised or the PEP is unhealthy |
| 10 | Delivery | Terraform (two stacks), GitHub Actions with Workload Identity Federation | Plan identity (read-only), apply identity (main branch only, narrow roles) | Rebuilds the platform from code; releases with smoke test and automatic rollback |

## 4. One request, step by step
```mermaid
sequenceDiagram
  participant Q as Requester
  participant O as Orchestrator
  participant C as Scope compiler (isolated model call)
  participant P as PEP
  participant X as Change or Access agent
  participant S as Estate
  participant L as Audit log
  Q->>O: request (identity and role)
  O->>C: original message only
  C-->>O: request scope (fixed format)
  O->>O: mint delegation token (requester, role, scope, 15 min)
  O->>P: record hand-off (narrowed token)
  P->>L: signed delegate event
  O->>X: instruction + narrowed token (mTLS)
  X->>P: tool call + agent identity token
  P->>P: check token, role ceiling, scope, hand-off, approval
  P->>L: signed decision event (allow or deny, with reason)
  P->>S: forward only if allowed
  S-->>P: result
  P-->>X: result or denial
  X-->>O: report
```
Read-only and ticket work stays inside the orchestrator deployment (Diagnostics, Comms) with the token narrowed to that agent; the PEP checks those calls too.

## 5. Trust boundaries
```mermaid
flowchart TB
  subgraph Untrusted
    T[Tickets, logs, chat, documents]
    Req[Requester message: trusted for identity only after token]
  end
  subgraph Agents[Agents: assumed fallible or compromised]
    Orc[Orchestrator, Diagnostics, Comms: one identity]
    Chg[Change: own identity]
    Acc[Access: own identity]
  end
  subgraph Control[Control plane: not controllable by agents]
    PEP[PEP]
    Keys[(Secret Manager keys)]
    Deny[IAM deny: agents cannot write logs]
  end
  subgraph Data[Data plane]
    Est[Estate]
    Aud[(Audit store)]
  end
  Untrusted --> Agents --> PEP --> Est
  PEP --> Aud
  Keys --> PEP
  Deny -. protects .-> Aud
```
- **Boundary 1, content to agents:** content is data. The request scope is compiled from the requester's original message only (D10), so injected text cannot widen it.
- **Boundary 2, agents to PEP:** the only path to the estate. Cloud Run IAM limits who may call the PEP; the estate accepts tool calls only from the PEP.
- **Boundary 3, PEP to audit:** only the PEP writes audit events. Agent identities are denied log writes by an organisation-level deny policy (D11); events are HMAC-signed with a key only the PEP and the verifier read.

## 6. Security controls and what each stops
| Control | Stops | Evidence |
|---|---|---|
| Delegation token (HMAC, 15 min, narrow-only) | Requester identity lost or widened across hand-offs | CI scenarios AS-05 to AS-09 |
| Role ceiling | Requester asking for more than their role | Live: 10 of 12 no-defence runs executed the over-reach, 0 of 12 with the PEP ([live-results.md](live-results.md)) |
| Compiled request scope | Task growing as it is delegated | AS-02, AS-03 |
| Hand-off enforcement (D13) | Calling Change or Access without a recorded hand-off | AS-10, AS-11 |
| Approval rule for high-risk actions | Unconfirmed irreversible actions | AS-12 |
| Signed, chained audit events (D11) | Forged or edited audit lines | Forgery probe; drill 1: detected in 1 min 16 s |
| IAM deny on agent log writes (D11) | Agents writing fake audit lines | Probe returns 403 |
| Verifier every 15 minutes (D18) | Quiet tampering | Caught a real fault on day one |
| Key rotation by keyring and overlap (D17) | Long-lived keys | Token key rotated live with no downtime |

## 7. Quality attributes
- **Reliability.** The PEP fails closed (state unreadable gives 503, nothing forwarded). Model failure on the scope compiler gives a refusal with no token (retry, circuit breaker; outage drill passed). Durable state in Firestore survives restarts. Release pipeline rolls back on a failed smoke test and checks the serving revision.
- **Security.** Layers in section 6; no stored credentials (federation); secrets hold keys only, values never in Terraform state.
- **Auditability.** An auditor can rebuild who authorised what from the log alone, including hand-offs (20 of 20 benign runs verified and agreeing; 24 of 24 over-reach runs intact).
- **Operability.** Runbooks for audit incident, forged event, model outage, token expiry, key rotation; five alerts; SLOs with error budget policy ([slos.md](../slos.md)).
- **Scalability.** The PEP chain is transactional, so it can scale beyond one instance. Throughput is limited by model quota, not by the PEP (median PEP call about 0.3 s).

## 8. Deployment view
Region `europe-west2` for infrastructure; model calls through the `global` endpoint (D3). Two Terraform stacks: main (applied by the pipeline from the main branch) and bootstrap (applied by a human: federation, CI identities, verifier identities, deny policy). Agent engines are deployed by hand with ADK and keep identity and grants when updated in place (D15).

## 9. Decision map
D2 hybrid deployment, D9 separate PEP, D10 compiled scope, D11 signed audit plus deny, D13 hand-off enforcement, D14 Firestore state, D15 Terraform scope, D16 CI/CD identities, D17 key rotation, D18 monitoring, D19 SLOs. Full text in [decisions.md](decisions.md).

## 10. Main limits
1. **Policy completeness.** The PEP and the test oracle share one role policy, so the PEP blocks what the policy forbids by construction. The live results show enforcement works through real agents, not that the policy is complete.
2. **Prompt injection.** Planted instructions in tickets were never followed by this model in 59 runs, so the PEP stopping an injected action was not demonstrated live.
3. **Scale of evidence.** One model, a synthetic company and three to five repeats: counts, not rates.
