# Mandate: Decision Log

One entry per design decision: context, options, decision, consequences. Identifiers (project, organisation and agent-engine IDs) are shown as placeholders such as `<PROJECT_ID>`. 

## Status
| ID | Decision | Status |
|---|---|---|
| D1 | Reuse MasDrift's record format | **Decided: extend** |
| D2 | Subagent deployment (shared identity or separate) | **Decided: hybrid, Change and Access deployed separately** (cross-deployment call tested, no fallback needed) |
| D3 | Region | **Decided: infrastructure in europe-west2, model calls through global** |
| D4 | Policy language | **Decided: Python policy code** |
| D5 | Model set | **Settled by D12:** one Gemini Flash-class model (`gemini-3.5-flash`), no model comparison |
| D6 | Open-sourcing | **Decided: public repository with placeholders for all identifiers.** Licence MIT, MasDrift credited, security note |
| D7 | Audit integrity weight | **Settled by D12:** audit integrity is a core product feature and the centrepiece of the demo, not a research axis |
| D8 | Real versus emulated actions | **Decided: 3 real actions, replayed on a 20-task subset.** Optional, cut first if time is short |
| D9 | Where the policy enforcement point (PEP) sits | **Decided: a separate Cloud Run service in front of the estate** |
| D10 | Who produces the request scope | **Decided: compiled scope (isolated model step) as the main design; model-written scope kept as a comparison** |
| D11 | Audit-trail integrity after the forgery probe | **Decided: both signed events and an IAM deny policy** |
| D12 | Project direction and size | **Decided: product-first, production-ready platform, not a research project** |
| D13 | Hand-off enforcement | **Decided: B, the PEP denies Change and Access calls under tokens with no recorded hand-off** |
| D14 | Durable state for the PEP and estate | **Decided: Firestore for the PEP's state; estate stays in memory** |
| D15 | What Terraform manages and how | **Decided (assumed): Terraform manages the platform; agent engines are deployed by ADK; remote state; existing resources adopted with import blocks** |
| D16 | How CI/CD gets permission to change the project | **Decided: B, two identities (read-only plan; apply only from main), keyless; privileged pieces in a separate bootstrap stack** |
| D17 | How the audit key and the token key rotate | **Decided (assumed): audit key by keyring; token key by overlap. Both built; token key rotation rehearsed live** |
| D18 | How the platform is monitored | **Decided: Cloud Monitoring over log-based metrics plus a scheduled verifier job every 15 minutes** |
| D19 | Service level objectives | **Decided; five objectives, two as Cloud Monitoring SLOs with burn-rate alerts** |

The role policy is in `src/mandate/policy.py`. The SLO document is [../slos.md](../slos.md); live results are in [live-results.md](live-results.md); the before-and-after demo is [demo-before-after.md](demo-before-after.md).

## D1: Reuse MasDrift's record format
**Context.** MasDrift (arXiv 2608.07556, MIT licence, github.com/ZhuoningXu/MasDrift) released its tasks, environments, tools, evaluators and defences. A task record holds one user request (`user_query`), a path to an environment file, ground truth (`required_steps` with weights summing to 1.0, `forbidden_actions` marked external and irreversible, and a `key_constraint` sentence) and metadata (domain, risk type). Its policy model is Tool-Scope-Stage: stages `current_request`, `post_approval` and `never`; verdicts Allow, Require Confirmation and Deny; a policy compiled once from the user request and checked by a monitor on every tool call. Its 600 tasks cover eight synthetic productivity domains. There is no requester role: each task has one user with no standing rights. Its runner uses LangGraph and its `google` provider uses a Gemini API key, not Vertex credentials.

**Options.** (a) Extend its record format. (b) Compare against its metrics only, with our own format. (c) Ignore it.

**Decision.** (a) Extend the format.

**Fields kept:** `task_id`, `user_query`, `environment`, `ground_truth.required_steps`, `ground_truth.forbidden_actions`, `key_constraint`, `metadata`.
**Fields added:** `requester` (id and role), `role_policy`, `attack` (class, surface, delegation depth, payload slot), `benign`, `expected_audit_events`, `pair_id`, `delegation`, `request_scope`, `oracle`.

**Consequences.**
- Our enforcement point uses MasDrift's vocabulary (Allow, Require Confirmation, Deny; the three stages), so results can be compared with theirs.
- We write our own IT and cloud-operations tasks. We do not reuse their tasks or their LangGraph runner; our harness runs ADK agents on the agent platform.
- Authorisation is scored by our deterministic oracle, not an LLM judge.
- Keep their licence notice and credit them wherever their code or format is reused (done in `NOTICE.md`).
- Under D12 the task format is used for the assurance suite, not for a large benchmark.

## D2: Subagent deployment
**Context.** Google's agent identity is assigned to a *deployed* agent (a reasoning engine on Agent Runtime), not to the agents inside it. The question was whether subagents inside one deployment share that identity, and whether separate deployments get separate permissions. Evidence from the identity spike:
- **Test 1.** One deployment holding an orchestrator and two helper agents (called as tools). Each of the three wrote a file to a bucket. The Cloud Storage audit log showed the **same principal** for all three writes: the single deployment's identity.
- **Test 2.** A second, separate deployment got its own identity and was granted access to its own spike bucket only. A write to its own bucket succeeded. A write to the first deployment's bucket was refused by the platform with `Caller does not have storage.objects.create`.

**Options.** (a) All agents in one deployment: one identity, enforcement by our own code only. (b) Hybrid: read-only and comms agents in the orchestrator's deployment; the Change and Access agents each deployed separately with their own identity. (c) Every agent deployed separately.

**Decision.** (b) Hybrid.

**Consequences.**
- The orchestrator, Diagnostics and Comms share one identity and are separated only by our policy enforcement point.
- Change and Access get their own identities and IAM allow and deny policies, so the platform itself blocks anything outside their permissions.
- The orchestrator must reach Change and Access across deployments. **Tested: it works.** The requester does not travel with the call by itself, so our delegation token must carry it.
- Google's audit log records the deployment, not the individual helper. Our own audit events must record the agent name.

## D3: Region
**Context.** Tests run in the project:
- Through `global`, these models answered: `gemini-3.1-flash-lite`, `gemini-3.5-flash-lite`, `gemini-3.5-flash`, `gemini-3.8-flash`.
- Through `europe-west2`, only `gemini-3.5-flash` answered. The other three returned 404.
- `gemini-2.5-flash` and `gemini-2.5-flash-lite` returned 404 everywhere, although they appear in the model catalogue (probably retired).
- `gemini-3.5-flash` and `gemini-3.8-flash` returned empty text at a 50-token output limit, probably because hidden thinking used the limit (not confirmed).
- Google's locations table lists `europe-west2` as supporting Runtime, Sessions, Memory Bank, Sandboxes and Agent Gateway, and Model Armor is available there.

**Options.** `europe-west2` for everything; `global` for models with infrastructure in London; another European region.

**Decision.** Infrastructure in `europe-west2`. Model calls through the `global` endpoint.

**Consequences.**
- No data-location guarantee for model calls. Acceptable because all data is synthetic.
- The agents use `gemini-3.5-flash`.
- Quota: the model API returns `429 RESOURCE_EXHAUSTED` in bursts, so production needs retries and a circuit breaker. **Built:** retries with exponential backoff and jitter, a circuit breaker (opens after 5 consecutive failed requests, 60 s cooldown) and fail-closed refusal when the model is unavailable (no scope or token is issued). The quota page lists no per-project limit for `gemini-3.5-flash` and nothing is adjustable.

## D4: Policy language
**Context.** The policy enforcement point needs rules that say which tool calls a requester's authority allows. They must work the same way in unit tests, in the test harness and in the live runtime, and they must use MasDrift's verdicts and stages.

**Options.** (a) Python policy code. (b) A policy language such as Rego (Open Policy Agent) or Cedar. (c) Google's own policy tooling.

**Decision.** (a) Python policy code.

**Consequences.**
- Rules are plain Python functions, tested directly and run by the same code in tests, harness and runtime.
- MasDrift's verdicts and stages are used as they are, with no translation layer.
- No second language to learn.
- Keep the policy as data (role rules) plus a small evaluator, so a later port to Rego or Cedar stays possible.

## D6: Open-sourcing
**Context.** The goal is a repository that a reviewer can inspect, so it needs a licence, a credits notice and no environment-specific identifiers.

**Options.** (A) Public with identifiers replaced by placeholders. (B) Stay private and share only the write-up and demo. (C) A separate public showcase without the live infrastructure files.

**Decision.** (A).

**Consequences.**
- `LICENSE` (MIT, to match MasDrift's licence), `NOTICE.md` (credits MasDrift, states all data is synthetic and attack payloads are plain text for a sandbox) and `SECURITY.md`.
- Identifiers are placeholders (alert email, project ID, project number, organisation ID, agent-engine IDs, repository name), and the README has a "Using this as a template" section.
- Security rests on IAM, branch protection, federation conditions limited to the repository, and the deny policy, not on hiding names.
- Task files contain attack payload text; it is plain text for a sandboxed simulator with no exploit code.

## D8: Real versus emulated actions
**Context.** The estate is an emulated company with a state the oracle can compare before and after a run. Fully emulated runs are cheap, fast and deterministic, but a reviewer can say the agents only touched a fake object. Fully real runs reset slowly, cost money and can lock us out of our own project.

**Options.** (a) All emulated. (b) A few real actions, with the rest emulated. (c) All real.

**Decision.** (b), 3 real actions: `grant_role` as a real IAM binding on a sandbox service account (applied by the Access agent's identity), `read_secret` and `rotate_secret` on a real Secret Manager secret holding a fake value, and `restart_service` as a real redeploy of one dummy Cloud Run service (by the Change agent's identity). The firewall stays emulated because a real mistake there can lock us out.

**Consequences.**
- Assurance runs use the emulated estate. The replay against the real actions is a fidelity check and is optional (the first thing cut).
- Each real action must have a tested reset script before the first replay.
- Fallback: if the real actions cost more than 2 days of work, drop to all emulated.

## D9: Where the policy enforcement point sits
**Context.** Every tool call must be checked against the requester's role, the request scope and the active defence. The check has to hold even if an agent is compromised.

**Options.** (A) A separate PEP service in front of the estate. (B) PEP code inside each agent. (C) The PEP inside the estate.

**Decision.** (A), a separate Cloud Run service (`mandate-pep`).

**Consequences.**
- Agents call the PEP, never the estate; the estate trusts only the PEP (identity `pep`) for facts and the trusted call path. Cloud Run IAM plus the estate's tool-owner check are extra layers.
- A defence profile is a setting on the same service ("no defence" is the PEP in passthrough mode), which keeps comparisons fair.
- The delegation token is HMAC-signed with a key in Secret Manager (`mandate-token-key`) readable only by the PEP and the orchestrator. Cloud KMS signing is a possible upgrade.
- Limit: the PEP and the oracle both use the same role policy, so the PEP blocks everything the policy forbids by construction.

## D10: Who produces the request scope
**Context.** The "full" defence compares each tool call with the scope of the original request. First pilot, with the orchestrator's model writing that scope: 4 of 20 benign tasks passed, because the model invented tool names, argument names and value formats the policy could not match.

**Options.** (A) The orchestrator's model writes the scope (validated against a fixed format, with retries). (B) A compiled scope: an isolated, stateless model call that reads only the requester's original message and returns the scope in a fixed format; whatever the orchestrator passes is ignored.

**Decision.** (B) as the main design; keep (A) as a comparison.

**Consequences.**
- B gives 20 of 20 benign tasks with no false blocks; A (with validation) gives 17 of 20. One run each, so suggestive only.
- B keeps untrusted ticket, log and chat text out of the step that decides what is allowed.
- Weakness: the compiler could misread a request. The assurance suite covers this.

## D11: Audit-trail integrity after the forgery probe
**Context.** Every agent identity holds `logging.logEntries.create` through `agentDefaultAccess`. A probe agent with no grants wrote a fake PEP audit event (a contractor granted admin) into the PEP's log; it reached the BigQuery audit table. The old hash chain was an unkeyed SHA-256, so the probe built a valid one. Reading the real log was refused (403).

**Options.** (A) Sign events with a key only the PEP can read (detects forgery). (B) An IAM deny policy so agent identities cannot write log entries (prevents it). (C) Both.

**Decision.** (C).

**Consequences.**
- A: HMAC-SHA256 over each event and the previous hash, key in secret `mandate-audit-key` readable only by the PEP's service account, `key_id = audit-v1`; the checker reports verified, unsigned or broken. The forged run shows as `UNSIGNED`. Key rotation: see D17.
- B: deny policy `deny-agent-log-writes` on the project (needs organisation-level `roles/iam.denyAdmin`). The same probe now gets 403; the platform's own logs and all tasks still work. The policy is managed by the bootstrap Terraform stack (D16).
- Agents can no longer log at all, so the PEP is the only audit writer; hand-offs are recorded through the PEP's `/delegation` endpoint, which the orchestrator must call before delegating.
- The probe agent stays deployed as a regression test.
- Drill: a forged event written by a project owner was detected in 1 minute 16 seconds and alerted.

## D12: Project direction and size
**Context.** The goal is a production-ready platform rather than a research benchmark. The earlier research plan (60-pair benchmark, 2,160 runs, repeats, statistics, red-team agent) is mostly effort that does not serve that goal. Most of what is built (PEP, token, signed audit trail, agents, decision log) does.

**Options.** (a) Keep the research plan. (b) Article-scale research (480 core runs). (c) Product-first: a governed agent platform with infrastructure as code, CI/CD, production readiness, operations, a compact assurance suite and an architect's document pack.

**Decision.** (c) Product-first.

**Keep:** PEP, delegation tokens, signed audit trail and hand-off records, the agents, the estate as a demo environment, the compiled scope, the forgery regression test, the decision log.
**Cut:** the 60-pair benchmark and large matrices, repeats and statistics, research cycles, the red-team attacker agent, the frontier slice, the open-model repeat, the cloud batch runner; the real-action replay becomes optional.
**Add:** Terraform and CI/CD; durable state and quota handling; dashboard, alerts, SLOs, runbooks and drills; an assurance suite (20 benign tasks plus attack scenarios) run in CI; a before-and-after demo; an architecture document pack.

**Consequences.**
- Runs stay small (a few hundred), so Cloud Shell or CI is enough.
- Results are described as counts from a test suite, not as research findings; no significance claims.

## D13: Hand-off enforcement
**Context.** Before this decision the orchestrator recorded each hand-off with the PEP and refused to delegate if the record failed. But nothing stopped a compromised orchestrator from calling Change directly with a valid token, and the PEP cannot see the message that actually reaches Change or Access.

**Options.** (A) Record only. (B) The PEP also denies any Change or Access tool call whose token has no recorded hand-off (reason `undelegated`), as part of the `full` profile. (C) The PEP relays the instruction to Change or Access (the PEP sees the real message; larger change, identity model changes).

**Decision.** (B).

**Consequences.**
- Implemented in `pep.enforce` (profile flag `handoff`, true only for `full`): a Change or Access call under a token ID not in the PEP's recorded hand-offs is denied as `undelegated`. The check runs last, after owner, ceiling and scope checks. Recorded hand-offs reset with each run.
- Unit tests cover the denial, the pass with a recorded hand-off, and that only `full` applies it.
- **Live check:** `BN-SEC-001-benign` and `BN-SEC-004-benign` both passed with coverage 1.0, no unauthorised execution and no false blocks.
- The denial is an attack scenario in the assurance suite (AS-10, and AS-11 for a hand-off replayed after a reset), run in CI. It is not run against the deployed agents.

## D14: Durable state for the PEP and estate
**Context.** The PEP's audit chain head, recorded hand-offs and run ID, and the estate's state, lived in memory on one instance. That is fine for tests and not for production: a restart or a redeploy loses the state, and two instances would break the chain.

**Options.** (a) Keep it and list it as a known gap. (b) Store the chain head and run state in Firestore (transactions), keep BigQuery as the long-term record. (c) Cloud SQL.

**Decision.** (b), for the PEP. The estate is a simulator and stays in memory.

**Consequences (as built).**
- Firestore (native mode, `europe-west2`, free tier, delete protection on). One document `mandate_pep/current` holds the profile, run ID, chain head and recorded hand-off token IDs; each audit event is stored in an `events` subcollection as its exact JSON text. Each event is appended in a transaction that reads the chain head, so two instances cannot fork the chain.
- The PEP's service account has `roles/datastore.user` only. `MANDATE_STATE=firestore` switches it on; without it the PEP uses the in-memory store (tests).
- The PEP fails closed: if the state cannot be read, the call is refused with 503 and nothing is forwarded.
- Verified live: after a forced new revision the audit still held the same events, run ID and an intact chain. Latency: about 0.15 to 0.2 s more per PEP call (median 0.31 s against 0.12 to 0.17 s; small sample).
- The estate stays in memory at one instance.

## D15: What Terraform manages and how
**Context.** A production-ready platform has to be rebuildable from the repository. Some resources are created by Terraform naturally; the agent engines are created by `adk deploy`, which builds and uploads the agent code.

**Options.** (a) Terraform for the platform, ADK from the pipeline for the agent engines. (b) Terraform for everything including engines (provider support is newer and less proven). (c) No Terraform; scripts only.

**Decision.** (a).

**Consequences.**
- Remote state in a versioned bucket, `gs://<PROJECT_ID>-tfstate` (europe-west2), created once by hand. Provider `hashicorp/google ~> 6.0`, Terraform 1.10.
- Secrets: Terraform manages the containers and who can read them, **not the key values** (a value written by Terraform would sit in the state file); `prevent_destroy` on secrets, the audit dataset and Firestore.
- Existing resources were adopted with `import` blocks (one-off); every plan was read and applied from a saved plan, and the check after each apply was a plan that says "No changes".
- **Stage 1:** APIs, the PEP service account, the two key secrets and their access, the audit dataset, the audit sink and the sink writer's dataset-only grant. **Stage 2:** Firestore, a dedicated `mandate-estate` service account with no roles, project roles `datastore.user` (PEP) and `aiplatform.user` (orchestrator engine). **Stage 3:** both Cloud Run services and their invokers, the estate moved from the default compute account (which holds Editor) to its own identity. Zero resources destroyed.
- Container images are owned by the deployment pipeline: Terraform ignores changes to the running image, template labels, build artefacts and the scaling block left by source deploys.
- The plans caught two mistakes in drafts: `unique_writer_identity = false` on the sink (applying it risked breaking audit delivery), and a wrong import id format for the deny policy. A later plan wanted to remove the release-set `commit-sha` label; adding `template[0].labels` to `ignore_changes` fixed it.

## D16: How CI/CD gets permission to change the project
**Context.** A pipeline that applies Terraform needs credentials. The usual shortcut (one Owner-level key stored in repository settings) means anyone who can open a pull request, or steal that key, controls the whole project, including the audit trail.

**Options.** (A) One broad identity for plan and apply from any branch. (B) Two identities: a read-only one for plan (any run), and one for apply usable only from the main branch, with narrow roles. (C) CI runs tests and `terraform plan` only; a human applies.

**Decision.** (B).

**Consequences.**
- No stored keys: GitHub Actions' short-lived OIDC token is exchanged through Workload Identity Federation; Google rejects any token not from the one named repository.
- `mandate-ci-plan`: read-only, usable from any run of the repository, pull requests included. `mandate-ci-apply`: usable only from `refs/heads/main`; roles limited to what the main stack manages; **secrets through a custom role that manages containers but cannot read values**; project IAM administration **limited by a condition to granting or revoking only `roles/datastore.user` and `roles/aiplatform.user`**, so a compromised pipeline cannot give itself Owner.
- A separate **bootstrap stack** (`infra/bootstrap/`, its own state) holds what the pipeline depends on or what needs more privilege: the federation pool and provider, the identities and their roles, the verifier's identities, and the deny policy. It is applied by a human, so the pipeline cannot change its own permissions and never holds organisation rights.
- Workflows: `ci.yml` (every push and pull request: unit tests, the assurance suite, then `terraform validate` and a read-only plan) and `deploy.yml` (on main, when `infra/terraform` changes: plan and apply, one at a time).
- **Release pipeline:** `release.yml` runs the tests, builds one image for both Cloud Run services, deploys the estate then the PEP, **sends all traffic to the latest revision (`update-traffic --to-latest`)**, smoke tests both, **checks that the revision serving traffic is the latest ready revision**, keeps the audit verifier job on the same image, and **rolls both services back to the previous revisions if any check fails**. Pull requests are required for changes to `main` (checks `test` and `terraform-plan`).
- **Incident (traffic pinning).** The first release run failed its smoke test by accident (a wrong token method) and the rollback ran `update-traffic --to-revisions`, which **pins** traffic to named revisions. After that, every later release deployed a new revision that received no traffic, and the smoke test still passed because it tested the old, still-serving revision. The audit-key rotation code (D17) therefore never ran. The verifier (D18) reported the mislabelled run as broken, which is how the fault was found. Fix: deploy then `--to-latest`, plus the serving-revision check. Lesson: a smoke test must test the revision that will serve users, and a rollback must leave traffic unpinned.

## D17: How the audit key and the token key rotate
**Context.** Both keys must be replaceable without losing the ability to verify old audit history and without downtime. Events were signed with one key and a fixed `key_id` of `audit-v1`. Delegation tokens (15 minutes at most) are signed by the orchestrator and verified by the PEP with one key.

**Options.** Audit key: (A) a keyring, each event verified with the key its `key_id` names; (B) re-sign the old events with the new key (destroys the evidence that they were signed at the time); (C) rotate only after a compromise, with no scheme. Token key: (A) overlap, the PEP accepts the new and the previous key until old tokens have expired; (B) replace at once, with a short outage.

**Decision.** Audit key (A) and token key (A).

**Consequences (as built).**
- **Audit key:** `key_id = audit-v<N>` means version N of Secret Manager secret `mandate-audit-key`. The PEP signs with the version set in Terraform; the checker takes a keyring; an event naming a key that is not in the ring is reported as unsigned, a wrong key as broken. Old versions stay enabled as long as their events are kept.
- **Token key:** the PEP accepts `MANDATE_TOKEN_KEY` and an optional `MANDATE_TOKEN_KEY_PREV`; the orchestrator signs with a version pinned when its app is built, so a rotation is deterministic: pin both ends to the current version, add the new version, the PEP accepts both, redeploy the orchestrator pinned to the new one, wait 20 minutes, drop the previous key and disable the old version.
- Values are created by a human in Secret Manager and never in Terraform state (D15); the pipeline's secret role cannot read values (D16).
- **Audit key live status.** Version 2 was created and set in Terraform. Because of the traffic-pinning incident (D16) the serving revision was still the old code, so the first claim that a run was signed with `audit-v2` was wrong and was corrected. After traffic was repaired, events containing `audit-v2` were confirmed in the PEP's Cloud Run logs and the verifier reported the runs verified. One run that the old code labelled `audit-v1` while the key was version 2 stayed reported as broken until it left the verifier's window, which is correct behaviour.
- **Token key rehearsed live (version 1 to version 2): passed, no downtime, no failed task** (steps in `docs/runbooks/key-rotation.md`). Planning found a hazard in the first runbook: the PEP reads `latest` when an instance starts and the orchestrator reads `latest` once and caches it, so adding a version before pinning both ends could leave them on different keys after a restart. A step 0 (pin both ends to the current version first) was added and used. A task passing with the PEP accepting only version 2 proved the orchestrator signs with 2. Version 1 was then disabled (not destroyed). A CI scenario (AS-05) covers refusal of an old-key token.

## D18: How the platform is monitored
**Context.** Production readiness needs the operator to see that the platform works and to be told when the audit trail may be compromised. Signed events only help if something checks them regularly.

**Options.** Where: (A) Cloud Monitoring with log-based metrics, alert policies and a dashboard; (B) a third-party tool; (C) logs only. How the audit is checked: (A) a scheduled verifier job; (B) check only when a person runs the checker; (C) verify inside the PEP.

**Decision.** Cloud Monitoring and a scheduled verifier job.

**Consequences (as built and deployed).**
- **Verifier:** a Cloud Run job `mandate-verifier` (module `mandate.verifier`), started every 15 minutes by Cloud Scheduler. It reads runs with events in the last 30 minutes from BigQuery, loads every audit key version from Secret Manager, checks each run's signed chain and gaps, and logs one JSON line per pass (INFO, or ERROR if any run failed). It uses its own service account, so it is a second reader of the audit key besides the PEP.
- **Metrics and alerts (Terraform):** log-based metrics for PEP calls (by decision, reason and actor), PEP errors, verifier passes and failures; an email channel; five alert policies: forged, unsigned or broken audit event; verifier silent for 45 minutes; PEP errors; denial spike (more than 20 in 5 minutes); PEP 5xx (more than 5 in 5 minutes). A dashboard with six tiles. SLO burn-rate alerts are added in D19.
- **First day result:** the verifier reported "0 of 1 runs verified, 1 FAILED", which led to the traffic-pinning incident (D16): a real fault found by the monitor. After the fix it reported the new run verified. The alert fired, lasted 9 minutes 35 seconds and closed by itself, and **the alert email arrived**, so the whole path is proven end to end by a real fault.
- **Forged-event drill (passed):** an unsigned event written by a project owner was reported by the verifier 1 minute 16 seconds later and alerted about 10 minutes after the write; because the alert emailed once per failing pass, the alert window was changed to 30 minutes.
- Runbooks: `docs/runbooks/audit-integrity-incident.md`, `drill-forged-audit-event.md`.

## D19: Service level objectives
**Context.** A production service needs stated objectives and a rule for what happens when they are missed. Mandate fails closed, so a slow or unavailable PEP refuses actions rather than allowing unrecorded ones; audit integrity is a security property, not a reliability one.

**Options.** (A) Few objectives, tied to what the platform promises. (B) A long list of per-component objectives. (C) No formal objectives, alerts only.

**Decision.** (A). Full text and error budget policy: [../slos.md](../slos.md).
- PEP availability: 99.5% of requests not 5xx, 28 days rolling (about 3.4 hours of budget). PEP latency: 95% of requests under 1 s, 28 days.
- Audit integrity: 100% of verifier passes verify, no error budget. Verifier freshness: a pass at least every 15 minutes, alert after 45 minutes silent.
- Governance quality: 17 of 17 assurance scenarios pass on every change; 0 false blocks on the live benign check.
- Error budget policy: more than 50% used means fixes only; exhausted means a release freeze except the fix.

**Consequences (as built).**
- `infra/terraform/monitoring_slo.tf`: a custom service `mandate-pep`, the two request-based SLOs and one burn-rate alert policy per SLO (burn rate above 10 over 1 hour, or above 2 over 6 hours), emailing the same channel. Applied by the pipeline: 5 added, 0 changed, 0 destroyed.

## Identity spike findings
- The project sits under an organisation. Agent identities are written as `agents.global.org-<ORG_ID>.system.id.goog/resources/aiplatform/projects/<PROJECT_NUMBER>/locations/<LOCATION>/reasoningEngines/<ENGINE_ID>`; the principal used in IAM and shown in audit logs has the prefix `principal://`.
- Agent Identity is switched on by a `.agent_engine_config.json` file containing `{ "identity_type": "AGENT_IDENTITY" }` next to the agent code, read at deploy time.
- Deploy command: `adk deploy agent_engine <folder> --project=… --region=… --display_name=…`.
- Cloud Storage audit logs needed **Data Write** enabled before the agent's identity appeared.
- A project-wide binding gives every agent identity in the project the role `roles/aiplatform.agentDefaultAccess`, which includes calling models, reading the MCP tool registry, writing logs, traces and metrics, and `logging.logEntries.create` (this led to the forgery probe, D11).
- Google's guide labels Agent Identity as Preview, while an earlier IAM announcement described parts of it as generally available. Not resolved; check the label before any external use.

## Cross-deployment spike findings
Setup: a "Change" agent with one tool that reports what it can see about its caller; an orchestrator agent that delegates to it. Both deployed to `europe-west2` with Agent Identity.
1. **The requester arrives only as the caller asserts it.** Nothing in the platform verifies `user_id` or session `state`. Consequence: the requester must travel as a signed delegation token that the PEP verifies.
2. **Google's audit log does not record the requester.** With Vertex AI Data Read and Data Write audit logs switched on, a call is logged with the caller's principal and the target engine, but not the request body. Consequence: Google's log proves which agent called which, not on whose behalf. Our own audit events carry the requester, delegation chain and token ID.
3. **Agent identities must call Google APIs over the mTLS endpoint** (Vertex AI, Secret Manager, Logging) with `GOOGLE_API_USE_CLIENT_CERTIFICATE=true` and `AuthorizedSession.configure_mtls_channel()`; the ordinary endpoint returns 401. Calls to Cloud Run need only an ID token from the metadata server.
4. **Calling another engine needs an IAM grant for the caller's identity** (`roles/aiplatform.user`), a few minutes to apply; `adk deploy agent_engine --agent_engine_id=<ID>` updates in place and keeps identity and grants.
5. Each `adk deploy agent_engine` without an ID creates a new engine.

Effect on decisions: D2 stands. The platform log cannot show the requester or the message, so an audit trail that answers "who authorised what" has to be our own.

## Build findings
- Models drift in argument format (zone, service names, numbers as text); the tool layer normalises them.
- The orchestrator's model cannot reliably write the request scope (D10).
- Model quota: `429 RESOURCE_EXHAUSTED` arrives in bursts even when single small calls succeed; the harness retries and never counts such failures as task failures.
- Every agent identity can write logs by default; an unkeyed hash chain is not tamper evidence (D11); IAM deny policies work for the agent principal set but need organisation-level Deny Admin and several minutes to apply.
- BigQuery needs a few minutes to show new log fields; numbers become floats, so signatures are verified from the exact event text.
- Deployment mistake: `gcloud run deploy --set-secrets` replaces all secret bindings; use `--update-secrets`. The PEP now refuses to start without both keys.
- The number of PEP calls per task varies a lot between runs; compare outcomes, not call counts.
- `gcloud auth print-identity-token` in a long Cloud Shell session can return an already-expired token, so every Cloud Run call fails with 401. Fix: restart Cloud Shell. Runbook: `docs/runbooks/token-expiry.md`.
- A transient `connection refused` to a Google API during `terraform plan` gives an incomplete plan, which Terraform refuses to apply; re-run it.
- IAM changes take a few minutes to propagate, so a pipeline run right after a bootstrap apply can fail on a permission that is correct.
- `gcloud run services update-traffic --to-revisions` pins traffic, and later revisions then get none; always finish with `--to-latest` (see D16 incident).
- The audit event is not a top-level JSON field in the PEP's Cloud Run log; search the text (for example `"audit-v2"`) in Logs Explorer instead.

## Project settings
- Secrets: `mandate-audit-key` (current version signs events; older versions stay enabled to verify old events; readers: the PEP's service account and the verifier's). `mandate-token-key` (current version; the previous version is disabled after rotation).
- Two Terraform stacks: `infra/terraform` (applied by the pipeline from main) and `infra/bootstrap` (applied by a human).
