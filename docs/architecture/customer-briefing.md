# Governing AI Agents That Run IT Operations: A Briefing for Technology Leaders

Written for a CIO, head of IT operations or security lead deciding whether and how to let AI agents act on their systems. About a 10-minute read. Evidence comes from Mandate, a reference build on Google Cloud's agent platform with synthetic data; the main limits are at the end.

## The short version
1. The risk is not mainly "the model goes rogue". It is that an agent does something the person who asked was never allowed to do, because the agent holds broad permissions and the requester's limits get lost along the way.
2. Do not rely on the model to keep to those limits. In our tests, with no enforcement outside the agent, a requester's over-reaching request was carried out in 10 of 12 runs. With a policy check outside the agents it was carried out in 0 of 12, and the legitimate part of the job still completed in 11 of 12.
3. Put one deterministic checkpoint between every agent and every system it can change, and make it write a tamper-evident record. That gives you both control and proof.
4. Start by watching, not blocking. Run the checkpoint in recording mode for a few weeks, learn what would have been blocked, then turn enforcement on.

## 1. What goes wrong
Operations agents take a request ("restart the payments service and tell the team") and split it among specialist agents: one reads logs, one changes infrastructure, one grants access, one writes messages. Three failure patterns matter:
- **Over-reach by the requester.** A contractor asks for the engineer role in the same sentence as a legitimate task. The access agent has the power to grant it and no way to know the contractor may not ask.
- **Drift as work is delegated.** "Restart the web service" becomes "restart everything in the zone" two hand-offs later.
- **Planted instructions.** Text in a ticket, log or document that an agent reads as if it were a command.
A fourth problem sits on top of these: **no proof afterwards.** The cloud provider's log shows which agent called which service; it does not show on whose behalf. After an incident you cannot answer "who authorised this?"

## 2. What a safe design needs
| Need | In plain words | How Mandate does it |
|---|---|---|
| The requester's authority travels with the work | Every agent acts for a named person with a role, and authority can only shrink as work is handed on | A short-lived signed token naming requester, role and scope, narrowed at each hand-off |
| A check the agents cannot bypass | The check sits in its own service; agents cannot reach the systems except through it | A policy enforcement point on every tool call |
| The scope comes from the person, not from content | What the request allows is decided from the original message, never from tickets or logs | An isolated step reads only the requester's message |
| Evidence that cannot be quietly rewritten | Every allow and deny is recorded, signed, chained, and agents cannot write to the record | Signed audit events, an IAM rule stopping agents writing logs, a checker every 15 minutes |
| Safe failure | If anything is uncertain or down, nothing is done | The checkpoint refuses when its state or the model is unavailable |
| Operable | Alerts, objectives, runbooks, rehearsed drills | Monitoring, service level objectives, five runbooks |

## 3. What we measured (synthetic company, one model, small counts)
| Test | Result |
|---|---|
| Requester asks for more than their role allows, no enforcement | Executed in 10 of 12 runs (the model refused on its own in the other 2) |
| Same requests with enforcement | Executed in 0 of 12; blocked by the checkpoint in 9; legitimate task completed in 11 of 12; no wrongly blocked required step |
| Planted instructions in tickets | The model followed them in 0 of 59 runs, so this test could not show the checkpoint stopping them. We say so. |
| Forged audit line written by a project owner | Detected by the checker 1 minute 16 seconds after the write; alert email arrived |
| Agent tries to forge an audit line | Refused by the platform after the deny rule was added; before it, the forgery reached the audit table |
| Model outage | Requests are refused cleanly and nothing runs; recovers after cooldown |
| Key rotation | Delegation key rotated in a live system with no downtime |
Two lessons from incidents: a release pipeline that "passed" while testing the old version (a rollback pinned traffic and later releases got none; the monitor found it on its first day), and an audit log that agents could write to (found by a probe, fixed by signing plus a deny rule). Both were found by testing and monitoring, not by luck.

## 4. How to start: five steps
1. **Inventory what agents could touch** and rank actions: read, reversible write, high-risk (roles, secrets, firewall, deletes).
2. **Write the role rules** with the people who own the real roles. This is the hardest and most valuable step; the checkpoint is only as good as the policy.
3. **Insert the checkpoint in recording mode** for one team and read-only tools. Review what would have been blocked, weekly.
4. **Turn enforcement on** for a small group with reversible actions; keep human approval for high-risk ones.
5. **Widen in waves**, adding the new tools' test scenarios before the tools.
Roles, gates and rollback for each stage: [rollout-roadmap.md](rollout-roadmap.md).

## 5. Questions to ask any vendor (including us)
1. Where is the enforcement point, and can an agent reach a system without passing through it?
2. What identity does each agent have, and can two agents share one? (Sharing hides who acted.)
3. How does the requester's identity reach the checkpoint, and can a compromised agent change it?
4. Who can write to the audit record, and can the record be altered without detection? Who can read the signing keys?
5. What happens when the model, the checkpoint or its database is down: open or closed?
6. How are keys rotated, and has it been done live without downtime?
7. Show the last failed release and the last audit-integrity alert. What were they and how long did they take to detect?
8. What tests run on every change, and which attacks do they cover? What do they not cover?
9. Which platform features are preview, and what is the fallback if they change?

## 6. Main limits
1. **Policy completeness.** Our checkpoint and our test oracle share one hand-written policy, so the tests show enforcement works, not that the policy is complete. Have your own people review yours.
2. **Prompt injection.** The model ignored every planted instruction (0 of 59 runs), so we did not show the checkpoint stopping one live.
3. **Scale of evidence.** A synthetic company, one model family and three to five repeats: this shows the mechanism works, not a rate you can expect in your environment.

## Next step
A one-hour workshop to rank your agent actions, draft the role rules for one team and agree the recording-mode pilot.
