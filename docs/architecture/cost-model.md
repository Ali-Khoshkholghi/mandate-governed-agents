# Mandate: Cost Model

How to size, forecast and control the running cost of a governed multi-agent platform on Google Cloud. It gives the cost structure per request, a parametric formula, a worked example with stated inputs, and the levers that reduce spend. Related: [reference-architecture.md](reference-architecture.md), [rollout-roadmap.md](rollout-roadmap.md), [../slos.md](../slos.md).

## 1. Summary
1. **The model is the cost.** Token use by the agents' model calls accounts for roughly nine-tenths of variable cost per request. Governance (policy enforcement point, signed audit, verifier, monitoring) is a small, near-constant overhead.
2. **Governance does not add model calls to the request path** apart from one small, isolated call that compiles the request scope. Cost therefore scales linearly with request volume.
3. **Idle cost is close to zero.** Cloud Run scales to zero, Firestore usage sits inside the free tier at pilot volumes, and Agent Runtime is billed only while handling a request.
4. **Reduce tokens, not controls.** The levers that matter are context size, caching, model tier and batch pricing. The enforcement and audit controls are not where savings are found.

## 2. Cost per request
Cost per request = model tokens + agent runtime time + PEP and estate calls + audit storage and checks.

| Component | Driver | Billing basis | Relative size |
|---|---|---|---|
| Model (`gemini-3.5-flash`, global endpoint) | Input and output tokens summed over every turn of every agent; earlier turns are re-sent each turn | Per million input and output tokens | Dominant |
| Agent Runtime | vCPU-hours and GiB-hours while a request is handled | Per vCPU-hour and GiB-hour; monthly free tier; idle not billed | Small |
| Sessions | Events stored | Per thousand events | Negligible |
| PEP and estate (Cloud Run) | Requests, CPU and memory time; about 25 PEP calls per task | Cloud Run request and time pricing; free tier | Negligible |
| Firestore | Reads and writes per PEP call (chain head transaction) | Per operation; free tier covers pilot volume | Negligible at pilot volume |
| Audit (Cloud Logging, BigQuery) | Bytes logged, stored and queried; a few KB per event | Per GB | Small |
| Verifier | One Cloud Run job pass every 15 minutes (96 a day), querying a 30-minute window | Cloud Run job and Cloud Scheduler | Small, constant |
| Monitoring | Log-based metrics, alert policies, dashboard | Monitoring pricing; free allotments | Small, constant |

Request latency follows the same split: the model dominates, and the PEP call adds a median of about 0.3 seconds (Firestore accounts for 0.15 to 0.2 seconds of it).

## 3. Formula
```
variable cost per request  =  (T_in × P_in  +  T_out × P_out) × (1 + r)

T_in, T_out   input and output tokens per request, summed over all agents and turns
P_in, P_out   list price per token for the chosen model and endpoint
r             runtime and call overhead as a fraction of model cost (planning value 0.10)

monthly cost  =  requests per month × variable cost per request  +  fixed monthly cost
```
Fixed monthly cost covers the verifier, monitoring and audit storage. It is small and independent of volume at the scales below.

## 4. Worked example
Illustrative inputs: 100,000 input tokens and 6,000 output tokens per request; $1.50 per million input tokens; $7.50 per million output tokens; r = 0.10. Replace these with measured token counts and current list prices (section 6).

| Step | Value |
|---|---|
| Input cost | 100,000 × $1.50 / 1,000,000 = $0.150 |
| Output cost | 6,000 × $7.50 / 1,000,000 = $0.045 |
| Model cost per request | $0.195 |
| With 10% overhead | about $0.21 per request |

| Requests per month | Stage ([rollout-roadmap.md](rollout-roadmap.md)) | Variable cost |
|---|---|---|
| 1,000 | Shadow mode or pilot | about $215 |
| 10,000 | Limited release | about $2,100 |
| 100,000 | General release | about $21,000 |

Cost grows linearly with volume because enforcement adds no further model calls per request. The model accounts for about 90% of variable cost at every volume shown; fixed governance cost is not significant beside it.

## 5. Cost levers
| Lever | Mechanism | Note |
|---|---|---|
| Token count per request | Fewer repeated reads, shorter tool outputs, context trimming | Calls per task vary widely for the same task (23 to 38 in testing), so the variance itself is a target |
| Context caching | Cached input is priced at a fraction of normal input | Applies to the large, repeated prefix of each agent turn |
| Model tier | A lighter model for read-only agents such as Diagnostics | Needs its own accuracy check; the PEP bounds the harm a weaker model can do |
| Flex or batch pricing | Discounted rates for non-urgent work | Suits scheduled analysis, not interactive requests |
| Committed-use or savings plans | Lower rates for steady volume | Applies once volume is stable |
| **Keep** the PEP, signing and verifier | Together a small share of total cost | Removing them saves little and removes the assurance |

## 6. Measuring real cost
1. **Billing export.** In Cloud Billing reports, group by SKU for the project and read model input tokens, output tokens and cost on a day with a known request count. Use gross usage cost, since credits can hide spend. Divide by the number of requests.
2. **Per-run token logging.** Log the usage metadata returned by each model call and sum it per run. This gives T_in and T_out directly and shows which agent and which turn drive spend.
3. **Update section 4** with the measured token counts and the list price in force on the day of the quote.
4. **Track cost per request as a metric** next to the SLOs, with an alert on a sustained rise, so a prompt or tool change that inflates context shows up as a cost regression.

## 7. Planning guidance
- Forecast with the formula, not with a fixed per-request figure; token use changes with agents, tools and prompts.
- Budget by stage: shadow mode and pilot costs are dominated by model usage at low volume, and the governance layer is effectively constant.
- Quota, not cost, is usually the first limit at higher volume; plan model quota alongside budget.
- Re-check list prices before any external quotation; model pricing differs by endpoint and tier and changes over time.
