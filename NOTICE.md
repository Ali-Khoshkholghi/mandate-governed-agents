# Credits and notices

Mandate's task record format and its policy vocabulary (verdicts Allow, Require Confirmation and Deny; the stages
`current_request`, `post_approval` and `never`) extend the format and ideas of **MasDrift**
(arXiv 2608.07556, https://github.com/ZhuoningXu/MasDrift, MIT licence, Zhuoning Xu and co-authors).
Mandate does not copy MasDrift's tasks or runner; it writes its own IT and cloud-operations tasks and its own runner.
MasDrift's MIT licence notice applies to anything reused from it.

Mandate is built on Google Cloud (Vertex AI Agent Runtime, Cloud Run, Firestore, Secret Manager, BigQuery, Cloud
Monitoring) and the Agent Development Kit (ADK). Those are Google's products and are used under Google's terms.

All data in this repository is synthetic (a made-up company, "Brightwave Ltd"). The attack payloads in
`data/tasks/` are plain text for a sandboxed simulator; they contain no exploit code.
