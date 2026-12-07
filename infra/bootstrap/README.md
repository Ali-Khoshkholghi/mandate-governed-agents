# Mandate: bootstrap stack

What the pipeline itself depends on, and what needs more privilege than the pipeline should hold. **Applied by a
human from Cloud Shell, never by CI** (decision D16):

- Workload Identity Federation for GitHub Actions (no stored keys; only the named repository is accepted).
- `mandate-ci-plan` (read-only; any run of the repository) and `mandate-ci-apply` (main branch only; only the
  roles the main stack needs; secret containers but not secret values; project IAM limited to two roles).
- The log-write deny policy (D11), which needs `roles/iam.denyAdmin` at organisation level.

Known limits: the apply identity can still change what the main stack manages (Cloud Run, Firestore, the audit
dataset), so branch protection on `main` (pull request and review before merge) is part of the control; a rename
or transfer of the repository needs the condition in `wif.tf` updated.
