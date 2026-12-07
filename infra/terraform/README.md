# Mandate: Terraform

Stage 1 and 2 (this directory): APIs, the PEP service account, the two key secrets (containers and access, not values),
the audit dataset, the audit sink and the sink's dataset-only write grant. Everything here already existed and was
adopted on 2026-11-27 with one-off `import` blocks (since deleted); a plan must now show no changes unless the config changed.

Stage 2 adds Firestore (delete protection on), the estate service account and the two least-privilege project roles. Stage 3 adds the two Cloud Run services (image owned by the pipeline), who may call them, and the log-write deny policy.
Agent engines are deployed by ADK from the pipeline, not by Terraform (decision D15).

## First run (Cloud Shell)
```bash
# once: the state bucket (versioned) and two APIs Terraform itself needs
gcloud services enable cloudresourcemanager.googleapis.com serviceusage.googleapis.com
gcloud storage buckets create gs://your-project-id-tfstate --location=europe-west2 --uniform-bucket-level-access
gcloud storage buckets update gs://your-project-id-tfstate --versioning
cd infra/terraform && terraform init && terraform plan
```
Read the plan before applying: expect only "will be imported", plus small in-place updates (labels, descriptions).
Anything saying "must be replaced" or "destroy" means the config does not match reality: stop and fix the config.

Applied by the pipeline: merging to `main` runs `.github/workflows/deploy.yml` (apply identity, main branch only, decision D16). Pull requests run a read-only plan.
