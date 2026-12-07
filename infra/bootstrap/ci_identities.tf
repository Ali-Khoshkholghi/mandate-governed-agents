# Two pipeline identities (decision D16).
#  - ci-plan:  read-only. Any workflow run of this repository (pull requests included) may use it.
#  - ci-apply: changes the project. Only runs on the main branch of this repository may use it.
locals {
  pool           = google_iam_workload_identity_pool.github.name
  repo_principal = "principalSet://iam.googleapis.com/${local.pool}/attribute.repository/${var.github_repo}"
  main_principal = "principalSet://iam.googleapis.com/${local.pool}/attribute.repo_ref/${var.github_repo}/refs/heads/main"
  sa_path        = "projects/${var.project_id}/serviceAccounts"
}

resource "google_service_account" "ci_plan" {
  account_id   = "mandate-ci-plan"
  display_name = "Mandate CI: plan (read-only)"
}

resource "google_service_account" "ci_apply" {
  account_id   = "mandate-ci-apply"
  display_name = "Mandate CI: apply (main branch only)"
}

resource "google_service_account_iam_member" "plan_wif" {
  service_account_id = google_service_account.ci_plan.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.repo_principal
}

resource "google_service_account_iam_member" "apply_wif" {
  service_account_id = google_service_account.ci_apply.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.main_principal
}

# ---- plan: read-only --------------------------------------------------------------------------------------
resource "google_project_iam_member" "plan_roles" {
  for_each = toset(["roles/viewer", "roles/iam.securityReviewer"])
  project  = var.project_id
  role     = each.key
  member   = "serviceAccount:${google_service_account.ci_plan.email}"
}

# Reads the state but cannot write it (plans run with -lock=false).
resource "google_storage_bucket_iam_member" "plan_state" {
  bucket = var.state_bucket
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.ci_plan.email}"
}

# ---- apply: only what the main stack manages --------------------------------------------------------------
# Secret containers and their access, but NOT secret values: roles/secretmanager.admin would let the pipeline
# read the signing keys (including the audit key that only the PEP may read, decision D11).
resource "google_project_iam_custom_role" "secret_containers" {
  role_id     = "mandateSecretContainerAdmin"
  title       = "Mandate: manage secret containers, not values"
  permissions = [
    "secretmanager.secrets.create", "secretmanager.secrets.delete", "secretmanager.secrets.get",
    "secretmanager.secrets.list", "secretmanager.secrets.update",
    "secretmanager.secrets.getIamPolicy", "secretmanager.secrets.setIamPolicy",
  ]
}

resource "google_project_iam_member" "apply_roles" {
  for_each = toset([
    "roles/serviceusage.serviceUsageAdmin",
    "roles/iam.serviceAccountAdmin",
    "roles/logging.configWriter",
    "roles/datastore.owner",
    "roles/run.admin",
  ])
  project = var.project_id
  role    = each.key
  member  = "serviceAccount:${google_service_account.ci_apply.email}"
}

resource "google_project_iam_member" "apply_secret_role" {
  project = var.project_id
  role    = google_project_iam_custom_role.secret_containers.name
  member  = "serviceAccount:${google_service_account.ci_apply.email}"
}

# Project IAM: may add or remove only the two roles the main stack manages. Without the condition this role
# would let a compromised pipeline grant itself Owner.
resource "google_project_iam_member" "apply_iam_admin" {
  project = var.project_id
  role    = "roles/resourcemanager.projectIamAdmin"
  member  = "serviceAccount:${google_service_account.ci_apply.email}"

  condition {
    title       = "only_managed_roles"
    description = "May grant or revoke only roles/datastore.user and roles/aiplatform.user"
    expression  = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/datastore.user', 'roles/aiplatform.user'])"
  }
}

# Terraform state (read, write, lock).
resource "google_storage_bucket_iam_member" "apply_state" {
  bucket = var.state_bucket
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.ci_apply.email}"
}

# The audit dataset (the main stack manages its settings and the sink writer's grant).
resource "google_bigquery_dataset_iam_member" "apply_audit_dataset" {
  dataset_id = "mandate_audit"
  role       = "roles/bigquery.dataOwner"
  member     = "serviceAccount:${google_service_account.ci_apply.email}"
}

# May run the two Cloud Run services as their own identities (needed to deploy them), and no others.
resource "google_service_account_iam_member" "apply_acts_as" {
  for_each           = toset(["mandate-pep", "mandate-estate"])
  service_account_id = "${local.sa_path}/${each.key}@${var.project_id}.iam.gserviceaccount.com"
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.ci_apply.email}"
}

# ---- apply: building and deploying the images (release workflow) -------------------------------------------
# Push images to the one repository Cloud Run source deploys already use; nothing else in Artifact Registry.
resource "google_artifact_registry_repository_iam_member" "apply_images" {
  project    = var.project_id
  location   = var.region
  repository = "cloud-run-source-deploy"
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.ci_apply.email}"
}

# The post-deploy smoke test calls the services with an ID token for the apply identity, which it mints for
# itself (this role on its own account only).
resource "google_service_account_iam_member" "apply_id_token" {
  service_account_id = google_service_account.ci_apply.name
  role               = "roles/iam.serviceAccountOpenIdTokenCreator"
  member             = "serviceAccount:${google_service_account.ci_apply.email}"
}
