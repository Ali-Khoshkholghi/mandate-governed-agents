# Access for the audit verifier and the monitoring stack (decision D18). Applied by a human, like the rest of this
# stack, because it grants project-level roles that the pipeline's conditioned IAM role cannot grant.

# The verifier job's identity: reads the audit table and the audit key versions, nothing else.
resource "google_service_account" "verifier" {
  account_id   = "mandate-verifier"
  display_name = "Mandate audit verifier (reads audit events and the audit key)"
}

# Runs BigQuery query jobs in the project (needed to read the audit table). Dataset read access and the secret
# grant are in the main stack.
resource "google_project_iam_member" "verifier_jobs" {
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = "serviceAccount:${google_service_account.verifier.email}"
}

# Cloud Scheduler calls the job as this identity, which may start that job and nothing else.
resource "google_service_account" "verifier_scheduler" {
  account_id   = "mandate-verifier-sched"
  display_name = "Mandate scheduler for the audit verifier job"
}

# What the pipeline needs to manage dashboards, alert policies, notification channels and the schedule.
resource "google_project_iam_member" "apply_monitoring_roles" {
  for_each = toset([
    "roles/monitoring.alertPolicyEditor",
    "roles/monitoring.dashboardEditor",
    "roles/monitoring.notificationChannelEditor",
    "roles/monitoring.servicesEditor", # custom service and SLOs (service level objectives)
    "roles/cloudscheduler.admin",
  ])
  project = var.project_id
  role    = each.key
  member  = "serviceAccount:${google_service_account.ci_apply.email}"
}

# May run the job and the scheduler as their own identities, and no others.
resource "google_service_account_iam_member" "apply_acts_as_verifier" {
  for_each           = toset(["mandate-verifier", "mandate-verifier-sched"])
  service_account_id = "${local.sa_path}/${each.key}@${var.project_id}.iam.gserviceaccount.com"
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.ci_apply.email}"
  depends_on         = [google_service_account.verifier, google_service_account.verifier_scheduler]
}
