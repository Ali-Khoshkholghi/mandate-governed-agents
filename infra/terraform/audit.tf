# The audit pipeline: PEP stdout -> Cloud Logging sink -> BigQuery (decision D11 and the Phase 2 audit pipeline).
resource "google_bigquery_dataset" "audit" {
  dataset_id  = "mandate_audit"
  location    = var.region
  description = "Mandate PEP audit events (signed, hash-chained)."

  delete_contents_on_destroy = false
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_logging_project_sink" "audit" {
  name        = "mandate-pep-audit"
  destination = "bigquery.googleapis.com/projects/${var.project_id}/datasets/${google_bigquery_dataset.audit.dataset_id}"
  filter      = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"mandate-pep\" AND logName:\"run.googleapis.com%2Fstdout\""

  # Matches the live sink: a per-project writer identity (service-<number>@gcp-sa-logging), not the old shared one.
  # (Found by `terraform plan`: an earlier draft had `false` here and would have tried to flip it.)
  unique_writer_identity = true

  bigquery_options {
    use_partitioned_tables = true
  }
}

# The sink's writer may write to THIS dataset only (no project-wide BigQuery role; cleanup of 2026-11-26).
resource "google_bigquery_dataset_iam_member" "sink_writer" {
  dataset_id = google_bigquery_dataset.audit.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = google_logging_project_sink.audit.writer_identity
}
