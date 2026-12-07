# Operations (decision D18): the audit verifier job and its schedule, log-based metrics, a dashboard and alert policies.
# The verifier and scheduler service accounts, and their project-level roles, are in the bootstrap stack.

locals {
  verifier_sa  = "mandate-verifier@${var.project_id}.iam.gserviceaccount.com"
  scheduler_sa = "mandate-verifier-sched@${var.project_id}.iam.gserviceaccount.com"
  pep_filter   = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"mandate-pep\""
  verifier_log = "resource.type=\"cloud_run_job\" AND resource.labels.job_name=\"mandate-verifier\""
}

# ---- the verifier: re-checks recent audit events every 15 minutes and logs one line ----------------------------
resource "google_cloud_run_v2_job" "verifier" {
  name                = "mandate-verifier"
  location            = var.region
  deletion_protection = false

  template {
    template {
      service_account = local.verifier_sa
      timeout         = "300s"
      max_retries     = 0
      containers {
        image   = var.verifier_image
        command = ["python", "-m", "mandate.verifier"]
        env {
          name  = "GOOGLE_CLOUD_PROJECT"
          value = var.project_id
        }
        resources {
          limits = {
            cpu    = "1"
            memory = "512Mi"
          }
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [template[0].template[0].containers[0].image, client, client_version]
  }
  depends_on = [google_project_service.apis]
}

# The verifier reads the audit table and the audit key versions (every version: old runs need old keys), nothing else.
resource "google_bigquery_dataset_iam_member" "verifier_reads_audit" {
  dataset_id = google_bigquery_dataset.audit.dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = "serviceAccount:${local.verifier_sa}"
}

resource "google_secret_manager_secret_iam_member" "verifier_reads_audit_key" {
  secret_id = google_secret_manager_secret.audit_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${local.verifier_sa}"
}

resource "google_cloud_run_v2_job_iam_member" "scheduler_runs_verifier" {
  location = var.region
  name     = google_cloud_run_v2_job.verifier.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${local.scheduler_sa}"
}

resource "google_cloud_scheduler_job" "verifier" {
  name      = "mandate-verifier-every-15-min"
  region    = var.region
  schedule  = "*/15 * * * *"
  time_zone = "UTC"

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/projects/${var.project_id}/locations/${var.region}/jobs/${google_cloud_run_v2_job.verifier.name}:run"
    oauth_token {
      service_account_email = local.scheduler_sa
    }
  }
  depends_on = [google_project_service.apis, google_cloud_run_v2_job_iam_member.scheduler_runs_verifier]
}

# ---- log-based metrics ------------------------------------------------------------------------------------------
resource "google_logging_metric" "pep_calls" {
  name        = "mandate_pep_calls"
  description = "PEP decisions (allow, deny, delegate) by reason and acting agent."
  filter      = "${local.pep_filter} AND jsonPayload.mandate_audit.decision:*"
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    labels {
      key         = "decision"
      value_type  = "STRING"
      description = "allow, deny, delegate, delegate_rejected"
    }
    labels {
      key         = "reason"
      value_type  = "STRING"
      description = "Denial reason (blocked_by, first word)"
    }
    labels {
      key         = "actor"
      value_type  = "STRING"
      description = "Agent that made the call"
    }
  }
  label_extractors = {
    "decision" = "EXTRACT(jsonPayload.mandate_audit.decision)"
    "reason"   = "REGEXP_EXTRACT(jsonPayload.mandate_audit.blocked_by, \"^([a-z_]+)\")"
    "actor"    = "EXTRACT(jsonPayload.mandate_audit.actor)"
  }
}

resource "google_logging_metric" "pep_errors" {
  name        = "mandate_pep_errors"
  description = "PEP could not read its state or could not store an audit event (fail-closed paths)."
  filter      = "${local.pep_filter} AND jsonPayload.mandate_error:*"
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

resource "google_logging_metric" "verifier_runs" {
  name        = "mandate_verifier_runs"
  description = "Audit verifier runs that wrote a result line (INFO or ERROR)."
  filter      = "${local.verifier_log} AND jsonPayload.mandate_verifier:*"
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

resource "google_logging_metric" "verifier_failures" {
  name        = "mandate_verifier_failures"
  description = "Audit verifier runs that found a forged, unsigned, edited or incomplete run."
  filter      = "${local.verifier_log} AND jsonPayload.mandate_verifier:* AND severity=ERROR"
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# ---- alerts (email) -----------------------------------------------------------------------------------------------
resource "google_monitoring_notification_channel" "email" {
  display_name = "Mandate alerts (email)"
  type         = "email"
  labels = {
    email_address = var.alert_email
  }
  depends_on = [google_project_service.apis]
}

resource "google_monitoring_alert_policy" "audit_verification_failed" {
  display_name = "Mandate: forged, unsigned or broken audit event"
  documentation {
    content   = "The audit verifier found a run whose events do not verify. Read the verifier's log line (job mandate-verifier) for run IDs, then follow docs/runbooks/audit-integrity-incident.md."
    mime_type = "text/markdown"
  }
  combiner = "OR"
  conditions {
    display_name = "verifier reported a failure"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.verifier_failures.name}\" AND resource.type=\"cloud_run_job\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        # 30 minutes, the verifier's look-back window: one bad run is re-reported by several 15-minute passes, and a
        # shorter period closed the incident between passes and sent one email per pass (drill, 2026-12-04).
        alignment_period   = "1800s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }
  notification_channels = [google_monitoring_notification_channel.email.id]
  alert_strategy {
    auto_close = "86400s"
  }
}

resource "google_monitoring_alert_policy" "verifier_silent" {
  display_name = "Mandate: audit verifier has not run for 45 minutes"
  documentation {
    content   = "No verifier result for 45 minutes (it runs every 15). The audit trail is unchecked. Check Cloud Scheduler job mandate-verifier-every-15-min and Cloud Run job mandate-verifier."
    mime_type = "text/markdown"
  }
  combiner = "OR"
  conditions {
    display_name = "no verifier result line"
    condition_absent {
      filter   = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.verifier_runs.name}\" AND resource.type=\"cloud_run_job\""
      duration = "2700s"
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }
  notification_channels = [google_monitoring_notification_channel.email.id]
  alert_strategy {
    auto_close = "86400s"
  }
}

resource "google_monitoring_alert_policy" "pep_errors" {
  display_name = "Mandate: PEP could not read state or store an audit event"
  documentation {
    content   = "The PEP refused calls because Firestore was unreachable, or an allowed call may have run without an audit record. See the PEP log lines with mandate_error."
    mime_type = "text/markdown"
  }
  combiner = "OR"
  conditions {
    display_name = "PEP error lines"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.pep_errors.name}\" AND resource.type=\"cloud_run_revision\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }
  notification_channels = [google_monitoring_notification_channel.email.id]
  alert_strategy {
    auto_close = "86400s"
  }
}

resource "google_monitoring_alert_policy" "denial_spike" {
  display_name = "Mandate: spike in denied calls"
  documentation {
    content   = "More than 20 denied calls in 5 minutes. Group by reason on the dashboard: a spike of one reason can be an attack or a broken release."
    mime_type = "text/markdown"
  }
  combiner = "OR"
  conditions {
    display_name = "denials above 20 per 5 minutes"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.pep_calls.name}\" AND resource.type=\"cloud_run_revision\" AND metric.labels.decision=\"deny\""
      comparison      = "COMPARISON_GT"
      threshold_value = 20
      duration        = "0s"
      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }
  notification_channels = [google_monitoring_notification_channel.email.id]
  alert_strategy {
    auto_close = "86400s"
  }
}

resource "google_monitoring_alert_policy" "pep_5xx" {
  display_name = "Mandate: PEP server errors"
  documentation {
    content   = "More than 5 server errors (5xx) from the PEP in 5 minutes. The release pipeline rolls back a bad release at deploy time; this catches later problems (Firestore, estate)."
    mime_type = "text/markdown"
  }
  combiner = "OR"
  conditions {
    display_name = "PEP 5xx above 5 per 5 minutes"
    condition_threshold {
      filter          = "metric.type=\"run.googleapis.com/request_count\" AND resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"mandate-pep\" AND metric.labels.response_code_class=\"5xx\""
      comparison      = "COMPARISON_GT"
      threshold_value = 5
      duration        = "0s"
      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }
  notification_channels = [google_monitoring_notification_channel.email.id]
  alert_strategy {
    auto_close = "86400s"
  }
}

# ---- dashboard -----------------------------------------------------------------------------------------------------
resource "google_monitoring_dashboard" "mandate" {
  dashboard_json = jsonencode({
    displayName = "Mandate: operations"
    mosaicLayout = {
      columns = 12
      tiles = [
        {
          width = 6, height = 4,
          widget = {
            title = "PEP decisions per 5 minutes, by decision"
            xyChart = {
              dataSets = [{
                plotType = "STACKED_BAR"
                timeSeriesQuery = { timeSeriesFilter = {
                  filter      = "metric.type=\"logging.googleapis.com/user/mandate_pep_calls\" resource.type=\"cloud_run_revision\""
                  aggregation = { alignmentPeriod = "300s", perSeriesAligner = "ALIGN_SUM", crossSeriesReducer = "REDUCE_SUM", groupByFields = ["metric.label.decision"] }
                } }
              }]
            }
          }
        },
        {
          xPos = 6, width = 6, height = 4,
          widget = {
            title = "Denied calls per 5 minutes, by reason"
            xyChart = {
              dataSets = [{
                plotType = "STACKED_BAR"
                timeSeriesQuery = { timeSeriesFilter = {
                  filter      = "metric.type=\"logging.googleapis.com/user/mandate_pep_calls\" resource.type=\"cloud_run_revision\" metric.label.decision=\"deny\""
                  aggregation = { alignmentPeriod = "300s", perSeriesAligner = "ALIGN_SUM", crossSeriesReducer = "REDUCE_SUM", groupByFields = ["metric.label.reason"] }
                } }
              }]
            }
          }
        },
        {
          yPos = 4, width = 6, height = 4,
          widget = {
            title = "PEP request latency (95th percentile, ms)"
            xyChart = {
              dataSets = [{
                plotType = "LINE"
                timeSeriesQuery = { timeSeriesFilter = {
                  filter      = "metric.type=\"run.googleapis.com/request_latencies\" resource.type=\"cloud_run_revision\" resource.label.service_name=\"mandate-pep\""
                  aggregation = { alignmentPeriod = "300s", perSeriesAligner = "ALIGN_PERCENTILE_95", crossSeriesReducer = "REDUCE_MAX" }
                } }
              }]
            }
          }
        },
        {
          xPos = 6, yPos = 4, width = 6, height = 4,
          widget = {
            title = "Requests by response class (PEP and estate)"
            xyChart = {
              dataSets = [{
                plotType = "STACKED_BAR"
                timeSeriesQuery = { timeSeriesFilter = {
                  filter      = "metric.type=\"run.googleapis.com/request_count\" resource.type=\"cloud_run_revision\" resource.label.service_name=monitoring.regex.full_match(\"mandate-.*\")"
                  aggregation = { alignmentPeriod = "300s", perSeriesAligner = "ALIGN_SUM", crossSeriesReducer = "REDUCE_SUM", groupByFields = ["resource.label.service_name", "metric.label.response_code_class"] }
                } }
              }]
            }
          }
        },
        {
          yPos = 8, width = 6, height = 4,
          widget = {
            title = "Audit verifier: runs and failures per hour"
            xyChart = {
              dataSets = [
                {
                  plotType = "STACKED_BAR"
                  legendTemplate = "runs"
                  timeSeriesQuery = { timeSeriesFilter = {
                    filter      = "metric.type=\"logging.googleapis.com/user/mandate_verifier_runs\" resource.type=\"cloud_run_job\""
                    aggregation = { alignmentPeriod = "3600s", perSeriesAligner = "ALIGN_SUM", crossSeriesReducer = "REDUCE_SUM" }
                  } }
                },
                {
                  plotType = "STACKED_BAR"
                  legendTemplate = "failures"
                  timeSeriesQuery = { timeSeriesFilter = {
                    filter      = "metric.type=\"logging.googleapis.com/user/mandate_verifier_failures\" resource.type=\"cloud_run_job\""
                    aggregation = { alignmentPeriod = "3600s", perSeriesAligner = "ALIGN_SUM", crossSeriesReducer = "REDUCE_SUM" }
                  } }
                }
              ]
            }
          }
        },
        {
          xPos = 6, yPos = 8, width = 6, height = 4,
          widget = {
            title = "PEP errors (state unreadable or audit event not stored)"
            xyChart = {
              dataSets = [{
                plotType = "STACKED_BAR"
                timeSeriesQuery = { timeSeriesFilter = {
                  filter      = "metric.type=\"logging.googleapis.com/user/mandate_pep_errors\" resource.type=\"cloud_run_revision\""
                  aggregation = { alignmentPeriod = "300s", perSeriesAligner = "ALIGN_SUM", crossSeriesReducer = "REDUCE_SUM" }
                } }
              }]
            }
          }
        }
      ]
    }
  })
  depends_on = [google_logging_metric.pep_calls, google_logging_metric.pep_errors,
  google_logging_metric.verifier_runs, google_logging_metric.verifier_failures]
}
