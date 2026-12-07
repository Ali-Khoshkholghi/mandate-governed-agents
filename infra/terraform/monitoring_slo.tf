# Service level objectives (see docs/slos.md). Two are measured by Cloud Monitoring from Cloud Run's own request
# metrics: PEP availability and PEP latency. The audit-integrity and verifier-freshness objectives are watched by the
# alert policies in monitoring.tf (they are log-based, so they are not request SLOs).

locals {
  pep_requests = "metric.type=\"run.googleapis.com/request_count\" AND resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"mandate-pep\""
}

resource "google_monitoring_custom_service" "pep" {
  service_id   = "mandate-pep"
  display_name = "Mandate PEP (policy enforcement point)"
  depends_on   = [google_project_service.apis]
}

# SLO 1: availability. 99.5% of PEP requests are not server errors, over 28 days (about 3.4 hours of budget per 28 days).
resource "google_monitoring_slo" "pep_availability" {
  service             = google_monitoring_custom_service.pep.service_id
  slo_id              = "pep-availability"
  display_name        = "PEP availability: 99.5% of requests are not 5xx (28 days)"
  goal                = 0.995
  rolling_period_days = 28
  request_based_sli {
    good_total_ratio {
      good_service_filter  = "${local.pep_requests} AND metric.labels.response_code_class!=\"5xx\""
      total_service_filter = local.pep_requests
    }
  }
}

# SLO 2: latency. 95% of PEP requests finish within 1 second, over 28 days (measured median is about 0.3 s).
resource "google_monitoring_slo" "pep_latency" {
  service             = google_monitoring_custom_service.pep.service_id
  slo_id              = "pep-latency"
  display_name        = "PEP latency: 95% of requests under 1 s (28 days)"
  goal                = 0.95
  rolling_period_days = 28
  request_based_sli {
    distribution_cut {
      distribution_filter = "metric.type=\"run.googleapis.com/request_latencies\" AND resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"mandate-pep\""
      range {
        max = 1000
      }
    }
  }
}

# Burn-rate alerts: the budget is being used 10 times faster than allowed for the last hour (fast) and 2 times faster for the
# last 6 hours (slow). With little traffic one error can trip the fast alert; that is acceptable for a service that
# should have almost no errors.
resource "google_monitoring_alert_policy" "slo_burn" {
  for_each = {
    availability = google_monitoring_slo.pep_availability.name
    latency      = google_monitoring_slo.pep_latency.name
  }
  display_name = "Mandate: PEP ${each.key} SLO burning fast"
  documentation {
    content   = "The error budget of the PEP ${each.key} SLO is being used too fast (10x over 1 hour, or 2x over 6 hours). See docs/slos.md for the objective and the response."
    mime_type = "text/markdown"
  }
  combiner = "OR"
  conditions {
    display_name = "Burn rate above 10 over 1 hour"
    condition_threshold {
      filter          = "select_slo_burn_rate(\"${each.value}\", \"3600s\")"
      comparison      = "COMPARISON_GT"
      threshold_value = 10
      duration        = "0s"
    }
  }
  conditions {
    display_name = "Burn rate above 2 over 6 hours"
    condition_threshold {
      filter          = "select_slo_burn_rate(\"${each.value}\", \"21600s\")"
      comparison      = "COMPARISON_GT"
      threshold_value = 2
      duration        = "0s"
    }
  }
  notification_channels = [google_monitoring_notification_channel.email.id]
  alert_strategy {
    auto_close = "86400s"
  }
}
