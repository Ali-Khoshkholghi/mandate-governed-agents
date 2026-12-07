# The two Cloud Run services. Terraform owns their configuration (identity, scaling, settings, secrets, who may
# call them). The container image is owned by the deployment pipeline: `ignore_changes` on the image means a
# new build is not undone by the next `terraform apply`.
locals {
  engine_principal = { for k, id in {
    orchestrator = var.orchestrator_engine_id
    change       = var.change_engine_id
    access       = var.access_engine_id
  } : k => "agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/${id}" }

  # Platform identity (as the PEP reads it from the caller's token) -> agent name(s).
  pep_caller_map = jsonencode({
    (var.harness_user)                               = "harness"
    ("spiffe://${local.engine_principal.orchestrator}") = ["orchestrator", "diagnostics", "comms"]
    ("spiffe://${local.engine_principal.change}")       = "change"
    ("spiffe://${local.engine_principal.access}")       = "access"
  })

  estate_caller_map = jsonencode({
    (var.harness_user)                 = "harness"
    (google_service_account.pep.email) = "pep"
  })

  estate_url = "https://mandate-estate-${var.project_number}.${var.region}.run.app"
}

resource "google_cloud_run_v2_service" "estate" {
  name     = "mandate-estate"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL" # callable only with an IAM-authorised identity (no public invoker)

  template {
    # Dedicated identity with no roles (it was the default compute account, which holds Editor).
    service_account                  = google_service_account.estate.email
    timeout                          = "300s"
    max_instance_request_concurrency = 80

    # The estate is an in-memory simulator: one instance (decision D14 limit).
    scaling {
      max_instance_count = 1
    }

    containers {
      image = var.estate_image
      resources {
        limits            = { cpu = "1000m", memory = "512Mi" }
        cpu_idle          = true
        startup_cpu_boost = true
      }
      env {
        name  = "MANDATE_CALLER_MAP"
        value = local.estate_caller_map
      }
    }
  }

  lifecycle {
    ignore_changes = [template[0].containers[0].image, template[0].labels, client, client_version, build_config, scaling]
  }

  depends_on = [google_project_service.apis]
}

resource "google_cloud_run_v2_service" "pep" {
  name     = "mandate-pep"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"

  template {
    service_account                  = google_service_account.pep.email
    timeout                          = "300s"
    max_instance_request_concurrency = 80

    # State is in Firestore (D14), so more than one PEP instance is now possible; kept at one until a
    # concurrency test says otherwise (the estate behind it is still one instance).
    scaling {
      max_instance_count = 1
    }

    containers {
      image = var.pep_image
      resources {
        limits            = { cpu = "1000m", memory = "512Mi" }
        cpu_idle          = true
        startup_cpu_boost = true
      }
      env {
        name  = "MANDATE_APP"
        value = "mandate.pep_service:app"
      }
      env {
        name  = "MANDATE_SERVE_PEP"
        value = "1"
      }
      env {
        name  = "MANDATE_PROFILE"
        value = "full"
      }
      env {
        name  = "MANDATE_STATE"
        value = "firestore"
      }
      env {
        name  = "MANDATE_ESTATE_URL"
        value = local.estate_url
      }
      env {
        name  = "MANDATE_CALLER_MAP"
        value = local.pep_caller_map
      }
      env {
        name = "MANDATE_TOKEN_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.token_key.secret_id
            version = var.token_key_version
          }
        }
      }
      dynamic "env" {
        for_each = var.token_key_prev_version == "" ? [] : [1]
        content {
          name = "MANDATE_TOKEN_KEY_PREV"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.token_key.secret_id
              version = var.token_key_prev_version
            }
          }
        }
      }
      env {
        name = "MANDATE_AUDIT_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.audit_key.secret_id
            version = var.audit_key_version
          }
        }
      }
      env {
        name  = "MANDATE_AUDIT_KEY_ID"
        value = var.audit_key_id
      }
    }
  }

  lifecycle {
    ignore_changes = [template[0].containers[0].image, template[0].labels, client, client_version, build_config, scaling]
  }

  depends_on = [google_project_service.apis, google_firestore_database.default]
}

# Who may call what (Cloud Run IAM; the first of the layers described in D9).
# Only the PEP may call the estate.
resource "google_cloud_run_v2_service_iam_member" "estate_invoker_pep" {
  name     = google_cloud_run_v2_service.estate.name
  location = var.region
  role     = "roles/run.invoker"
  member   = local.pep_member
}

# The three agent deployments may call the PEP, never the estate.
resource "google_cloud_run_v2_service_iam_member" "pep_invoker" {
  for_each = local.engine_principal
  name     = google_cloud_run_v2_service.pep.name
  location = var.region
  role     = "roles/run.invoker"
  member   = "principal://${each.value}"
}

# The release pipeline's smoke test may call /health on both services (an authorised identity can reach /health;
# every other route still checks the caller against the caller map, so this grants no access to tools).
resource "google_cloud_run_v2_service_iam_member" "ci_smoke_estate" {
  name     = google_cloud_run_v2_service.estate.name
  location = var.region
  role     = "roles/run.invoker"
  member   = "serviceAccount:mandate-ci-apply@${var.project_id}.iam.gserviceaccount.com"
}

resource "google_cloud_run_v2_service_iam_member" "ci_smoke_pep" {
  name     = google_cloud_run_v2_service.pep.name
  location = var.region
  role     = "roles/run.invoker"
  member   = "serviceAccount:mandate-ci-apply@${var.project_id}.iam.gserviceaccount.com"
}
