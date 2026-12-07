# The two keys. Terraform manages the secret containers and who may read them, NOT the key values:
# a key written by Terraform would sit in the state file. Values are created and rotated outside Terraform.
resource "google_secret_manager_secret" "audit_key" {
  secret_id = "mandate-audit-key"
  replication {
    auto {}
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_secret_manager_secret" "token_key" {
  secret_id = "mandate-token-key"
  replication {
    auto {}
  }
  lifecycle {
    prevent_destroy = true
  }
}

# Audit key (signs audit events): only the PEP may read it (decision D11).
resource "google_secret_manager_secret_iam_member" "audit_key_pep" {
  secret_id = google_secret_manager_secret.audit_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = local.pep_member
}

# Token key (signs delegation tokens): the PEP verifies, the orchestrator mints (decision D9).
resource "google_secret_manager_secret_iam_member" "token_key_pep" {
  secret_id = google_secret_manager_secret.token_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = local.pep_member
}

resource "google_secret_manager_secret_iam_member" "token_key_orchestrator" {
  secret_id = google_secret_manager_secret.token_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = local.orchestrator_member
}
