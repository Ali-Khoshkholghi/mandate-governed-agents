# The PEP's own service account (the only identity that may read the audit key and write Firestore state).
resource "google_service_account" "pep" {
  account_id   = "mandate-pep"
  display_name = "Mandate PEP"
}

locals {
  pep_member = "serviceAccount:${google_service_account.pep.email}"
  # The orchestrator deployment's agent identity (separate deployments get their own; see D2).
  orchestrator_member = "principal://agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/${var.orchestrator_engine_id}"
}

# A dedicated identity for the estate. Today it runs as the default compute service account, which holds the
# Editor role by default: far more than a simulator needs. It gets no project roles at all (it calls nothing
# outside its own service); the Cloud Run service is switched to it in stage 3.
resource "google_service_account" "estate" {
  account_id   = "mandate-estate"
  display_name = "Mandate estate (simulated company)"
}

# Project roles, least privilege. Additive bindings: Terraform adds or removes only these members.
# (roles/aiplatform.agentDefaultAccess for the agent principal set is granted by the platform itself and is
#  deliberately not managed here.)

# The PEP reads and writes its run state in Firestore (D14). Nothing else.
resource "google_project_iam_member" "pep_firestore" {
  project = var.project_id
  role    = "roles/datastore.user"
  member  = local.pep_member
}

# The orchestrator calls the Change and Access engines (D2).
resource "google_project_iam_member" "orchestrator_engines" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = local.orchestrator_member
}
