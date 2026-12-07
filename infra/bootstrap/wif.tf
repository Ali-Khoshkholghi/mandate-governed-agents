# Workload Identity Federation: GitHub Actions proves who it is with a short-lived OIDC token, and Google
# exchanges it for a short-lived credential. No service-account key exists anywhere.
resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "github"
  display_name              = "GitHub Actions"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-actions"
  display_name                       = "GitHub Actions OIDC"

  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
    # repository plus branch, so the apply identity can be tied to main only
    "attribute.repo_ref" = "assertion.repository + '/' + assertion.ref"
  }

  # Tokens from any other repository are rejected before any identity is considered.
  attribute_condition = "assertion.repository == '${var.github_repo}'"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}
