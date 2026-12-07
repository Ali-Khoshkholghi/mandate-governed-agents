# The two values the GitHub workflows need.
output "workload_identity_provider" {
  value = google_iam_workload_identity_pool_provider.github.name
}

output "plan_service_account" {
  value = google_service_account.ci_plan.email
}

output "apply_service_account" {
  value = google_service_account.ci_apply.email
}
