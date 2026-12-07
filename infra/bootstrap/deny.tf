# Decision D11: agent identities may not write log entries, so only the PEP writes the audit trail.
# (Creating or changing a deny policy needs roles/iam.denyAdmin at organisation level.)
resource "google_iam_deny_policy" "agent_log_writes" {
  parent       = urlencode("cloudresourcemanager.googleapis.com/projects/${var.project_id}")
  name         = "deny-agent-log-writes"
  display_name = "Deny log writes from agent identities (decision D11)"

  rules {
    deny_rule {
      denied_principals  = ["principalSet://agents.global.org-${var.org_id}.system.id.goog/attribute.platformContainer/aiplatform/projects/${var.project_number}"]
      denied_permissions = ["logging.googleapis.com/logEntries.create"]
    }
  }
}
