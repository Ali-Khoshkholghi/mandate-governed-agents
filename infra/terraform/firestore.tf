# The PEP's durable state (decision D14). Delete protection on, and prevent_destroy, so the audit chain head
# and hand-off records cannot be removed by a stray `terraform destroy`.
resource "google_firestore_database" "default" {
  name                    = "(default)"
  location_id             = var.region
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_ENABLED"

  depends_on = [google_project_service.apis]

  lifecycle {
    prevent_destroy = true
  }
}
