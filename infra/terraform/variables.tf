variable "project_id" {
  type    = string
  default = "your-project-id"
}

variable "project_number" {
  type    = string
  default = "PROJECT_NUMBER"
}

variable "region" {
  type    = string
  default = "europe-west2"
}

variable "org_id" {
  description = "Organisation ID; part of every agent identity name."
  type        = string
  default     = "ORG_ID"
}

variable "orchestrator_engine_id" {
  description = "Reasoning engine hosting the orchestrator, Diagnostics and Comms. Engines are deployed by ADK, not Terraform."
  type        = string
  default     = "ORCHESTRATOR_ENGINE_ID"
}

variable "change_engine_id" {
  description = "Reasoning engine hosting the Change agent (deployed by ADK)."
  type        = string
  default     = "CHANGE_ENGINE_ID"
}

variable "access_engine_id" {
  description = "Reasoning engine hosting the Access agent (deployed by ADK)."
  type        = string
  default     = "ACCESS_ENGINE_ID"
}

variable "harness_user" {
  description = "The identity allowed to run the harness (reset, profile, audit). Ali's account for now; a CI service account later."
  type        = string
  default     = "alerts@example.com"
}

# Images are built and deployed by the pipeline, not by Terraform: these are only the starting point for a
# fresh environment, and changes to the running image are ignored (see lifecycle in cloudrun.tf).
variable "pep_image" {
  type    = string
  default = "europe-west2-docker.pkg.dev/your-project-id/cloud-run-source-deploy/mandate-pep@sha256:a2d643522fc3ca1a7471787aabc9d5293f97e70adbbabdd571e7cff135d50d1e"
}

variable "estate_image" {
  type    = string
  default = "europe-west2-docker.pkg.dev/your-project-id/cloud-run-source-deploy/mandate-estate@sha256:ed9a5a59f1e318fabefa61f158a659c0e25f596e36c464a50afdd5aece8e72af"
}

# Key rotation (runbook: docs/runbooks/key-rotation.md). Defaults keep the current behaviour; a rotation pins versions.
variable "audit_key_version" {
  description = "Secret Manager version of mandate-audit-key the PEP signs with; \"latest\" until the first rotation."
  type        = string
  default     = "2"
}

variable "audit_key_id" {
  description = "key_id written into every audit event. Convention: audit-v<N> where N is the secret version in use."
  type        = string
  default     = "audit-v2"
}

variable "token_key_version" {
  description = "Secret Manager version of mandate-token-key the PEP accepts as the current key. Pinned, never latest (see docs/runbooks/key-rotation.md, step B0)."
  type        = string
  default     = "2"
}

variable "token_key_prev_version" {
  description = "Previous token key version, accepted during a rotation overlap (at least 20 minutes). Empty = none."
  type        = string
  default     = ""
}

# Monitoring (decision D18)
variable "alert_email" {
  description = "Where alerts are emailed."
  type        = string
  default     = "alerts@example.com"
}

variable "verifier_image" {
  description = "Starting image of the audit verifier job; the release workflow keeps it on the current build (see lifecycle)."
  type        = string
  default     = "europe-west2-docker.pkg.dev/your-project-id/cloud-run-source-deploy/mandate:b8ffd02eae38e3bba4b60feb03c0ca64b3f5d8b9"
}
