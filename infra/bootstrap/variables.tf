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
  type    = string
  default = "ORG_ID"
}

variable "github_repo" {
  description = "The only repository whose GitHub Actions runs may use the pipeline identities."
  type        = string
  default     = "OWNER/REPO"
}

variable "state_bucket" {
  type    = string
  default = "your-project-id-tfstate"
}
