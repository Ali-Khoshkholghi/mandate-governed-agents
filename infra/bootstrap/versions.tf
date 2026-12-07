terraform {
  required_version = ">= 1.7"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }

  # Separate state from the main stack: this stack is applied by a human, never by the pipeline.
  backend "gcs" {
    bucket = "your-project-id-tfstate"
    prefix = "terraform/bootstrap"
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
