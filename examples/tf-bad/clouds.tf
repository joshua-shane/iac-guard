# Deliberately insecure GCP/Azure/vars example for iac-guard demos.
variable "db_password" {
  description = "RDS master password"
  type        = string
  default     = "hunter2-not-a-real-default"
}

provider "aws" {
  region = "us-east-1"
}

module "vpc" {
  source = "terraform-aws-modules/vpc/aws"
}

resource "google_storage_bucket" "public_data" {
  name = "acme-public-data"
}

resource "google_storage_bucket_iam_member" "open_to_world" {
  bucket = google_storage_bucket.public_data.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_compute_firewall" "allow_all" {
  name    = "allow-all"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"]
}

resource "azurerm_kubernetes_cluster" "prod" {
  name                = "prod-aks"
  location            = "eastus"
  resource_group_name = "acme-rg"
  dns_prefix          = "prod"

  default_node_pool {
    name       = "default"
    vm_size    = "Standard_D2_v2"
    node_count = 3
  }

  identity {
    type = "SystemAssigned"
  }
}
