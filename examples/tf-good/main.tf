# Compliant Terraform example: zero medium+ findings expected from iac-guard.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.7.1"
}

variable "db_password" {
  description = "RDS master password; supplied via TF_VAR_db_password"
  type        = string
  sensitive   = true
  # no literal default
}

resource "aws_s3_bucket" "data" {
  bucket = "acme-app-data"
  acl    = "private"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "aws:kms"
      }
    }
  }
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "InternalRead"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
        Condition = {
          StringNotEquals = { "aws:SourceVpc" = "vpc-0123456789abcdef0" }
        }
      }
    ]
  })
}

resource "aws_security_group" "app" {
  name = "app"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_db_instance" "main" {
  identifier          = "main"
  instance_class      = "db.t3.micro"
  engine              = "postgres"
  publicly_accessible = false
  storage_encrypted   = true
}

resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length      = 14
  require_symbols              = true
  require_numbers              = true
  require_uppercase_characters = true
  require_lowercase_characters = true
}

resource "google_storage_bucket" "private" {
  name = "acme-private"
}

resource "google_storage_bucket_iam_member" "reader" {
  bucket = google_storage_bucket.private.name
  role   = "roles/storage.objectViewer"
  member = "group:team@example.com"
}

resource "google_compute_firewall" "allow_internal" {
  name    = "allow-internal"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }

  source_ranges = ["10.128.0.0/9"]
}

resource "azurerm_kubernetes_cluster" "prod" {
  name                    = "prod-aks"
  location                = "eastus"
  resource_group_name     = "acme-rg"
  dns_prefix              = "prod"
  private_cluster_enabled = true

  default_node_pool {
    name       = "default"
    vm_size    = "Standard_D2_v2"
    node_count = 3
  }

  key_vault_secrets_provider {
    secret_rotation_enabled = true
  }

  identity {
    type = "SystemAssigned"
  }
}
