# Real-world-messy Terraform: nested modules, comments everywhere, heredocs,
# dynamic blocks, and unusual but valid formatting.
terraform {
  # comment between keys
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0" # trailing comment
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

module "nested" {
  source = "./modules/nested"

  tags = merge(
    { Env = "prod" }, # comment inside a function call
    { Team = "core" }
  )
}

locals {
  open_ports = [22, 80]
}

resource "aws_security_group" "mixed" {
  name = "mixed"

  # two ingress blocks with odd spacing/tabs
	ingress {
    from_port   = 443
    to_port     = 443
		protocol    = "tcp" # tabs inside the block
    cidr_blocks = ["10.0.0.0/8"]
  }

  dynamic "ingress" {
    for_each = [443]
    content {
      from_port = ingress.value
      to_port   = ingress.value
      protocol  = "tcp"
      cidr_blocks = ["10.0.0.0/8"]
    }
  }
}

resource "aws_iam_policy" "heredoc" {
  name = "heredoc-policy"
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{ "Effect": "Deny", "Action": "*", "Resource": "*" }]
    }
  EOF
}
