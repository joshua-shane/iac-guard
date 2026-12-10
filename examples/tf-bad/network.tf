# Deliberately insecure network + compute example for iac-guard demos.
resource "aws_security_group" "edge" {
  name = "edge"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "rdp" {
  security_group_id = aws_security_group.edge.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 3389
  to_port           = 3389
  ip_protocol       = "tcp"
}

resource "aws_db_instance" "main" {
  identifier           = "main"
  instance_class       = "db.t3.micro"
  engine               = "postgres"
  publicly_accessible  = true
  storage_encrypted    = false
  skip_final_snapshot  = true
}

resource "aws_iam_account_password_policy" "weak" {
  minimum_password_length = 6
  require_numbers         = false
}

resource "null_resource" "bootstrap" {
  provisioner "local-exec" {
    command = "echo hello"
  }
}
