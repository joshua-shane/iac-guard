# Deliberately insecure S3 + IAM example for iac-guard demos.
resource "aws_s3_bucket" "logs" {
  bucket = "acme-app-logs"
  acl    = "public-read"
}

resource "aws_s3_bucket_policy" "public" {
  bucket = aws_s3_bucket.logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "*"
        Resource  = aws_s3_bucket.logs.arn
      }
    ]
  })
}

resource "aws_iam_policy" "admin_shortcut" {
  name   = "admin-shortcut"
  policy = <<-EOT
    {
      "Version": "2012-10-17",
      "Statement": [
        { "Effect": "Allow", "Action": "*", "Resource": "*" }
      ]
    }
  EOT
}

resource "aws_iam_role_policy" "inline" {
  name = "inline-wide"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = ["*"], Resource = ["*"] }]
  })
}

resource "aws_iam_role" "app" {
  name = "app-role"
}
