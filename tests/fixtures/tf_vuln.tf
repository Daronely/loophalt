# Vulnerable Terraform fixture — TF001..TF004 must each fire.
resource "aws_s3_bucket" "uploads" {
  bucket = "my-uploads"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  engine            = "postgres"
  storage_encrypted = false
}

resource "aws_iam_policy" "admin" {
  policy = <<JSON
{
  "Statement": [{
    "Action": "*",
    "Effect": "Allow",
    "Resource": "*"
  }]
}
JSON
}
