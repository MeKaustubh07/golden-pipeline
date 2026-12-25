# Breaks one rule per resource. CI fails if the policies let any of them through.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region                      = "ap-southeast-2"
  access_key                  = "example"
  secret_key                  = "example"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
}

resource "aws_s3_bucket" "open" { # STORAGE-1, ENCRYPT-1
  bucket_prefix = "open-"
}

resource "aws_s3_bucket_acl" "open" { # STORAGE-2
  bucket = aws_s3_bucket.open.id
  acl    = "public-read"
}

resource "aws_db_instance" "exposed" { # ENCRYPT-2, NETWORK-1
  identifier                  = "exposed"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "owner"
  manage_master_user_password = true
  publicly_accessible         = true
  skip_final_snapshot         = true
}

resource "aws_security_group" "ssh" { # NETWORK-2
  name_prefix = "ssh-"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "admin" { # ACCESS-1
  name_prefix = "admin-"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
