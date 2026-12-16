# Deployment infrastructure for DevNotes (AWS).
# INTENTIONALLY INSECURE baseline - see docs/SECURITY-REPORT.md.

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

provider "aws" {
  region = var.region
}

# --- Release-artifact bucket -------------------------------------------------
resource "aws_s3_bucket" "artifacts" {
  bucket = "${var.project}-release-artifacts"
}

# FLAW: bucket is world-readable
resource "aws_s3_bucket_acl" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  acl    = "public-read"
}

# FLAW: public access block explicitly disabled
resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
# FLAW: no encryption, no versioning, no access logging

# --- Network -------------------------------------------------------------------
resource "aws_security_group" "app" {
  name        = "${var.project}-app"
  description = "DevNotes app"
  vpc_id      = var.vpc_id

  # FLAW: SSH open to the whole internet
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # FLAW: app port open to the world over plain HTTP
  ingress {
    from_port   = 5000
    to_port     = 5000
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# --- Pipeline identity (GitHub Actions -> AWS via OIDC) -------------------------
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

resource "aws_iam_role" "github_deployer" {
  name = "${var.project}-github-deployer"

  # FLAW: ANY repository on GitHub can assume this role (no sub/aud condition)
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
    }]
  })
}

# FLAW: pipeline identity is a full administrator
resource "aws_iam_role_policy" "github_deployer" {
  name = "deployer"
  role = aws_iam_role.github_deployer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}