variable "region" {
  description = "AWS region"
  type        = string
  default     = "eu-central-2"
}

variable "project" {
  description = "Name prefix for all resources"
  type        = string
  default     = "devnotes"
}

variable "vpc_id" {
  description = "VPC the application runs in"
  type        = string
}

variable "load_balancer_sg_id" {
  description = "Security group of the load balancer allowed to reach the app"
  type        = string
}

variable "access_log_bucket" {
  description = "Central bucket that receives S3 server access logs"
  type        = string
}

variable "github_repository" {
  description = "owner/repo allowed to assume the deployer role via OIDC"
  type        = string
  default     = "GilbertUzege/secure-cicd-devsecops"
}
