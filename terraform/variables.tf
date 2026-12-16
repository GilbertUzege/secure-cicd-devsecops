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