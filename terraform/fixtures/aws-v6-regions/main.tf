# AWS provider v6 adds a per-resource `region` argument, so a resource can
# leave the provider's region without an aliased provider. This fixture checks
# that the regions bundle reads it.
#
# Regenerate plan.json with `make fixtures`. The provider uses mock
# credentials and skips all API calls, so planning works offline.

terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.16"
    }
  }
}

provider "aws" {
  region = "eu-west-1"

  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true

  default_tags {
    tags = {
      app = "fixture"
      env = "production"
    }
  }
}

# Inherits eu-west-1: allowed.
resource "aws_s3_bucket" "home" {
  bucket = "fixture-home"
}

# Global service in us-east-1: allowed.
resource "aws_acm_certificate" "cdn" {
  region            = "us-east-1"
  domain_name       = "fixture.example.org"
  validation_method = "DNS"
}

# Regional resource outside the allowlist.
resource "aws_s3_bucket" "elsewhere" {
  region = "us-west-2"
  bucket = "fixture-elsewhere"
}
