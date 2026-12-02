terraform {
  required_version = ">= 1.5.0"

  backend "s3" {
    key            = "prod/enterprise-cspm.tfstate"
    region         = "ap-south-1"
    dynamodb_table = "enterprise-cspm-tfstate-lock"
    encrypt        = true
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = var.project_name
      Environment = "Production"
      ManagedBy   = "Terraform"
      Component   = "Enterprise-CSPM"
    }
  }
}
