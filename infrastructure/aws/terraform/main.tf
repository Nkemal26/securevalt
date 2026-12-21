terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "SecureVault"
      Environment = var.environment
      ManagedBy   = "Terraform"
      Security    = "ZeroKnowledge"
    }
  }
}

provider "aws" {
  alias  = "dr"
  region = var.dr_region

  default_tags {
    tags = {
      Project     = "SecureVault"
      Environment = var.environment
      Role        = "DisasterRecovery"
      ManagedBy   = "Terraform"
    }
  }
}
