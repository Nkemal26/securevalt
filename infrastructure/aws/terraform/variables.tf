variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of dev, staging, or prod."
  }
}

variable "aws_region" {
  description = "Primary AWS region"
  type        = string
  default     = "us-east-1"
}

variable "dr_region" {
  description = "Secondary AWS region for Cross-Region Replication (DR)"
  type        = string
  default     = "us-west-2"
}

variable "bucket_name_prefix" {
  description = "Globally unique prefix for SecureVault S3 buckets"
  type        = string
}

variable "enable_object_lock" {
  description = "Enable S3 Object Lock on the primary encrypted backup bucket (deliberately default false in dev to prevent irreversible compliance locks during testing)"
  type        = bool
  default     = false
}

variable "object_lock_mode" {
  description = "Object Lock default retention mode (GOVERNANCE or COMPLIANCE)"
  type        = string
  default     = "GOVERNANCE"
}

variable "object_lock_days" {
  description = "Default Object Lock retention days when enable_object_lock is true"
  type        = number
  default     = 30
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class"
  type        = string
  default     = "db.t4g.medium"
}

variable "db_name" {
  type    = string
  default = "securevault"
}

variable "db_username" {
  type    = string
  default = "securevault_app"
}

variable "alert_email" {
  description = "Security/Operations SNS notification email"
  type        = string
}
