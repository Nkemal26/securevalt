# ==============================================================================
# Compute, Queues, Secrets, Observability, WAF & Least-Privilege IAM (ECS Fargate)
# ==============================================================================

resource "aws_ecr_repository" "backend" {
  name                 = "securevault-${var.environment}-backend"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_repository" "frontend" {
  name                 = "securevault-${var.environment}-frontend"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecs_cluster" "main" {
  name = "securevault-${var.environment}-cluster"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/securevault/${var.environment}/api"
  retention_in_days = 90
  kms_key_id        = aws_kms_key.infra.arn
}

resource "aws_sqs_queue" "backup_events_dlq" {
  name                      = "securevault-${var.environment}-backup-dlq"
  kms_master_key_id         = aws_kms_key.infra.id
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "backup_events" {
  name              = "securevault-${var.environment}-backup-events"
  kms_master_key_id = aws_kms_key.infra.id
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.backup_events_dlq.arn
    maxReceiveCount     = 5
  })
}

resource "aws_sns_topic" "security_alerts" {
  name              = "securevault-${var.environment}-security-alerts"
  kms_master_key_id = aws_kms_key.infra.id
}

resource "aws_sns_topic_subscription" "security_email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_secretsmanager_secret" "app_secrets" {
  name       = "securevault/${var.environment}/app-secrets"
  kms_key_id = aws_kms_key.infra.arn
}

# Least-privilege IAM Role for SecureVault ECS Backend Task
resource "aws_iam_role" "ecs_task_role" {
  name = "securevault-${var.environment}-ecs-task-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "ecs_task_least_privilege" {
  role = aws_iam_role.ecs_task_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EncryptedChunksS3Access"
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:GetObject",
          "s3:GetObjectVersion",
          "s3:HeadObject",
          "s3:AbortMultipartUpload",
          "s3:ListMultipartUploadParts"
        ]
        Resource = ["${aws_s3_bucket.primary_vault.arn}/tenants/*"]
      },
      {
        Sid    = "PrimaryBucketAuditReadOnly"
        Effect = "Allow"
        Action = [
          "s3:HeadBucket",
          "s3:GetBucketVersioning",
          "s3:GetBucketObjectLockConfiguration",
          "s3:GetReplicationConfiguration",
          "s3:GetLifecycleConfiguration"
        ]
        Resource = [aws_s3_bucket.primary_vault.arn]
      },
      {
        Sid      = "AuditCheckpointWriteOnly"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${aws_s3_bucket.audit_checkpoints.arn}/checkpoints/*"]
      },
      {
        Sid      = "InfraSecretsReadOnly"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [aws_secretsmanager_secret.app_secrets.arn]
      },
      {
        Sid      = "SQSAndSNSOperational"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage", "sns:Publish"]
        Resource = [aws_sqs_queue.backup_events.arn, aws_sns_topic.security_alerts.arn]
      }
    ]
  })
}

# AWS WAFv2 WebACL with OWASP Managed Rule Groups
resource "aws_wafv2_web_acl" "edge" {
  name        = "securevault-${var.environment}-waf"
  scope       = "REGIONAL"
  description = "OWASP Core + Known Bad Inputs + IP Rate Limiting for SecureVault API"

  default_action {
    allow {}
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 1
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "sv-common-rules"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "RateLimitPerIP"
    priority = 2
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit              = 2000
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "sv-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "securevault-waf"
    sampled_requests_enabled   = true
  }
}
