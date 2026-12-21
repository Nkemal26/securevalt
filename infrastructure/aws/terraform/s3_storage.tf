# ==============================================================================
# AWS KMS Key — Infrastructure Encryption ONLY (NEVER used for Customer DEKs)
# ==============================================================================
resource "aws_kms_key" "infra" {
  description             = "SecureVault ${var.environment} infrastructure encryption (RDS, Secrets, S3 SSE, CloudTrail — NEVER Customer DEKs)"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_kms_alias" "infra" {
  name          = "alias/securevault-${var.environment}-infra"
  target_key_id = aws_kms_key.infra.key_id
}

# ==============================================================================
# Primary Encrypted Chunk Bucket (Versioning + Optional Object Lock + Lifecycle)
# ==============================================================================
resource "aws_s3_bucket" "primary_vault" {
  bucket              = "${var.bucket_name_prefix}-${var.environment}-primary"
  object_lock_enabled = var.enable_object_lock
}

resource "aws_s3_bucket_public_access_block" "primary_vault" {
  bucket                  = aws_s3_bucket.primary_vault.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "primary_vault" {
  bucket = aws_s3_bucket.primary_vault.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "primary_vault" {
  bucket = aws_s3_bucket.primary_vault.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.infra.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_object_lock_configuration" "primary_vault" {
  count  = var.enable_object_lock ? 1 : 0
  bucket = aws_s3_bucket.primary_vault.id

  rule {
    default_retention {
      mode = var.object_lock_mode
      days = var.object_lock_days
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "primary_vault" {
  bucket = aws_s3_bucket.primary_vault.id

  rule {
    id     = "abort-incomplete-multipart"
    status = "Enabled"
    abort_incomplete_multipart_upload {
      days_after_initiation = 3
    }
  }

  rule {
    id     = "tier-noncurrent-versions"
    status = "Enabled"
    noncurrent_version_transition {
      noncurrent_days = 30
      storage_class   = "STANDARD_IA"
    }
    noncurrent_version_transition {
      noncurrent_days = 90
      storage_class   = "GLACIER_IR"
    }
  }
}

# ==============================================================================
# Disaster Recovery Cross-Region Replica Bucket
# ==============================================================================
resource "aws_s3_bucket" "dr_replica" {
  provider            = aws.dr
  bucket              = "${var.bucket_name_prefix}-${var.environment}-dr-replica"
  object_lock_enabled = var.enable_object_lock
}

resource "aws_s3_bucket_public_access_block" "dr_replica" {
  provider                = aws.dr
  bucket                  = aws_s3_bucket.dr_replica.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "dr_replica" {
  provider = aws.dr
  bucket   = aws_s3_bucket.dr_replica.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_iam_role" "s3_replication" {
  name = "securevault-${var.environment}-s3-crr-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "s3.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "s3_replication" {
  role = aws_iam_role.s3_replication.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetReplicationConfiguration", "s3:ListBucket"]
        Resource = [aws_s3_bucket.primary_vault.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl", "s3:GetObjectVersionTagging"]
        Resource = ["${aws_s3_bucket.primary_vault.arn}/*"]
      },
      {
        Effect   = "Allow"
        Action   = ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"]
        Resource = ["${aws_s3_bucket.dr_replica.arn}/*"]
      }
    ]
  })
}

resource "aws_s3_bucket_replication_configuration" "primary_to_dr" {
  depends_on = [
    aws_s3_bucket_versioning.primary_vault,
    aws_s3_bucket_versioning.dr_replica,
  ]
  role   = aws_iam_role.s3_replication.arn
  bucket = aws_s3_bucket.primary_vault.id

  rule {
    id     = "replicate-encrypted-chunks-to-dr"
    status = "Enabled"
    filter {
      prefix = "tenants/"
    }
    destination {
      bucket        = aws_s3_bucket.dr_replica.arn
      storage_class = "STANDARD_IA"
    }
  }
}

# ==============================================================================
# Tamper-Evident Audit Checkpoint Anchor Bucket
# ==============================================================================
resource "aws_s3_bucket" "audit_checkpoints" {
  bucket              = "${var.bucket_name_prefix}-${var.environment}-audit-checkpoints"
  object_lock_enabled = var.enable_object_lock
}

resource "aws_s3_bucket_public_access_block" "audit_checkpoints" {
  bucket                  = aws_s3_bucket.audit_checkpoints.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "audit_checkpoints" {
  bucket = aws_s3_bucket.audit_checkpoints.id
  versioning_configuration {
    status = "Enabled"
  }
}
