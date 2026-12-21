output "primary_vault_bucket" {
  value = aws_s3_bucket.primary_vault.bucket
}

output "dr_replica_bucket" {
  value = aws_s3_bucket.dr_replica.bucket
}

output "audit_checkpoint_bucket" {
  value = aws_s3_bucket.audit_checkpoints.bucket
}

output "ecs_cluster_name" {
  value = aws_ecs_cluster.main.name
}

output "ecs_task_role_arn" {
  value = aws_iam_role.ecs_task_role.arn
}

output "infra_kms_key_arn" {
  value = aws_kms_key.infra.arn
}

output "security_alerts_sns_arn" {
  value = aws_sns_topic.security_alerts.arn
}
