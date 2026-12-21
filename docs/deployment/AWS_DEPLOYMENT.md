# SecureVault — AWS Deployment, Security & Disaster Recovery Guide

---

## 1. Environments & Account Isolation

Maintain strictly separate AWS environments (`dev`, `staging`, `prod`) and an **independently protected AWS Disaster Recovery account** for production DR copies so compromise of primary production credentials cannot delete replicated recovery backups.

| Environment | Object Lock Default | Multi-AZ RDS | Cross-Region Replication |
|---|---|---|---|
| `dev` | `false` (avoids accidental irreversible Compliance locks) | Optional | Optional |
| `staging` | `GOVERNANCE` (7–14 days, tested deliberately) | Recommended | Enabled |
| `prod` | `COMPLIANCE` or `GOVERNANCE` (explicit retention schedule) | Mandatory | Mandatory (isolated DR AWS account) |

---

## 2. Supplying Real AWS Credentials Securely

1. **Production (ECS Fargate)**: Attach the Terraform-created least-privilege IAM Task Role (`ecs_task_role_arn`). **Never** place static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` into ECS definitions, frontend bundles, or Git.
2. **Local Development Testing**: Populate `.env` (gitignored) with an IAM user/STS temporary session restricted strictly to your `dev` bucket:
   ```dotenv
   AWS_REGION=us-east-1
   AWS_ACCESS_KEY_ID=<temporary-dev-key>
   AWS_SECRET_ACCESS_KEY=<temporary-dev-secret>
   AWS_S3_BUCKET=<your-dev-bucket>
   AWS_S3_DR_REPLICA_BUCKET=<your-dev-dr-bucket>
   AWS_S3_AUDIT_CHECKPOINT_BUCKET=<your-dev-audit-bucket>
   ```
3. **Live Verification**: Call `POST /api/v1/storage/aws/verify` (authenticated) to execute real `HeadBucket`, `GetBucketVersioning`, `GetObjectLockConfiguration`, `GetBucketReplication`, and `GetLifecycleConfiguration` checks.

---

## 3. Provisioning With Terraform

```bash
cd infrastructure/aws/terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your globally unique bucket_name_prefix and alert_email
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

---

## 4. Regional Disaster Recovery Runbook

If the primary AWS region (`us-east-1`) experiences a prolonged outage:
1. Verify latest RDS PostgreSQL cross-region snapshot and S3 DR Replica (`us-west-2`) replication lag via CloudWatch.
2. Promote the DR PostgreSQL replica in `us-west-2` and verify `alembic current` matches the last deployed migration.
3. Update `AWS_S3_BUCKET` to the DR replica bucket and deploy ECS Fargate tasks in `us-west-2` using independent DR credentials.
4. Run `POST /api/v1/storage/aws/verify` and restore a known test file to verify end-to-end AES-256-GCM decryption & SHA-256 integrity verification.

---

## 5. Estimated Monthly AWS Cost Baseline (Reference)

| Component | Dev Estimate | Production Small-Org Estimate |
|---|---|---|
| RDS PostgreSQL (`db.t4g.micro` / `db.t4g.medium` Multi-AZ) | ~\$15 | ~\$115 |
| ElastiCache Redis (`cache.t4g.micro`) | ~\$13 | ~\$28 |
| ECS Fargate (API + Celery Worker) | ~\$25 | ~\$85 |
| S3 Primary + CRR + Glacier IR (per 1 TB encrypted) | ~\$25 | ~\$45 |
| WAFv2 + KMS + Secrets Manager + CloudWatch/CloudTrail | ~\$15 | ~\$35 |
| **Total Estimate** | **~\$93/month** | **~\$308/month** |
