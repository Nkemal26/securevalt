# SecureVault — Intelligent Zero-Knowledge Cloud Backup, Cybersecurity & Disaster Recovery

SecureVault is a standalone, multi-tenant, **zero-knowledge** cloud backup, cybersecurity monitoring, and disaster recovery platform for **individuals** and **organizations**.

## Implemented Platform Modules (Phases 1–15)

- **Identity & Access Management**: Argon2id password hashing, email verification, JWT + rotating refresh tokens with reuse-detection family revocation, AES-256-GCM encrypted TOTP MFA, 10 single-use recovery codes, cryptographic WebAuthn/Passkey verification (`signCount` replay guard), sliding-window rate limiting, suspicious login risk scoring & brute-force lockout, session management, and Platform Super Admin account suspension.
- **Organizations & Multi-Tenancy**: Organizations, departments, hashed employee invitations, 7 canonical RBAC roles with PostgreSQL permission matrix, mandatory MFA policy, storage quotas, and database-enforced **PostgreSQL `FORCE ROW LEVEL SECURITY`**.
- **Zero-Knowledge Encryption Engine**: Client-side chunked **AES-256-GCM** encryption, Zstandard compression *before* encryption, unique 96-bit nonces, canonical AAD binding, SHA-256 Merkle roots, Argon2id + HKDF subkey separation, X25519/Ed25519 key envelopes, key rotation with anti-downgrade checks, and offline Recovery Key commitment verification.
- **Distributed Storage & AWS Cloud Integration**: Genuine `boto3` SigV4 AWS S3 service (presigned PUT/GET, multipart uploads, Versioning, Object Lock, HeadObject verification, honest `503` when unconfigured), plus modular Terraform AWS IaC (`S3 Primary + DR CRR + Audit Checkpoints + ECS Fargate + least-privilege IAM + KMS infra-only + SQS/SNS + WAFv2`).
- **Encrypted File Management & Deduplication**: Nested folders, immutable version history, tenant-isolated HMAC-SHA-256 deduplication, SHA-256 chunk integrity verification, Trash/Restore, storage optimization analytics, and browser Web Crypto File Manager.
- **Windows Desktop Backup Agent & Device Management**: Endpoint registration with Ed25519/X25519 keys, heartbeat monitoring, explicit authorized folder allowlists, isolation & revocation, plus Tauri 2 + restricted Rust backup agent core (`desktop/backup-agent/`).
- **Automated Backup Engine & Verified Recovery**: Retention & backup policies (`full`, `incremental`, `differential`), job retry, chunk-verified clean `RecoveryPoint` snapshots, ransomware preservation holds, and cryptographically verified point-in-time recovery.
- **AI Threat Detection, SOC, Tamper-Evident Audit & Notifications**: Trained `scikit-learn` Isolation Forest + Random Forest + deterministic behavioral rules (`sv-threat-v1.0`), safe automated containment (preserving clean recovery points & pausing active jobs), human-approved device isolation, hash-chained & Ed25519-signed `audit_logs` with external checkpoint anchoring, and in-app notifications.
- **Secure File Sharing & Analytics Reports**: X25519 encrypted recipient key envelopes, optional Argon2id share passwords, download limits, immediate revocation, Recharts analytics dashboard, and live CSV + binary PDF (`reportlab`) report exports.

## Complete Documentation Index (15/15 Required Documents)

1. [README.md](README.md)
2. [System Architecture](docs/architecture/SYSTEM_ARCHITECTURE.md)
3. [Database Design & ERD](docs/database/DATABASE_DESIGN.md)
4. [REST API Documentation](docs/architecture/API_DOCUMENTATION.md)
5. [Security Architecture](docs/security/SECURITY_ARCHITECTURE.md)
6. [Threat Model](docs/security/THREAT_MODEL.md)
7. [Zero-Knowledge Encryption Design](docs/security/ENCRYPTION_DESIGN.md)
8. [Key Management & Recovery Protocol](docs/security/KEY_MANAGEMENT.md)
9. [Backup & Recovery Architecture](docs/architecture/BACKUP_AND_RECOVERY.md)
10. [AI Threat Detection](docs/architecture/AI_THREAT_DETECTION.md)
11. [AWS Deployment & DR Guide](docs/deployment/AWS_DEPLOYMENT.md)
12. [Automated Testing Report](docs/testing/TESTING_REPORT.md)
13. [User Guide](docs/guides/USER_GUIDE.md)
14. [Administrator Guide](docs/guides/ADMINISTRATOR_GUIDE.md)
15. [Troubleshooting Guide](docs/guides/TROUBLESHOOTING.md)
16. **[Complete System Architecture & User Manual (PDF)](docs/guides/SecureVault_System_and_User_Manual.pdf)** (regenerable via `backend\.venv\Scripts\python.exe scripts\generate_manual_pdf.py`)

## Quick Start

### Docker Compose
```powershell
Copy-Item .env.example .env
docker compose up --build
docker compose exec backend alembic upgrade head
```

### Native Windows Verification (PostgreSQL 18 + Alembic + 26 Pytest Suites + Vite Build)
```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_tests_with_pg.ps1
```
