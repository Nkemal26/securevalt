# SecureVault — Administrator Guide

## 1. Organizational Governance & Multi-Tenant Isolation
- Organization Owners create departments, configure storage quotas, toggle tenant-isolated deduplication, enforce mandatory member MFA (`require_mfa_for_members`), and invite employees under least-privilege RBAC roles (`organization_admin`, `backup_admin`, `security_admin`, `auditor`, `individual_user`).
- Every organization's data is isolated both at the FastAPI authorization layer and inside PostgreSQL via `FORCE ROW LEVEL SECURITY`.

## 2. Security Operations Center (SOC) & Ransomware Response
1. Monitor `/soc` for AI behavioral threat detections (Isolation Forest + Random Forest + deterministic rules).
2. On suspected or confirmed ransomware bursts, SecureVault automatically preserves the latest clean Recovery Point and pauses running backup jobs without deleting any files.
3. Security Administrators review evidence, add investigation notes, explicitly approve endpoint isolation (`Approve Device Isolation`), and restore clean data from preserved Recovery Points.

## 3. Tamper-Evident Audit Verification
- Navigate to **SOC & AI (`/soc`)** and click **Verify Hash Chain & Signatures** (`POST /api/v1/audit/verify`) to cryptographically verify every `audit_logs` hash chain link and Ed25519 signature.
- Periodically click **Anchor External Checkpoint** (`POST /api/v1/audit/checkpoint`) to anchor signed ledger heads externally.

## 4. Platform Super Admin Boundaries
- Platform Super Admins (`platform_role = 'platform_super_admin'`) can list platform accounts and suspend/unsuspend compromised accounts (`POST /api/v1/admin/users/{id}/suspend`), which immediately revokes all active sessions.
- Platform Super Admins **never** receive cryptographic access to customer plaintext files or DEKs.
