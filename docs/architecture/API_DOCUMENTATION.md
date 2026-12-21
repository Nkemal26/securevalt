# SecureVault — REST API Documentation

> **Base Prefix**: `/api/v1`  
> **Interactive OpenAPI Docs**: `/api/docs` (Swagger UI), `/api/redoc` (ReDoc), `/api/openapi.json`  
> **Authentication**: `Authorization: Bearer <access_token>` (short-lived JWT validated against active unrevoked `user_sessions` row in PostgreSQL)

---

## 1. System Health & Metadata (Phase 1)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/health` | Public | API liveness probe |
| `GET` | `/api/v1/health/system` | Public | Live PostgreSQL, Alembic revision, Redis, AWS S3 readiness & zero-knowledge posture |
| `GET` | `/api/v1/system/settings/public` | Public | Reads non-sensitive platform protocol metadata from PostgreSQL `system_settings` |

---

## 2. Authentication, MFA, WebAuthn & Sessions (Phase 2)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/register` | Public (rate-limited) | Register individual/org account (Argon2id hash + hashed email verification token) |
| `POST` | `/api/v1/auth/verify-email` | Public | Verify single-use email verification token |
| `POST` | `/api/v1/auth/login` | Public (rate-limited) | Authenticate user; enforces lockout & suspicious-login risk scoring; returns tokens or `mfa_challenge_token` |
| `POST` | `/api/v1/auth/mfa/verify` | MFA Challenge (rate-limited) | Complete login using TOTP code or single-use recovery code |
| `POST` | `/api/v1/auth/refresh` | Refresh Token (rate-limited) | Rotate refresh token; detects replay attacks and revokes full token family |
| `POST` | `/api/v1/auth/logout` | Bearer | Revoke current session immediately |
| `POST` | `/api/v1/auth/logout-all` | Bearer | Revoke all active sessions for current user |
| `GET` | `/api/v1/auth/sessions` | Bearer | List user's active & recent sessions |
| `DELETE` | `/api/v1/auth/sessions/{session_id}` | Bearer | Revoke a specific session |
| `POST` | `/api/v1/auth/mfa/totp/setup` | Bearer | Initialize TOTP authenticator (seed encrypted AES-256-GCM at rest) |
| `POST` | `/api/v1/auth/mfa/totp/verify-setup` | Bearer | Confirm TOTP code, activate MFA, and generate 10 single-use recovery codes |
| `POST` | `/api/v1/auth/mfa/recovery-codes/regenerate` | Bearer | Replace recovery codes (stored as salted SHA-256 hashes) |
| `POST` | `/api/v1/auth/mfa/webauthn/register/options` | Bearer | Issue 5-minute single-use FIDO2/WebAuthn registration challenge |
| `POST` | `/api/v1/auth/mfa/webauthn/register/verify` | Bearer | Register verified Passkey/WebAuthn public key (SPKI DER) |
| `POST` | `/api/v1/auth/mfa/webauthn/authenticate/options` | MFA Challenge (rate-limited) | Issue WebAuthn assertion challenge |
| `POST` | `/api/v1/auth/mfa/webauthn/authenticate/verify` | MFA Challenge (rate-limited) | Verify ECDSA P-256 / Ed25519 WebAuthn assertion & monotonic `signCount` |
| `GET` | `/api/v1/auth/mfa/methods` | Bearer | List enrolled MFA factors and remaining recovery code count |
| `DELETE` | `/api/v1/auth/mfa/methods/{method_id}` | Bearer | Remove an MFA factor |
| `POST` | `/api/v1/auth/password-reset/request` | Public (rate-limited) | Issue single-use hashed password reset token |
| `POST` | `/api/v1/auth/password-reset/confirm` | Public (rate-limited) | Confirm password reset, update KDF metadata, revoke all active sessions |
| `POST` | `/api/v1/auth/change-password` | Bearer | Update password and revoke all other active sessions |

---

## 3. Users & Platform Administration (Phase 2)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/users/me` | Bearer | Get authenticated user profile |
| `PATCH` | `/api/v1/users/me` | Bearer | Update profile name and public Ed25519/X25519 keys |
| `GET` | `/api/v1/users/me/login-history` | Bearer | List authentication history with risk scores & suspicious flags |
| `GET` | `/api/v1/admin/users` | Platform Super Admin | List platform accounts |
| `POST` | `/api/v1/admin/users/{user_id}/suspend` | Platform Super Admin | Suspend user account & immediately revoke all active sessions |
| `POST` | `/api/v1/admin/users/{user_id}/unsuspend` | Platform Super Admin | Restore suspended account |

---

## 4. Organizations, Departments, Members & RBAC (Phase 3)

All organization endpoints enforce both FastAPI RBAC/ABAC checks and PostgreSQL `FORCE ROW LEVEL SECURITY` bound to transaction-local `app.current_tenant_id`.

| Method | Endpoint | Permission | Description |
|---|---|---|---|
| `POST` | `/api/v1/organizations` | Authenticated | Register a new organization (creator becomes `organization_owner`) |
| `GET` | `/api/v1/organizations` | Authenticated | List active organizations the caller belongs to |
| `GET` | `/api/v1/organizations/{org_id}` | Active Member | Get organization details, quota, and caller's permissions |
| `PATCH` | `/api/v1/organizations/{org_id}` | `orgs:manage` | Update organization name, quota, deduplication, MFA policy, or opt-in org recovery PK |
| `GET` | `/api/v1/organizations/{org_id}/roles` | Active Member | List roles and live PostgreSQL permission matrix |
| `POST` | `/api/v1/organizations/{org_id}/departments` | `orgs:manage` | Create RLS-isolated department |
| `GET` | `/api/v1/organizations/{org_id}/departments` | Active Member | List organization departments |
| `PATCH` | `/api/v1/organizations/{org_id}/departments/{dept_id}` | `orgs:manage` | Update department metadata or quota |
| `DELETE` | `/api/v1/organizations/{org_id}/departments/{dept_id}` | `orgs:manage` | Delete department |
| `POST` | `/api/v1/organizations/{org_id}/invitations` | `orgs:members_manage` | Invite member by email with hashed 7-day token, role, and optional department |
| `POST` | `/api/v1/organizations/invitations/accept` | Authenticated | Accept single-use invitation matching caller's email |
| `GET` | `/api/v1/organizations/{org_id}/members` | Active Member | List organization members and pending invitations |
| `PATCH` | `/api/v1/organizations/{org_id}/members/{member_id}` | `orgs:members_manage` | Update member role, department, or status (protects last owner) |
| `DELETE` | `/api/v1/organizations/{org_id}/members/{member_id}` | `orgs:members_manage` | Remove member (protects last owner) |

---

## 5. Zero-Knowledge Key Management (Phase 4)

All endpoints store ONLY key metadata, public keys, commitment hashes, and client-encrypted AES-256-GCM / X25519 key envelopes. Plaintext keys are never accepted or stored. KDF floors and monotonic key-version anti-downgrade checks are strictly enforced.

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/keys/vault/initialize` | Bearer | Initialize user's zero-knowledge UMK metadata, password-wrapped envelope, and recovery-wrapped bundle |
| `GET` | `/api/v1/keys/vault/bootstrap` | Bearer | Fetch KDF parameters, active UMK envelopes, and recovery metadata for local client unlock |
| `POST` | `/api/v1/keys/envelopes` | Bearer | Register a file DEK, device key, or org recovery key with wrapped recipient envelopes |
| `GET` | `/api/v1/keys` | Bearer | List caller's personal or organization-scoped key metadata (RLS-enforced) |
| `POST` | `/api/v1/keys/{key_id}/rotate` | Bearer | Rotate key metadata to a strictly higher `key_version` and store fresh wrapped envelopes |
| `POST` | `/api/v1/keys/recovery/verify` | Bearer | Verify client-computed recovery key commitment hash without transmitting the recovery key |

---

## 6. Distributed Storage & AWS S3 (Phase 5)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/storage/status` | Bearer | Honest live AWS S3 configuration status, bucket targets, KMS non-DEK assertion, and setup instructions |
| `POST` | `/api/v1/storage/aws/verify` | Bearer | Executes real AWS `HeadBucket`, Versioning, Object Lock, Replication & Lifecycle audit (returns `503` when AWS is unconfigured) |
| `GET` | `/api/v1/storage/quota` | Bearer | Returns personal or organization storage quota and deduplication policy |

---

## 7. Encrypted File Management & Deduplication (Phase 6)

All file and chunk endpoints enforce PostgreSQL `FORCE ROW LEVEL SECURITY` and store ciphertext chunks only (verified via SHA-256 on upload and download).

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/files/folders` | Bearer | Create personal or organization folder |
| `POST` | `/api/v1/files/dedup/check` | Bearer | Tenant-isolated HMAC-SHA-256 deduplication lookup (respects `dedup_enabled`) |
| `POST` | `/api/v1/files/chunks/upload` | Bearer | Upload SHA-256-verified ciphertext chunk (enforces storage quota) |
| `POST` | `/api/v1/files` | Bearer | Commit new encrypted file or append new immutable `file_version` |
| `GET` | `/api/v1/files` | Bearer | List/search files & folders (`q`, `parent_folder_id`, `include_deleted`) |
| `GET` | `/api/v1/files/{file_id}` | Bearer | File metadata and full immutable version history |
| `GET` | `/api/v1/files/{file_id}/versions/{version_number}/manifest` | Bearer | Chunk manifest + Merkle root + nonces/AAD for zero-knowledge decryption |
| `GET` | `/api/v1/files/chunks/{storage_object_id}/download` | Bearer | Stream SHA-256-verified encrypted chunk ciphertext |
| `PATCH` | `/api/v1/files/{file_id}` | Bearer | Rename or move file/folder |
| `DELETE` | `/api/v1/files/{file_id}` | Bearer | Soft-delete to Trash while preserving historical versions |
| `POST` | `/api/v1/files/{file_id}/restore-trash` | Bearer | Restore file/folder from Trash |
| `GET` | `/api/v1/files/analytics/storage` | Bearer | Live PostgreSQL storage, compression, and deduplication savings analytics |

---

## 8. Device Management & Windows Desktop Agent (Phase 7)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/devices/register` | Bearer | Enroll Windows/desktop endpoint with Ed25519/X25519 keys & authorized folders; returns one-time `device_token` |
| `GET` | `/api/v1/devices` | Bearer | List registered devices and agent health metrics (RLS-enforced) |
| `POST` | `/api/v1/devices/{device_id}/heartbeat` | Bearer + `X-Device-Token` | Record agent telemetry & return authoritative `allow_backup_execution` status |
| `PATCH` | `/api/v1/devices/{device_id}/folders` | Bearer | Update explicit allowlist of protected folders |
| `POST` | `/api/v1/devices/{device_id}/isolate` | Bearer (`security:respond` in org) | Isolate suspected compromised device (halts backups while preserving cloud recovery points) |
| `POST` | `/api/v1/devices/{device_id}/release-isolation` | Bearer (`security:respond` in org) | Release an isolated device back to active status |
| `DELETE` | `/api/v1/devices/{device_id}` | Bearer | Permanently revoke endpoint and invalidate its device token |

---

## 9. Automated Backup Engine & Verified Recovery (Phases 8 & 9)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST/GET` | `/api/v1/backups/retention-policies` | Bearer (`backups:manage`) | Configure retention windows, max versions, and S3 Object Lock governance/compliance modes |
| `POST/GET` | `/api/v1/backups/policies` | Bearer (`backups:manage`) | Configure full/incremental/differential schedules, included/excluded paths, and bandwidth caps |
| `POST/GET` | `/api/v1/backups` | Bearer (`backups:manage`) | Start or list backup jobs (blocks isolated/revoked devices with `409`) |
| `POST` | `/api/v1/backups/{job_id}/complete` | Bearer | Commit processed items, verify chunk SHA-256 hashes, and create clean `RecoveryPoint` |
| `POST` | `/api/v1/backups/{job_id}/fail` | Bearer | Record interrupted/failed transfer detail |
| `POST` | `/api/v1/backups/{job_id}/retry` | Bearer | Spawn linked retry job with incremented `retry_count` |
| `GET` | `/api/v1/recovery-points` | Bearer | List point-in-time recovery points |
| `POST` | `/api/v1/recovery-points/{rp_id}/preserve` | Bearer | Lock clean recovery point against pruning during incident response |
| `POST/GET` | `/api/v1/recovery` | Bearer (`recovery:execute`) | Initiate ciphertext-verified recovery job or list recovery history |
| `POST` | `/api/v1/recovery/{recovery_id}/confirm-verified` | Bearer | Record client cryptographic post-decryption verification proof |

---

## 10. AI Threat Detection, SOC, Tamper-Evident Audit & Notifications (Phases 10 & 11)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/security/models/metrics` | Bearer | Held-out evaluation metrics (Precision, Recall, F1, Confusion Matrix, FPR) |
| `POST` | `/api/v1/security/telemetry` | Bearer | Evaluate endpoint behavioral telemetry via Isolation Forest + Random Forest + Rules; auto-preserves clean recovery points & pauses running backups on suspected attacks |
| `GET` | `/api/v1/security/detections` | Bearer (`security:monitor`) | List AI threat detections |
| `POST` | `/api/v1/security/detections/{id}/false-positive` | Bearer (`security:respond`) | Mark a detection as false positive |
| `GET` | `/api/v1/security/incidents` | Bearer (`security:monitor`) | List SOC security incidents |
| `POST` | `/api/v1/security/incidents/{id}/actions` | Bearer (`security:respond`) | Record investigation notes, approve device isolation, contain, or resolve incident |
| `GET` | `/api/v1/audit/logs` | Bearer (`audit:read`) | List tamper-evident hash-chained & Ed25519-signed audit entries |
| `POST` | `/api/v1/audit/verify` | Bearer | Cryptographically verify hash-chain links, sequence continuity, and Ed25519 signatures |
| `POST` | `/api/v1/audit/checkpoint` | Bearer | Anchor signed external audit checkpoint |
| `GET` | `/api/v1/notifications` | Bearer | List user security and backup notifications |
| `POST` | `/api/v1/notifications/{id}/read` | Bearer | Mark notification as read |

---

## 11. Secure File Sharing & Analytics Reports (Phase 12)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/shares` | Bearer | Create zero-knowledge encrypted file share with X25519 recipient key envelope, expiry, optional Argon2id password, and max download limit |
| `GET` | `/api/v1/shares` | Bearer | List shares created by caller |
| `POST` | `/api/v1/shares/access` | Bearer (Recipient) | Authenticate recipient, enforce password/expiry/revocation/download limits, and return encrypted recipient key envelope |
| `DELETE` | `/api/v1/shares/{share_id}` | Bearer | Immediately revoke share and linked key envelopes |
| `GET` | `/api/v1/reports/summary` | Bearer (`reports:export` in org) | Live PostgreSQL backup, recovery, storage, device, and security analytics |
| `GET` | `/api/v1/reports/export/csv` | Bearer (`reports:export` in org) | Export operational & security report as RFC 4180 CSV |
| `GET` | `/api/v1/reports/export/pdf` | Bearer (`reports:export` in org) | Export operational & security report as binary PDF (`reportlab`) |
