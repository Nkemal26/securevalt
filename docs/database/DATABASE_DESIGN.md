# SecureVault — Database Design & Entity-Relationship Specification

> **Database Engine**: PostgreSQL 16 / 18  
> **Primary Keys**: UUIDv4 (`gen_random_uuid()`)  
> **Timestamps**: `TIMESTAMPTZ` (UTC enforced across all tables)  
> **Multi-Tenancy**: Explicit `organization_id` / `owner_user_id` scoping + PostgreSQL Row-Level Security (RLS)

---

## 1. Design Principles

1. **Zero Plaintext Storage**: PostgreSQL never stores user file contents, plaintext Data Encryption Keys (DEKs), plaintext Master Keys, plaintext passwords, or plaintext MFA secrets.
2. **Normalized Relational Integrity**: All 34 domain tables enforce foreign keys, `CHECK` constraints, and targeted B-Tree/GIN/partial indexes.
3. **Tenant Isolation via PostgreSQL RLS**: Every tenant-scoped table enforces Row-Level Security policies bound to session variables `app.current_tenant_id` and `app.current_user_id` (set inside transactions via `SET LOCAL`), providing defense-in-depth beyond FastAPI authorization checks.
4. **Tamper-Evident Audit Ledger**: `audit_logs` stores sequential hash chains (`previous_hash`, `entry_hash`) and Ed25519 signatures (`signature`, `signing_key_id`), backed by database privileges restricting `UPDATE`/`DELETE` on audit rows and external checkpoint anchoring.

---

## 2. Entity-Relationship Diagram (Core & Extended Domains)

```mermaid
erDiagram
    users ||--o{ user_sessions : "has"
    users ||--o{ mfa_methods : "configures"
    users ||--o{ organization_members : "belongs_to"
    users ||--o{ devices : "registers"
    users ||--o{ encryption_key_metadata : "owns"
    users ||--o{ recovery_credentials : "stores_encrypted"
    users ||--o{ files : "owns"
    users ||--o{ notifications : "receives"

    organizations ||--o{ departments : "contains"
    organizations ||--o{ organization_members : "employs"
    organizations ||--o{ devices : "manages"
    organizations ||--o{ files : "scopes"
    organizations ||--o{ backup_policies : "defines"
    organizations ||--o{ retention_policies : "enforces"
    organizations ||--o{ subscriptions : "holds"
    organizations ||--o{ usage_records : "tracks"

    departments ||--o{ organization_members : "groups"

    roles ||--o{ role_permissions : "grants"
    permissions ||--o{ role_permissions : "assigned_via"
    roles ||--o{ organization_members : "assigns"

    devices ||--o{ device_agents : "runs"
    devices ||--o{ backup_jobs : "executes"
    devices ||--o{ security_events : "emits"

    encryption_key_metadata ||--o{ key_envelopes : "wraps"

    files ||--o{ file_versions : "versions"
    file_versions ||--o{ file_chunks : "splits_into"
    storage_objects ||--o{ file_chunks : "stores_ciphertext"
    files ||--o{ shared_resources : "shared_as"
    shared_resources ||--o{ sharing_recipients : "grants_to"

    backup_policies ||--o{ backup_jobs : "triggers"
    retention_policies ||--o{ backup_policies : "governs"
    backup_jobs ||--o{ backup_job_items : "processes"
    backup_jobs ||--o{ recovery_points : "produces"
    recovery_points ||--o{ recovery_jobs : "restored_by"

    security_events ||--o{ threat_detections : "analyzed_into"
    threat_detections ||--o{ security_incidents : "escalates_to"

    users ||--o{ audit_logs : "actor"
    organizations ||--o{ audit_logs : "tenant_scope"
```

---

## 3. Complete Table Catalog (34 Tables)

### 3.1 Identity & Access Management
| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `users` | Individual and organizational user accounts | `id (UUID PK)`, `email (UNIQUE)`, `password_hash (Argon2id)`, `full_name`, `account_type ('individual'\|'organization_member')`, `platform_role`, `email_verified_at`, `is_active`, `is_suspended`, `failed_login_count`, `locked_until`, `kdf_salt`, `kdf_params_json`, `public_identity_key_ed25519`, `public_exchange_key_x25519`, `created_at`, `updated_at` |
| `roles` | System and custom organizational roles | `id (UUID PK)`, `organization_id (FK NULL for global)`, `name`, `slug`, `scope ('platform'\|'organization'\|'department')`, `is_system`, `UNIQUE(organization_id, slug)` |
| `permissions` | Fine-grained RBAC/ABAC capability atoms | `id (UUID PK)`, `code (UNIQUE)`, `resource`, `action`, `description` |
| `role_permissions` | Many-to-many role-to-permission mapping | `role_id (FK)`, `permission_id (FK)`, `PRIMARY KEY(role_id, permission_id)` |
| `user_sessions` | Active refresh-token sessions with rotation families | `id (UUID PK)`, `user_id (FK)`, `token_family_id (UUID)`, `refresh_token_hash (SHA-256)`, `device_fingerprint`, `ip_address (INET)`, `user_agent`, `is_revoked`, `revoked_reason`, `expires_at`, `last_seen_at` |
| `mfa_methods` | TOTP, WebAuthn/Passkeys, and hashed recovery codes | `id (UUID PK)`, `user_id (FK)`, `method_type ('totp'\|'webauthn'\|'recovery_codes')`, `label`, `encrypted_secret_or_credential (JSONB/BYTEA)`, `is_verified`, `is_primary`, `last_used_at` |

### 3.2 Organizational & Multi-Tenant Management
| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `organizations` | Institutional/business tenants | `id (UUID PK)`, `name`, `slug (UNIQUE)`, `owner_user_id (FK)`, `storage_quota_bytes`, `dedup_enabled`, `org_recovery_enabled`, `org_recovery_public_key_x25519`, `status`, `created_at` |
| `departments` | Organizational subdivisions | `id (UUID PK)`, `organization_id (FK)`, `name`, `description`, `parent_department_id (FK self)`, `storage_quota_bytes`, `UNIQUE(organization_id, name)` |
| `organization_members` | User membership, role, department, invitation state | `id (UUID PK)`, `organization_id (FK)`, `user_id (FK NULL until invite accepted)`, `invited_email`, `department_id (FK NULL)`, `role_id (FK)`, `status ('invited'\|'active'\|'suspended')`, `invitation_token_hash`, `invited_by`, `joined_at` |

### 3.3 Device & Endpoint Management
| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `devices` | Registered user/org endpoints | `id (UUID PK)`, `owner_user_id (FK)`, `organization_id (FK NULL)`, `name`, `device_type ('windows'\|'web'\|'linux'\|'macos')`, `os_version`, `public_signing_key_ed25519`, `public_exchange_key_x25519`, `status ('active'\|'isolated'\|'revoked')`, `last_seen_at`, `last_backup_at`, `available_disk_bytes`, `registered_at` |
| `device_agents` | Desktop agent version, heartbeat health, and telemetry config | `id (UUID PK)`, `device_id (FK)`, `agent_version`, `health_status ('healthy'\|'degraded'\|'offline'\|'compromised')`, `last_heartbeat_at`, `watched_folders_count`, `config_hash`, `metrics_json` |

### 3.4 Zero-Knowledge Key Metadata & Envelopes
| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `encryption_key_metadata` | Metadata & versioning for user/org/file keys (NO plaintext keys) | `id (UUID PK)`, `owner_user_id (FK)`, `organization_id (FK NULL)`, `key_scope ('user_kek'\|'file_dek'\|'org_recovery'\|'device_key')`, `algorithm`, `key_version (INT)`, `status ('active'\|'rotated'\|'revoked')`, `public_key_b64 (NULL for symmetric)`, `key_fingerprint_sha256`, `created_at`, `rotated_at` |
| `key_envelopes` | Encrypted wrapped keys for user, device, share recipient, or org recovery | `id (UUID PK)`, `key_metadata_id (FK)`, `recipient_type ('user'\|'device'\|'organization_recovery'\|'share')`, `recipient_id (UUID)`, `wrapping_algorithm ('AES-256-GCM'\|'X25519-HKDF-AES-256-GCM')`, `ephemeral_public_key_b64`, `nonce_b64`, `wrapped_key_ciphertext_b64`, `aad_b64`, `key_version` |
| `recovery_credentials` | Encrypted recovery key bundles & verification commitments | `id (UUID PK)`, `user_id (FK)`, `organization_id (FK NULL)`, `recovery_type ('personal_recovery_key'\|'org_escrow')`, `kdf_salt_b64`, `kdf_params_json`, `wrapped_master_key_b64`, `nonce_b64`, `key_commitment_hash`, `is_active`, `created_at`, `last_verified_at` |

### 3.5 File & Chunk Storage Metadata
| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `files` | Logical files and folders (encrypted names/metadata supported) | `id (UUID PK)`, `owner_user_id (FK)`, `organization_id (FK NULL)`, `parent_folder_id (FK self NULL)`, `is_folder (BOOL)`, `encrypted_name_b64`, `name_search_token (blind index or authorized display name)`, `mime_type`, `current_version_id (FK NULL)`, `logical_size_bytes`, `is_deleted`, `deleted_at`, `created_at`, `updated_at` |
| `file_versions` | Immutable versions of a logical file | `id (UUID PK)`, `file_id (FK)`, `version_number (INT)`, `key_metadata_id (FK)`, `plaintext_size_bytes`, `compressed_size_bytes`, `ciphertext_size_bytes`, `plaintext_sha256_encrypted_or_verified`, `ciphertext_merkle_root_sha256`, `compression_algorithm`, `chunk_count`, `source_device_id (FK NULL)`, `created_by (FK)`, `created_at`, `UNIQUE(file_id, version_number)` |
| `storage_objects` | Physical encrypted chunk objects in AWS S3 | `id (UUID PK)`, `organization_id (FK NULL)`, `owner_user_id (FK)`, `tenant_chunk_hash (HMAC-SHA256)`, `s3_bucket`, `s3_key (UNIQUE)`, `s3_version_id`, `s3_etag`, `ciphertext_size_bytes`, `ciphertext_sha256`, `object_lock_mode`, `object_lock_retain_until`, `replication_status`, `ref_count (INT)`, `verified_at`, `created_at` |
| `file_chunks` | Ordered mapping of file version chunks to `storage_objects` | `id (UUID PK)`, `file_version_id (FK)`, `storage_object_id (FK)`, `chunk_index (INT)`, `plaintext_offset (BIGINT)`, `plaintext_length (INT)`, `nonce_b64`, `aad_sha256`, `ciphertext_length (INT)`, `UNIQUE(file_version_id, chunk_index)` |

### 3.6 Automated Backup, Retention & Recovery
| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `retention_policies` | Version retention & S3 Object Lock governance rules | `id (UUID PK)`, `organization_id (FK NULL)`, `owner_user_id (FK)`, `name`, `retain_days (INT)`, `max_versions (INT)`, `immutability_mode ('none'\|'governance'\|'compliance')`, `immutability_days (INT)`, `created_at` |
| `backup_policies` | Scheduled/continuous backup rules per user, org, or device | `id (UUID PK)`, `organization_id (FK NULL)`, `owner_user_id (FK)`, `retention_policy_id (FK NULL)`, `name`, `backup_type ('full'\|'incremental'\|'differential')`, `schedule_cron`, `continuous_watch (BOOL)`, `included_paths_json`, `excluded_patterns_json`, `bandwidth_limit_kbps`, `dedup_enabled`, `destination_bucket`, `is_active` |
| `backup_jobs` | Concrete backup execution records | `id (UUID PK)`, `policy_id (FK NULL)`, `organization_id (FK NULL)`, `owner_user_id (FK)`, `device_id (FK NULL)`, `backup_type`, `trigger_source ('scheduled'\|'manual'\|'event'\|'retry')`, `status ('queued'\|'running'\|'paused'\|'completed'\|'failed'\|'cancelled')`, `total_files`, `processed_files`, `bytes_scanned`, `bytes_uploaded`, `bytes_deduplicated`, `error_message`, `started_at`, `completed_at` |
| `backup_job_items` | Per-file execution status within a backup job | `id (UUID PK)`, `backup_job_id (FK)`, `file_id (FK NULL)`, `file_version_id (FK NULL)`, `relative_path_hash`, `action ('uploaded'\|'deduplicated'\|'unchanged'\|'failed'\|'skipped')`, `bytes_transferred`, `error_detail`, `processed_at` |
| `recovery_points` | Consistent, verified point-in-time snapshots | `id (UUID PK)`, `organization_id (FK NULL)`, `owner_user_id (FK)`, `device_id (FK NULL)`, `backup_job_id (FK)`, `manifest_json`, `file_count`, `total_bytes`, `is_clean (BOOL)`, `is_preserved (BOOL)`, `preservation_reason`, `verified_at`, `expires_at`, `created_at` |
| `recovery_jobs` | File/snapshot restoration records & verification proofs | `id (UUID PK)`, `organization_id (FK NULL)`, `requested_by (FK)`, `recovery_point_id (FK NULL)`, `file_version_id (FK NULL)`, `target_device_id (FK NULL)`, `status ('queued'\|'in_progress'\|'verifying'\|'completed'\|'failed')`, `integrity_verified (BOOL)`, `restored_files_count`, `bytes_restored`, `error_message`, `started_at`, `completed_at` |

### 3.7 AI Threat Detection, SOC & Tamper-Evident Audit
| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `security_events` | Normalized privacy-conscious security & behavioral telemetry | `id (UUID PK)`, `organization_id (FK NULL)`, `user_id (FK NULL)`, `device_id (FK NULL)`, `event_type`, `severity ('info'\|'low'\|'medium'\|'high'\|'critical')`, `source ('auth'\|'agent'\|'backup'\|'storage'\|'api')`, `ip_address (INET)`, `indicators_json`, `occurred_at`, `ingested_at` |
| `threat_detections` | AI/rule-engine anomaly and ransomware detection outputs | `id (UUID PK)`, `organization_id (FK NULL)`, `device_id (FK NULL)`, `security_event_id (FK NULL)`, `model_name`, `model_version`, `detection_category ('ransomware_burst'\|'mass_deletion'\|'rapid_rename'\|'anomalous_login'\|'backup_tamper'\|'quota_spike')`, `classification ('anomaly'\|'suspected_attack'\|'confirmed_incident')`, `risk_score (FLOAT 0..100)`, `confidence (FLOAT 0..1)`, `severity`, `supporting_features_json`, `recommended_actions_json`, `is_false_positive (BOOL NULL)`, `detected_at` |
| `security_incidents` | SOC investigation & containment lifecycle records | `id (UUID PK)`, `organization_id (FK NULL)`, `threat_detection_id (FK NULL)`, `title`, `description`, `severity`, `status ('open'\|'investigating'\|'contained'\|'resolved'\|'false_positive')`, `assigned_to (FK NULL)`, `preserved_recovery_point_id (FK NULL)`, `actions_taken_json`, `investigation_notes_json`, `created_at`, `resolved_at` |
| `audit_logs` | Hash-chained, Ed25519-signed accountability ledger | `id (UUID PK)`, `sequence_number (BIGSERIAL UNIQUE)`, `organization_id (FK NULL)`, `actor_user_id (FK NULL)`, `actor_device_id (FK NULL)`, `action`, `resource_type`, `resource_id`, `outcome ('success'\|'failure'\|'denied')`, `ip_address`, `metadata_json`, `previous_hash (CHAR 64)`, `entry_hash (CHAR 64 UNIQUE)`, `signature_ed25519_b64`, `signing_key_id`, `checkpoint_id (UUID NULL)`, `created_at` |

### 3.8 Sharing, Notifications, Billing/Usage & Platform Settings
| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `shared_resources` | Zero-knowledge encrypted file share links/grants | `id (UUID PK)`, `organization_id (FK NULL)`, `file_id (FK)`, `file_version_id (FK NULL)`, `created_by (FK)`, `share_token_hash`, `allow_download (BOOL)`, `password_protected (BOOL)`, `password_hash`, `max_downloads`, `download_count`, `expires_at`, `revoked_at`, `created_at` |
| `sharing_recipients` | Per-recipient wrapped key envelopes & permissions | `id (UUID PK)`, `shared_resource_id (FK)`, `recipient_user_id (FK NULL)`, `recipient_email`, `key_envelope_id (FK)`, `can_download (BOOL)`, `revoked_at`, `accessed_at` |
| `notifications` | In-app and email alert queue + read state | `id (UUID PK)`, `user_id (FK)`, `organization_id (FK NULL)`, `category`, `severity`, `title`, `body`, `channel ('in_app'\|'email'\|'both')`, `is_read`, `read_at`, `email_sent_at`, `metadata_json`, `created_at` |
| `subscriptions` | Account/organization plan tiers & limits | `id (UUID PK)`, `organization_id (FK NULL)`, `user_id (FK NULL)`, `plan_code`, `status`, `storage_limit_bytes`, `device_limit`, `member_limit`, `starts_at`, `ends_at` |
| `usage_records` | Periodic storage, deduplication, and bandwidth accounting | `id (UUID PK)`, `organization_id (FK NULL)`, `user_id (FK NULL)`, `period_start`, `period_end`, `logical_bytes`, `stored_ciphertext_bytes`, `dedup_saved_bytes`, `bandwidth_upload_bytes`, `bandwidth_download_bytes`, `active_devices_count` |
| `system_settings` | Platform configuration & audit checkpoint registry | `key (VARCHAR PK)`, `value_json (JSONB)`, `description`, `updated_by (FK NULL)`, `updated_at` |

---

## 4. PostgreSQL Row-Level Security (RLS) Strategy

All tenant-scoped tables enable `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` and `FORCE ROW LEVEL SECURITY;` (for the application DB role, while migrations run under an administrative migration role):

```sql
-- Example RLS policy template applied in Phase 3
CREATE POLICY tenant_isolation_files ON files
USING (
    (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    OR
    (organization_id IS NULL AND owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
);
```

This ensures that even if a backend query omits a `WHERE organization_id = ...` clause, PostgreSQL itself refuses to return or modify another tenant's rows.

---

## 5. Migration Plan

- **Migration 0001 (Phase 1)**: Initializes PostgreSQL `pgcrypto` extension, creates foundational `system_settings` and `health_check_events` / core schema bootstrap tables, and verifies live Alembic upgrade/downgrade against PostgreSQL.
- **Migrations 0002–0012 (Phases 2–12)**: Incrementally add each domain's tables, foreign keys, indexes, RLS policies, and constraints alongside their corresponding backend services and integration tests.
