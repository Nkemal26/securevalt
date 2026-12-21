# SecureVault — Backup Engine & Disaster Recovery Architecture

## 1. Backup Modes

- **Full Backup**: Captures complete encrypted chunk manifests for all authorized files under a policy.
- **Incremental Backup**: Uploads only modified chunks identified via tenant-isolated keyed fingerprints (`HMAC-SHA-256(tenant_dedup_key, chunk)`), referencing unchanged `storage_objects` to minimize bandwidth and cloud storage consumption.
- **Differential Backup**: Captures all chunks changed since the last full baseline recovery point.
- **Continuous & Event-Triggered Backups**: Driven by the Rust Windows Desktop Agent (`watcher.rs`), strictly scoped to explicitly authorized folders, backed by an SQLite offline retry queue (`offline_queue.rs`).

## 2. Cryptographic Verification on Backup & Recovery

1. Every uploaded ciphertext chunk is verified against its declared SHA-256 digest before persisting in `storage_objects`.
2. Completing a backup job (`POST /api/v1/backups/{job_id}/complete`) re-verifies every referenced chunk object and produces a timestamped, clean `RecoveryPoint`.
3. Initiating recovery (`POST /api/v1/recovery`) re-verifies stored ciphertext integrity and emits a cryptographic `verification_proof_sha256`.
4. After client-side AES-256-GCM decryption and SHA-256 plaintext verification, the client confirms completion via `POST /api/v1/recovery/{id}/confirm-verified`.

## 3. Ransomware Preservation Guarantee

- Historical `file_versions` and `recovery_points` are never overwritten by subsequent backups.
- Isolated or revoked devices are blocked (`HTTP 409`) from starting new backup jobs so ransomware cannot flood cloud storage.
- Administrators and automated AI containment workflows lock clean recovery points via `POST /api/v1/recovery-points/{id}/preserve` (`is_preserved = true`) to protect them against retention pruning.
