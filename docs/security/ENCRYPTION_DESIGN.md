# SecureVault — Zero-Knowledge Encryption Design

> **Cryptographic Primitives**: AES-256-GCM, Argon2id, HKDF-SHA-256, SHA-256, HMAC-SHA-256, X25519, Ed25519  
> **Rule**: Use only established, audited cryptographic libraries (`cryptography` / `argon2-cffi` in Python, `ring` / `aes-gcm` / `argon2` / `x25519-dalek` / `ed25519-dalek` in Rust, Web Crypto API + audited Argon2id WASM in TypeScript). Never invent custom ciphers or modes.

---

## 1. Zero-Knowledge Threat Boundary

| Entity | Plaintext File Data | Plaintext DEK | Plaintext User KEK / Master Key | Ciphertext & Metadata |
|---|---|---|---|---|
| **User Device (Web Browser / Rust Desktop Agent)** | Yes (in memory/disk) | Yes (ephemeral in memory) | Yes (derived at unlock) | Yes |
| **SecureVault Backend API** | **NEVER** | **NEVER** | **NEVER** | Yes |
| **PostgreSQL Database** | **NEVER** | **NEVER** | **NEVER** | Metadata + Wrapped Key Envelopes |
| **Amazon S3 Storage** | **NEVER** | **NEVER** | **NEVER** | Encrypted Chunks Only |
| **AWS KMS** | **NEVER** | **NEVER** | **NEVER** | Infra Secrets Only |
| **Platform Super Admin** | **NEVER** | **NEVER** | **NEVER** | Operational Metadata Only |

---

## 2. Cryptographic Key Hierarchy

```mermaid
flowchart TD
    PW["User Password + Per-User 128-bit Salt"] -->|"Argon2id (m=64MiB, t=3, p=1, v=1)"| PDK["Password-Derived Key (512-bit)"]
    PDK -->|"HKDF-SHA-256 ('auth-key-v1')"| AuthVerifier["Client Auth Secret\n(Sent over TLS, hashed again\nwith Argon2id on server)"]
    PDK -->|"HKDF-SHA-256 ('kek-wrap-v1')"| PWWrapKey["Password Wrapping Key (256-bit)\n(NEVER leaves client)"]

    UMK["User Master Key / KEK (256-bit CSPRNG)"] -->|"Wrapped by PWWrapKey (AES-256-GCM)"| EnvPW["Primary Key Envelope\n(Stored in key_envelopes)"]
    UMK -->|"Wrapped by Recovery Key (256-bit CSPRNG)"| EnvRec["Recovery Credential Envelope\n(Stored in recovery_credentials)"]

    UMK -->|"HKDF-SHA-256 ('dedup-key-v1', tenant_id)"| DedupKey["Tenant-Isolated Dedup Key\n(HMAC-SHA-256)"]
    UMK -->|"Wraps User Private X25519 & Ed25519 Keys"| UserAsym["User X25519 / Ed25519 Keypair"]

    DEK["Per-File-Version DEK (256-bit CSPRNG)"] -->|"Wrapped by UMK (AES-256-GCM)"| FileEnv["File Key Envelope"]
    DEK -->|"Wrapped by Recipient X25519 + HKDF + AES-256-GCM"| ShareEnv["Share Key Envelope"]
    DEK -->|"Optional Opt-In: Wrapped by Org Recovery X25519 PK"| OrgEnv["Org Recovery Envelope"]
    DEK -->|"AES-256-GCM + Unique 96-bit Nonce + Canonical AAD"| Chunks["Encrypted File Chunks"]
```

### Why Separate Auth Secret from Encryption KEK?
If a client simply sent the raw password to the server and also derived the encryption key directly from that password, a compromised server could intercept the password during login and derive the user's KEK. By deriving two independent subkeys via HKDF-SHA-256 on the client (`auth-key-v1` vs `kek-wrap-v1`), the server **never receives the raw password or `kek-wrap-v1`**, and still hashes `auth-key-v1` server-side with Argon2id before storing it in `users.password_hash`.

---

## 3. Chunked File Encryption Protocol

1. **Content-Defined Chunking (CDC)**: Files larger than 1 MiB are split using FastCDC (min 256 KiB, avg 1 MiB, max 4 MiB) so insertions/edits only affect localized chunks during incremental backups.
2. **Compression Before Encryption**: Chunks are evaluated for compressibility (skipping already compressed formats like `.zip`, `.gz`, `.jpg`, `.mp4`, `.zst`, or chunks whose compressed size exceeds 95% of input). Eligible chunks are compressed with **Zstandard (zstd)** *before* encryption. Encrypted data is never compressed.
3. **Unique DEK per File Version**: Each uploaded `file_version` receives a freshly generated 256-bit CSPRNG DEK (`os.urandom(32)` / `crypto.getRandomValues` / Rust `OsRng`).
4. **Unique 96-bit Nonce per Chunk**: Each chunk `i` is encrypted using AES-256-GCM with a unique 96-bit (12-byte) nonce constructed as `random_prefix_64bit || uint32_be(chunk_index)` (or fresh 96-bit CSPRNG nonce verified unique within the file version; with a unique DEK per file version and deterministic counter suffix, nonce collision probability is strictly zero for up to $2^{32}$ chunks per file version — over 4 petabytes per file).
5. **Canonical Additional Authenticated Data (AAD)**: Every AES-256-GCM encryption binds canonical JSON/length-prefixed binary AAD:
   ```
   AAD = "SV-CHUNK-V1" || tenant_id || file_id || file_version_id || key_id || key_version || chunk_index || total_chunks || compression_id
   ```
   This prevents:
   - Chunk reordering or truncation attacks.
   - Cross-file or cross-version chunk splicing.
   - Cross-tenant object substitution.
   - Algorithm or key-version downgrade attacks.
6. **Integrity Verification**:
   - Client computes SHA-256 over each ciphertext chunk (`ciphertext_sha256`) and a Merkle root over ordered chunk hashes (`ciphertext_merkle_root_sha256`).
   - Client also stores the encrypted plaintext SHA-256 digest in authenticated file metadata so restoration verifies both ciphertext authenticity (GCM 128-bit tag) and end-to-end reassembled plaintext integrity.

---

## 4. Tenant-Isolated Deduplication

Cross-user convergent encryption leaks whether another user owns a specific file (confirmation-of-a-file attack). SecureVault mitigates this by:

1. Computing chunk fingerprints via **HMAC-SHA-256(tenant_dedup_key, plaintext_chunk)** where `tenant_dedup_key` is derived from the individual user's UMK or the organization's shared tenant dedup key (wrapped per authorized member).
2. Scoping deduplication strictly to the same user (Individual) or same organization (Organization).
3. Allowing organizations to **disable deduplication completely** (`organizations.dedup_enabled = false`) for maximum confidentiality on sensitive workloads.

---

## 5. Asymmetric Envelopes (Sharing, Devices & Optional Org Recovery)

- **Key Exchange**: Ephemeral-static **X25519** ECDH followed by **HKDF-SHA-256** (binding sender ID, recipient ID, resource ID, key version, and protocol label `"SV-ENV-X25519-V1"`) to derive a 256-bit wrapping key, which encrypts the target DEK with **AES-256-GCM**.
- **Signatures**: **Ed25519** is used for:
  - Device authentication challenges & agent registration proofs.
  - Signing audit log entries and external checkpoints.
  - Optional sender authenticity verification on shared key envelopes.

---

## 6. Protocol Versioning & Downgrade Protection

- Every key metadata record, KDF parameter block, and envelope carries an explicit `protocol_version` and `key_version`.
- Clients enforce a strict allowlist of approved algorithms (`AES-256-GCM`, `Argon2id`, `X25519`, `Ed25519`) and reject unknown, legacy, or downgraded parameters (e.g., Argon2id memory below minimum floor).
- Authenticated AAD binds `protocol_version` and `key_version`, making silent substitution cryptographically detectable.
