# SecureVault — Comprehensive Threat Model

> **Methodology**: STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) + Actor-Based Risk Analysis

---

## 1. Security Assets

1. **Customer Plaintext Data** (documents, backups, source code, institutional records).
2. **Cryptographic Key Material** (UMKs, DEKs, Recovery Keys, Device Private Keys, Audit Signing Keys).
3. **Clean Recovery Points** (historical backups immune to ransomware overwrite/deletion).
4. **Multi-Tenant Metadata & Identity State** (organization membership, folder structure, device telemetry).
5. **Tamper-Evident Audit Trail** (accountability records for incident forensics and compliance).
6. **Cloud Infrastructure & AWS Credentials** (IAM roles, S3 buckets, RDS PostgreSQL, Redis).

---

## 2. Threat Actors & Concrete Attack Scenarios

| # | Threat Scenario | STRIDE | Impact | Mitigations Built Into SecureVault | Verification Control |
|---|---|---|---|---|---|
| **T1** | **External Attacker** (credential stuffing, SQLi, XSS, SSRF, API abuse) | S, T, I, D, E | High / Critical | Argon2id password hashing; TOTP + WebAuthn MFA; Redis sliding-window rate limiting + account lockout; strict Pydantic validation; SQLAlchemy parameterized queries; CSP/HSTS/XSS output encoding; SSRF URL allowlists; AWS WAF | Automated security test suite (Phase 13): SQLi/XSS/SSRF/invalid-token/brute-force tests |
| **T2** | **Compromised User Account** (phished password or stolen session token) | S, I, E | High | MFA enforcement; refresh-token rotation with reuse-detection family revocation; suspicious login detection (new IP/device/velocity); instant session revocation; client-side auth/encryption key separation | Integration & security tests for token replay, rotation reuse detection, and session revocation |
| **T3** | **Malicious Insider / Compromised Cloud Admin** (DB/S3/Super Admin attempting to read customer files) | I, T, R | Critical | Genuine zero-knowledge client-side AES-256-GCM encryption; server never receives plaintext DEKs or UMKs; AWS KMS never wraps customer DEKs; Platform Super Admin lacks decryption keys; Ed25519 hash-chained audit logs + external checkpoints | Cryptographic boundary audit verifying zero plaintext keys in DB/logs/API payloads |
| **T4** | **Ransomware on Protected Endpoint** (mass local encryption, renaming, deletion, or attempting to overwrite/delete cloud backups) | T, D | Critical | Immutable historical versions (`file_versions` append-only); S3 Versioning + optional Object Lock; AI + rule-based behavioral detection (high modification/rename/deletion bursts); automatic preservation of clean recovery points; pausing affected backup jobs without deleting prior snapshots | Controlled ransomware-behavior simulation in isolated test fixtures verifying detection, incident creation, and clean snapshot preservation |
| **T5** | **Cloud Credential Theft** (leaked AWS IAM key or compromised ECS task) | I, T, D | Critical | Least-privilege IAM roles (no long-lived static keys in code/frontend); S3 Object Lock blocks object deletion even with compromised write credentials; Cross-Region Replication to isolated recovery AWS account with separate credentials; ciphertext-only objects in S3 | Static secret scanning, IAM policy review, DR account separation design |
| **T6** | **Unauthorized Device Registration** (rogue agent attempting to enroll under a tenant) | S, E | High | Authenticated user session + MFA required to issue short-lived enrollment token; device generates hardware/OS-protected Ed25519 keypair; admin approval policy option for organizations; immediate device revocation | Security tests attempting unauthenticated/expired/cross-tenant device registration |
| **T7** | **Cross-Tenant Data Access** (Org A querying/modifying Org B files, backups, or incidents) | I, E | Critical | Dual-layer enforcement: FastAPI RBAC/ABAC dependency checks + PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`) bound to transaction `SET LOCAL app.current_tenant_id`; AAD binds `tenant_id` into every encrypted chunk | Dedicated cross-tenant isolation tests across every API module and direct SQL RLS verification |
| **T8** | **Backup Deletion / Sabotage** (malicious admin or compromised agent issuing mass delete) | T, D, R | Critical | Soft-delete + trash retention; S3 Versioning preserves deleted versions; S3 Object Lock prevents premature purge; high-impact destructive actions require approval/MFA; audit ledger records every delete attempt | Recovery and tamper tests verifying deleted files remain recoverable from clean recovery points |
| **T9** | **Recovery Key Loss** (user forgets password and loses offline recovery key) | D | High | Mandatory recovery key confirmation step during onboarding; downloadable client-side recovery kit; optional opt-in Organizational Key Recovery for business tenants; transparent documentation of cryptographic unrecoverability | E2E recovery flow tests + explicit UX confirmation checks |
| **T10** | **Malicious or Compromised Desktop Agent** (modified client attempting path traversal, tampering chunks, or spying on unauthorized folders) | T, I, E | High | Restricted Rust agent monitors only explicitly authorized folder list; server enforces path normalization, quota limits, rate limits, and chunk hash verification; agent cannot delete immutable recovery points; anomalous agent telemetry triggers SOC alert & device isolation | Agent permission scope tests, malformed chunk/AAD tampering tests, device isolation workflow tests |

---

## 3. Residual Risks & Explicit Non-Goals

1. **Compromised Endpoint While Unlocked**: If an attacker has active root/SYSTEM control over a user's Windows device while the user's vault is unlocked, the attacker can read local plaintext files before encryption. Zero-knowledge cloud storage protects data in transit, at rest in the cloud, and in historical immutable backups, not an actively rootkitted endpoint's live memory.
2. **Downloaded Shared Copies**: Once an authorized share recipient decrypts and downloads a file locally, revoking the share stops future server access but cannot delete copies already saved on the recipient's disk.
3. **Metadata Visibility**: While file contents (and optionally filenames) are encrypted, the server necessarily observes operational metadata such as file sizes, timestamps, chunk counts, IP addresses, and account/organization relationships to enforce quotas, scheduling, and threat detection.
