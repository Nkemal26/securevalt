# Security Policy — SecureVault

## Cryptographic Security Guarantees & Boundaries

SecureVault is designed as a **Zero-Knowledge** cloud backup, cybersecurity, and disaster recovery platform:

1. **Client-Side Encryption Before Upload**: File payloads are compressed (where appropriate) and encrypted locally on the user's device (web client via Web Crypto API or Windows desktop agent in Rust) using **AES-256-GCM** with unique 96-bit CSPRNG nonces per chunk and strict Additional Authenticated Data (AAD).
2. **Zero-Knowledge Server Boundary**: The SecureVault backend API, PostgreSQL database, Redis cache, and AWS S3 storage **never receive plaintext user file contents, plaintext Data Encryption Keys (DEKs), plaintext Master Keys, or plaintext recovery keys**.
3. **Platform Super Admin Boundary**: Platform Super Admins manage infrastructure, tenants, health, and platform-level operational security, and **cannot decrypt customer files**.
4. **AWS KMS Boundary**: AWS KMS is used strictly for infrastructure secrets (RDS, Secrets Manager, S3 server-side defense-in-depth, audit signing key protection where configured) and is **never** used as a hidden backdoor to unwrap or decrypt customer DEKs.
5. **Key-Loss Consequences**: If an individual user loses both their account password and their offline Recovery Key (and has no explicitly enabled organizational key recovery), their encrypted data is **cryptographically unrecoverable**. SecureVault cannot bypass this property.
6. **Shared Copy Limitation**: End-to-end encrypted sharing supports revoking future access to the server-stored ciphertext and key envelopes, but **cannot remotely erase plaintext copies already downloaded** by an authorized recipient.
7. **Audit Log Integrity**: Tamper-evident hash-chained and Ed25519-signed audit logs detect modification, deletion, and reordering. Because an attacker with full database and signing-key access could attempt to rewrite history, checkpoints are anchored externally (e.g., S3 Object Lock WORM storage) and signing keys are isolated from the application database.

## Credential & Secrets Hygiene

- Never commit `.env` files, AWS access keys, private keys, or database passwords to Git.
- Production AWS access uses IAM roles (ECS Task Execution / Task Roles) with least-privilege policies and AWS Secrets Manager.
- Development and production AWS accounts/buckets must remain strictly separated.

## Reporting a Vulnerability

If you discover a security vulnerability in SecureVault:

1. Do **not** open a public issue with exploit details.
2. Document the affected component, reproduction steps, impact assessment, and suggested remediation.
3. Contact the security engineering team via the designated private security reporting channel configured for your deployment.

See [docs/security/SECURITY_ARCHITECTURE.md](docs/security/SECURITY_ARCHITECTURE.md), [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md), [docs/security/ENCRYPTION_DESIGN.md](docs/security/ENCRYPTION_DESIGN.md), and [docs/security/KEY_MANAGEMENT.md](docs/security/KEY_MANAGEMENT.md) for detailed technical specifications.
