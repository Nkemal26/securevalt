# SecureVault — Security Architecture

---

## 1. Defense-in-Depth Layers

1. **Transport Security**: TLS 1.3 enforced for all web, desktop agent, API, WebSocket, and AWS S3 connections. HSTS enabled in production.
2. **Edge & HTTP Security**:
   - Strict CORS allowlist (never `*` with credentials).
   - Security headers middleware: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Content-Security-Policy`, `Permissions-Policy`.
   - Redis-backed sliding-window rate limiting on authentication, MFA, password reset, sharing, and upload endpoints.
3. **Authentication & Session Security**:
   - Client-side Argon2id key derivation separates authentication verifier from encryption KEK.
   - Server hashes the received authentication verifier with Argon2id (memory-hard, per-user salt) before storing in PostgreSQL.
   - Short-lived JWT access tokens (15 min) + opaque rotating refresh tokens stored as SHA-256 hashes in `user_sessions`.
   - Refresh-token reuse detection revokes the entire token family and creates a high-severity security event.
   - Multi-factor authentication: TOTP (RFC 6238), WebAuthn/Passkeys (FIDO2), and single-use hashed recovery codes.
4. **Authorization & Multi-Tenant Isolation**:
   - Role-Based Access Control (RBAC) across 7 distinct role profiles: Individual User, Organization Owner, Organization Admin, Backup Admin, Security Admin, Auditor, Platform Super Admin.
   - Attribute-Based Access Control (ABAC) for department scoping, device ownership, share permissions, and resource states.
   - PostgreSQL Row-Level Security (RLS) enforced at the database engine level.
5. **Input Validation & Injection Defense**:
   - Strict Pydantic v2 schemas with explicit type, length, enum, and regex constraints.
   - Parameterized SQL via SQLAlchemy 2.0 ORM (zero string-interpolated SQL).
   - Strict filename/path sanitization and SSRF protection (blocking private/link-local/metadata IP ranges on any outbound request).
6. **Zero-Knowledge Cryptography**: Detailed in [ENCRYPTION_DESIGN.md](ENCRYPTION_DESIGN.md) and [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md).
7. **Tamper-Evident Audit & Monitoring**:
   - Every security-sensitive action appends an immutable row to `audit_logs` linked by `SHA-256(previous_hash || canonical_payload)` and signed with Ed25519.
   - Periodic checkpoints export `{sequence_number, entry_hash, signature, timestamp}` to an independent external store (e.g., S3 Object Lock bucket) so even a full DB compromise cannot silently rewrite historical audit records.
8. **Secure Error Handling**:
   - Production responses never leak stack traces, SQL errors, or internal file paths.
   - Structured JSON logging with correlation `request_id` redacts authorization headers, cookies, tokens, and secrets.
