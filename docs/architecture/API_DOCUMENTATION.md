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
