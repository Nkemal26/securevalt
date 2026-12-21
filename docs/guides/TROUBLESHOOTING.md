# SecureVault — Troubleshooting Guide

| Issue | Likely Cause | Resolution |
|---|---|---|
| `/api/v1/health/system` reports `redis: unavailable` | Redis container/service is not running locally | Start Docker Desktop and run `docker compose up -d redis`. The API rate limiter automatically falls back in-memory with a 30s circuit breaker when Redis is offline. |
| `/api/v1/storage/aws/verify` returns `503 Service Unavailable` | `AWS_S3_BUCKET` and AWS credentials/IAM role are not configured | Configure real AWS credentials and bucket names in `.env` (or ECS IAM Task Role) per `docs/deployment/AWS_DEPLOYMENT.md`. SecureVault never fakes AWS uploads. |
| `401 Session is revoked or expired` right after refresh | Refresh-token reuse attack detected, or session was revoked | Re-authenticate cleanly. If unexpected, inspect **Account & Security -> Login History** and rotate your password. |
| `403 Organization policy requires MFA` | Organization enabled `require_mfa_for_members` | Enroll TOTP MFA under **Account & Security (`/security`)** before accessing organization resources. |
| `409 Cannot start backup on device in 'isolated' state` | Device was isolated via SOC or Devices panel | Investigate any open SOC incident first, then release isolation under **Devices (`/devices`)** once endpoint is verified clean. |
| `git push` fails on Windows with `SEC_E_UNTRUSTED_ROOT` | Windows Schannel TLS root mismatch | Run `git config http.sslBackend openssl` so Git uses its bundled CA store with full TLS verification. |
| Desktop Rust agent build requires `cargo` | Rust toolchain not yet installed on Windows host | Install `rustup` from https://rustup.rs and run `cargo test` inside `desktop/backup-agent`. |
