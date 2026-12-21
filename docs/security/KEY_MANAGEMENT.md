# SecureVault — Key Management Lifecycle & Recovery Protocol

---

## 1. Key Types & Lifecycle

| Key | Generation Location | Storage | Rotation Policy |
|---|---|---|---|
| **User Master Key (UMK / KEK)** | Client CSPRNG (256-bit) at registration | Wrapped in `key_envelopes` (by Password Wrap Key and Recovery Key) | On suspected compromise or explicit user rotation |
| **User X25519 / Ed25519 Keypair** | Client CSPRNG at registration | Public key plaintext in `users`; private key AES-256-GCM wrapped by UMK | Rotatable with versioned key history |
| **Device X25519 / Ed25519 Keypair** | Windows Desktop Agent (Rust) at registration | Private key protected via Windows DPAPI / OS Credential Manager; public key in `devices` | Rotated on re-enrollment; immediately revoked on device revocation |
| **File-Version DEK** | Client CSPRNG (256-bit) per version | Wrapped in `key_envelopes` | Implicitly rotated on every new file version |
| **Personal Recovery Key** | Client CSPRNG (256-bit, encoded as 24-word / Base32 checksummed key) | Displayed ONCE to user for offline storage; never stored plaintext on server | Regenerable by authenticated user with UMK |
| **Org Recovery Keypair (Opt-In)** | Organization Owner's client (or offline HSM/split custody) | Public X25519 key in `organizations`; private key offline / split among designated Org Key Custodians | Versioned; new backups wrap to latest active Org Recovery PK |
| **Audit Signing Key (Ed25519)** | Isolated signing service / AWS Secrets Manager + KMS | Never stored inside PostgreSQL `audit_logs` | Periodic rotation with public key registry in `system_settings` |

---

## 2. Password Change Protocol

Because the User Master Key (UMK) is randomly generated rather than derived directly from the password:

1. User unlocks current UMK locally using their existing password.
2. Client generates a fresh 128-bit `kdf_salt` and derives the new `AuthVerifier_new` and `PWWrapKey_new` via Argon2id + HKDF-SHA-256.
3. Client re-wraps the **same UMK** with `PWWrapKey_new` (fresh 96-bit nonce, incremented `key_version`).
4. Client submits `{current_auth_verifier, new_auth_verifier, new_kdf_salt, new_kdf_params, new_umk_envelope}` atomically to the API.
5. Backend verifies `current_auth_verifier`, updates `users` + `key_envelopes` in one transaction, revokes all other sessions, and logs an audit entry.
6. **Result**: Existing terabytes of backed-up files do NOT need re-encryption on a routine password change.

---

## 3. Account & Key Recovery Flows

### 3.1 Individual User Recovery (Personal Recovery Key)
1. During registration, the client generates a 256-bit **Recovery Key** and presents it as a formatted, checksummed key string (plus downloadable recovery kit PDF/text generated purely client-side).
2. The client wraps the UMK using a key derived from the Recovery Key and uploads the wrapped envelope + commitment hash to `recovery_credentials`.
3. If the user forgets their password:
   - User proves account ownership via email reset token + MFA (where configured).
   - User enters their offline Recovery Key in the browser/agent.
   - Client unwraps the UMK locally, verifies the key commitment hash, lets the user set a new password, re-wraps the UMK under the new password, and submits the new auth verifier + envelope.

### 3.2 Organizational Key Recovery (Explicit Opt-In)
1. Organizations may explicitly enable `org_recovery_enabled = true` and register an Organization Recovery X25519 Public Key.
2. When enabled, members' clients clearly display that Organizational Recovery is active and additionally wrap each organization-scoped file DEK (or member org-KEK) to the Org Recovery Public Key.
3. If an employee departs or loses credentials, an authorized Organization Owner/Key Custodian decrypts the organization recovery envelope locally using the offline Org Recovery Private Key and re-wraps access for an authorized successor.
4. **Transparency**: Individual personal vaults remain completely excluded from organizational recovery.

### 3.3 Documented Consequences of Key Loss
- If an individual user loses **both** their password and their Recovery Key, **all encrypted files are permanently unrecoverable**.
- SecureVault can reset the user's authentication credentials to allow creating a **new** empty vault (after wiping/archiving unreadable legacy key metadata with explicit user confirmation), but **cannot recover previously encrypted ciphertext**.

---

## 4. Key Rotation & Revocation

- **File DEK Rotation**: Creating a new version generates a fresh DEK. Explicit key rotation re-wraps or re-encrypts active envelopes with incremented `key_version`.
- **Share Revocation**: Deleting/revoking a `sharing_recipients` row and its `key_envelope` prevents future decryption from the server. As documented in `SECURITY.md`, already-downloaded plaintext copies cannot be remotely erased.
- **Device Revocation**: Marks `devices.status = 'revoked'`, invalidates device tokens, rejects future agent API/telemetry requests, and blocks the device from requesting new presigned URLs.
