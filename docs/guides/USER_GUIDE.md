# SecureVault — User Guide

## 1. Creating & Securing Your Account
1. Open the SecureVault web application and navigate to **Create Account** (`/register`).
2. Choose **Individual Vault** or **Organization Account**, enter a strong password (12+ characters with uppercase, lowercase, digit, and special character), and verify your email address.
3. Navigate to **Account & Security** (`/security`) and enroll **TOTP Multi-Factor Authentication**. Store the 10 single-use recovery codes offline.

## 2. Initializing Your Zero-Knowledge Vault
1. Navigate to **Vault Keys** (`/vault-keys`) and initialize your 256-bit User Master Key (UMK).
2. **Critical**: Download or transcribe your **Personal Recovery Key** immediately. SecureVault never stores plaintext encryption keys; losing both your vault passphrase and your Recovery Key makes your encrypted data permanently unrecoverable.

## 3. Encrypting, Backing Up & Restoring Files
- **Web File Manager (`/files`)**: Enter your vault passphrase, create folders, encrypt files locally via AES-256-GCM before upload, search files, browse immutable version history, download & locally decrypt any historical version with automatic SHA-256 verification, and recover accidentally deleted files from Trash.
- **Devices (`/devices`)**: Register Windows endpoints, authorize explicit folders, and monitor agent health.
- **Backups & Recovery (`/backups`)**: Configure full, incremental, or differential backup policies, trigger or retry backup jobs, preserve clean recovery points, and execute verified point-in-time recoveries.
- **Reports & Sharing (`/analytics`)**: Export live operational PDF/CSV reports and issue expiring, password-protected, revocable encrypted shares.
