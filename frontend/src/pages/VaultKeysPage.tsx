import { FormEvent, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, KeyRound, Lock, ShieldCheck, Unlock } from 'lucide-react';
import {
  base64ToBytes,
  bytesToBase64,
  computeKeyFingerprint,
  computeRecoveryCommitment,
  deriveWrappingKeyFromPassphrase,
  deriveWrappingKeyFromRawBytes,
  generateRandomBytes,
  generateRecoveryKey,
  unwrapSymmetricKey,
  wrapSymmetricKey,
} from '../crypto/zeroKnowledge';
import { keysApi } from '../services/api';
import { useAuthStore } from '../stores/authStore';

export function VaultKeysPage() {
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);

  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [unlockPassphrase, setUnlockPassphrase] = useState('');
  const [unlockedFingerprint, setUnlockedFingerprint] = useState<string | null>(null);
  const [generatedRecoveryKey, setGeneratedRecoveryKey] = useState<string | null>(null);
  const [verifyRecoveryInput, setVerifyRecoveryInput] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const bootstrapQuery = useQuery({
    queryKey: ['vault-bootstrap'],
    queryFn: keysApi.getVaultBootstrap,
  });

  const handleInitializeVault = async (e: FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const umk = generateRandomBytes(32);
      const umkFp = await computeKeyFingerprint(umk);
      const kdfSalt = generateRandomBytes(16);
      const recSalt = generateRandomBytes(16);
      const iterations = 600_000;

      const pwWrapKey = await deriveWrappingKeyFromPassphrase(
        vaultPassphrase,
        kdfSalt,
        iterations
      );
      const pwEnvelope = await wrapSymmetricKey(umk, pwWrapKey, `SV-UMK-PW:${user.id}:v1`);

      const { raw: recRaw, formatted: recFormatted } = await generateRecoveryKey();
      const recWrapKey = await deriveWrappingKeyFromRawBytes(recRaw, recSalt);
      const recEnvelope = await wrapSymmetricKey(umk, recWrapKey, `SV-UMK-REC:${user.id}:v1`);
      const recCommit = await computeRecoveryCommitment(recFormatted);

      await keysApi.initializeVault({
        kdf_salt_b64: bytesToBase64(kdfSalt),
        kdf_params_json: { kdf: 'PBKDF2-SHA256', iterations },
        umk_fingerprint_sha256: umkFp,
        umk_password_envelope: {
          recipient_type: 'user',
          recipient_id: user.id,
          wrapping_algorithm: 'AES-256-GCM',
          nonce_b64: pwEnvelope.nonce_b64,
          wrapped_key_ciphertext_b64: pwEnvelope.wrapped_key_ciphertext_b64,
          aad_b64: pwEnvelope.aad_b64,
        },
        recovery_kdf_salt_b64: bytesToBase64(recSalt),
        recovery_kdf_params_json: { kdf: 'PBKDF2-SHA256', iterations },
        recovery_wrapped_master_key_b64: recEnvelope.wrapped_key_ciphertext_b64,
        recovery_nonce_b64: recEnvelope.nonce_b64,
        recovery_aad_b64: recEnvelope.aad_b64,
        recovery_key_commitment_hash: recCommit,
      });

      setGeneratedRecoveryKey(recFormatted);
      setUnlockedFingerprint(umkFp);
      setVaultPassphrase('');
      setNotice(
        'Zero-Knowledge Vault initialized locally via Web Crypto API. Only wrapped AES-256-GCM envelopes were transmitted to the server.'
      );
      await queryClient.invalidateQueries({ queryKey: ['vault-bootstrap'] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Vault initialization failed');
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockLocally = async (e: FormEvent) => {
    e.preventDefault();
    const bs = bootstrapQuery.data;
    if (!bs?.initialized || !bs.kdf_salt_b64 || !bs.umk_metadata?.envelopes.length) return;
    setError(null);
    setBusy(true);
    try {
      const salt = base64ToBytes(bs.kdf_salt_b64);
      const iterations = Number(bs.kdf_params_json.iterations || 600_000);
      const wrapKey = await deriveWrappingKeyFromPassphrase(unlockPassphrase, salt, iterations);
      const activeEnv = bs.umk_metadata.envelopes.find((env) => !env.is_revoked);
      if (!activeEnv) throw new Error('No active key envelope found');
      const rawUmk = await unwrapSymmetricKey(activeEnv, wrapKey);
      const fp = await computeKeyFingerprint(rawUmk);
      if (fp !== bs.umk_metadata.key_fingerprint_sha256) {
        throw new Error('Master key fingerprint mismatch');
      }
      setUnlockedFingerprint(fp);
      setUnlockPassphrase('');
      setNotice('Vault unlocked locally in browser memory. Fingerprint cryptographically verified.');
    } catch {
      setError('Decryption failed: incorrect vault passphrase or tampered envelope.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyRecoveryKey = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const commit = await computeRecoveryCommitment(verifyRecoveryInput);
      await keysApi.verifyRecoveryCommitment(commit);
      setVerifyRecoveryInput('');
      setNotice('Recovery key commitment verified successfully without revealing the key.');
      await queryClient.invalidateQueries({ queryKey: ['vault-bootstrap'] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recovery verification failed');
    }
  };

  const bs = bootstrapQuery.data;

  return (
    <div className="space-y-8">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
          Module 3 — Zero-Knowledge Encryption &amp; Key Management
        </p>
        <h1 className="text-2xl font-bold">Client-Side Cryptographic Vault</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Master keys and recovery keys are generated inside your browser via Web Crypto API and
          wrapped with AES-256-GCM before upload. The server never sees plaintext keys.
        </p>
      </div>

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {notice}
        </div>
      )}
      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {generatedRecoveryKey && (
        <section className="rounded-2xl border border-amber-500/40 bg-amber-500/10 p-6">
          <h2 className="text-base font-bold text-amber-300">
            Save Your Personal Recovery Key Offline (Shown Once)
          </h2>
          <p className="mt-1 text-xs text-amber-200/80">
            If you lose both your vault passphrase and this recovery key, your encrypted files are
            cryptographically unrecoverable by SecureVault.
          </p>
          <div className="mt-3 rounded-xl bg-slate-950 p-4 font-mono text-sm text-amber-200 break-all">
            {generatedRecoveryKey}
          </div>
        </section>
      )}

      {bs && !bs.initialized ? (
        <section className="max-w-xl rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            Initialize Zero-Knowledge Master Key
          </h2>
          <form onSubmit={handleInitializeVault} className="mt-4 space-y-4">
            <div>
              <label className="block text-xs font-semibold uppercase text-slate-500 dark:text-slate-400">
                Vault Passphrase
              </label>
              <input
                type="password"
                required
                minLength={12}
                value={vaultPassphrase}
                onChange={(e) => setVaultPassphrase(e.target.value)}
                placeholder="Strong passphrase (min 12 chars)"
                className="mt-1.5 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2.5 text-sm"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50 transition"
            >
              {busy ? 'Deriving Key & Wrapping Locally...' : 'Generate 256-Bit Master Key Locally'}
            </button>
          </form>
        </section>
      ) : (
        bs?.umk_metadata && (
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="flex items-center gap-2 text-base font-semibold">
                  {unlockedFingerprint ? (
                    <Unlock className="h-4 w-4 text-emerald-400" />
                  ) : (
                    <Lock className="h-4 w-4 text-amber-400" />
                  )}
                  User Master Key (UMK) Status
                </h2>
                <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-400">
                  v{bs.umk_metadata.key_version} • {bs.umk_metadata.algorithm}
                </span>
              </div>
              <div className="rounded-xl bg-slate-50 dark:bg-vault-800/70 p-3 text-xs space-y-1 font-mono">
                <div>Protocol: {bs.umk_metadata.protocol_version}</div>
                <div className="truncate">Fingerprint: {bs.umk_metadata.key_fingerprint_sha256}</div>
                <div>Local Memory State: {unlockedFingerprint ? 'UNLOCKED' : 'LOCKED'}</div>
              </div>

              <form onSubmit={handleUnlockLocally} className="space-y-3">
                <input
                  type="password"
                  required
                  value={unlockPassphrase}
                  onChange={(e) => setUnlockPassphrase(e.target.value)}
                  placeholder="Enter vault passphrase to unwrap UMK locally"
                  className="w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2 text-sm"
                />
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                >
                  {busy ? 'Unwrapping Locally...' : 'Unlock & Verify Key Locally'}
                </button>
              </form>
            </section>

            <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6 space-y-4">
              <h2 className="flex items-center gap-2 text-base font-semibold">
                <ShieldCheck className="h-4 w-4 text-cyan-400" />
                Zero-Knowledge Recovery Key Verification
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Confirm your offline recovery key matches the stored cryptographic commitment hash.
                Your recovery key is hashed locally and never transmitted.
              </p>
              {bs.recovery_credential?.last_verified_at && (
                <div className="text-xs text-emerald-400">
                  Last verified:{' '}
                  {new Date(bs.recovery_credential.last_verified_at).toLocaleString()}
                </div>
              )}
              <form onSubmit={handleVerifyRecoveryKey} className="space-y-3">
                <input
                  type="text"
                  required
                  value={verifyRecoveryInput}
                  onChange={(e) => setVerifyRecoveryInput(e.target.value)}
                  placeholder="XXXX-XXXX-XXXX-..."
                  className="w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2 font-mono text-xs"
                />
                <button
                  type="submit"
                  className="rounded-xl bg-slate-900 dark:bg-vault-700 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-600"
                >
                  Verify Offline Recovery Key
                </button>
              </form>
            </section>
          </div>
        )
      )}
    </div>
  );
}
