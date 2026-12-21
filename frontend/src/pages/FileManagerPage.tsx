import { ChangeEvent, FormEvent, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileLock2,
  Folder,
  FolderPlus,
  History,
  RotateCcw,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  base64ToBytes,
  bytesToBase64,
  computeKeyFingerprint,
  decryptBytesAesGcm,
  deriveWrappingKeyFromPassphrase,
  encryptBytesAesGcm,
  generateRandomBytes,
  sha256Hex,
  unwrapSymmetricKey,
  wrapSymmetricKey,
} from '../crypto/zeroKnowledge';
import { filesApi, keysApi, type VaultFileInfo } from '../services/api';
import { useAuthStore } from '../stores/authStore';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(2)} MiB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
}

export function FileManagerPage() {
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);

  const [currentFolderId, setCurrentFolderId] = useState<string | null>(null);
  const [showTrash, setShowTrash] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [newFolderName, setNewFolderName] = useState('');
  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [selectedVersionsFile, setSelectedVersionsFile] = useState<VaultFileInfo | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const filesQuery = useQuery({
    queryKey: ['vault-files', currentFolderId, showTrash, searchTerm],
    queryFn: () =>
      filesApi.list({
        parent_folder_id: currentFolderId,
        include_deleted: showTrash,
        q: searchTerm || undefined,
      }),
  });

  const analyticsQuery = useQuery({
    queryKey: ['storage-analytics'],
    queryFn: filesApi.getStorageAnalytics,
  });

  const handleCreateFolder = async (e: FormEvent) => {
    e.preventDefault();
    if (!newFolderName.trim()) return;
    setError(null);
    try {
      await filesApi.createFolder({
        display_name: newFolderName.trim(),
        parent_folder_id: currentFolderId,
      });
      setNewFolderName('');
      setNotice('Folder created.');
      await queryClient.invalidateQueries({ queryKey: ['vault-files'] });
      await queryClient.invalidateQueries({ queryKey: ['storage-analytics'] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create folder');
    }
  };

  const handleEncryptedUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !user) return;
    if (vaultPassphrase.length < 12) {
      setError('Enter your Vault Passphrase (min 12 chars) to encrypt & wrap the file DEK locally.');
      return;
    }

    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const plaintext = new Uint8Array(await file.arrayBuffer());
      const plaintextSha256 = await sha256Hex(plaintext);

      // Derive local wrapping key from passphrase + per-user deterministic salt or vault bootstrap
      const bs = await keysApi.getVaultBootstrap();
      if (!bs.initialized || !bs.kdf_salt_b64 || !bs.umk_metadata?.envelopes.length) {
        throw new Error('Initialize your Zero-Knowledge Vault in Vault Keys before uploading files.');
      }
      const salt = base64ToBytes(bs.kdf_salt_b64);
      const iterations = Number(bs.kdf_params_json.iterations || 600_000);
      const pwWrapKey = await deriveWrappingKeyFromPassphrase(vaultPassphrase, salt, iterations);
      const activeUmkEnv = bs.umk_metadata.envelopes.find((env) => !env.is_revoked);
      if (!activeUmkEnv) throw new Error('No active UMK envelope found');
      const rawUmk = await unwrapSymmetricKey(activeUmkEnv, pwWrapKey);
      const umkCryptoKey = await crypto.subtle.importKey(
        'raw',
        rawUmk.buffer.slice(rawUmk.byteOffset, rawUmk.byteOffset + rawUmk.byteLength) as ArrayBuffer,
        'AES-GCM',
        false,
        ['encrypt', 'decrypt']
      );

      // Generate fresh 256-bit File DEK and wrap under User Master Key
      const fileDek = generateRandomBytes(32);
      const fileDekFp = await computeKeyFingerprint(fileDek);
      const dekWrap = await wrapSymmetricKey(fileDek, umkCryptoKey, `SV-FILE-DEK:${user.id}`);
      const keyMeta = await keysApi.registerKeyWithEnvelopes({
        key_scope: 'file_dek',
        algorithm: 'AES-256-GCM',
        key_fingerprint_sha256: fileDekFp,
        envelopes: [
          {
            recipient_type: 'user',
            recipient_id: user.id,
            wrapping_algorithm: 'AES-256-GCM',
            nonce_b64: dekWrap.nonce_b64,
            wrapped_key_ciphertext_b64: dekWrap.wrapped_key_ciphertext_b64,
            aad_b64: dekWrap.aad_b64,
          },
        ],
      });

      // Encrypt file locally in 1 MiB chunks using AES-256-GCM
      const chunkSize = 1024 * 1024;
      const committedChunks = [];
      let totalCiphertextBytes = 0;
      const chunkHashes: string[] = [];

      const totalChunks = Math.max(1, Math.ceil(plaintext.length / chunkSize));
      for (let idx = 0; idx < totalChunks; idx += 1) {
        const start = idx * chunkSize;
        const slice = plaintext.slice(start, start + chunkSize);
        const aadBytes = new TextEncoder().encode(
          `SV-CHUNK-V1:${user.id}:${keyMeta.id}:${idx}:${totalChunks}`
        );
        const enc = await encryptBytesAesGcm(slice, fileDek, aadBytes);
        const uploaded = await filesApi.uploadEncryptedChunk({
          ciphertext: enc.ciphertext,
          ciphertextSha256: enc.ciphertextSha256,
        });
        totalCiphertextBytes += enc.ciphertext.length;
        chunkHashes.push(enc.ciphertextSha256);
        committedChunks.push({
          storage_object_id: uploaded.storage_object_id,
          chunk_index: idx,
          plaintext_offset: start,
          plaintext_length: slice.length,
          compressed_length: slice.length,
          compression_id: 'none',
          nonce_b64: bytesToBase64(enc.nonce),
          aad_b64: bytesToBase64(aadBytes),
          ciphertext_length: enc.ciphertext.length,
        });
      }

      const merkleRoot = await sha256Hex(new TextEncoder().encode(chunkHashes.join(':')));
      await filesApi.commitFile({
        parent_folder_id: currentFolderId,
        display_name: file.name,
        mime_type: file.type || 'application/octet-stream',
        key_metadata_id: keyMeta.id,
        plaintext_size_bytes: plaintext.length,
        compressed_size_bytes: plaintext.length,
        ciphertext_size_bytes: totalCiphertextBytes,
        plaintext_sha256: plaintextSha256,
        ciphertext_merkle_root_sha256: merkleRoot,
        compression_algorithm: 'none',
        chunks: committedChunks,
      });

      setNotice(
        `Encrypted "${file.name}" locally (AES-256-GCM, ${totalChunks} chunk(s)) and uploaded ciphertext to vault.`
      );
      await queryClient.invalidateQueries({ queryKey: ['vault-files'] });
      await queryClient.invalidateQueries({ queryKey: ['storage-analytics'] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Encrypted upload failed');
    } finally {
      setBusy(false);
    }
  };

  const handleDecryptDownload = async (file: VaultFileInfo, versionNumber: number) => {
    if (vaultPassphrase.length < 12) {
      setError('Enter your Vault Passphrase to unwrap the file DEK and decrypt locally.');
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const bs = await keysApi.getVaultBootstrap();
      if (!bs.initialized || !bs.kdf_salt_b64 || !bs.umk_metadata?.envelopes.length) {
        throw new Error('Vault keys are not initialized.');
      }
      const salt = base64ToBytes(bs.kdf_salt_b64);
      const iterations = Number(bs.kdf_params_json.iterations || 600_000);
      const pwWrapKey = await deriveWrappingKeyFromPassphrase(vaultPassphrase, salt, iterations);
      const activeUmkEnv = bs.umk_metadata.envelopes.find((env) => !env.is_revoked);
      if (!activeUmkEnv) throw new Error('No active UMK envelope');
      const rawUmk = await unwrapSymmetricKey(activeUmkEnv, pwWrapKey);
      const umkCryptoKey = await crypto.subtle.importKey(
        'raw',
        rawUmk.buffer.slice(rawUmk.byteOffset, rawUmk.byteOffset + rawUmk.byteLength) as ArrayBuffer,
        'AES-GCM',
        false,
        ['decrypt']
      );

      const manifest = await filesApi.getVersionManifest(file.id, versionNumber);
      const allKeys = await keysApi.listKeys();
      const keyMeta = allKeys.find((k) => k.id === manifest.key_metadata_id);
      const dekEnv = keyMeta?.envelopes.find((env) => !env.is_revoked);
      if (!dekEnv) throw new Error('File DEK envelope not found');
      const rawDek = await unwrapSymmetricKey(dekEnv, umkCryptoKey);

      const decryptedParts: Uint8Array[] = [];
      let totalLen = 0;
      for (const ch of manifest.chunks) {
        const ct = await filesApi.downloadEncryptedChunk(ch.storage_object_id);
        const pt = await decryptBytesAesGcm(
          ct,
          rawDek,
          base64ToBytes(ch.nonce_b64),
          base64ToBytes(ch.aad_b64)
        );
        decryptedParts.push(pt);
        totalLen += pt.length;
      }

      const assembled = new Uint8Array(totalLen);
      let offset = 0;
      for (const part of decryptedParts) {
        assembled.set(part, offset);
        offset += part.length;
      }

      const verifiedSha256 = await sha256Hex(assembled);
      if (verifiedSha256 !== manifest.plaintext_sha256) {
        throw new Error('Cryptographic SHA-256 integrity check FAILED after decryption!');
      }

      const blob = new Blob([assembled]);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = file.display_name;
      link.click();
      URL.revokeObjectURL(url);
      setNotice(
        `Decrypted "${file.display_name}" v${versionNumber} locally; SHA-256 integrity verified.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Local decryption failed');
    } finally {
      setBusy(false);
    }
  };

  const analytics = analyticsQuery.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
            Modules 4 &amp; 7 — Zero-Knowledge File Vault &amp; Storage Optimization
          </p>
          <h1 className="text-2xl font-bold">Encrypted File Manager</h1>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setShowTrash((v) => !v);
              setCurrentFolderId(null);
            }}
            className={`rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
              showTrash
                ? 'border-amber-500 bg-amber-500/15 text-amber-400'
                : 'border-slate-300 dark:border-vault-700'
            }`}
          >
            {showTrash ? 'Viewing Trash (Switch to Active)' : 'View Trash'}
          </button>
        </div>
      </div>

      {/* Live Storage Analytics */}
      {analytics && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-4">
            <div className="text-xs text-slate-500">Protected Files / Versions</div>
            <div className="mt-1 text-xl font-bold">
              {analytics.file_count} / {analytics.version_count}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-4">
            <div className="text-xs text-slate-500">Logical Data Size</div>
            <div className="mt-1 text-xl font-bold">{formatBytes(analytics.logical_bytes)}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-4">
            <div className="text-xs text-slate-500">Stored Ciphertext</div>
            <div className="mt-1 text-xl font-bold text-emerald-400">
              {formatBytes(analytics.stored_ciphertext_bytes)}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-4">
            <div className="text-xs text-slate-500">Deduplication Savings</div>
            <div className="mt-1 text-xl font-bold text-cyan-400">
              {formatBytes(analytics.dedup_saved_bytes)}
            </div>
          </div>
        </div>
      )}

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

      {/* Encryption Passphrase + Upload + Create Folder Toolbar */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-5 space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <input
            type="password"
            value={vaultPassphrase}
            onChange={(e) => setVaultPassphrase(e.target.value)}
            placeholder="Vault passphrase (used locally in browser for AES-256-GCM)"
            className="min-w-[280px] flex-1 rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2 text-sm"
          />
          <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 transition">
            <Upload className="h-4 w-4" />
            {busy ? 'Encrypting...' : 'Encrypt & Upload File'}
            <input type="file" onChange={handleEncryptedUpload} disabled={busy} className="hidden" />
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <form onSubmit={handleCreateFolder} className="flex gap-2">
            <input
              type="text"
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder="New folder name"
              className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-1.5 text-sm"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 dark:border-vault-700 px-3 py-1.5 text-xs font-semibold hover:border-emerald-500"
            >
              <FolderPlus className="h-4 w-4" />
              New Folder
            </button>
          </form>

          <div className="relative ml-auto min-w-[220px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search files..."
              className="w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 pl-9 pr-3 py-1.5 text-sm"
            />
          </div>
        </div>
      </section>

      {/* File Table */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        {currentFolderId && (
          <button
            type="button"
            onClick={() => setCurrentFolderId(null)}
            className="mb-4 text-xs font-semibold text-emerald-400 hover:underline"
          >
            &larr; Back to Vault Root
          </button>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-vault-700 text-slate-500">
              <tr>
                <th className="py-2 pr-4">Name</th>
                <th className="py-2 pr-4">Size</th>
                <th className="py-2 pr-4">Version</th>
                <th className="py-2 pr-4">Updated</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-vault-700/60">
              {filesQuery.data?.length ? (
                filesQuery.data.map((f) => (
                  <tr key={f.id}>
                    <td className="py-3 pr-4">
                      {f.is_folder ? (
                        <button
                          type="button"
                          onClick={() => setCurrentFolderId(f.id)}
                          className="inline-flex items-center gap-2 font-semibold text-cyan-400 hover:underline"
                        >
                          <Folder className="h-4 w-4" />
                          {f.display_name}
                        </button>
                      ) : (
                        <span className="inline-flex items-center gap-2 font-medium">
                          <FileLock2 className="h-4 w-4 text-emerald-400" />
                          {f.display_name}
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-4">
                      {f.is_folder ? '—' : formatBytes(f.logical_size_bytes)}
                    </td>
                    <td className="py-3 pr-4">
                      {f.is_folder ? '—' : `v${f.current_version_number}`}
                    </td>
                    <td className="py-3 pr-4 font-mono">
                      {new Date(f.updated_at).toLocaleString()}
                    </td>
                    <td className="py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        {!f.is_folder && !f.is_deleted && (
                          <>
                            <button
                              type="button"
                              onClick={() => handleDecryptDownload(f, f.current_version_number)}
                              className="inline-flex items-center gap-1 text-emerald-400 hover:underline"
                            >
                              <Download className="h-3.5 w-3.5" />
                              Decrypt
                            </button>
                            <button
                              type="button"
                              onClick={() => setSelectedVersionsFile(f)}
                              className="inline-flex items-center gap-1 text-cyan-400 hover:underline"
                            >
                              <History className="h-3.5 w-3.5" />
                              Versions ({f.versions.length})
                            </button>
                          </>
                        )}
                        {f.is_deleted ? (
                          <button
                            type="button"
                            onClick={async () => {
                              await filesApi.restoreTrash(f.id);
                              await queryClient.invalidateQueries({ queryKey: ['vault-files'] });
                              await queryClient.invalidateQueries({
                                queryKey: ['storage-analytics'],
                              });
                            }}
                            className="inline-flex items-center gap-1 text-emerald-400 hover:underline"
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            Restore
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={async () => {
                              await filesApi.softDelete(f.id);
                              await queryClient.invalidateQueries({ queryKey: ['vault-files'] });
                              await queryClient.invalidateQueries({
                                queryKey: ['storage-analytics'],
                              });
                            }}
                            className="inline-flex items-center gap-1 text-rose-400 hover:underline"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            Trash
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-500">
                    {showTrash ? 'Trash is empty.' : 'No encrypted files or folders in this view.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {selectedVersionsFile && (
        <section className="rounded-2xl border border-cyan-500/30 bg-white dark:bg-vault-900 p-6">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold">
              Immutable Version History: {selectedVersionsFile.display_name}
            </h2>
            <button
              type="button"
              onClick={() => setSelectedVersionsFile(null)}
              className="text-xs text-slate-400 hover:text-white"
            >
              Close
            </button>
          </div>
          <div className="mt-3 divide-y divide-slate-200 dark:divide-vault-700/70 text-xs">
            {selectedVersionsFile.versions.map((v) => (
              <div key={v.id} className="flex items-center justify-between py-2.5">
                <div>
                  <div className="font-semibold">
                    Version {v.version_number} • {formatBytes(v.plaintext_size_bytes)} •{' '}
                    {v.chunk_count} chunk(s)
                  </div>
                  <div className="font-mono text-[11px] text-slate-500">
                    SHA-256: {v.plaintext_sha256.slice(0, 24)}...
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleDecryptDownload(selectedVersionsFile, v.version_number)}
                  className="rounded-lg bg-emerald-600 px-3 py-1 text-xs font-semibold text-white hover:bg-emerald-500"
                >
                  Restore &amp; Decrypt v{v.version_number}
                </button>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
