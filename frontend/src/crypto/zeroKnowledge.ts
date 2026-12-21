/**
 * SecureVault Browser-Side Zero-Knowledge Cryptographic Engine (Web Crypto API).
 *
 * All key generation, key wrapping, file encryption, and integrity verification run
 * strictly inside the client browser. Plaintext keys NEVER leave this module to the backend.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(data)));
  return Array.from(hash)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function generateRandomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export async function generateRecoveryKey(): Promise<{ raw: Uint8Array; formatted: string }> {
  const raw = generateRandomBytes(32);
  const prefix = new TextEncoder().encode('SV-REC-CHK:');
  const combined = new Uint8Array(prefix.length + raw.length);
  combined.set(prefix, 0);
  combined.set(raw, prefix.length);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(combined)));
  const withChecksum = new Uint8Array(34);
  withChecksum.set(raw, 0);
  withChecksum.set(digest.slice(0, 2), 32);

  const b32 = encodeBase32(withChecksum);
  const groups = b32.match(/.{1,4}/g) ?? [b32];
  return { raw, formatted: groups.join('-') };
}

export async function deriveWrappingKeyFromPassphrase(
  passphrase: string,
  salt: Uint8Array,
  iterations = 600_000
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(salt),
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function deriveWrappingKeyFromRawBytes(
  rawSecret: Uint8Array,
  salt: Uint8Array
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey('raw', toArrayBuffer(rawSecret), 'HKDF', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(salt),
      info: new TextEncoder().encode('SV-RECOVERY-WRAP-V1'),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function wrapSymmetricKey(
  rawKey: Uint8Array,
  wrappingKey: CryptoKey,
  aadText: string
): Promise<{ nonce_b64: string; wrapped_key_ciphertext_b64: string; aad_b64: string }> {
  const nonce = generateRandomBytes(12);
  const aad = new TextEncoder().encode(aadText);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: toArrayBuffer(aad) },
      wrappingKey,
      toArrayBuffer(rawKey)
    )
  );
  return {
    nonce_b64: bytesToBase64(nonce),
    wrapped_key_ciphertext_b64: bytesToBase64(ct),
    aad_b64: bytesToBase64(aad),
  };
}

export async function unwrapSymmetricKey(
  wrapped: { nonce_b64: string; wrapped_key_ciphertext_b64: string; aad_b64: string },
  wrappingKey: CryptoKey
): Promise<Uint8Array> {
  const nonce = base64ToBytes(wrapped.nonce_b64);
  const ct = base64ToBytes(wrapped.wrapped_key_ciphertext_b64);
  const aad = base64ToBytes(wrapped.aad_b64);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: toArrayBuffer(aad) },
    wrappingKey,
    toArrayBuffer(ct)
  );
  return new Uint8Array(pt);
}

export async function encryptBytesAesGcm(
  plaintext: Uint8Array,
  rawDek: Uint8Array,
  aad: Uint8Array
): Promise<{ nonce: Uint8Array; ciphertext: Uint8Array; ciphertextSha256: string }> {
  const key = await crypto.subtle.importKey('raw', toArrayBuffer(rawDek), 'AES-GCM', false, [
    'encrypt',
  ]);
  const nonce = generateRandomBytes(12);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: toArrayBuffer(aad) },
      key,
      toArrayBuffer(plaintext)
    )
  );
  const ciphertextSha256 = await sha256Hex(ciphertext);
  return { nonce, ciphertext, ciphertextSha256 };
}

export async function decryptBytesAesGcm(
  ciphertext: Uint8Array,
  rawDek: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', toArrayBuffer(rawDek), 'AES-GCM', false, [
    'decrypt',
  ]);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: toArrayBuffer(aad) },
    key,
    toArrayBuffer(ciphertext)
  );
  return new Uint8Array(pt);
}

export async function computeKeyFingerprint(rawKey: Uint8Array): Promise<string> {
  const label = new TextEncoder().encode('SV-KEY-FP-V1:');
  const buf = new Uint8Array(label.length + rawKey.length);
  buf.set(label, 0);
  buf.set(rawKey, label.length);
  return sha256Hex(buf);
}

export async function computeRecoveryCommitment(formattedRecoveryKey: string): Promise<string> {
  const normalized = formattedRecoveryKey.replace(/[-\s]/g, '').toUpperCase();
  return sha256Hex(new TextEncoder().encode(`SV-REC-COMMIT-V1:${normalized}`));
}
