//! Zero-knowledge client-side cryptography matching SecureVault SV-CHUNK-V1 wire format.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

pub const PROTOCOL_CHUNK_LABEL: &[u8] = b"SV-CHUNK-V1";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("AES-256-GCM decryption failed (tampered ciphertext, wrong key, or AAD mismatch)")]
    DecryptionFailed,
    #[error("Compression error: {0}")]
    Compression(String),
    #[error("Integrity verification failed: {0}")]
    IntegrityMismatch(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceKeyBundle {
    pub public_signing_key_ed25519_b64: String,
    pub public_exchange_key_x25519_b64: String,
    // Private keys must be persisted strictly via Windows DPAPI / Credential Manager.
    #[serde(skip_serializing)]
    pub private_signing_key_bytes: [u8; 32],
    #[serde(skip_serializing)]
    pub private_exchange_key_bytes: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct EncryptedChunk {
    pub chunk_index: u32,
    pub plaintext_offset: u64,
    pub plaintext_length: usize,
    pub compressed_length: usize,
    pub compression_id: String,
    pub nonce: [u8; 12],
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub ciphertext_sha256: String,
}

pub fn generate_device_keys() -> DeviceKeyBundle {
    let signing = SigningKey::generate(&mut OsRng);
    let exchange = StaticSecret::random_from_rng(OsRng);
    let exchange_pub = X25519PublicKey::from(&exchange);

    DeviceKeyBundle {
        public_signing_key_ed25519_b64: B64.encode(signing.verifying_key().to_bytes()),
        public_exchange_key_x25519_b64: B64.encode(exchange_pub.as_bytes()),
        private_signing_key_bytes: signing.to_bytes(),
        private_exchange_key_bytes: exchange.to_bytes(),
    }
}

pub fn generate_dek() -> [u8; 32] {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}

fn push_lp(buf: &mut Vec<u8>, value: &[u8]) {
    buf.extend_from_slice(&(value.len() as u32).to_be_bytes());
    buf.extend_from_slice(value);
}

pub fn build_chunk_aad(
    tenant_id: &str,
    file_id: &str,
    file_version_id: &str,
    key_id: &str,
    key_version: u32,
    chunk_index: u32,
    total_chunks: u32,
    compression_id: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(256);
    push_lp(&mut aad, PROTOCOL_CHUNK_LABEL);
    push_lp(&mut aad, tenant_id.as_bytes());
    push_lp(&mut aad, file_id.as_bytes());
    push_lp(&mut aad, file_version_id.as_bytes());
    push_lp(&mut aad, key_id.as_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.extend_from_slice(&total_chunks.to_be_bytes());
    push_lp(&mut aad, compression_id.as_bytes());
    aad
}

pub fn encrypt_bytes_chunked(
    data: &[u8],
    dek: &[u8; 32],
    tenant_id: &str,
    file_id: &str,
    file_version_id: &str,
    key_id: &str,
    key_version: u32,
    chunk_size: usize,
) -> Result<(Vec<EncryptedChunk>, String), CryptoError> {
    let plaintext_sha256 = hex::encode(Sha256::digest(data));
    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| CryptoError::EncryptionFailed)?;

    let slices: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(chunk_size).collect()
    };
    let total_chunks = slices.len() as u32;

    let mut nonce_prefix = [0u8; 8];
    OsRng.fill_bytes(&mut nonce_prefix);

    let mut out = Vec::with_capacity(slices.len());
    let mut offset: u64 = 0;

    for (idx, chunk) in slices.iter().enumerate() {
        let idx_u32 = idx as u32;
        let (payload, compression_id) = if chunk.len() >= 64 {
            let compressed = zstd::bulk::compress(chunk, 3)
                .map_err(|e| CryptoError::Compression(e.to_string()))?;
            if compressed.len() < (chunk.len() * 95 / 100) {
                (compressed, "zstd".to_string())
            } else {
                (chunk.to_vec(), "none".to_string())
            }
        } else {
            (chunk.to_vec(), "none".to_string())
        };

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&nonce_prefix);
        nonce_bytes[8..].copy_from_slice(&idx_u32.to_be_bytes());

        let aad = build_chunk_aad(
            tenant_id,
            file_id,
            file_version_id,
            key_id,
            key_version,
            idx_u32,
            total_chunks,
            &compression_id,
        );
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &payload,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let ciphertext_sha256 = hex::encode(Sha256::digest(&ciphertext));
        out.push(EncryptedChunk {
            chunk_index: idx_u32,
            plaintext_offset: offset,
            plaintext_length: chunk.len(),
            compressed_length: payload.len(),
            compression_id,
            nonce: nonce_bytes,
            aad,
            ciphertext,
            ciphertext_sha256,
        });
        offset += chunk.len() as u64;
    }

    Ok((out, plaintext_sha256))
}

pub fn decrypt_bytes_chunked(
    chunks: &[EncryptedChunk],
    dek: &[u8; 32],
    expected_plaintext_sha256: &str,
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| CryptoError::DecryptionFailed)?;
    let mut restored = Vec::new();

    for ch in chunks {
        let actual_ct_hash = hex::encode(Sha256::digest(&ch.ciphertext));
        if actual_ct_hash != ch.ciphertext_sha256 {
            return Err(CryptoError::IntegrityMismatch("ciphertext hash mismatch".into()));
        }
        let plain_or_comp = cipher
            .decrypt(
                Nonce::from_slice(&ch.nonce),
                Payload {
                    msg: &ch.ciphertext,
                    aad: &ch.aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        if ch.compression_id == "zstd" {
            let decomp = zstd::stream::decode_all(plain_or_comp.as_slice())
                .map_err(|e| CryptoError::Compression(e.to_string()))?;
            restored.extend_from_slice(&decomp);
        } else {
            restored.extend_from_slice(&plain_or_comp);
        }
    }

    let restored_sha = hex::encode(Sha256::digest(&restored));
    if restored_sha != expected_plaintext_sha256 {
        return Err(CryptoError::IntegrityMismatch("plaintext SHA-256 mismatch".into()));
    }
    Ok(restored)
}
