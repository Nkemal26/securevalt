"""
SecureVault Zero-Knowledge Client Cryptographic Reference Engine (SV-CHUNK-V1 / SV-ZK-V1).

NOTE ON ZERO-KNOWLEDGE BOUNDARY:
This module is a client-side cryptographic engine (used by desktop/CLI clients and
automated end-to-end cryptographic verification tests). The SecureVault FastAPI server
NEVER calls decrypt_chunks or receives plaintext user DEKs, UMKs, or recovery keys.
"""

import base64
import hashlib
import hmac
import os
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import zstandard as zstd
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_CHUNK_LABEL = b"SV-CHUNK-V1"
PROTOCOL_ENV_SYM_LABEL = b"SV-ENV-SYM-V1"
PROTOCOL_ENV_X25519_LABEL = b"SV-ENV-X25519-V1"
INCOMPRESSIBLE_EXTENSIONS = {
    ".zip",
    ".gz",
    ".zst",
    ".xz",
    ".7z",
    ".rar",
    ".jpg",
    ".jpeg",
    ".png",
    ".webp",
    ".mp4",
    ".mkv",
    ".mp3",
    ".aac",
    ".pdf",
}

MIN_ARGON2_MEMORY_KIB = 32768
MIN_ARGON2_TIME_COST = 2


@dataclass(frozen=True)
class EncryptedChunk:
    chunk_index: int
    plaintext_offset: int
    plaintext_length: int
    compressed_length: int
    compression_id: str  # "none" | "zstd"
    nonce: bytes  # 12 bytes (96-bit)
    aad: bytes
    ciphertext: bytes  # ciphertext || 16-byte GCM tag
    ciphertext_sha256: str
    tenant_dedup_hash: Optional[str]


@dataclass(frozen=True)
class EncryptedFileBundle:
    chunks: List[EncryptedChunk]
    plaintext_size: int
    compressed_size: int
    ciphertext_size: int
    plaintext_sha256: str
    ciphertext_merkle_root: str


def generate_symmetric_key() -> bytes:
    """Generates a cryptographically secure 256-bit key."""
    return os.urandom(32)


def generate_recovery_key() -> Tuple[bytes, str]:
    """
    Generates a 256-bit recovery key and encodes it as human-transcribable Base32
    groups with a 16-bit SHA-256 checksum suffix.
    """
    raw = os.urandom(32)
    checksum = hashlib.sha256(b"SV-REC-CHK:" + raw).digest()[:2]
    encoded = base64.b32encode(raw + checksum).decode("ascii").rstrip("=")
    formatted = "-".join(encoded[i : i + 4] for i in range(0, len(encoded), 4))
    return raw, formatted


def decode_recovery_key(formatted: str) -> bytes:
    """Validates checksum and decodes a formatted personal recovery key."""
    cleaned = formatted.replace("-", "").replace(" ", "").strip().upper()
    padding = "=" * (-len(cleaned) % 8)
    decoded = base64.b32decode(cleaned + padding)
    if len(decoded) != 34:
        raise ValueError("Invalid recovery key length")
    raw, checksum = decoded[:32], decoded[32:]
    expected = hashlib.sha256(b"SV-REC-CHK:" + raw).digest()[:2]
    if not hmac.compare_digest(checksum, expected):
        raise ValueError("Recovery key checksum verification failed")
    return raw


def key_fingerprint_sha256(key_bytes: bytes) -> str:
    return hashlib.sha256(b"SV-KEY-FP-V1:" + key_bytes).hexdigest()


def derive_password_subkeys(
    password: str,
    salt: bytes,
    *,
    memory_cost_kib: int = 65536,
    time_cost: int = 3,
    parallelism: int = 1,
) -> Tuple[str, bytes]:
    """
    Derives two cryptographically independent keys from password + salt using Argon2id + HKDF:
    1. auth_verifier (sent to server, hashed again server-side with Argon2id)
    2. kek_wrap_key (256-bit key that NEVER leaves the client)
    """
    if memory_cost_kib < MIN_ARGON2_MEMORY_KIB or time_cost < MIN_ARGON2_TIME_COST:
        raise ValueError("Argon2id parameters below minimum security floor (downgrade rejected)")
    if len(salt) < 16:
        raise ValueError("KDF salt must be at least 128 bits (16 bytes)")

    pdk = hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost_kib,
        parallelism=parallelism,
        hash_len=64,
        type=Type.ID,
    )
    auth_bytes = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"SV-AUTH-V1",
    ).derive(pdk)
    kek_wrap_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"SV-KEK-WRAP-V1",
    ).derive(pdk)
    return base64.urlsafe_b64encode(auth_bytes).decode("ascii"), kek_wrap_key


def derive_tenant_dedup_key(master_key: bytes, tenant_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=tenant_id.encode("utf-8"),
        info=b"SV-TENANT-DEDUP-V1",
    ).derive(master_key)


def _lp(value: bytes) -> bytes:
    """Length-prefixed encoding prevents AAD field-boundary ambiguity."""
    return struct.pack(">I", len(value)) + value


def build_chunk_aad(
    *,
    tenant_id: str,
    file_id: str,
    file_version_id: str,
    key_id: str,
    key_version: int,
    chunk_index: int,
    total_chunks: int,
    compression_id: str,
) -> bytes:
    return b"".join(
        [
            _lp(PROTOCOL_CHUNK_LABEL),
            _lp(tenant_id.encode("utf-8")),
            _lp(file_id.encode("utf-8")),
            _lp(file_version_id.encode("utf-8")),
            _lp(key_id.encode("utf-8")),
            struct.pack(">III", key_version, chunk_index, total_chunks),
            _lp(compression_id.encode("utf-8")),
        ]
    )


def compute_merkle_root(hex_digests: List[str]) -> str:
    """Computes a binary SHA-256 Merkle root over ordered chunk ciphertext digests."""
    if not hex_digests:
        return hashlib.sha256(b"SV-EMPTY-MERKLE").hexdigest()
    level = [bytes.fromhex(h) for h in hex_digests]
    while len(level) > 1:
        next_level: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0].hex()


def _should_compress(filename: Optional[str]) -> bool:
    if not filename:
        return True
    lower = filename.lower()
    return not any(lower.endswith(ext) for ext in INCOMPRESSIBLE_EXTENSIONS)


def encrypt_bytes_chunked(
    data: bytes,
    *,
    dek: bytes,
    tenant_id: str,
    file_id: str,
    file_version_id: str,
    key_id: str,
    key_version: int = 1,
    chunk_size: int = 1024 * 1024,
    filename: Optional[str] = None,
    enable_compression: bool = True,
    tenant_dedup_key: Optional[bytes] = None,
) -> EncryptedFileBundle:
    """
    Splits plaintext into chunks, compresses eligible chunks BEFORE encryption (zstd),
    encrypts each chunk using AES-256-GCM with a unique 96-bit nonce (64-bit CSPRNG prefix
    + 32-bit chunk counter, strictly guaranteeing zero nonce reuse) and canonical AAD.
    """
    if len(dek) != 32:
        raise ValueError("DEK must be 256 bits (32 bytes)")

    plaintext_sha256 = hashlib.sha256(data).hexdigest()
    raw_chunks = [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)] or [b""]
    total_chunks = len(raw_chunks)
    nonce_prefix = os.urandom(8)
    aesgcm = AESGCM(dek)
    compressor = zstd.ZstdCompressor(level=3)
    allow_compress = enable_compression and _should_compress(filename)

    encrypted_chunks: List[EncryptedChunk] = []
    offset = 0
    total_compressed = 0
    total_ciphertext = 0

    for idx, chunk in enumerate(raw_chunks):
        dedup_hash = (
            hmac.new(tenant_dedup_key, chunk, hashlib.sha256).hexdigest()
            if tenant_dedup_key is not None
            else None
        )

        payload = chunk
        compression_id = "none"
        if allow_compress and len(chunk) >= 64:
            comp = compressor.compress(chunk)
            if len(comp) < int(len(chunk) * 0.95):
                payload = comp
                compression_id = "zstd"

        nonce = nonce_prefix + struct.pack(">I", idx)
        aad = build_chunk_aad(
            tenant_id=tenant_id,
            file_id=file_id,
            file_version_id=file_version_id,
            key_id=key_id,
            key_version=key_version,
            chunk_index=idx,
            total_chunks=total_chunks,
            compression_id=compression_id,
        )
        ciphertext = aesgcm.encrypt(nonce, payload, aad)
        ct_sha256 = hashlib.sha256(ciphertext).hexdigest()

        encrypted_chunks.append(
            EncryptedChunk(
                chunk_index=idx,
                plaintext_offset=offset,
                plaintext_length=len(chunk),
                compressed_length=len(payload),
                compression_id=compression_id,
                nonce=nonce,
                aad=aad,
                ciphertext=ciphertext,
                ciphertext_sha256=ct_sha256,
                tenant_dedup_hash=dedup_hash,
            )
        )
        offset += len(chunk)
        total_compressed += len(payload)
        total_ciphertext += len(ciphertext)

    merkle_root = compute_merkle_root([c.ciphertext_sha256 for c in encrypted_chunks])
    return EncryptedFileBundle(
        chunks=encrypted_chunks,
        plaintext_size=len(data),
        compressed_size=total_compressed,
        ciphertext_size=total_ciphertext,
        plaintext_sha256=plaintext_sha256,
        ciphertext_merkle_root=merkle_root,
    )


def decrypt_bytes_chunked(
    chunks: List[EncryptedChunk],
    *,
    dek: bytes,
    tenant_id: str,
    file_id: str,
    file_version_id: str,
    key_id: str,
    key_version: int = 1,
    expected_plaintext_sha256: Optional[str] = None,
    expected_merkle_root: Optional[str] = None,
) -> bytes:
    """
    Verifies ciphertext hashes, Merkle root, AES-256-GCM authentication tags, canonical AAD,
    decompresses zstd payloads, and checks reassembled plaintext SHA-256 integrity.
    """
    if len(dek) != 32:
        raise ValueError("DEK must be 256 bits (32 bytes)")

    ordered = sorted(chunks, key=lambda c: c.chunk_index)
    total_chunks = len(ordered)
    observed_hashes = [hashlib.sha256(c.ciphertext).hexdigest() for c in ordered]

    for c, obs in zip(ordered, observed_hashes):
        if not hmac.compare_digest(obs, c.ciphertext_sha256):
            raise ValueError(f"Ciphertext SHA-256 mismatch on chunk {c.chunk_index}")

    if expected_merkle_root is not None:
        actual_root = compute_merkle_root(observed_hashes)
        if not hmac.compare_digest(actual_root, expected_merkle_root):
            raise ValueError("Ciphertext Merkle root verification failed")

    aesgcm = AESGCM(dek)
    decompressor = zstd.ZstdDecompressor()
    parts: List[bytes] = []

    for expected_idx, chunk in enumerate(ordered):
        if chunk.chunk_index != expected_idx:
            raise ValueError("Chunk sequence gap or reordering detected")
        expected_aad = build_chunk_aad(
            tenant_id=tenant_id,
            file_id=file_id,
            file_version_id=file_version_id,
            key_id=key_id,
            key_version=key_version,
            chunk_index=chunk.chunk_index,
            total_chunks=total_chunks,
            compression_id=chunk.compression_id,
        )
        # Recompute canonical AAD so tampered/spliced chunks ALWAYS fail GCM tag check
        plaintext_or_compressed = aesgcm.decrypt(chunk.nonce, chunk.ciphertext, expected_aad)
        if chunk.compression_id == "zstd":
            parts.append(decompressor.decompress(plaintext_or_compressed))
        elif chunk.compression_id == "none":
            parts.append(plaintext_or_compressed)
        else:
            raise ValueError(f"Unsupported compression_id: {chunk.compression_id}")

    assembled = b"".join(parts)
    if expected_plaintext_sha256 is not None:
        actual_pt_sha256 = hashlib.sha256(assembled).hexdigest()
        if not hmac.compare_digest(actual_pt_sha256, expected_plaintext_sha256):
            raise ValueError("Restored plaintext SHA-256 integrity verification failed")
    return assembled


def wrap_key_symmetric(
    target_key: bytes, *, wrapping_key: bytes, context_aad: bytes
) -> Dict[str, str]:
    nonce = os.urandom(12)
    aad = PROTOCOL_ENV_SYM_LABEL + b":" + context_aad
    ct = AESGCM(wrapping_key).encrypt(nonce, target_key, aad)
    return {
        "wrapping_algorithm": "AES-256-GCM",
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "wrapped_key_ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "aad_b64": base64.b64encode(aad).decode("ascii"),
    }


def unwrap_key_symmetric(
    envelope: Dict[str, str], *, wrapping_key: bytes, expected_context_aad: bytes
) -> bytes:
    expected_aad = PROTOCOL_ENV_SYM_LABEL + b":" + expected_context_aad
    nonce = base64.b64decode(envelope["nonce_b64"])
    ct = base64.b64decode(envelope["wrapped_key_ciphertext_b64"])
    return AESGCM(wrapping_key).decrypt(nonce, ct, expected_aad)


def generate_x25519_keypair() -> Tuple[bytes, bytes]:
    priv = x25519.X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return priv_raw, pub_raw


def generate_ed25519_keypair() -> Tuple[bytes, bytes]:
    priv = ed25519.Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return priv_raw, pub_raw


def wrap_key_x25519(
    target_key: bytes, *, recipient_public_key_raw: bytes, context_aad: bytes
) -> Dict[str, str]:
    """Wraps a symmetric DEK for a recipient using Ephemeral-Static X25519 + HKDF-SHA-256 + AES-256-GCM."""
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    recipient_pub = x25519.X25519PublicKey.from_public_bytes(recipient_public_key_raw)
    shared = eph_priv.exchange(recipient_pub)

    aad = PROTOCOL_ENV_X25519_LABEL + b":" + context_aad
    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw + recipient_public_key_raw,
        info=aad,
    ).derive(shared)

    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, target_key, aad)
    return {
        "wrapping_algorithm": "X25519-HKDF-AES-256-GCM",
        "ephemeral_public_key_b64": base64.b64encode(eph_pub_raw).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "wrapped_key_ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "aad_b64": base64.b64encode(aad).decode("ascii"),
    }


def unwrap_key_x25519(
    envelope: Dict[str, str], *, recipient_private_key_raw: bytes, expected_context_aad: bytes
) -> bytes:
    priv = x25519.X25519PrivateKey.from_private_bytes(recipient_private_key_raw)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    eph_pub_raw = base64.b64decode(envelope["ephemeral_public_key_b64"])
    eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
    shared = priv.exchange(eph_pub)

    expected_aad = PROTOCOL_ENV_X25519_LABEL + b":" + expected_context_aad
    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw + pub_raw,
        info=expected_aad,
    ).derive(shared)

    nonce = base64.b64decode(envelope["nonce_b64"])
    ct = base64.b64decode(envelope["wrapped_key_ciphertext_b64"])
    return AESGCM(kek).decrypt(nonce, ct, expected_aad)
