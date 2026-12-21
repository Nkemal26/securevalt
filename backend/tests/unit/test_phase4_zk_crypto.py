import os
import uuid
from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidTag

from app.security.zk_crypto import (
    decode_recovery_key,
    decrypt_bytes_chunked,
    derive_password_subkeys,
    derive_tenant_dedup_key,
    encrypt_bytes_chunked,
    generate_recovery_key,
    generate_symmetric_key,
    generate_x25519_keypair,
    unwrap_key_symmetric,
    unwrap_key_x25519,
    wrap_key_symmetric,
    wrap_key_x25519,
)


def test_argon2id_subkey_separation_and_downgrade_rejection() -> None:
    salt = os.urandom(16)
    auth_v, kek = derive_password_subkeys("StrongVaultPass!2026", salt)
    assert len(kek) == 32
    assert auth_v
    assert kek != auth_v.encode("utf-8")

    # Reject downgraded Argon2id memory/time floor
    with pytest.raises(ValueError, match="downgrade"):
        derive_password_subkeys("StrongVaultPass!2026", salt, memory_cost_kib=4096, time_cost=1)


def test_chunked_aes256_gcm_compression_dedup_and_tamper_detection() -> None:
    dek = generate_symmetric_key()
    umk = generate_symmetric_key()
    tenant_id = str(uuid.uuid4())
    file_id = str(uuid.uuid4())
    ver_id = str(uuid.uuid4())
    key_id = str(uuid.uuid4())
    dedup_key = derive_tenant_dedup_key(umk, tenant_id)

    # Highly compressible payload spanning 3 chunks
    plaintext = (b"SecureVault Zero-Knowledge Backup Payload Line.\n" * 6000)
    bundle = encrypt_bytes_chunked(
        plaintext,
        dek=dek,
        tenant_id=tenant_id,
        file_id=file_id,
        file_version_id=ver_id,
        key_id=key_id,
        key_version=1,
        chunk_size=65536,
        filename="financial_ledger.csv",
        enable_compression=True,
        tenant_dedup_key=dedup_key,
    )
    assert len(bundle.chunks) >= 3
    # Verify compression happened BEFORE encryption
    assert bundle.compressed_size < bundle.plaintext_size
    assert all(c.compression_id == "zstd" for c in bundle.chunks)
    # Verify all 96-bit nonces are unique
    nonces = [c.nonce for c in bundle.chunks]
    assert len(set(nonces)) == len(nonces)
    assert all(len(n) == 12 for n in nonces)

    # Clean decrypt passes Merkle root, GCM tags, and plaintext SHA-256 verification
    restored = decrypt_bytes_chunked(
        bundle.chunks,
        dek=dek,
        tenant_id=tenant_id,
        file_id=file_id,
        file_version_id=ver_id,
        key_id=key_id,
        key_version=1,
        expected_plaintext_sha256=bundle.plaintext_sha256,
        expected_merkle_root=bundle.ciphertext_merkle_root,
    )
    assert restored == plaintext

    # 1. Tamper 1 bit of ciphertext -> MUST fail
    tampered_ct = bytearray(bundle.chunks[1].ciphertext)
    tampered_ct[0] ^= 0x01
    bad_chunks = list(bundle.chunks)
    bad_chunks[1] = replace(bad_chunks[1], ciphertext=bytes(tampered_ct))
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        decrypt_bytes_chunked(
            bad_chunks,
            dek=dek,
            tenant_id=tenant_id,
            file_id=file_id,
            file_version_id=ver_id,
            key_id=key_id,
        )

    # 2. Cross-tenant AAD substitution -> MUST fail GCM auth tag
    with pytest.raises(InvalidTag):
        decrypt_bytes_chunked(
            bundle.chunks,
            dek=dek,
            tenant_id=str(uuid.uuid4()),
            file_id=file_id,
            file_version_id=ver_id,
            key_id=key_id,
        )

    # 3. Wrong key version (downgrade) -> MUST fail GCM auth tag
    with pytest.raises(InvalidTag):
        decrypt_bytes_chunked(
            bundle.chunks,
            dek=dek,
            tenant_id=tenant_id,
            file_id=file_id,
            file_version_id=ver_id,
            key_id=key_id,
            key_version=2,
        )

    # 4. Chunk reordering attack (swap chunk 0 and chunk 1) -> MUST fail GCM auth tag
    swapped = [
        replace(bundle.chunks[1], chunk_index=0),
        replace(bundle.chunks[0], chunk_index=1),
        *bundle.chunks[2:],
    ]
    with pytest.raises(InvalidTag):
        decrypt_bytes_chunked(
            swapped,
            dek=dek,
            tenant_id=tenant_id,
            file_id=file_id,
            file_version_id=ver_id,
            key_id=key_id,
        )

    # 5. Tenant-isolated dedup hashes differ across tenants for identical content
    other_dedup_key = derive_tenant_dedup_key(generate_symmetric_key(), str(uuid.uuid4()))
    other_bundle = encrypt_bytes_chunked(
        plaintext,
        dek=generate_symmetric_key(),
        tenant_id=tenant_id,
        file_id=file_id,
        file_version_id=ver_id,
        key_id=key_id,
        chunk_size=65536,
        tenant_dedup_key=other_dedup_key,
    )
    assert bundle.chunks[0].tenant_dedup_hash != other_bundle.chunks[0].tenant_dedup_hash


def test_symmetric_and_x25519_key_wrapping_and_recovery_key() -> None:
    dek = generate_symmetric_key()
    umk = generate_symmetric_key()
    aad = b"file:123:v1"

    env_sym = wrap_key_symmetric(dek, wrapping_key=umk, context_aad=aad)
    assert unwrap_key_symmetric(env_sym, wrapping_key=umk, expected_context_aad=aad) == dek
    with pytest.raises(InvalidTag):
        unwrap_key_symmetric(env_sym, wrapping_key=umk, expected_context_aad=b"file:999:v1")

    # X25519 recipient sharing / org recovery envelope
    recip_priv, recip_pub = generate_x25519_keypair()
    wrong_priv, _ = generate_x25519_keypair()
    env_x = wrap_key_x25519(dek, recipient_public_key_raw=recip_pub, context_aad=aad)
    assert unwrap_key_x25519(env_x, recipient_private_key_raw=recip_priv, expected_context_aad=aad) == dek
    with pytest.raises(InvalidTag):
        unwrap_key_x25519(env_x, recipient_private_key_raw=wrong_priv, expected_context_aad=aad)

    # Recovery key checksum integrity
    raw_rec, formatted_rec = generate_recovery_key()
    assert decode_recovery_key(formatted_rec) == raw_rec
    tampered_rec = ("A" if formatted_rec[0] != "A" else "B") + formatted_rec[1:]
    with pytest.raises(ValueError, match="checksum"):
        decode_recovery_key(tampered_rec)
