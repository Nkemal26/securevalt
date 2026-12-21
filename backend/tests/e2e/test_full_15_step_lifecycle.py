"""
Full 15-Step End-to-End SecureVault Acceptance Lifecycle Test (Section 11).

Executes every step against live PostgreSQL 18, real AES-256-GCM encryption, real zstd
compression, real tenant-isolated deduplication, real Isolation Forest + Random Forest AI
detection, real Ed25519 hash-chained audit logging, and real PDF/CSV report generation.
"""

import base64
import hashlib
import os
import uuid

from fastapi.testclient import TestClient

from app.security.rate_limiter import rate_limiter
from app.security.zk_crypto import (
    EncryptedChunk,
    decrypt_bytes_chunked,
    derive_password_subkeys,
    derive_tenant_dedup_key,
    encrypt_bytes_chunked,
    generate_ed25519_keypair,
    generate_recovery_key,
    generate_symmetric_key,
    generate_x25519_keypair,
    key_fingerprint_sha256,
    unwrap_key_symmetric,
    wrap_key_symmetric,
)


def test_complete_15_step_securevault_lifecycle(client: TestClient) -> None:
    rate_limiter.reset()
    pw1 = "LifeCycle!Vault#2026"
    pw2 = "Recovered!Vault#2027"
    email = f"e2e.{uuid.uuid4().hex[:8]}@securevault.org"

    # STEP 1: Register an individual account & verify email
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": pw1, "full_name": "E2E Lifecycle User"},
    )
    assert reg.status_code == 201
    ver = client.post(
        "/api/v1/auth/verify-email",
        json={"token": reg.json()["dev_verification_token"]},
    )
    assert ver.status_code == 200 and ver.json()["email_verified_at"] is not None

    login = client.post("/api/v1/auth/login", json={"email": email, "password": pw1}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}
    user_id = login["user"]["id"]

    # Initialize Zero-Knowledge Vault (UMK + offline Recovery Key)
    umk = generate_symmetric_key()
    salt = os.urandom(16)
    _, pw_wrap_key = derive_password_subkeys(pw1, salt)
    pw_env = wrap_key_symmetric(umk, wrapping_key=pw_wrap_key, context_aad=f"umk:{user_id}".encode())
    rec_raw, rec_fmt = generate_recovery_key()
    rec_salt = os.urandom(16)
    rec_env = wrap_key_symmetric(umk, wrapping_key=rec_raw, context_aad=f"rec:{user_id}".encode())
    rec_commit = hashlib.sha256(f"SV-REC-COMMIT-V1:{rec_fmt}".encode()).hexdigest()

    init_vault = client.post(
        "/api/v1/keys/vault/initialize",
        json={
            "kdf_salt_b64": base64.b64encode(salt).decode(),
            "kdf_params_json": {"kdf": "Argon2id", "memory_cost_kib": 65536, "time_cost": 3},
            "umk_fingerprint_sha256": key_fingerprint_sha256(umk),
            "umk_password_envelope": {"recipient_type": "user", "recipient_id": user_id, **pw_env},
            "recovery_kdf_salt_b64": base64.b64encode(rec_salt).decode(),
            "recovery_kdf_params_json": {"kdf": "Argon2id", "memory_cost_kib": 65536, "time_cost": 3},
            "recovery_wrapped_master_key_b64": rec_env["wrapped_key_ciphertext_b64"],
            "recovery_nonce_b64": rec_env["nonce_b64"],
            "recovery_aad_b64": rec_env["aad_b64"],
            "recovery_key_commitment_hash": rec_commit,
        },
        headers=headers,
    )
    assert init_vault.status_code == 201

    # STEP 2: Create an organization
    org = client.post(
        "/api/v1/organizations",
        json={"name": "E2E Cyber Resilience Corp", "dedup_enabled": True},
        headers=headers,
    )
    assert org.status_code == 201

    # STEP 3: Register a Windows device
    _, ed_pub = generate_ed25519_keypair()
    _, x_pub = generate_x25519_keypair()
    dev = client.post(
        "/api/v1/devices/register",
        json={
            "name": "WIN11-E2E-HOST",
            "device_type": "windows",
            "os_version": "Windows 11 Pro 24H2",
            "public_signing_key_ed25519": base64.b64encode(ed_pub).decode(),
            "public_exchange_key_x25519": base64.b64encode(x_pub).decode(),
            "authorized_folders": ["C:\\Users\\E2E\\Documents\\Protected"],
        },
        headers=headers,
    )
    assert dev.status_code == 201
    dev_id = dev.json()["device"]["id"]

    # STEP 4: Select protected folder & create backup policy
    pol = client.post(
        "/api/v1/backups/policies",
        json={
            "name": "Protected Docs Policy",
            "backup_type": "incremental",
            "schedule_cron": "0 * * * *",
            "included_paths": ["C:\\Users\\E2E\\Documents\\Protected"],
        },
        headers=headers,
    )
    assert pol.status_code == 201

    # STEP 5 & 6: Encrypt file v1 locally & upload encrypted chunks + verify storage status
    dedup_key = derive_tenant_dedup_key(umk, user_id)
    dek = generate_symmetric_key()
    logical_id = str(uuid.uuid4())
    ver_ctx_id = str(uuid.uuid4())
    key_ctx_id = str(uuid.uuid4())

    block_unchanged = b"Section 1: Unchanged annual audit records.\n" * 1500
    block_v1_tail = b"Section 2: Original Q1 balance sheet.\n" * 1500
    v1_plain = block_unchanged + block_v1_tail

    b1 = encrypt_bytes_chunked(
        v1_plain,
        dek=dek,
        tenant_id=user_id,
        file_id=logical_id,
        file_version_id=ver_ctx_id,
        key_id=key_ctx_id,
        chunk_size=len(block_unchanged),
        filename="annual_audit.csv",
        tenant_dedup_key=dedup_key,
    )

    v1_commits = []
    for ch in b1.chunks:
        up = client.post(
            "/api/v1/files/chunks/upload",
            data={
                "ciphertext_sha256": ch.ciphertext_sha256,
                "tenant_chunk_hash": ch.tenant_dedup_hash,
            },
            files={"chunk_file": ("c.enc", ch.ciphertext, "application/octet-stream")},
            headers=headers,
        )
        assert up.status_code == 201
        v1_commits.append(
            {
                "storage_object_id": up.json()["storage_object_id"],
                "chunk_index": ch.chunk_index,
                "plaintext_offset": ch.plaintext_offset,
                "plaintext_length": ch.plaintext_length,
                "compressed_length": ch.compressed_length,
                "compression_id": ch.compression_id,
                "nonce_b64": base64.b64encode(ch.nonce).decode(),
                "aad_b64": base64.b64encode(ch.aad).decode(),
                "ciphertext_length": len(ch.ciphertext),
            }
        )

    vf1 = client.post(
        "/api/v1/files",
        json={
            "display_name": "annual_audit.csv",
            "plaintext_size_bytes": b1.plaintext_size,
            "compressed_size_bytes": b1.compressed_size,
            "ciphertext_size_bytes": b1.ciphertext_size,
            "plaintext_sha256": b1.plaintext_sha256,
            "ciphertext_merkle_root_sha256": b1.ciphertext_merkle_root,
            "compression_algorithm": "zstd",
            "chunks": v1_commits,
        },
        headers=headers,
    ).json()
    file_id = vf1["id"]
    fv1_id = vf1["versions"][0]["id"]

    # STEP 7: Verify storage status & complete full backup job -> creates verified RecoveryPoint
    assert client.get("/api/v1/storage/status", headers=headers).status_code == 200
    full_job = client.post(
        "/api/v1/backups",
        json={"policy_id": pol.json()["id"], "device_id": dev_id, "backup_type": "full"},
        headers=headers,
    ).json()
    rp1 = client.post(
        f"/api/v1/backups/{full_job['id']}/complete",
        json={
            "bytes_scanned": b1.plaintext_size,
            "bytes_uploaded": b1.ciphertext_size,
            "items": [
                {
                    "file_id": file_id,
                    "file_version_id": fv1_id,
                    "relative_path": "annual_audit.csv",
                    "action": "uploaded",
                    "bytes_transferred": b1.ciphertext_size,
                }
            ],
        },
        headers=headers,
    ).json()
    assert rp1["is_clean"] is True

    # STEP 8 & 9: Modify file & execute incremental backup (chunk 0 deduplicated!)
    v2_plain = block_unchanged + (b"Section 2: Modified Q2 balance sheet!\n" * 1500)
    b2 = encrypt_bytes_chunked(
        v2_plain,
        dek=dek,
        tenant_id=user_id,
        file_id=logical_id,
        file_version_id=ver_ctx_id,
        key_id=key_ctx_id,
        chunk_size=len(block_unchanged),
        filename="annual_audit.csv",
        tenant_dedup_key=dedup_key,
    )
    up_v2_c1 = client.post(
        "/api/v1/files/chunks/upload",
        data={
            "ciphertext_sha256": b2.chunks[1].ciphertext_sha256,
            "tenant_chunk_hash": b2.chunks[1].tenant_dedup_hash,
        },
        files={"chunk_file": ("c1.enc", b2.chunks[1].ciphertext, "application/octet-stream")},
        headers=headers,
    ).json()

    vf2 = client.post(
        "/api/v1/files",
        json={
            "file_id": file_id,
            "display_name": "annual_audit.csv",
            "plaintext_size_bytes": b2.plaintext_size,
            "compressed_size_bytes": b2.compressed_size,
            "ciphertext_size_bytes": b2.ciphertext_size,
            "plaintext_sha256": b2.plaintext_sha256,
            "ciphertext_merkle_root_sha256": b2.ciphertext_merkle_root,
            "compression_algorithm": "zstd",
            "chunks": [
                v1_commits[0],
                {
                    "storage_object_id": up_v2_c1["storage_object_id"],
                    "chunk_index": 1,
                    "plaintext_offset": b2.chunks[1].plaintext_offset,
                    "plaintext_length": b2.chunks[1].plaintext_length,
                    "compressed_length": b2.chunks[1].compressed_length,
                    "compression_id": b2.chunks[1].compression_id,
                    "nonce_b64": base64.b64encode(b2.chunks[1].nonce).decode(),
                    "aad_b64": base64.b64encode(b2.chunks[1].aad).decode(),
                    "ciphertext_length": len(b2.chunks[1].ciphertext),
                },
            ],
        },
        headers=headers,
    ).json()
    assert vf2["current_version_number"] == 2

    # STEP 10 & 11: Restore EARLIER version 1 & verify cryptographic plaintext SHA-256!
    rec_job = client.post(
        "/api/v1/recovery",
        json={"recovery_point_id": rp1["id"], "target_device_id": dev_id},
        headers=headers,
    ).json()
    assert rec_job["integrity_verified"] is True

    manifest = client.get(f"/api/v1/files/{file_id}/versions/1/manifest", headers=headers).json()
    dl_chunks = []
    for ch in manifest["chunks"]:
        raw_ct = client.get(
            f"/api/v1/files/chunks/{ch['storage_object_id']}/download", headers=headers
        ).content
        dl_chunks.append(
            EncryptedChunk(
                chunk_index=ch["chunk_index"],
                plaintext_offset=ch["plaintext_offset"],
                plaintext_length=ch["plaintext_length"],
                compressed_length=ch["compressed_length"],
                compression_id=ch["compression_id"],
                nonce=base64.b64decode(ch["nonce_b64"]),
                aad=base64.b64decode(ch["aad_b64"]),
                ciphertext=raw_ct,
                ciphertext_sha256=ch["ciphertext_sha256"],
                tenant_dedup_hash=None,
            )
        )
    restored = decrypt_bytes_chunked(
        dl_chunks,
        dek=dek,
        tenant_id=user_id,
        file_id=logical_id,
        file_version_id=ver_ctx_id,
        key_id=key_ctx_id,
        expected_plaintext_sha256=manifest["plaintext_sha256"],
        expected_merkle_root=manifest["ciphertext_merkle_root_sha256"],
    )
    assert restored == v1_plain
    conf = client.post(
        f"/api/v1/recovery/{rec_job['id']}/confirm-verified",
        json={"restored_plaintext_sha256": hashlib.sha256(restored).hexdigest()},
        headers=headers,
    )
    assert conf.status_code == 200 and conf.json()["status"] == "completed"

    # STEP 12: Generate backup reports (CSV + binary PDF)
    assert "Category,Metric,Value" in client.get("/api/v1/reports/export/csv", headers=headers).text
    assert client.get("/api/v1/reports/export/pdf", headers=headers).content.startswith(b"%PDF-")

    # STEP 13 & 14: Detect controlled suspicious activity & generate SOC security incident
    ai_alert = client.post(
        "/api/v1/security/telemetry",
        json={
            "device_id": dev_id,
            "files_modified_per_min": 210,
            "files_deleted_per_min": 50,
            "files_renamed_per_min": 160,
            "suspicious_ext_ratio": 0.85,
            "entropy_delta_hint": 0.91,
            "failed_auth_attempts": 3,
            "backup_frequency_zscore": 3.8,
            "storage_growth_ratio": 2.5,
            "config_change_flags": 1,
        },
        headers=headers,
    ).json()
    assert ai_alert["is_threat"] is True
    assert ai_alert["incident"] is not None
    assert ai_alert["preserved_recovery_point_id"] == rp1["id"]
    assert client.post("/api/v1/audit/verify", headers=headers).json()["valid"] is True

    # STEP 15: Demonstrate secure account & zero-knowledge key recovery
    rate_limiter.reset()
    reset_req = client.post("/api/v1/auth/password-reset/request", json={"email": email}).json()
    assert (
        client.post(
            "/api/v1/auth/password-reset/confirm",
            json={"token": reset_req["dev_reset_token"], "new_password": pw2},
        ).status_code
        == 200
    )
    rate_limiter.reset()
    login2 = client.post("/api/v1/auth/login", json={"email": email, "password": pw2}).json()
    headers2 = {"Authorization": f"Bearer {login2['access_token']}"}
    bs2 = client.get("/api/v1/keys/vault/bootstrap", headers=headers2).json()
    rec_bundle = bs2["recovery_credential"]
    recovered_umk = unwrap_key_symmetric(
        {
            "nonce_b64": rec_bundle["nonce_b64"],
            "wrapped_key_ciphertext_b64": rec_bundle["wrapped_master_key_b64"],
        },
        wrapping_key=rec_raw,
        expected_context_aad=f"rec:{user_id}".encode(),
    )
    assert recovered_umk == umk
