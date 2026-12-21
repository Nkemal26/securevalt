import base64
import uuid

import pytest
from fastapi.testclient import TestClient

from app.security.rate_limiter import rate_limiter
from app.security.zk_crypto import (
    EncryptedChunk,
    decrypt_bytes_chunked,
    derive_tenant_dedup_key,
    encrypt_bytes_chunked,
    generate_symmetric_key,
)

STRONG_PW = "Files!SecureVault#2026"


def _login_user(client: TestClient, prefix: str) -> tuple[dict[str, str], str]:
    rate_limiter.reset()
    email = f"{prefix}.{uuid.uuid4().hex[:8]}@securevault.org"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": f"{prefix} User"},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    return {"Authorization": f"Bearer {login['access_token']}"}, login["user"]["id"]


def test_encrypted_file_versioning_dedup_trash_and_cross_tenant_isolation(
    client: TestClient,
) -> None:
    headers_a, user_a_id = _login_user(client, "fileuserA")
    headers_b, _ = _login_user(client, "fileuserB")

    # 1. Create folder
    folder = client.post(
        "/api/v1/files/folders",
        json={"display_name": "Tax Records 2026"},
        headers=headers_a,
    )
    assert folder.status_code == 201
    folder_id = folder.json()["id"]

    # 2. Encrypt version 1 locally (2 chunks, zstd before encryption, tenant dedup hashes)
    umk = generate_symmetric_key()
    dedup_key = derive_tenant_dedup_key(umk, user_a_id)
    dek_v1 = generate_symmetric_key()
    logical_file_uuid = str(uuid.uuid4())
    ver1_uuid = str(uuid.uuid4())
    key1_uuid = str(uuid.uuid4())

    chunk_a_plain = b"Alpha repeated financial ledger row 1234567890.\n" * 1600  # ~75 KiB
    chunk_b_plain = b"Beta initial quarter summary row 9876543210.\n" * 1600
    v1_plaintext = chunk_a_plain + chunk_b_plain

    bundle_v1 = encrypt_bytes_chunked(
        v1_plaintext,
        dek=dek_v1,
        tenant_id=user_a_id,
        file_id=logical_file_uuid,
        file_version_id=ver1_uuid,
        key_id=key1_uuid,
        chunk_size=len(chunk_a_plain),
        filename="ledger.csv",
        enable_compression=True,
        tenant_dedup_key=dedup_key,
    )
    assert len(bundle_v1.chunks) == 2

    # Corrupted SHA-256 on upload MUST be rejected (400)
    bad_upload = client.post(
        "/api/v1/files/chunks/upload",
        data={"ciphertext_sha256": "0" * 64},
        files={"chunk_file": ("c.enc", bundle_v1.chunks[0].ciphertext, "application/octet-stream")},
        headers=headers_a,
    )
    assert bad_upload.status_code == 400

    # Upload both encrypted chunks cleanly
    v1_chunk_commits = []
    for ch in bundle_v1.chunks:
        up = client.post(
            "/api/v1/files/chunks/upload",
            data={
                "ciphertext_sha256": ch.ciphertext_sha256,
                "tenant_chunk_hash": ch.tenant_dedup_hash,
            },
            files={"chunk_file": ("c.enc", ch.ciphertext, "application/octet-stream")},
            headers=headers_a,
        )
        assert up.status_code == 201
        assert up.json()["deduplicated"] is False
        v1_chunk_commits.append(
            {
                "storage_object_id": up.json()["storage_object_id"],
                "chunk_index": ch.chunk_index,
                "plaintext_offset": ch.plaintext_offset,
                "plaintext_length": ch.plaintext_length,
                "compressed_length": ch.compressed_length,
                "compression_id": ch.compression_id,
                "nonce_b64": base64.b64encode(ch.nonce).decode("ascii"),
                "aad_b64": base64.b64encode(ch.aad).decode("ascii"),
                "ciphertext_length": len(ch.ciphertext),
            }
        )

    commit_v1 = client.post(
        "/api/v1/files",
        json={
            "parent_folder_id": folder_id,
            "display_name": "ledger.csv",
            "mime_type": "text/csv",
            "plaintext_size_bytes": bundle_v1.plaintext_size,
            "compressed_size_bytes": bundle_v1.compressed_size,
            "ciphertext_size_bytes": bundle_v1.ciphertext_size,
            "plaintext_sha256": bundle_v1.plaintext_sha256,
            "ciphertext_merkle_root_sha256": bundle_v1.ciphertext_merkle_root,
            "compression_algorithm": "zstd",
            "chunks": v1_chunk_commits,
        },
        headers=headers_a,
    )
    assert commit_v1.status_code == 201
    file_id = commit_v1.json()["id"]
    assert commit_v1.json()["current_version_number"] == 1

    # 3. Tenant-isolated deduplication check for version 2 (chunk 0 unchanged, chunk 1 modified)
    v2_plaintext = chunk_a_plain + (b"Gamma updated Q4 ledger row!\n" * 1600)
    bundle_v2 = encrypt_bytes_chunked(
        v2_plaintext,
        dek=dek_v1,
        tenant_id=user_a_id,
        file_id=logical_file_uuid,
        file_version_id=ver1_uuid,
        key_id=key1_uuid,
        chunk_size=len(chunk_a_plain),
        filename="ledger.csv",
        enable_compression=True,
        tenant_dedup_key=dedup_key,
    )

    dedup_probe = client.post(
        "/api/v1/files/dedup/check",
        json={
            "tenant_chunk_hashes": [
                bundle_v2.chunks[0].tenant_dedup_hash,
                bundle_v2.chunks[1].tenant_dedup_hash,
            ]
        },
        headers=headers_a,
    )
    assert dedup_probe.status_code == 200
    assert bundle_v2.chunks[0].tenant_dedup_hash in dedup_probe.json()["existing_chunks"]
    assert bundle_v2.chunks[1].tenant_dedup_hash not in dedup_probe.json()["existing_chunks"]

    # Upload chunk 0 (deduplicated hit!) and chunk 1 (new ciphertext)
    up_ch0_v2 = client.post(
        "/api/v1/files/chunks/upload",
        data={
            "ciphertext_sha256": bundle_v2.chunks[0].ciphertext_sha256,
            "tenant_chunk_hash": bundle_v2.chunks[0].tenant_dedup_hash,
        },
        files={"chunk_file": ("c0.enc", bundle_v2.chunks[0].ciphertext, "application/octet-stream")},
        headers=headers_a,
    )
    assert up_ch0_v2.status_code == 201
    assert up_ch0_v2.json()["deduplicated"] is True

    up_ch1_v2 = client.post(
        "/api/v1/files/chunks/upload",
        data={
            "ciphertext_sha256": bundle_v2.chunks[1].ciphertext_sha256,
            "tenant_chunk_hash": bundle_v2.chunks[1].tenant_dedup_hash,
        },
        files={"chunk_file": ("c1.enc", bundle_v2.chunks[1].ciphertext, "application/octet-stream")},
        headers=headers_a,
    )
    assert up_ch1_v2.status_code == 201
    assert up_ch1_v2.json()["deduplicated"] is False

    # Commit version 2 referencing existing v1 chunk 0 + new chunk 1
    commit_v2 = client.post(
        "/api/v1/files",
        json={
            "file_id": file_id,
            "display_name": "ledger.csv",
            "mime_type": "text/csv",
            "plaintext_size_bytes": bundle_v2.plaintext_size,
            "compressed_size_bytes": bundle_v2.compressed_size,
            "ciphertext_size_bytes": bundle_v2.ciphertext_size,
            "plaintext_sha256": bundle_v2.plaintext_sha256,
            "ciphertext_merkle_root_sha256": bundle_v2.ciphertext_merkle_root,
            "compression_algorithm": "zstd",
            "chunks": [
                v1_chunk_commits[0],
                {
                    "storage_object_id": up_ch1_v2.json()["storage_object_id"],
                    "chunk_index": 1,
                    "plaintext_offset": bundle_v2.chunks[1].plaintext_offset,
                    "plaintext_length": bundle_v2.chunks[1].plaintext_length,
                    "compressed_length": bundle_v2.chunks[1].compressed_length,
                    "compression_id": bundle_v2.chunks[1].compression_id,
                    "nonce_b64": base64.b64encode(bundle_v2.chunks[1].nonce).decode("ascii"),
                    "aad_b64": base64.b64encode(bundle_v2.chunks[1].aad).decode("ascii"),
                    "ciphertext_length": len(bundle_v2.chunks[1].ciphertext),
                },
            ],
        },
        headers=headers_a,
    )
    assert commit_v2.status_code == 201
    assert commit_v2.json()["current_version_number"] == 2

    # 4. Restore EARLIER version 1 and verify full AES-256-GCM decryption & SHA-256 integrity
    manifest_v1 = client.get(
        f"/api/v1/files/{file_id}/versions/1/manifest", headers=headers_a
    )
    assert manifest_v1.status_code == 200
    m1 = manifest_v1.json()
    downloaded_chunks = []
    for ch in m1["chunks"]:
        dl = client.get(
            f"/api/v1/files/chunks/{ch['storage_object_id']}/download", headers=headers_a
        )
        assert dl.status_code == 200
        downloaded_chunks.append(
            EncryptedChunk(
                chunk_index=ch["chunk_index"],
                plaintext_offset=ch["plaintext_offset"],
                plaintext_length=ch["plaintext_length"],
                compressed_length=ch["compressed_length"],
                compression_id=ch["compression_id"],
                nonce=base64.b64decode(ch["nonce_b64"]),
                aad=base64.b64decode(ch["aad_b64"]),
                ciphertext=dl.content,
                ciphertext_sha256=ch["ciphertext_sha256"],
                tenant_dedup_hash=None,
            )
        )

    restored_v1 = decrypt_bytes_chunked(
        downloaded_chunks,
        dek=dek_v1,
        tenant_id=user_a_id,
        file_id=logical_file_uuid,
        file_version_id=ver1_uuid,
        key_id=key1_uuid,
        expected_plaintext_sha256=m1["plaintext_sha256"],
        expected_merkle_root=m1["ciphertext_merkle_root_sha256"],
    )
    assert restored_v1 == v1_plaintext

    # 5. Soft delete to Trash & restore
    assert client.delete(f"/api/v1/files/{file_id}", headers=headers_a).status_code == 200
    trash = client.get("/api/v1/files?include_deleted=true", headers=headers_a).json()
    assert any(f["id"] == file_id for f in trash)
    assert client.post(f"/api/v1/files/{file_id}/restore-trash", headers=headers_a).status_code == 200

    # 6. Storage analytics reflect real dedup savings & compression
    stats = client.get("/api/v1/files/analytics/storage", headers=headers_a).json()
    assert stats["file_count"] == 1
    assert stats["version_count"] == 2
    assert stats["dedup_saved_bytes"] > 0
    assert stats["compression_ratio"] < 0.2

    # 7. Cross-user isolation: User B MUST get 404 (RLS hidden!) on User A's file and chunks
    assert client.get(f"/api/v1/files/{file_id}", headers=headers_b).status_code == 404
    assert (
        client.get(
            f"/api/v1/files/chunks/{v1_chunk_commits[0]['storage_object_id']}/download",
            headers=headers_b,
        ).status_code
        == 404
    )
