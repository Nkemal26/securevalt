import base64
import uuid

from fastapi.testclient import TestClient

from app.security.rate_limiter import rate_limiter
from app.security.zk_crypto import (
    encrypt_bytes_chunked,
    generate_ed25519_keypair,
    generate_symmetric_key,
    generate_x25519_keypair,
)

STRONG_PW = "Backup!SecureVault#2026"


def test_backup_policy_job_retry_recovery_point_preservation_and_verified_restore(
    client: TestClient,
) -> None:
    rate_limiter.reset()
    email = f"bkp.{uuid.uuid4().hex[:8]}@securevault.org"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": "Backup Admin"},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}
    user_id = login["user"]["id"]

    # Register Windows device
    _, ed_pub = generate_ed25519_keypair()
    _, x_pub = generate_x25519_keypair()
    dev = client.post(
        "/api/v1/devices/register",
        json={
            "name": "WIN11-SRV-01",
            "device_type": "windows",
            "os_version": "Windows Server 2025",
            "public_signing_key_ed25519": base64.b64encode(ed_pub).decode(),
            "public_exchange_key_x25519": base64.b64encode(x_pub).decode(),
            "authorized_folders": ["C:\\VaultData"],
        },
        headers=headers,
    ).json()["device"]
    dev_id = dev["id"]

    # Create retention policy & incremental backup policy
    ret = client.post(
        "/api/v1/backups/retention-policies",
        json={
            "name": "90-Day Governance Retention",
            "retain_days": 90,
            "max_versions": 50,
            "immutability_mode": "governance",
            "immutability_days": 30,
        },
        headers=headers,
    )
    assert ret.status_code == 201

    pol = client.post(
        "/api/v1/backups/policies",
        json={
            "retention_policy_id": ret.json()["id"],
            "name": "Nightly Incremental",
            "backup_type": "incremental",
            "schedule_cron": "0 2 * * *",
            "included_paths": ["C:\\VaultData"],
            "bandwidth_limit_kbps": 10000,
        },
        headers=headers,
    )
    assert pol.status_code == 201

    # Upload an encrypted file version
    dek = generate_symmetric_key()
    bundle = encrypt_bytes_chunked(
        b"Critical disaster recovery database export record.\n" * 400,
        dek=dek,
        tenant_id=user_id,
        file_id=str(uuid.uuid4()),
        file_version_id=str(uuid.uuid4()),
        key_id=str(uuid.uuid4()),
        filename="export.sql",
    )
    ch = bundle.chunks[0]
    up = client.post(
        "/api/v1/files/chunks/upload",
        data={"ciphertext_sha256": ch.ciphertext_sha256},
        files={"chunk_file": ("c.enc", ch.ciphertext, "application/octet-stream")},
        headers=headers,
    ).json()
    vf = client.post(
        "/api/v1/files",
        json={
            "display_name": "export.sql",
            "plaintext_size_bytes": bundle.plaintext_size,
            "compressed_size_bytes": bundle.compressed_size,
            "ciphertext_size_bytes": bundle.ciphertext_size,
            "plaintext_sha256": bundle.plaintext_sha256,
            "ciphertext_merkle_root_sha256": bundle.ciphertext_merkle_root,
            "compression_algorithm": ch.compression_id,
            "chunks": [
                {
                    "storage_object_id": up["storage_object_id"],
                    "chunk_index": 0,
                    "plaintext_offset": 0,
                    "plaintext_length": ch.plaintext_length,
                    "compressed_length": ch.compressed_length,
                    "compression_id": ch.compression_id,
                    "nonce_b64": base64.b64encode(ch.nonce).decode(),
                    "aad_b64": base64.b64encode(ch.aad).decode(),
                    "ciphertext_length": len(ch.ciphertext),
                }
            ],
        },
        headers=headers,
    ).json()
    fv_id = vf["versions"][0]["id"]

    # Start backup job, fail it, retry it, and complete the retry -> creates verified RecoveryPoint
    job1 = client.post(
        "/api/v1/backups",
        json={
            "policy_id": pol.json()["id"],
            "device_id": dev_id,
            "backup_type": "incremental",
            "total_files": 1,
        },
        headers=headers,
    )
    assert job1.status_code == 201
    job1_id = job1.json()["id"]

    failed = client.post(
        f"/api/v1/backups/{job1_id}/fail",
        json={"error_message": "Simulated transient network interruption"},
        headers=headers,
    )
    assert failed.status_code == 200
    assert failed.json()["status"] == "failed"

    retry = client.post(f"/api/v1/backups/{job1_id}/retry", headers=headers)
    assert retry.status_code == 201
    assert retry.json()["retry_count"] == 1
    retry_id = retry.json()["id"]

    rp = client.post(
        f"/api/v1/backups/{retry_id}/complete",
        json={
            "bytes_scanned": bundle.plaintext_size,
            "bytes_uploaded": bundle.ciphertext_size,
            "bytes_deduplicated": 0,
            "items": [
                {
                    "file_id": vf["id"],
                    "file_version_id": fv_id,
                    "relative_path": "C:\\VaultData\\export.sql",
                    "action": "uploaded",
                    "bytes_transferred": bundle.ciphertext_size,
                }
            ],
        },
        headers=headers,
    )
    assert rp.status_code == 200
    rp_id = rp.json()["id"]
    assert rp.json()["is_clean"] is True
    assert rp.json()["file_count"] == 1

    # Preserve clean recovery point
    pres = client.post(
        f"/api/v1/recovery-points/{rp_id}/preserve",
        json={"reason": "Pre-upgrade golden recovery snapshot"},
        headers=headers,
    )
    assert pres.status_code == 200
    assert pres.json()["is_preserved"] is True

    # Execute verified recovery job
    rec = client.post(
        "/api/v1/recovery",
        json={"recovery_point_id": rp_id, "target_device_id": dev_id},
        headers=headers,
    )
    assert rec.status_code == 201
    assert rec.json()["integrity_verified"] is True
    assert rec.json()["restored_files_count"] == 1

    conf = client.post(
        f"/api/v1/recovery/{rec.json()['id']}/confirm-verified",
        json={"restored_plaintext_sha256": bundle.plaintext_sha256},
        headers=headers,
    )
    assert conf.status_code == 200
    assert conf.json()["status"] == "completed"

    # Isolate device -> subsequent backup job MUST be blocked (409)
    client.post(
        f"/api/v1/devices/{dev_id}/isolate",
        json={"reason": "Containment test"},
        headers=headers,
    )
    blocked = client.post(
        "/api/v1/backups",
        json={"device_id": dev_id, "backup_type": "incremental"},
        headers=headers,
    )
    assert blocked.status_code == 409
