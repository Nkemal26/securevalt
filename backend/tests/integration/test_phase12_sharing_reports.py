import base64
import uuid

from fastapi.testclient import TestClient

from app.security.rate_limiter import rate_limiter
from app.security.zk_crypto import (
    encrypt_bytes_chunked,
    generate_symmetric_key,
    generate_x25519_keypair,
    key_fingerprint_sha256,
    unwrap_key_x25519,
    wrap_key_x25519,
)

STRONG_PW = "Share!SecureVault#2026"


def _reg_login(client: TestClient, prefix: str) -> tuple[str, dict[str, str], str]:
    rate_limiter.reset()
    email = f"{prefix}.{uuid.uuid4().hex[:8]}@securevault.org"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": f"{prefix} User"},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    return email, {"Authorization": f"Bearer {login['access_token']}"}, login["user"]["id"]


def test_e2e_encrypted_file_sharing_x25519_revocation_and_pdf_csv_reports(
    client: TestClient,
) -> None:
    _, owner_headers, owner_id = _reg_login(client, "showner")
    recip_email, recip_headers, recip_id = _reg_login(client, "shrecip")
    _, intruder_headers, _ = _reg_login(client, "shintruder")

    # Upload an encrypted file + register DEK
    dek = generate_symmetric_key()
    recip_priv, recip_pub = generate_x25519_keypair()
    bundle = encrypt_bytes_chunked(
        b"Confidential board minutes protected end-to-end.\n" * 50,
        dek=dek,
        tenant_id=owner_id,
        file_id=str(uuid.uuid4()),
        file_version_id=str(uuid.uuid4()),
        key_id=str(uuid.uuid4()),
        filename="board_minutes.txt",
    )
    ch = bundle.chunks[0]
    up = client.post(
        "/api/v1/files/chunks/upload",
        data={"ciphertext_sha256": ch.ciphertext_sha256},
        files={"chunk_file": ("c.enc", ch.ciphertext, "application/octet-stream")},
        headers=owner_headers,
    ).json()

    # Register key metadata (with owner envelope)
    owner_env = wrap_key_x25519(dek, recipient_public_key_raw=recip_pub, context_aad=b"share-demo")
    km = client.post(
        "/api/v1/keys/envelopes",
        json={
            "key_scope": "file_dek",
            "algorithm": "AES-256-GCM",
            "key_fingerprint_sha256": key_fingerprint_sha256(dek),
            "envelopes": [
                {
                    "recipient_type": "user",
                    "recipient_id": owner_id,
                    **owner_env,
                }
            ],
        },
        headers=owner_headers,
    ).json()

    vf = client.post(
        "/api/v1/files",
        json={
            "display_name": "board_minutes.txt",
            "key_metadata_id": km["id"],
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
        headers=owner_headers,
    ).json()

    # Create password-protected encrypted share with X25519 recipient envelope
    recip_env = wrap_key_x25519(dek, recipient_public_key_raw=recip_pub, context_aad=b"share-recip-aad")
    share = client.post(
        "/api/v1/shares",
        json={
            "file_id": vf["id"],
            "recipient_email": recip_email,
            "key_metadata_id": km["id"],
            "recipient_key_envelope": {
                "recipient_type": "share",
                "recipient_id": recip_id,
                **recip_env,
            },
            "password": "SharePassword#99",
            "max_downloads": 2,
            "expires_in_hours": 24,
        },
        headers=owner_headers,
    )
    assert share.status_code == 201
    share_id = share.json()["id"]
    share_token = share.json()["share_token"]
    assert share_token

    # Unauthorized intruder CANNOT access share (403)
    assert (
        client.post(
            "/api/v1/shares/access",
            json={"share_token": share_token, "password": "SharePassword#99"},
            headers=intruder_headers,
        ).status_code
        == 403
    )

    # Wrong password rejected (401)
    assert (
        client.post(
            "/api/v1/shares/access",
            json={"share_token": share_token, "password": "WrongPassword"},
            headers=recip_headers,
        ).status_code
        == 401
    )

    # Authorized recipient accesses share and unwraps DEK locally via X25519 private key!
    ok_access = client.post(
        "/api/v1/shares/access",
        json={"share_token": share_token, "password": "SharePassword#99"},
        headers=recip_headers,
    )
    assert ok_access.status_code == 200
    returned_env = ok_access.json()["key_envelope"]
    unwrapped_dek = unwrap_key_x25519(
        returned_env,
        recipient_private_key_raw=recip_priv,
        expected_context_aad=b"share-recip-aad",
    )
    assert unwrapped_dek == dek

    # Revoking share immediately blocks subsequent access (403)
    assert client.delete(f"/api/v1/shares/{share_id}", headers=owner_headers).status_code == 200
    assert (
        client.post(
            "/api/v1/shares/access",
            json={"share_token": share_token, "password": "SharePassword#99"},
            headers=recip_headers,
        ).status_code
        == 403
    )

    # Live analytics summary + CSV & binary PDF report exports
    summary = client.get("/api/v1/reports/summary", headers=owner_headers)
    assert summary.status_code == 200
    assert "backups" in summary.json()

    csv_resp = client.get("/api/v1/reports/export/csv", headers=owner_headers)
    assert csv_resp.status_code == 200
    assert "Category,Metric,Value" in csv_resp.text

    pdf_resp = client.get("/api/v1/reports/export/pdf", headers=owner_headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-")
