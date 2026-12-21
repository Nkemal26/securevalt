import base64
import hashlib
import os
import uuid

import pytest
from fastapi.testclient import TestClient

from app.security.rate_limiter import rate_limiter
from app.security.zk_crypto import (
    derive_password_subkeys,
    generate_recovery_key,
    generate_symmetric_key,
    key_fingerprint_sha256,
    unwrap_key_symmetric,
    wrap_key_symmetric,
)

STRONG_PW = "KeyVault!Secure#2026"


@pytest.fixture(autouse=True)
def reset_rl() -> None:
    rate_limiter.reset()


def test_vault_initialize_bootstrap_rotation_and_downgrade_rejection(
    client: TestClient,
) -> None:
    email = f"zk.{uuid.uuid4().hex[:8]}@securevault.org"
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": "Zero Knowledge User"},
    )
    assert reg.status_code == 201
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}
    user_id = login["user"]["id"]

    # Client generates UMK, KDF salt, and Recovery Key locally
    umk = generate_symmetric_key()
    umk_fp = key_fingerprint_sha256(umk)
    salt = os.urandom(16)
    _, pw_wrap_key = derive_password_subkeys(STRONG_PW, salt)
    pw_env = wrap_key_symmetric(umk, wrapping_key=pw_wrap_key, context_aad=f"umk:{user_id}".encode())

    rec_raw, rec_fmt = generate_recovery_key()
    rec_salt = os.urandom(16)
    rec_env = wrap_key_symmetric(umk, wrapping_key=rec_raw, context_aad=f"rec:{user_id}".encode())
    rec_commit = hashlib.sha256(f"SV-REC-COMMIT-V1:{rec_fmt}".encode()).hexdigest()

    # 1. Weak KDF downgrade MUST be rejected (422)
    bad_kdf = client.post(
        "/api/v1/keys/vault/initialize",
        json={
            "kdf_salt_b64": base64.b64encode(salt).decode(),
            "kdf_params_json": {"kdf": "Argon2id", "memory_cost_kib": 1024, "time_cost": 1},
            "umk_fingerprint_sha256": umk_fp,
            "umk_password_envelope": {
                "recipient_type": "user",
                "recipient_id": user_id,
                **pw_env,
            },
            "recovery_kdf_salt_b64": base64.b64encode(rec_salt).decode(),
            "recovery_kdf_params_json": {"kdf": "Argon2id", "memory_cost_kib": 65536, "time_cost": 3},
            "recovery_wrapped_master_key_b64": rec_env["wrapped_key_ciphertext_b64"],
            "recovery_nonce_b64": rec_env["nonce_b64"],
            "recovery_aad_b64": rec_env["aad_b64"],
            "recovery_key_commitment_hash": rec_commit,
        },
        headers=headers,
    )
    assert bad_kdf.status_code == 422

    # 2. Valid initialization succeeds
    init = client.post(
        "/api/v1/keys/vault/initialize",
        json={
            "kdf_salt_b64": base64.b64encode(salt).decode(),
            "kdf_params_json": {"kdf": "Argon2id", "memory_cost_kib": 65536, "time_cost": 3},
            "umk_fingerprint_sha256": umk_fp,
            "umk_password_envelope": {
                "recipient_type": "user",
                "recipient_id": user_id,
                **pw_env,
            },
            "recovery_kdf_salt_b64": base64.b64encode(rec_salt).decode(),
            "recovery_kdf_params_json": {"kdf": "Argon2id", "memory_cost_kib": 65536, "time_cost": 3},
            "recovery_wrapped_master_key_b64": rec_env["wrapped_key_ciphertext_b64"],
            "recovery_nonce_b64": rec_env["nonce_b64"],
            "recovery_aad_b64": rec_env["aad_b64"],
            "recovery_key_commitment_hash": rec_commit,
        },
        headers=headers,
    )
    assert init.status_code == 201
    bs = client.get("/api/v1/keys/vault/bootstrap", headers=headers).json()
    assert bs["initialized"] is True

    # Client unwraps UMK from server bootstrap envelope and verifies exact equality
    fetched_env = bs["umk_metadata"]["envelopes"][0]
    unwrapped = unwrap_key_symmetric(
        fetched_env,
        wrapping_key=pw_wrap_key,
        expected_context_aad=f"umk:{user_id}".encode(),
    )
    assert unwrapped == umk

    # Verify recovery commitment
    ver_rec = client.post(
        "/api/v1/keys/recovery/verify",
        json={"key_commitment_hash": rec_commit},
        headers=headers,
    )
    assert ver_rec.status_code == 200
    assert ver_rec.json()["last_verified_at"] is not None

    # Rotate UMK to v2
    umk_v2 = generate_symmetric_key()
    env_v2 = wrap_key_symmetric(umk_v2, wrapping_key=pw_wrap_key, context_aad=f"umk:{user_id}:v2".encode())
    key_id = bs["umk_metadata"]["id"]
    rot = client.post(
        f"/api/v1/keys/{key_id}/rotate",
        json={
            "new_key_version": 2,
            "new_key_fingerprint_sha256": key_fingerprint_sha256(umk_v2),
            "new_envelopes": [
                {"recipient_type": "user", "recipient_id": user_id, **env_v2}
            ],
        },
        headers=headers,
    )
    assert rot.status_code == 200
    assert rot.json()["key_version"] == 2

    # Downgrade rotation back to v2 (<= current) MUST be rejected
    downgrade = client.post(
        f"/api/v1/keys/{key_id}/rotate",
        json={
            "new_key_version": 2,
            "new_key_fingerprint_sha256": umk_fp,
            "new_envelopes": [
                {"recipient_type": "user", "recipient_id": user_id, **pw_env}
            ],
        },
        headers=headers,
    )
    assert downgrade.status_code == 400
