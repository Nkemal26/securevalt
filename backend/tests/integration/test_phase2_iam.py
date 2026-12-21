import hashlib
import json
import struct
import uuid

import pyotp
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.iam import MfaMethod, User
from app.security.crypto_utils import b64url_encode
from app.security.rate_limiter import rate_limiter


def _unique_email(prefix: str) -> str:
    return f"{prefix}.{uuid.uuid4().hex[:10]}@securevault.org"


STRONG_PW = "Sup3r!SecureVault#2026"
STRONG_PW_2 = "N3w!VaultPassw0rd#2027"


@pytest.fixture(autouse=True)
def reset_rate_limiter() -> None:
    rate_limiter.reset()


def test_registration_argon2id_and_email_verification(client: TestClient) -> None:
    # Weak password must be rejected
    weak_resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": _unique_email("weak"),
            "password": "password123",
            "full_name": "Weak Test",
        },
    )
    assert weak_resp.status_code == 422

    email = _unique_email("reg")
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": STRONG_PW,
            "full_name": "Alice Security",
            "account_type": "individual",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["user"]["email"] == email
    assert body["user"]["email_verified_at"] is None
    assert body["dev_verification_token"]

    # Confirm password is stored as Argon2id hash, never plaintext
    with SessionLocal() as db:
        user_row = db.execute(select(User).where(User.email == email)).scalar_one()
        assert user_row.password_hash.startswith("$argon2id$")
        assert STRONG_PW not in user_row.password_hash

    # Verify email succeeds once
    ver = client.post(
        "/api/v1/auth/verify-email",
        json={"token": body["dev_verification_token"]},
    )
    assert ver.status_code == 200
    assert ver.json()["email_verified_at"] is not None

    # Replaying email verification token fails
    replay = client.post(
        "/api/v1/auth/verify-email",
        json={"token": body["dev_verification_token"]},
    )
    assert replay.status_code == 400


def test_login_refresh_rotation_and_reuse_detection(client: TestClient) -> None:
    email = _unique_email("rot")
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": "Bob Rotation"},
    )

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": STRONG_PW, "device_name": "Test Workstation"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()
    access1 = tokens["access_token"]
    refresh1 = tokens["refresh_token"]
    assert access1 and refresh1

    # Profile read & update works
    me = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {access1}"})
    assert me.status_code == 200
    assert me.json()["email"] == email

    patched = client.patch(
        "/api/v1/users/me",
        json={"full_name": "Bob Rotated"},
        headers={"Authorization": f"Bearer {access1}"},
    )
    assert patched.status_code == 200
    assert patched.json()["full_name"] == "Bob Rotated"

    # Rotate refresh token legitimately
    rot = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh1})
    assert rot.status_code == 200
    access2 = rot.json()["access_token"]
    refresh2 = rot.json()["refresh_token"]
    assert refresh2 != refresh1

    # Attacker replays old refresh1 -> entire family MUST be revoked
    reuse = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh1})
    assert reuse.status_code == 401
    assert "reuse detected" in reuse.json()["detail"].lower()

    # Legitimate access2 and refresh2 are now immediately invalidated
    denied = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {access2}"})
    assert denied.status_code == 401

    denied_refresh = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh2})
    assert denied_refresh.status_code == 401


def test_totp_mfa_recovery_codes_and_scope_enforcement(client: TestClient) -> None:
    email = _unique_email("mfa")
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": "Carol MFA"},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}

    # Setup TOTP
    setup = client.post("/api/v1/auth/mfa/totp/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    method_id = setup.json()["method_id"]

    # Confirm TOTP secret is encrypted at rest in PostgreSQL
    with SessionLocal() as db:
        m_row = db.execute(
            select(MfaMethod).where(MfaMethod.id == uuid.UUID(method_id))
        ).scalar_one()
        assert m_row.secret_payload_json["alg"] == "AES-256-GCM"
        assert secret not in json.dumps(m_row.secret_payload_json)

    # Verify TOTP setup
    code = pyotp.TOTP(secret).now()
    verify = client.post(
        "/api/v1/auth/mfa/totp/verify-setup",
        json={"method_id": method_id, "code": code},
        headers=headers,
    )
    assert verify.status_code == 200
    recovery_codes = verify.json()["recovery_codes"]
    assert len(recovery_codes) == 10

    # Login now requires MFA challenge
    rate_limiter.reset()
    challenge_resp = client.post(
        "/api/v1/auth/login", json={"email": email, "password": STRONG_PW}
    )
    assert challenge_resp.status_code == 200
    chal_body = challenge_resp.json()
    assert chal_body["mfa_required"] is True
    assert chal_body["access_token"] is None
    mfa_token = chal_body["mfa_challenge_token"]

    # mfa_challenge_token must NOT work as an access token
    scope_test = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {mfa_token}"})
    assert scope_test.status_code == 401

    # Complete login via TOTP
    done = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_challenge_token": mfa_token, "method": "totp", "code": pyotp.TOTP(secret).now()},
    )
    assert done.status_code == 200
    assert done.json()["access_token"]

    # Complete second login via single-use recovery code
    rate_limiter.reset()
    chal2 = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    rec_ok = client.post(
        "/api/v1/auth/mfa/verify",
        json={
            "mfa_challenge_token": chal2["mfa_challenge_token"],
            "method": "recovery_code",
            "code": recovery_codes[0],
        },
    )
    assert rec_ok.status_code == 200
    assert rec_ok.json()["access_token"]

    # Reusing the same recovery code MUST fail
    rec_replay = client.post(
        "/api/v1/auth/mfa/verify",
        json={
            "mfa_challenge_token": chal2["mfa_challenge_token"],
            "method": "recovery_code",
            "code": recovery_codes[0],
        },
    )
    assert rec_replay.status_code == 401


def test_webauthn_passkey_registration_authentication_and_replay_guard(client: TestClient) -> None:
    settings = get_settings()
    origin = settings.cors_origin_list[0]
    email = _unique_email("passkey")
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": "Dave Passkey"},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}

    # Generate real ECDSA P-256 authenticator keypair
    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_der = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    cred_id = f"cred-{uuid.uuid4().hex}"

    # 1. Register Passkey
    reg_opts = client.post(
        "/api/v1/auth/mfa/webauthn/register/options",
        json={"label": "YubiKey 5"},
        headers=headers,
    )
    assert reg_opts.status_code == 200
    reg_challenge = reg_opts.json()["challenge"]
    rp_id = reg_opts.json()["rp_id"]

    reg_client_data = b64url_encode(
        json.dumps(
            {"type": "webauthn.create", "challenge": reg_challenge, "origin": origin}
        ).encode("utf-8")
    )
    reg_verify = client.post(
        "/api/v1/auth/mfa/webauthn/register/verify",
        json={
            "label": "YubiKey 5",
            "credential_id": cred_id,
            "public_key_spki_b64": b64url_encode(pub_der),
            "client_data_json_b64": reg_client_data,
            "sign_count": 1,
        },
        headers=headers,
    )
    assert reg_verify.status_code == 201

    # 2. Authenticate with Passkey (sign_count = 2)
    rate_limiter.reset()
    chal = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    assert chal["mfa_required"] is True

    auth_opts = client.post(
        "/api/v1/auth/mfa/webauthn/authenticate/options",
        json={"mfa_challenge_token": chal["mfa_challenge_token"]},
    )
    assert auth_opts.status_code == 200
    auth_challenge = auth_opts.json()["challenge"]

    client_data_bytes = json.dumps(
        {"type": "webauthn.get", "challenge": auth_challenge, "origin": origin}
    ).encode("utf-8")
    auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([0x01]) + struct.pack(">I", 2)
    signature = priv_key.sign(
        auth_data + hashlib.sha256(client_data_bytes).digest(), ec.ECDSA(hashes.SHA256())
    )

    auth_ok = client.post(
        "/api/v1/auth/mfa/webauthn/authenticate/verify",
        json={
            "mfa_challenge_token": chal["mfa_challenge_token"],
            "credential_id": cred_id,
            "client_data_json_b64": b64url_encode(client_data_bytes),
            "authenticator_data_b64": b64url_encode(auth_data),
            "signature_b64": b64url_encode(signature),
        },
    )
    assert auth_ok.status_code == 200
    assert auth_ok.json()["access_token"]

    # 3. Cloned authenticator replay (sign_count = 2 <= previous 2) MUST be rejected
    rate_limiter.reset()
    auth_opts2 = client.post(
        "/api/v1/auth/mfa/webauthn/authenticate/options",
        json={"mfa_challenge_token": chal["mfa_challenge_token"]},
    ).json()
    cd2 = json.dumps(
        {"type": "webauthn.get", "challenge": auth_opts2["challenge"], "origin": origin}
    ).encode("utf-8")
    ad2 = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([0x01]) + struct.pack(">I", 2)
    sig2 = priv_key.sign(ad2 + hashlib.sha256(cd2).digest(), ec.ECDSA(hashes.SHA256()))

    replay_resp = client.post(
        "/api/v1/auth/mfa/webauthn/authenticate/verify",
        json={
            "mfa_challenge_token": chal["mfa_challenge_token"],
            "credential_id": cred_id,
            "client_data_json_b64": b64url_encode(cd2),
            "authenticator_data_b64": b64url_encode(ad2),
            "signature_b64": b64url_encode(sig2),
        },
    )
    assert replay_resp.status_code == 401
    assert "replay" in replay_resp.json()["detail"].lower()


def test_suspicious_login_lockout_password_reset_and_admin_suspension(
    client: TestClient,
) -> None:
    email = _unique_email("sec")
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": "Eve Security"},
    )

    # First baseline login from IP 10.0.0.1
    l1 = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": STRONG_PW},
        headers={"X-Forwarded-For": "10.0.0.1", "User-Agent": "SecureVault-Desktop/1.0"},
    )
    assert l1.status_code == 200
    assert l1.json()["suspicious_login_detected"] is False
    token1 = l1.json()["access_token"]

    # Immediate login from new IP + new UA -> suspicious!
    l2 = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": STRONG_PW},
        headers={"X-Forwarded-For": "203.0.113.45", "User-Agent": "Unknown-Browser/9.9"},
    )
    assert l2.status_code == 200
    assert l2.json()["suspicious_login_detected"] is True
    assert "new_ip_address" in l2.json()["risk_factors"]
    assert "rapid_ip_change" in l2.json()["risk_factors"]

    # Login history shows the suspicious entry
    hist = client.get(
        "/api/v1/users/me/login-history", headers={"Authorization": f"Bearer {token1}"}
    )
    assert hist.status_code == 200
    assert any(ev["is_suspicious"] for ev in hist.json())

    # 5 failed logins trigger lockout (HTTP 423)
    rate_limiter.reset()
    for _ in range(5):
        bad = client.post(
            "/api/v1/auth/login", json={"email": email, "password": "WrongPassword!999"}
        )
        assert bad.status_code == 401

    locked = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW})
    assert locked.status_code == 423

    # Password reset clears lockout and revokes all prior sessions
    rate_limiter.reset()
    reset_req = client.post("/api/v1/auth/password-reset/request", json={"email": email})
    assert reset_req.status_code == 200
    reset_token = reset_req.json()["dev_reset_token"]
    assert reset_token

    reset_ok = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": reset_token, "new_password": STRONG_PW_2},
    )
    assert reset_ok.status_code == 200

    # Old session token1 is now revoked
    old_me = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {token1}"})
    assert old_me.status_code == 401

    # Login with new password works
    rate_limiter.reset()
    l3 = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW_2})
    assert l3.status_code == 200
    target_user_id = l3.json()["user"]["id"]
    target_token = l3.json()["access_token"]

    # Non-admin CANNOT suspend users (RBAC check -> 403)
    non_admin_suspend = client.post(
        f"/api/v1/admin/users/{target_user_id}/suspend",
        json={"reason": "Unauthorized attempt"},
        headers={"Authorization": f"Bearer {target_token}"},
    )
    assert non_admin_suspend.status_code == 403

    # Create and elevate a real Platform Super Admin in PostgreSQL to test suspension
    admin_email = _unique_email("superadmin")
    client.post(
        "/api/v1/auth/register",
        json={"email": admin_email, "password": STRONG_PW, "full_name": "Platform Admin"},
    )
    with SessionLocal() as db:
        db.execute(
            text("UPDATE users SET platform_role = 'platform_super_admin' WHERE email = :e"),
            {"e": admin_email},
        )
        db.commit()

    rate_limiter.reset()
    admin_login = client.post(
        "/api/v1/auth/login", json={"email": admin_email, "password": STRONG_PW}
    ).json()
    admin_headers = {"Authorization": f"Bearer {admin_login['access_token']}"}

    susp = client.post(
        f"/api/v1/admin/users/{target_user_id}/suspend",
        json={"reason": "Confirmed security incident investigation"},
        headers=admin_headers,
    )
    assert susp.status_code == 200
    assert susp.json()["is_suspended"] is True

    # Target user's active session is immediately revoked
    revoked_check = client.get(
        "/api/v1/users/me", headers={"Authorization": f"Bearer {target_token}"}
    )
    assert revoked_check.status_code == 401

    # Target user cannot log in while suspended
    rate_limiter.reset()
    susp_login = client.post(
        "/api/v1/auth/login", json={"email": email, "password": STRONG_PW_2}
    )
    assert susp_login.status_code == 403

    # Unsuspend restores login
    unsusp = client.post(
        f"/api/v1/admin/users/{target_user_id}/unsuspend", headers=admin_headers
    )
    assert unsusp.status_code == 200
    assert unsusp.json()["is_suspended"] is False


def test_auth_rate_limiting_enforced(client: TestClient) -> None:
    rate_limiter.reset()
    settings = get_settings()
    email = _unique_email("rl")
    hit_429 = False
    for _ in range(settings.rate_limit_auth_per_minute + 3):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "BadPassword!123"},
            headers={"X-Forwarded-For": "198.51.100.77"},
        )
        if r.status_code == 429:
            hit_429 = True
            assert "Retry-After" in r.headers
            break
    assert hit_429 is True
