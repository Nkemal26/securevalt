import base64
import uuid

from fastapi.testclient import TestClient

from app.security.rate_limiter import rate_limiter
from app.security.zk_crypto import generate_ed25519_keypair, generate_x25519_keypair

STRONG_PW = "Dev!SecureVault#2026"


def _auth(client: TestClient, prefix: str) -> dict[str, str]:
    rate_limiter.reset()
    email = f"{prefix}.{uuid.uuid4().hex[:8]}@securevault.org"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": f"{prefix} Owner"},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    return {"Authorization": f"Bearer {login['access_token']}"}


def test_windows_device_enrollment_heartbeat_isolation_revocation_and_rls(
    client: TestClient,
) -> None:
    headers_a = _auth(client, "devA")
    headers_b = _auth(client, "devB")

    _, ed_pub = generate_ed25519_keypair()
    _, x_pub = generate_x25519_keypair()

    reg = client.post(
        "/api/v1/devices/register",
        json={
            "name": "WIN11-FINANCE-01",
            "device_type": "windows",
            "os_version": "Windows 11 Pro 24H2",
            "agent_version": "0.7.0",
            "public_signing_key_ed25519": base64.b64encode(ed_pub).decode(),
            "public_exchange_key_x25519": base64.b64encode(x_pub).decode(),
            "authorized_folders": ["C:\\Users\\Alice\\Documents\\Tax2026"],
            "available_disk_bytes": 250_000_000_000,
        },
        headers=headers_a,
    )
    assert reg.status_code == 201
    dev_id = reg.json()["device"]["id"]
    dev_token = reg.json()["device_token"]

    # Heartbeat succeeds with valid device token
    hb = client.post(
        f"/api/v1/devices/{dev_id}/heartbeat",
        json={
            "agent_version": "0.7.0",
            "health_status": "healthy",
            "watched_folders_count": 1,
            "offline_queue_depth": 0,
        },
        headers={**headers_a, "X-Device-Token": dev_token},
    )
    assert hb.status_code == 200
    assert hb.json()["allow_backup_execution"] is True

    # Invalid device token rejected (401)
    bad_hb = client.post(
        f"/api/v1/devices/{dev_id}/heartbeat",
        json={"agent_version": "0.7.0", "health_status": "healthy"},
        headers={**headers_a, "X-Device-Token": "forged-token"},
    )
    assert bad_hb.status_code == 401

    # Isolate device -> heartbeat immediately instructs agent to HALT backups
    iso = client.post(
        f"/api/v1/devices/{dev_id}/isolate",
        json={"reason": "Suspected ransomware file-rename burst"},
        headers=headers_a,
    )
    assert iso.status_code == 200
    assert iso.json()["status"] == "isolated"

    hb_iso = client.post(
        f"/api/v1/devices/{dev_id}/heartbeat",
        json={"agent_version": "0.7.0", "health_status": "healthy"},
        headers={**headers_a, "X-Device-Token": dev_token},
    )
    assert hb_iso.status_code == 200
    assert hb_iso.json()["allow_backup_execution"] is False

    # Cross-user RLS isolation: User B cannot see or revoke User A's device
    assert client.delete(f"/api/v1/devices/{dev_id}", headers=headers_b).status_code == 404

    # Revoke device permanently -> heartbeat rejected (403)
    assert client.delete(f"/api/v1/devices/{dev_id}", headers=headers_a).status_code == 200
    hb_rev = client.post(
        f"/api/v1/devices/{dev_id}/heartbeat",
        json={"agent_version": "0.7.0", "health_status": "healthy"},
        headers=headers_a,
    )
    assert hb_rev.status_code == 403
