import base64
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.database import SessionLocal
from app.security.rate_limiter import rate_limiter
from app.security.zk_crypto import generate_ed25519_keypair, generate_x25519_keypair

STRONG_PW = "SocAi!SecureVault#2026"


def test_ai_ransomware_detection_safe_containment_and_tamper_evident_audit(
    client: TestClient,
) -> None:
    rate_limiter.reset()
    email = f"soc.{uuid.uuid4().hex[:8]}@securevault.org"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": "SOC Analyst"},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}

    # 1. Verify real AI model evaluation metrics are served
    metrics = client.get("/api/v1/security/models/metrics", headers=headers)
    assert metrics.status_code == 200
    m = metrics.json()
    assert m["random_forest"]["f1_score"] > 0.85
    assert "confusion_matrix" in m["random_forest"]
    assert "false_positive_rate" in m["isolation_forest"]

    # 2. Register a Windows device, run a backup + create a clean RecoveryPoint, and leave a running job
    _, ed_pub = generate_ed25519_keypair()
    _, x_pub = generate_x25519_keypair()
    dev_id = client.post(
        "/api/v1/devices/register",
        json={
            "name": "WIN11-SOC-TARGET",
            "device_type": "windows",
            "os_version": "Windows 11 Pro",
            "public_signing_key_ed25519": base64.b64encode(ed_pub).decode(),
            "public_exchange_key_x25519": base64.b64encode(x_pub).decode(),
            "authorized_folders": ["C:\\Docs"],
        },
        headers=headers,
    ).json()["device"]["id"]

    clean_job_id = client.post(
        "/api/v1/backups",
        json={"device_id": dev_id, "backup_type": "full"},
        headers=headers,
    ).json()["id"]
    rp_id = client.post(
        f"/api/v1/backups/{clean_job_id}/complete",
        json={"bytes_scanned": 2048, "bytes_uploaded": 1024, "items": []},
        headers=headers,
    ).json()["id"]

    active_job_id = client.post(
        "/api/v1/backups",
        json={"device_id": dev_id, "backup_type": "incremental"},
        headers=headers,
    ).json()["id"]

    # 3. Normal benign telemetry should NOT trigger an incident
    benign = client.post(
        "/api/v1/security/telemetry",
        json={
            "device_id": dev_id,
            "files_modified_per_min": 4,
            "files_deleted_per_min": 0,
            "files_renamed_per_min": 1,
            "suspicious_ext_ratio": 0.0,
            "entropy_delta_hint": 0.08,
            "failed_auth_attempts": 0,
            "backup_frequency_zscore": 0.1,
            "storage_growth_ratio": 1.01,
            "config_change_flags": 0,
        },
        headers=headers,
    )
    assert benign.status_code == 201
    assert benign.json()["is_threat"] is False
    assert benign.json()["incident"] is None

    # 4. Controlled ransomware-behavior burst -> triggers AI detection, incident, auto-preserves clean RP, pauses running job!
    attack = client.post(
        "/api/v1/security/telemetry",
        json={
            "device_id": dev_id,
            "files_modified_per_min": 240,
            "files_deleted_per_min": 65,
            "files_renamed_per_min": 195,
            "suspicious_ext_ratio": 0.88,
            "entropy_delta_hint": 0.92,
            "failed_auth_attempts": 4,
            "backup_frequency_zscore": 4.2,
            "storage_growth_ratio": 2.9,
            "config_change_flags": 1,
        },
        headers=headers,
    )
    assert attack.status_code == 201
    ab = attack.json()
    assert ab["is_threat"] is True
    assert ab["risk_score"] >= 80.0
    assert ab["incident"] is not None
    assert ab["preserved_recovery_point_id"] == rp_id
    assert ab["paused_backup_jobs_count"] == 1

    # Confirm active backup job was paused (never deleted!)
    jobs = client.get("/api/v1/backups", headers=headers).json()
    paused = next(j for j in jobs if j["id"] == active_job_id)
    assert paused["status"] == "paused"

    # 5. Analyst approves device isolation via SOC incident workflow
    inc_id = ab["incident"]["id"]
    iso_action = client.post(
        f"/api/v1/security/incidents/{inc_id}/actions",
        json={
            "action": "approve_device_isolation",
            "note": "Confirmed ransomware burst; isolating endpoint while preserving clean snapshot.",
        },
        headers=headers,
    )
    assert iso_action.status_code == 200
    assert iso_action.json()["status"] == "contained"

    # Confirm device is now isolated
    devs = client.get("/api/v1/devices", headers=headers).json()
    assert next(d for d in devs if d["id"] == dev_id)["status"] == "isolated"

    # 6. Verify notification was created & can be marked read
    notifs = client.get("/api/v1/notifications", headers=headers).json()
    assert len(notifs) >= 1
    assert (
        client.post(f"/api/v1/notifications/{notifs[0]['id']}/read", headers=headers).status_code
        == 200
    )

    # 7. Verify tamper-evident hash chain & Ed25519 signatures PASS, anchor checkpoint, then prove tampering IS detected!
    verify_ok = client.post("/api/v1/audit/verify", headers=headers).json()
    assert verify_ok["valid"] is True
    assert verify_ok["checked_entries"] >= 2

    cp = client.post("/api/v1/audit/checkpoint", headers=headers).json()
    assert cp["anchored"] is True

    # Simulate direct database tampering on an audit row -> verify MUST detect it!
    logs = client.get("/api/v1/audit/logs", headers=headers).json()
    target_audit_id = logs[0]["id"]
    orig_action = logs[0]["action"]
    with SessionLocal() as db:
        db.execute(
            text("UPDATE audit_logs SET action = 'tampered.action' WHERE id = :aid"),
            {"aid": target_audit_id},
        )
        db.commit()

    verify_tampered = client.post("/api/v1/audit/verify", headers=headers).json()
    assert verify_tampered["valid"] is False
    assert any("tampered" in issue.lower() for issue in verify_tampered["issues"])

    # Restore original action so subsequent tests see a clean ledger
    with SessionLocal() as db:
        db.execute(
            text("UPDATE audit_logs SET action = :orig WHERE id = :aid"),
            {"orig": orig_action, "aid": target_audit_id},
        )
        db.commit()
    assert client.post("/api/v1/audit/verify", headers=headers).json()["valid"] is True
