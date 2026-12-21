import uuid

from fastapi.testclient import TestClient

from app.security.rate_limiter import rate_limiter

STRONG_PW = "SecHard!SecureVault#2026"


def test_owasp_security_headers_and_input_validation_hardening(client: TestClient) -> None:
    rate_limiter.reset()
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Cross-Origin-Resource-Policy"] == "same-site"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]

    # Register and log in regular user
    email = f"hard.{uuid.uuid4().hex[:8]}@securevault.org"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": STRONG_PW, "full_name": "Hardening Tester"},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}

    # 1. Path traversal in folder name MUST be rejected (422)
    for evil_name in ("../../etc/passwd", "..\\..\\Windows\\System32", "folder/sub", "bad\x00name"):
        resp = client.post(
            "/api/v1/files/folders",
            json={"display_name": evil_name},
            headers=headers,
        )
        assert resp.status_code == 422

    # 2. SQL injection payloads in search query MUST be safely parameterized (200 empty, no 500)
    sqli = client.get(
        "/api/v1/files",
        params={"q": "' OR '1'='1'; DROP TABLE users; --"},
        headers=headers,
    )
    assert sqli.status_code == 200
    assert isinstance(sqli.json(), list)

    # 3. Forged / tampered JWT MUST be rejected (401)
    tampered_jwt = login["access_token"][:-4] + "AAAA"
    assert (
        client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {tampered_jwt}"}).status_code
        == 401
    )

    # 4. Privilege escalation to Platform Super Admin endpoints MUST be denied (403)
    assert client.get("/api/v1/admin/users", headers=headers).status_code == 403
