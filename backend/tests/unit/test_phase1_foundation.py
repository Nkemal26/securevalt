from fastapi.testclient import TestClient


def test_health_liveness_and_security_headers(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "SecureVault"
    assert "timestamp_utc" in body

    # Verify baseline OWASP security headers
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "X-Request-ID" in response.headers


def test_health_system_diagnostics_contract(client: TestClient) -> None:
    response = client.get("/api/v1/health/system")
    assert response.status_code == 200
    body = response.json()

    assert body["status"] in {"healthy", "degraded"}
    assert "postgresql" in body["dependencies"]
    assert "redis" in body["dependencies"]
    assert "aws_s3" in body["dependencies"]
    assert body["security_posture"]["zero_knowledge_mode"] is True
    assert body["security_posture"]["client_side_cipher"] == "AES-256-GCM"
    assert body["security_posture"]["aws_kms_customer_dek_access"] is False


def test_openapi_schema_available(client: TestClient) -> None:
    response = client.get("/api/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"] == "SecureVault API"
    assert "/api/v1/health" in schema["paths"]
