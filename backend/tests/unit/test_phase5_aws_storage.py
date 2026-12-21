import uuid

import boto3
import pytest
from botocore.config import Config
from botocore.stub import Stubber
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.security.rate_limiter import rate_limiter
from app.storage.s3_service import (
    AwsS3StorageService,
    S3NotConfiguredError,
    build_tenant_s3_key,
)


def test_tenant_s3_key_isolation_format() -> None:
    org_key = build_tenant_s3_key(
        organization_id="org-1234",
        owner_user_id="user-999",
        object_id="ab987654321",
    )
    assert org_key == "tenants/org/org-1234/chunks/ab/ab987654321.enc"

    user_key = build_tenant_s3_key(
        organization_id=None,
        owner_user_id="user-999",
        object_id="cd112233",
    )
    assert user_key == "tenants/user/user-999/chunks/cd/cd112233.enc"


def test_unconfigured_aws_never_fakes_success(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_S3_BUCKET", "")
    get_settings.cache_clear()
    try:
        svc = AwsS3StorageService()
        assert svc.is_configured is False
        with pytest.raises(S3NotConfiguredError):
            svc.verify_bucket_posture()
        with pytest.raises(S3NotConfiguredError):
            svc.create_presigned_put_url(s3_key="tenants/user/u1/chunks/aa/aa.enc", content_length=128)
    finally:
        get_settings.cache_clear()


def test_boto3_s3_contract_bucket_posture_and_multipart(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validates exact boto3 S3 API contract using botocore.stub.Stubber in isolated unit tests."""
    monkeypatch.setenv("AWS_S3_BUCKET", "securevault-unit-test-bucket")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    get_settings.cache_clear()

    s3_client = boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="TESTKEY",
        aws_secret_access_key="TESTSECRET",
        config=Config(signature_version="s3v4"),
    )
    stubber = Stubber(s3_client)
    stubber.add_response("head_bucket", {}, {"Bucket": "securevault-unit-test-bucket"})
    stubber.add_response(
        "get_bucket_versioning",
        {"Status": "Enabled"},
        {"Bucket": "securevault-unit-test-bucket"},
    )
    stubber.add_response(
        "get_object_lock_configuration",
        {
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 30}},
            }
        },
        {"Bucket": "securevault-unit-test-bucket"},
    )
    stubber.add_response(
        "get_bucket_replication",
        {"ReplicationConfiguration": {"Role": "arn:aws:iam::123:role/r", "Rules": [{"ID": "r1", "Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::dr"}}]}},
        {"Bucket": "securevault-unit-test-bucket"},
    )
    stubber.add_response(
        "get_bucket_lifecycle_configuration",
        {"Rules": [{"ID": "abort-mp", "Status": "Enabled"}]},
        {"Bucket": "securevault-unit-test-bucket"},
    )
    stubber.add_response(
        "create_multipart_upload",
        {"UploadId": "mp-upload-123"},
        {
            "Bucket": "securevault-unit-test-bucket",
            "Key": "tenants/user/u1/chunks/aa/aabb.enc",
            "ContentType": "application/octet-stream",
        },
    )
    stubber.add_response(
        "complete_multipart_upload",
        {"ETag": '"etag-final-1"', "VersionId": "ver-001"},
        {
            "Bucket": "securevault-unit-test-bucket",
            "Key": "tenants/user/u1/chunks/aa/aabb.enc",
            "UploadId": "mp-upload-123",
            "MultipartUpload": {"Parts": [{"ETag": "e1", "PartNumber": 1}]},
        },
    )

    try:
        with stubber:
            svc = AwsS3StorageService(s3_client=s3_client)
            posture = svc.verify_bucket_posture()
            assert posture["reachable"] is True
            assert posture["versioning_status"] == "Enabled"
            assert posture["object_lock_enabled"] is True
            assert posture["object_lock_default_mode"] == "GOVERNANCE"
            assert posture["replication_configured"] is True

            upload_id = svc.initiate_multipart_upload(s3_key="tenants/user/u1/chunks/aa/aabb.enc")
            assert upload_id == "mp-upload-123"
            url = svc.create_presigned_part_url(
                s3_key="tenants/user/u1/chunks/aa/aabb.enc",
                upload_id=upload_id,
                part_number=1,
            )
            assert "X-Amz-Signature=" in url
            completed = svc.complete_multipart_upload(
                s3_key="tenants/user/u1/chunks/aa/aabb.enc",
                upload_id=upload_id,
                parts=[{"ETag": "e1", "PartNumber": 1}],
            )
            assert completed["etag"] == "etag-final-1"
            assert completed["version_id"] == "ver-001"
    finally:
        get_settings.cache_clear()


def test_storage_status_and_verify_endpoints_honest_when_unconfigured(
    client: TestClient,
) -> None:
    rate_limiter.reset()
    email = f"s3.{uuid.uuid4().hex[:8]}@securevault.org"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "AwsStorage!Pass#2026", "full_name": "S3 Tester"},
    )
    login = client.post(
        "/api/v1/auth/login", json={"email": email, "password": "AwsStorage!Pass#2026"}
    ).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}

    st = client.get("/api/v1/storage/status", headers=headers)
    assert st.status_code == 200
    assert st.json()["aws_s3"]["kms_customer_dek_access"] is False

    # When AWS_S3_BUCKET is not configured in local .env, /aws/verify MUST return 503 honestly
    if not st.json()["aws_s3"]["configured"]:
        ver = client.post("/api/v1/storage/aws/verify", headers=headers)
        assert ver.status_code == 503
