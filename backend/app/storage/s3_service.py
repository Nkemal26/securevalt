"""
Real Amazon S3 storage integration for SecureVault (ciphertext chunks only).

Strict Zero-Mock Policy:
- When AWS_S3_BUCKET is not configured, this service raises S3NotConfiguredError
  and reports `not_configured` honestly. It NEVER fabricates successful AWS uploads.
- AWS KMS is NEVER used to decrypt customer DEKs; objects uploaded here are already
  client-side encrypted with AES-256-GCM before transmission.
"""

import re
from datetime import datetime
from typing import Any, Dict, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.core.config import get_settings


class S3NotConfiguredError(RuntimeError):
    """Raised when an AWS S3 operation is requested without configured AWS S3 settings."""


class S3StorageError(RuntimeError):
    """Raised when a real AWS S3 API call fails."""


def build_tenant_s3_key(
    *,
    organization_id: Optional[str],
    owner_user_id: str,
    object_id: str,
) -> str:
    """Generates a deterministic, strictly tenant-isolated S3 object key for an encrypted chunk."""
    safe_obj = re.sub(r"[^a-zA-Z0-9_-]", "", object_id)
    if not safe_obj:
        raise ValueError("Invalid object identifier")
    prefix = safe_obj[:2]
    if organization_id:
        safe_org = re.sub(r"[^a-zA-Z0-9_-]", "", organization_id)
        return f"tenants/org/{safe_org}/chunks/{prefix}/{safe_obj}.enc"
    safe_user = re.sub(r"[^a-zA-Z0-9_-]", "", owner_user_id)
    return f"tenants/user/{safe_user}/chunks/{prefix}/{safe_obj}.enc"


class AwsS3StorageService:
    """Production AWS S3 client using SigV4, IAM roles or env credentials, Versioning & Object Lock."""

    def __init__(self, s3_client: Any = None) -> None:
        self._settings = get_settings()
        self._injected_client = s3_client

    @property
    def is_configured(self) -> bool:
        return bool(self._settings.aws_s3_bucket.strip())

    @property
    def bucket_name(self) -> str:
        if not self.is_configured:
            raise S3NotConfiguredError(
                "AWS S3 is not configured. Set AWS_S3_BUCKET and AWS credentials (or ECS IAM Task Role) in .env."
            )
        return self._settings.aws_s3_bucket.strip()

    def _get_client(self) -> Any:
        if self._injected_client is not None:
            return self._injected_client
        if not self.is_configured:
            raise S3NotConfiguredError(
                "AWS S3 is not configured. Set AWS_S3_BUCKET and AWS credentials (or ECS IAM Task Role) in .env."
            )
        kwargs: Dict[str, Any] = {
            "region_name": self._settings.aws_region,
            "config": Config(
                signature_version="s3v4",
                retries={"max_attempts": 3, "mode": "standard"},
            ),
        }
        if self._settings.aws_access_key_id and self._settings.aws_secret_access_key:
            kwargs["aws_access_key_id"] = self._settings.aws_access_key_id
            kwargs["aws_secret_access_key"] = self._settings.aws_secret_access_key
            if self._settings.aws_session_token:
                kwargs["aws_session_token"] = self._settings.aws_session_token
        return boto3.client("s3", **kwargs)

    def verify_bucket_posture(self) -> Dict[str, Any]:
        """Audits real AWS S3 bucket existence, Versioning, Object Lock, Replication, and Lifecycle."""
        bucket = self.bucket_name
        client = self._get_client()
        posture: Dict[str, Any] = {
            "provider": "aws_s3",
            "bucket": bucket,
            "region": self._settings.aws_region,
            "reachable": False,
            "versioning_status": "unknown",
            "object_lock_enabled": False,
            "object_lock_default_mode": None,
            "replication_configured": False,
            "lifecycle_rules_count": 0,
        }

        try:
            client.head_bucket(Bucket=bucket)
            posture["reachable"] = True
        except (ClientError, BotoCoreError) as exc:
            raise S3StorageError(f"Unable to reach S3 bucket '{bucket}': {exc}") from exc

        try:
            ver = client.get_bucket_versioning(Bucket=bucket)
            posture["versioning_status"] = ver.get("Status", "Disabled")
        except (ClientError, BotoCoreError):
            posture["versioning_status"] = "unavailable"

        try:
            lock = client.get_object_lock_configuration(Bucket=bucket)
            lock_cfg = lock.get("ObjectLockConfiguration", {})
            posture["object_lock_enabled"] = lock_cfg.get("ObjectLockEnabled") == "Enabled"
            default_ret = lock_cfg.get("Rule", {}).get("DefaultRetention", {})
            posture["object_lock_default_mode"] = default_ret.get("Mode")
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "ObjectLockConfigurationNotFoundError":
                posture["object_lock_error"] = code

        try:
            rep = client.get_bucket_replication(Bucket=bucket)
            rules = rep.get("ReplicationConfiguration", {}).get("Rules", [])
            posture["replication_configured"] = len(rules) > 0
        except ClientError:
            posture["replication_configured"] = False

        try:
            lc = client.get_bucket_lifecycle_configuration(Bucket=bucket)
            posture["lifecycle_rules_count"] = len(lc.get("Rules", []))
        except ClientError:
            posture["lifecycle_rules_count"] = 0

        return posture

    def create_presigned_put_url(
        self,
        *,
        s3_key: str,
        content_length: int,
        ciphertext_sha256_b64: Optional[str] = None,
        object_lock_mode: Optional[str] = None,
        object_lock_retain_until: Optional[datetime] = None,
    ) -> str:
        """Creates a short-lived SigV4 presigned PUT URL for direct client-to-S3 ciphertext upload."""
        client = self._get_client()
        params: Dict[str, Any] = {
            "Bucket": self.bucket_name,
            "Key": s3_key,
            "ContentType": "application/octet-stream",
            "ContentLength": content_length,
        }
        if ciphertext_sha256_b64:
            params["ChecksumSHA256"] = ciphertext_sha256_b64
        if object_lock_mode and object_lock_retain_until:
            params["ObjectLockMode"] = object_lock_mode.upper()
            params["ObjectLockRetainUntilDate"] = object_lock_retain_until

        return str(
            client.generate_presigned_url(
                ClientMethod="put_object",
                Params=params,
                ExpiresIn=self._settings.aws_s3_presigned_url_expire_seconds,
            )
        )

    def create_presigned_get_url(
        self,
        *,
        s3_key: str,
        version_id: Optional[str] = None,
    ) -> str:
        """Creates a short-lived SigV4 presigned GET URL pinned to an optional S3 VersionId."""
        client = self._get_client()
        params: Dict[str, Any] = {"Bucket": self.bucket_name, "Key": s3_key}
        if version_id:
            params["VersionId"] = version_id
        return str(
            client.generate_presigned_url(
                ClientMethod="get_object",
                Params=params,
                ExpiresIn=self._settings.aws_s3_presigned_url_expire_seconds,
            )
        )

    def initiate_multipart_upload(self, *, s3_key: str) -> str:
        client = self._get_client()
        resp = client.create_multipart_upload(
            Bucket=self.bucket_name,
            Key=s3_key,
            ContentType="application/octet-stream",
        )
        return str(resp["UploadId"])

    def create_presigned_part_url(
        self, *, s3_key: str, upload_id: str, part_number: int
    ) -> str:
        client = self._get_client()
        return str(
            client.generate_presigned_url(
                ClientMethod="upload_part",
                Params={
                    "Bucket": self.bucket_name,
                    "Key": s3_key,
                    "UploadId": upload_id,
                    "PartNumber": part_number,
                },
                ExpiresIn=self._settings.aws_s3_presigned_url_expire_seconds,
            )
        )

    def complete_multipart_upload(
        self, *, s3_key: str, upload_id: str, parts: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        client = self._get_client()
        resp = client.complete_multipart_upload(
            Bucket=self.bucket_name,
            Key=s3_key,
            UploadId=upload_id,
            MultipartUpload={"Parts": parts},
        )
        return {
            "etag": str(resp.get("ETag", "")).strip('"'),
            "version_id": resp.get("VersionId"),
        }

    def abort_multipart_upload(self, *, s3_key: str, upload_id: str) -> None:
        client = self._get_client()
        client.abort_multipart_upload(
            Bucket=self.bucket_name, Key=s3_key, UploadId=upload_id
        )

    def put_encrypted_bytes(
        self,
        *,
        s3_key: str,
        ciphertext: bytes,
        object_lock_mode: Optional[str] = None,
        object_lock_retain_until: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Uploads already client-encrypted ciphertext bytes directly to AWS S3."""
        client = self._get_client()
        kwargs: Dict[str, Any] = {
            "Bucket": self.bucket_name,
            "Key": s3_key,
            "Body": ciphertext,
            "ContentType": "application/octet-stream",
        }
        if object_lock_mode and object_lock_retain_until:
            kwargs["ObjectLockMode"] = object_lock_mode.upper()
            kwargs["ObjectLockRetainUntilDate"] = object_lock_retain_until
        resp = client.put_object(**kwargs)
        return {
            "bucket": self.bucket_name,
            "s3_key": s3_key,
            "etag": str(resp.get("ETag", "")).strip('"'),
            "version_id": resp.get("VersionId"),
            "size_bytes": len(ciphertext),
        }

    def get_encrypted_bytes(
        self, *, s3_key: str, version_id: Optional[str] = None
    ) -> bytes:
        """Downloads raw ciphertext bytes from AWS S3."""
        client = self._get_client()
        kwargs: Dict[str, Any] = {"Bucket": self.bucket_name, "Key": s3_key}
        if version_id:
            kwargs["VersionId"] = version_id
        resp = client.get_object(**kwargs)
        return bytes(resp["Body"].read())

    def verify_uploaded_object(
        self, *, s3_key: str, version_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Performs real HeadObject verification confirming ciphertext size, ETag, VersionId & Lock."""
        client = self._get_client()
        kwargs: Dict[str, Any] = {"Bucket": self.bucket_name, "Key": s3_key}
        if version_id:
            kwargs["VersionId"] = version_id
        try:
            resp = client.head_object(**kwargs)
        except (ClientError, BotoCoreError) as exc:
            raise S3StorageError(f"S3 object verification failed for '{s3_key}': {exc}") from exc

        return {
            "exists": True,
            "content_length": int(resp.get("ContentLength", 0)),
            "etag": str(resp.get("ETag", "")).strip('"'),
            "version_id": resp.get("VersionId"),
            "object_lock_mode": resp.get("ObjectLockMode"),
            "object_lock_retain_until": resp.get("ObjectLockRetainUntilDate"),
            "replication_status": resp.get("ReplicationStatus"),
        }
