import uuid
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rbac import require_org_access
from app.storage.s3_service import (
    AwsS3StorageService,
    S3NotConfiguredError,
    S3StorageError,
)

router = APIRouter(prefix="/storage", tags=["Distributed Storage & AWS S3"])


@router.get("/status")
def get_storage_status(
    _ctx: AuthContext = Depends(get_auth_context),
) -> Dict[str, Any]:
    """
    Reports real AWS S3 configuration status and remediation instructions when unconfigured.
    Never simulates AWS availability.
    """
    settings = get_settings()
    s3 = AwsS3StorageService()
    return {
        "aws_s3": {
            "configured": s3.is_configured,
            "region": settings.aws_region,
            "primary_bucket": settings.aws_s3_bucket or None,
            "dr_replica_bucket": settings.aws_s3_dr_replica_bucket or None,
            "audit_checkpoint_bucket": settings.aws_s3_audit_checkpoint_bucket or None,
            "presigned_url_ttl_seconds": settings.aws_s3_presigned_url_expire_seconds,
            "kms_customer_dek_access": False,
            "configuration_instructions": (
                None
                if s3.is_configured
                else "Set AWS_REGION, AWS_S3_BUCKET, and AWS IAM Role (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY) in .env to enable live AWS S3 storage."
            ),
        },
        "local_encrypted_vault_available": True,
    }


@router.post("/aws/verify")
def verify_aws_s3_posture(
    _ctx: AuthContext = Depends(get_auth_context),
) -> Dict[str, Any]:
    """Runs live AWS S3 HeadBucket, Versioning, Object Lock, Replication & Lifecycle checks."""
    s3 = AwsS3StorageService()
    try:
        return s3.verify_bucket_posture()
    except S3NotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except S3StorageError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc


@router.get("/quota")
def get_storage_quota(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Returns real storage quota limits for the caller's personal vault or organization."""
    if organization_id is not None:
        org_ctx = require_org_access(db, user=ctx.user, organization_id=organization_id)
        return {
            "scope": "organization",
            "organization_id": str(org_ctx.organization.id),
            "quota_bytes": org_ctx.organization.storage_quota_bytes,
            "dedup_enabled": org_ctx.organization.dedup_enabled,
        }
    return {
        "scope": "individual",
        "user_id": str(ctx.user.id),
        "quota_bytes": 53_687_091_200,  # 50 GiB individual baseline quota
        "dedup_enabled": True,
    }
