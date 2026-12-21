from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import check_database_health, get_db
from app.core.redis_client import check_redis_health
from app.models.system import SystemSetting

router = APIRouter(tags=["System Health"])


@router.get("/health", summary="API Liveness Check")
def health_liveness() -> Dict[str, Any]:
    """Returns live API process responsiveness without making external claims."""
    settings = get_settings()
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/health/system", summary="Live Infrastructure & Dependency Diagnostics")
def health_system() -> Dict[str, Any]:
    """
    Checks real connectivity to PostgreSQL and Redis and honestly reports
    AWS S3 configuration status without simulating unavailable services.
    """
    settings = get_settings()
    db_status = check_database_health()
    redis_status = check_redis_health()

    overall_status = "healthy"
    if db_status["status"] != "connected" or redis_status["status"] != "connected":
        overall_status = "degraded"

    return {
        "status": overall_status,
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dependencies": {
            "postgresql": db_status,
            "redis": redis_status,
            "aws_s3": {
                "status": "configured" if settings.aws_s3_configured else "not_configured",
                "region": settings.aws_region,
                "bucket_configured": settings.aws_s3_configured,
                "dr_replica_configured": bool(settings.aws_s3_dr_replica_bucket.strip()),
            },
        },
        "security_posture": {
            "zero_knowledge_mode": True,
            "client_side_cipher": "AES-256-GCM",
            "kdf": "Argon2id",
            "asymmetric_primitives": ["X25519", "Ed25519"],
            "aws_kms_customer_dek_access": False,
        },
    }


@router.get("/system/settings/public", summary="Read Public Platform Metadata from PostgreSQL")
def read_public_system_settings(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Queries live PostgreSQL system_settings records (strictly non-sensitive public keys)."""
    public_keys = {"platform.schema_version", "platform.zero_knowledge_protocol"}
    try:
        rows = db.execute(
            select(SystemSetting).where(SystemSetting.key.in_(public_keys))
        ).scalars().all()
        items: List[Dict[str, Any]] = [
            {
                "key": row.key,
                "value": row.value_json,
                "description": row.description,
                "updated_at": row.updated_at.isoformat(),
            }
            for row in rows
        ]
        return {"source": "postgresql", "count": len(items), "items": items}
    except SQLAlchemyError as exc:
        return {
            "source": "postgresql",
            "error": f"Database query failed: {exc.__class__.__name__}",
            "count": 0,
            "items": [],
        }
