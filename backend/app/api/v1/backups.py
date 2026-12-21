import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, selectinload

from app.core.database import get_db
from app.models.backup import (
    BackupJob,
    BackupJobItem,
    BackupPolicy,
    RecoveryJob,
    RecoveryPoint,
    RetentionPolicy,
)
from app.models.devices import Device
from app.models.files import FileChunk, FileVersion
from app.schemas.backup import (
    BackupJobPublic,
    BackupPolicyCreate,
    BackupPolicyPublic,
    CompleteBackupJobRequest,
    ConfirmRecoveryVerifiedRequest,
    FailBackupJobRequest,
    PreserveRecoveryPointRequest,
    RecoveryJobPublic,
    RecoveryPointPublic,
    RetentionPolicyCreate,
    RetentionPolicyPublic,
    StartBackupJobRequest,
    StartRecoveryJobRequest,
)
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rbac import require_org_access
from app.storage.chunk_store import ChunkIntegrityError, load_encrypted_chunk

router = APIRouter(tags=["Automated Backup Engine & Recovery"])


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _scope_tenant(
    db: Session,
    *,
    ctx: AuthContext,
    organization_id: Optional[uuid.UUID],
    required_permission: Optional[str] = None,
) -> None:
    if organization_id is not None:
        require_org_access(
            db,
            user=ctx.user,
            organization_id=organization_id,
            required_permission=required_permission,
        )


def _verify_file_version_chunks(db: Session, version_id: uuid.UUID) -> tuple[bool, int, str]:
    """Re-reads and SHA-256 verifies every encrypted chunk stored for a FileVersion."""
    ver = db.execute(
        select(FileVersion)
        .options(selectinload(FileVersion.chunks).selectinload(FileChunk.storage_object))
        .where(FileVersion.id == version_id)
    ).scalar_one_or_none()
    if ver is None:
        return False, 0, ""

    h = hashlib.sha256()
    for ch in ver.chunks:
        obj = ch.storage_object
        load_encrypted_chunk(
            storage_provider=obj.storage_provider,
            s3_key=obj.s3_key,
            expected_sha256=obj.ciphertext_sha256,
            s3_version_id=obj.s3_version_id,
        )
        h.update(obj.ciphertext_sha256.encode("ascii"))
    return True, ver.plaintext_size_bytes, h.hexdigest()


@router.post(
    "/backups/retention-policies",
    response_model=RetentionPolicyPublic,
    status_code=status.HTTP_201_CREATED,
)
def create_retention_policy(
    payload: RetentionPolicyCreate,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> RetentionPolicyPublic:
    _scope_tenant(
        db, ctx=ctx, organization_id=payload.organization_id, required_permission="backups:manage"
    )
    rp = RetentionPolicy(
        owner_user_id=ctx.user.id,
        organization_id=payload.organization_id,
        name=payload.name.strip(),
        retain_days=payload.retain_days,
        max_versions=payload.max_versions,
        immutability_mode=payload.immutability_mode,
        immutability_days=payload.immutability_days,
    )
    db.add(rp)
    db.flush()
    out = RetentionPolicyPublic.model_validate(rp)
    db.commit()
    return out


@router.get("/backups/retention-policies", response_model=List[RetentionPolicyPublic])
def list_retention_policies(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[RetentionPolicyPublic]:
    _scope_tenant(db, ctx=ctx, organization_id=organization_id)
    rows = db.execute(
        select(RetentionPolicy).order_by(desc(RetentionPolicy.created_at))
    ).scalars().all()
    return [RetentionPolicyPublic.model_validate(r) for r in rows]


@router.post(
    "/backups/policies",
    response_model=BackupPolicyPublic,
    status_code=status.HTTP_201_CREATED,
)
def create_backup_policy(
    payload: BackupPolicyCreate,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> BackupPolicyPublic:
    _scope_tenant(
        db, ctx=ctx, organization_id=payload.organization_id, required_permission="backups:manage"
    )
    policy = BackupPolicy(
        owner_user_id=ctx.user.id,
        organization_id=payload.organization_id,
        retention_policy_id=payload.retention_policy_id,
        name=payload.name.strip(),
        backup_type=payload.backup_type,
        schedule_cron=payload.schedule_cron.strip(),
        continuous_watch=payload.continuous_watch,
        included_paths_json=payload.included_paths,
        excluded_patterns_json=payload.excluded_patterns,
        bandwidth_limit_kbps=payload.bandwidth_limit_kbps,
        dedup_enabled=payload.dedup_enabled,
    )
    db.add(policy)
    db.flush()
    out = BackupPolicyPublic.model_validate(policy)
    db.commit()
    return out


@router.get("/backups/policies", response_model=List[BackupPolicyPublic])
def list_backup_policies(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[BackupPolicyPublic]:
    _scope_tenant(db, ctx=ctx, organization_id=organization_id)
    rows = db.execute(
        select(BackupPolicy).order_by(desc(BackupPolicy.created_at))
    ).scalars().all()
    return [BackupPolicyPublic.model_validate(r) for r in rows]


@router.post(
    "/backups", response_model=BackupJobPublic, status_code=status.HTTP_201_CREATED
)
def start_backup_job(
    payload: StartBackupJobRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> BackupJobPublic:
    """Starts a backup job; refuses execution on isolated or revoked endpoints."""
    _scope_tenant(
        db, ctx=ctx, organization_id=payload.organization_id, required_permission="backups:manage"
    )
    if payload.device_id is not None:
        device = db.execute(
            select(Device).where(Device.id == payload.device_id)
        ).scalar_one_or_none()
        if device is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
        if device.status != "active":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Cannot start backup on device in '{device.status}' state",
            )

    job = BackupJob(
        policy_id=payload.policy_id,
        owner_user_id=ctx.user.id,
        organization_id=payload.organization_id,
        device_id=payload.device_id,
        backup_type=payload.backup_type,
        trigger_source=payload.trigger_source,
        status="running",
        total_files=payload.total_files,
        started_at=utcnow(),
    )
    db.add(job)
    db.flush()
    out = BackupJobPublic.model_validate(job)
    db.commit()
    return out


@router.get("/backups", response_model=List[BackupJobPublic])
def list_backup_jobs(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[BackupJobPublic]:
    _scope_tenant(db, ctx=ctx, organization_id=organization_id)
    rows = db.execute(
        select(BackupJob).order_by(desc(BackupJob.created_at)).limit(100)
    ).scalars().all()
    return [BackupJobPublic.model_validate(r) for r in rows]


@router.post("/backups/{job_id}/complete", response_model=RecoveryPointPublic)
def complete_backup_job(
    job_id: uuid.UUID,
    payload: CompleteBackupJobRequest,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> RecoveryPointPublic:
    """Commits backup items, verifies stored encrypted chunks, and creates a clean RecoveryPoint."""
    _scope_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="backups:manage"
    )
    job = db.execute(select(BackupJob).where(BackupJob.id == job_id)).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup job not found")

    now = utcnow()
    manifest: List[Dict[str, Any]] = []
    verified_total_bytes = 0

    for item in payload.items:
        db.add(
            BackupJobItem(
                backup_job_id=job.id,
                file_id=item.file_id,
                file_version_id=item.file_version_id,
                relative_path=item.relative_path,
                action=item.action,
                bytes_transferred=item.bytes_transferred,
                error_detail=item.error_detail,
            )
        )
        if item.file_version_id is not None and item.action in {
            "uploaded",
            "deduplicated",
            "unchanged",
        }:
            try:
                ok, sz, proof = _verify_file_version_chunks(db, item.file_version_id)
            except (ChunkIntegrityError, FileNotFoundError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Backup verification failed: {exc}",
                ) from exc
            if ok:
                verified_total_bytes += sz
                manifest.append(
                    {
                        "file_id": str(item.file_id) if item.file_id else None,
                        "file_version_id": str(item.file_version_id),
                        "relative_path": item.relative_path,
                        "action": item.action,
                        "chunk_proof_sha256": proof,
                    }
                )

    job.status = "completed"
    job.processed_files = len(payload.items)
    if job.total_files < len(payload.items):
        job.total_files = len(payload.items)
    job.bytes_scanned = payload.bytes_scanned
    job.bytes_uploaded = payload.bytes_uploaded
    job.bytes_deduplicated = payload.bytes_deduplicated
    job.completed_at = now

    if job.device_id is not None:
        dev = db.execute(select(Device).where(Device.id == job.device_id)).scalar_one_or_none()
        if dev is not None:
            dev.last_backup_at = now

    rp = RecoveryPoint(
        owner_user_id=job.owner_user_id,
        organization_id=job.organization_id,
        device_id=job.device_id,
        backup_job_id=job.id,
        manifest_json=manifest,
        file_count=len(manifest),
        total_bytes=verified_total_bytes or payload.bytes_scanned,
        is_clean=True,
        is_preserved=False,
        verified_at=now,
        expires_at=now + timedelta(days=90),
    )
    db.add(rp)
    db.flush()
    out = RecoveryPointPublic.model_validate(rp)
    db.commit()
    return out


@router.post("/backups/{job_id}/fail", response_model=BackupJobPublic)
def fail_backup_job(
    job_id: uuid.UUID,
    payload: FailBackupJobRequest,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> BackupJobPublic:
    _scope_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="backups:manage"
    )
    job = db.execute(select(BackupJob).where(BackupJob.id == job_id)).scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup job not found")
    job.status = "failed"
    job.error_message = payload.error_message
    job.completed_at = utcnow()
    db.flush()
    out = BackupJobPublic.model_validate(job)
    db.commit()
    return out


@router.post(
    "/backups/{job_id}/retry",
    response_model=BackupJobPublic,
    status_code=status.HTTP_201_CREATED,
)
def retry_backup_job(
    job_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> BackupJobPublic:
    _scope_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="backups:manage"
    )
    old_job = db.execute(select(BackupJob).where(BackupJob.id == job_id)).scalar_one_or_none()
    if old_job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup job not found")

    retry_job = BackupJob(
        policy_id=old_job.policy_id,
        owner_user_id=old_job.owner_user_id,
        organization_id=old_job.organization_id,
        device_id=old_job.device_id,
        backup_type=old_job.backup_type,
        trigger_source="retry",
        status="running",
        total_files=old_job.total_files,
        retry_count=old_job.retry_count + 1,
        started_at=utcnow(),
    )
    db.add(retry_job)
    db.flush()
    out = BackupJobPublic.model_validate(retry_job)
    db.commit()
    return out


@router.get("/recovery-points", response_model=List[RecoveryPointPublic])
def list_recovery_points(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[RecoveryPointPublic]:
    _scope_tenant(db, ctx=ctx, organization_id=organization_id)
    rows = db.execute(
        select(RecoveryPoint).order_by(desc(RecoveryPoint.created_at)).limit(100)
    ).scalars().all()
    return [RecoveryPointPublic.model_validate(r) for r in rows]


@router.post("/recovery-points/{rp_id}/preserve", response_model=RecoveryPointPublic)
def preserve_recovery_point(
    rp_id: uuid.UUID,
    payload: PreserveRecoveryPointRequest,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> RecoveryPointPublic:
    """Locks a clean recovery point against pruning during security/ransomware response."""
    _scope_tenant(db, ctx=ctx, organization_id=organization_id)
    rp = db.execute(select(RecoveryPoint).where(RecoveryPoint.id == rp_id)).scalar_one_or_none()
    if rp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Recovery point not found"
        )
    rp.is_preserved = True
    rp.preservation_reason = payload.reason
    db.flush()
    out = RecoveryPointPublic.model_validate(rp)
    db.commit()
    return out


@router.post(
    "/recovery", response_model=RecoveryJobPublic, status_code=status.HTTP_201_CREATED
)
def start_recovery_job(
    payload: StartRecoveryJobRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> RecoveryJobPublic:
    """
    Initiates a verified recovery job for a RecoveryPoint or FileVersion, verifying
    ciphertext SHA-256 integrity of every chunk before marking ready for client decryption.
    """
    _scope_tenant(
        db, ctx=ctx, organization_id=payload.organization_id, required_permission="recovery:execute"
    )
    if payload.recovery_point_id is None and payload.file_version_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either recovery_point_id or file_version_id",
        )

    proof_hasher = hashlib.sha256()
    total_files = 0
    total_bytes = 0

    try:
        if payload.file_version_id is not None:
            ok, sz, p = _verify_file_version_chunks(db, payload.file_version_id)
            if not ok:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="File version not found"
                )
            proof_hasher.update(p.encode("ascii"))
            total_files = 1
            total_bytes = sz
        elif payload.recovery_point_id is not None:
            rp = db.execute(
                select(RecoveryPoint).where(RecoveryPoint.id == payload.recovery_point_id)
            ).scalar_one_or_none()
            if rp is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Recovery point not found"
                )
            for entry in rp.manifest_json:
                fv_str = entry.get("file_version_id")
                if fv_str:
                    ok, sz, p = _verify_file_version_chunks(db, uuid.UUID(fv_str))
                    if ok:
                        proof_hasher.update(p.encode("ascii"))
                        total_files += 1
                        total_bytes += sz
    except (ChunkIntegrityError, FileNotFoundError) as exc:
        failed = RecoveryJob(
            owner_user_id=ctx.user.id,
            organization_id=payload.organization_id,
            requested_by=ctx.user.id,
            recovery_point_id=payload.recovery_point_id,
            file_version_id=payload.file_version_id,
            target_device_id=payload.target_device_id,
            status="failed",
            integrity_verified=False,
            error_message=str(exc),
            completed_at=utcnow(),
        )
        db.add(failed)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Recovery cryptographic verification failed: {exc}",
        ) from exc

    now = utcnow()
    rec_job = RecoveryJob(
        owner_user_id=ctx.user.id,
        organization_id=payload.organization_id,
        requested_by=ctx.user.id,
        recovery_point_id=payload.recovery_point_id,
        file_version_id=payload.file_version_id,
        target_device_id=payload.target_device_id,
        status="verifying",
        integrity_verified=True,
        restored_files_count=total_files,
        bytes_restored=total_bytes,
        verification_proof_sha256=proof_hasher.hexdigest(),
        started_at=now,
    )
    db.add(rec_job)
    db.flush()
    out = RecoveryJobPublic.model_validate(rec_job)
    db.commit()
    return out


@router.post("/recovery/{recovery_id}/confirm-verified", response_model=RecoveryJobPublic)
def confirm_recovery_verified(
    recovery_id: uuid.UUID,
    payload: ConfirmRecoveryVerifiedRequest,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> RecoveryJobPublic:
    _scope_tenant(db, ctx=ctx, organization_id=organization_id)
    job = db.execute(
        select(RecoveryJob).where(RecoveryJob.id == recovery_id)
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Recovery job not found"
        )
    job.status = "completed"
    job.integrity_verified = True
    job.verification_proof_sha256 = payload.restored_plaintext_sha256
    job.completed_at = utcnow()
    db.flush()
    out = RecoveryJobPublic.model_validate(job)
    db.commit()
    return out


@router.get("/recovery", response_model=List[RecoveryJobPublic])
def list_recovery_jobs(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[RecoveryJobPublic]:
    _scope_tenant(db, ctx=ctx, organization_id=organization_id)
    rows = db.execute(
        select(RecoveryJob).order_by(desc(RecoveryJob.created_at)).limit(100)
    ).scalars().all()
    return [RecoveryJobPublic.model_validate(r) for r in rows]
