import csv
import io
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, selectinload

from app.audit.ledger import append_audit_log
from app.core.database import get_db
from app.models.backup import BackupJob, RecoveryJob, RecoveryPoint
from app.models.crypto import KeyEnvelope
from app.models.devices import Device
from app.models.files import FileVersion, StorageObject, VaultFile
from app.models.iam import User
from app.models.security_ops import SecurityIncident, ThreatDetection
from app.models.sharing import SharedResource, SharingRecipient
from app.schemas.crypto import KeyEnvelopeInput, KeyEnvelopePublic
from app.schemas.iam import MessageResponse
from app.security.crypto_utils import (
    generate_opaque_token,
    hash_password,
    sha256_hex,
    verify_password,
)
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rbac import require_org_access

router = APIRouter(tags=["Secure File Sharing & Analytics Reports"])


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CreateShareRequest(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    file_id: uuid.UUID
    file_version_id: Optional[uuid.UUID] = None
    recipient_email: EmailStr
    key_metadata_id: Optional[uuid.UUID] = None
    recipient_key_envelope: Optional[KeyEnvelopeInput] = None
    allow_download: bool = True
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)
    max_downloads: Optional[int] = Field(default=None, ge=1, le=1000)
    expires_in_hours: int = Field(default=72, ge=1, le=2160)


class AccessShareRequest(BaseModel):
    share_token: str = Field(min_length=16, max_length=256)
    password: Optional[str] = None


class ShareRecipientPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    recipient_email: str
    can_download: bool
    revoked_at: Optional[datetime]
    accessed_at: Optional[datetime]


class SharedResourcePublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    file_id: uuid.UUID
    file_version_id: Optional[uuid.UUID]
    allow_download: bool
    password_protected: bool
    max_downloads: Optional[int]
    download_count: int
    expires_at: Optional[datetime]
    revoked_at: Optional[datetime]
    created_at: datetime
    recipients: List[ShareRecipientPublic] = Field(default_factory=list)
    share_token: Optional[str] = None
    security_notice: str = (
        "End-to-end encrypted share: revoking blocks future server access, "
        "but already-downloaded plaintext copies cannot be remotely erased."
    )


@router.post("/shares", response_model=SharedResourcePublic, status_code=status.HTTP_201_CREATED)
def create_encrypted_share(
    payload: CreateShareRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> SharedResourcePublic:
    if payload.organization_id is not None:
        require_org_access(
            db, user=ctx.user, organization_id=payload.organization_id, required_permission="files:manage"
        )

    vf = db.execute(
        select(VaultFile)
        .options(selectinload(VaultFile.versions))
        .where(VaultFile.id == payload.file_id, VaultFile.is_deleted.is_(False))
    ).scalar_one_or_none()
    if vf is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    version_id = payload.file_version_id or (vf.versions[0].id if vf.versions else None)
    raw_token = generate_opaque_token(32)
    now = utcnow()

    share = SharedResource(
        organization_id=payload.organization_id,
        file_id=vf.id,
        file_version_id=version_id,
        created_by=ctx.user.id,
        share_token_hash=sha256_hex(raw_token),
        allow_download=payload.allow_download,
        password_protected=bool(payload.password),
        password_hash=hash_password(payload.password) if payload.password else None,
        max_downloads=payload.max_downloads,
        expires_at=now + timedelta(hours=payload.expires_in_hours),
    )
    db.add(share)
    db.flush()

    recipient_email = str(payload.recipient_email).strip().lower()
    recipient_user = db.execute(
        select(User).where(User.email == recipient_email)
    ).scalar_one_or_none()

    env_id: Optional[uuid.UUID] = None
    if payload.recipient_key_envelope is not None and payload.key_metadata_id is not None:
        env_in = payload.recipient_key_envelope
        env = KeyEnvelope(
            key_metadata_id=payload.key_metadata_id,
            recipient_type="share",
            recipient_id=recipient_user.id if recipient_user else share.id,
            wrapping_algorithm=env_in.wrapping_algorithm,
            ephemeral_public_key_b64=env_in.ephemeral_public_key_b64,
            nonce_b64=env_in.nonce_b64,
            wrapped_key_ciphertext_b64=env_in.wrapped_key_ciphertext_b64,
            aad_b64=env_in.aad_b64,
            key_version=1,
        )
        db.add(env)
        db.flush()
        env_id = env.id

    recip = SharingRecipient(
        shared_resource_id=share.id,
        recipient_user_id=recipient_user.id if recipient_user else None,
        recipient_email=recipient_email,
        key_envelope_id=env_id,
        can_download=payload.allow_download,
    )
    db.add(recip)

    append_audit_log(
        db,
        action="sharing.resource_created",
        resource_type="shared_resource",
        resource_id=str(share.id),
        organization_id=payload.organization_id,
        actor_user_id=ctx.user.id,
        metadata_json={"file_id": str(vf.id), "recipient_email": recipient_email},
    )
    db.flush()
    share.recipients = [recip]
    out = SharedResourcePublic.model_validate(share)
    out.share_token = raw_token
    db.commit()
    return out


@router.get("/shares", response_model=List[SharedResourcePublic])
def list_my_shares(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[SharedResourcePublic]:
    rows = db.execute(
        select(SharedResource)
        .options(selectinload(SharedResource.recipients))
        .where(SharedResource.created_by == ctx.user.id)
        .order_by(desc(SharedResource.created_at))
        .limit(100)
    ).scalars().all()
    return [SharedResourcePublic.model_validate(r) for r in rows]


@router.post("/shares/access")
def access_encrypted_share(
    payload: AccessShareRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Authenticates recipient, validates expiry/revocation/password/quota, returns encrypted envelope."""
    now = utcnow()
    share = db.execute(
        select(SharedResource)
        .options(selectinload(SharedResource.recipients))
        .where(SharedResource.share_token_hash == sha256_hex(payload.share_token))
    ).scalar_one_or_none()

    if share is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share not found")
    if share.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Share has been revoked")
    if share.expires_at is not None and share.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Share link has expired")
    if share.max_downloads is not None and share.download_count >= share.max_downloads:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Maximum download count reached"
        )

    recipient = next(
        (
            r
            for r in share.recipients
            if r.recipient_email.lower() == ctx.user.email.lower() and r.revoked_at is None
        ),
        None,
    )
    if recipient is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not an authorized recipient for this encrypted share",
        )

    if share.password_protected:
        if not payload.password or not share.password_hash:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Share password required"
            )
        valid, _ = verify_password(share.password_hash, payload.password)
        if not valid:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid share password"
            )

    envelope_pub = None
    if recipient.key_envelope_id is not None:
        env = db.execute(
            select(KeyEnvelope).where(
                KeyEnvelope.id == recipient.key_envelope_id, KeyEnvelope.is_revoked.is_(False)
            )
        ).scalar_one_or_none()
        if env is not None:
            envelope_pub = KeyEnvelopePublic.model_validate(env).model_dump(mode="json")

    share.download_count += 1
    recipient.accessed_at = now
    db.commit()

    return {
        "share_id": str(share.id),
        "file_id": str(share.file_id),
        "file_version_id": str(share.file_version_id) if share.file_version_id else None,
        "allow_download": share.allow_download and recipient.can_download,
        "remaining_downloads": (
            max(0, share.max_downloads - share.download_count)
            if share.max_downloads is not None
            else None
        ),
        "key_envelope": envelope_pub,
    }


@router.delete("/shares/{share_id}", response_model=MessageResponse)
def revoke_share(
    share_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    share = db.execute(
        select(SharedResource)
        .options(selectinload(SharedResource.recipients))
        .where(SharedResource.id == share_id, SharedResource.created_by == ctx.user.id)
    ).scalar_one_or_none()
    if share is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share not found")

    now = utcnow()
    share.revoked_at = now
    for r in share.recipients:
        r.revoked_at = now
        if r.key_envelope_id is not None:
            env = db.execute(
                select(KeyEnvelope).where(KeyEnvelope.id == r.key_envelope_id)
            ).scalar_one_or_none()
            if env is not None:
                env.is_revoked = True

    append_audit_log(
        db,
        action="sharing.resource_revoked",
        resource_type="shared_resource",
        resource_id=str(share.id),
        organization_id=share.organization_id,
        actor_user_id=ctx.user.id,
    )
    db.commit()
    return MessageResponse(
        message="Share revoked. Future access is blocked (already-downloaded local copies cannot be remotely erased)."
    )


def _build_live_report_summary(
    db: Session, *, ctx: AuthContext, organization_id: Optional[uuid.UUID]
) -> Dict[str, Any]:
    if organization_id is not None:
        require_org_access(
            db, user=ctx.user, organization_id=organization_id, required_permission="reports:export"
        )

    jobs = db.execute(select(BackupJob)).scalars().all()
    rec_jobs = db.execute(select(RecoveryJob)).scalars().all()
    rps = db.execute(select(RecoveryPoint)).scalars().all()
    devices = db.execute(select(Device)).scalars().all()
    incidents = db.execute(select(SecurityIncident)).scalars().all()
    detections = db.execute(select(ThreatDetection)).scalars().all()
    objs = db.execute(select(StorageObject)).scalars().all()
    versions = db.execute(select(FileVersion)).scalars().all()

    total_jobs = len(jobs)
    completed_jobs = sum(1 for j in jobs if j.status == "completed")
    failed_jobs = sum(1 for j in jobs if j.status == "failed")
    paused_jobs = sum(1 for j in jobs if j.status == "paused")

    return {
        "generated_at_utc": utcnow().isoformat(),
        "scope": "organization" if organization_id else "individual",
        "backups": {
            "total_jobs": total_jobs,
            "completed_jobs": completed_jobs,
            "failed_jobs": failed_jobs,
            "paused_jobs": paused_jobs,
            "success_rate_pct": round((completed_jobs / total_jobs) * 100.0, 2)
            if total_jobs
            else 0.0,
            "recovery_points_count": len(rps),
            "preserved_recovery_points": sum(1 for r in rps if r.is_preserved),
        },
        "recovery": {
            "total_recovery_jobs": len(rec_jobs),
            "verified_recoveries": sum(1 for r in rec_jobs if r.integrity_verified),
        },
        "storage": {
            "versions_count": len(versions),
            "logical_bytes": sum(v.plaintext_size_bytes for v in versions),
            "stored_ciphertext_bytes": sum(o.ciphertext_size_bytes for o in objs),
        },
        "devices": {
            "total": len(devices),
            "active": sum(1 for d in devices if d.status == "active"),
            "isolated": sum(1 for d in devices if d.status == "isolated"),
            "revoked": sum(1 for d in devices if d.status == "revoked"),
        },
        "security": {
            "threat_detections": len(detections),
            "incidents_total": len(incidents),
            "incidents_open": sum(1 for i in incidents if i.status in {"open", "investigating"}),
            "incidents_contained_or_resolved": sum(
                1 for i in incidents if i.status in {"contained", "resolved"}
            ),
        },
    }


@router.get("/reports/summary")
def get_analytics_summary(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return _build_live_report_summary(db, ctx=ctx, organization_id=organization_id)


@router.get("/reports/export/csv")
def export_report_csv(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    summary = _build_live_report_summary(db, ctx=ctx, organization_id=organization_id)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Category", "Metric", "Value"])
    for cat in ("backups", "recovery", "storage", "devices", "security"):
        for k, v in summary[cat].items():
            writer.writerow([cat, k, v])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="securevault-report.csv"'},
    )


@router.get("/reports/export/pdf")
def export_report_pdf(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    summary = _build_live_report_summary(db, ctx=ctx, organization_id=organization_id)
    pdf_buf = io.BytesIO()
    c = canvas.Canvas(pdf_buf, pagesize=letter)
    c.setTitle("SecureVault Operational & Cybersecurity Report")
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, 750, "SecureVault — Backup, Recovery & Security Report")
    c.setFont("Helvetica", 10)
    c.drawString(50, 730, f"Generated (UTC): {summary['generated_at_utc']}   |   Scope: {summary['scope']}")

    y = 700
    for cat in ("backups", "recovery", "storage", "devices", "security"):
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, y, cat.upper())
        y -= 18
        c.setFont("Helvetica", 10)
        for k, v in summary[cat].items():
            c.drawString(65, y, f"{k}: {v}")
            y -= 14
        y -= 10

    c.showPage()
    c.save()
    return Response(
        content=pdf_buf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="securevault-report.pdf"'},
    )
