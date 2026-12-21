import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RetentionPolicy(Base):
    """Configurable version retention and S3 Object Lock governance rules."""

    __tablename__ = "retention_policies"
    __table_args__ = (
        CheckConstraint(
            "immutability_mode IN ('none', 'governance', 'compliance')",
            name="retention_immutability_valid",
        ),
        CheckConstraint("retain_days >= 1", name="retention_days_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    retain_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    max_versions: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    immutability_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="none"
    )
    immutability_days: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class BackupPolicy(Base):
    """Automated backup policy defining protected paths, schedule, type, and bandwidth limits."""

    __tablename__ = "backup_policies"
    __table_args__ = (
        CheckConstraint(
            "backup_type IN ('full', 'incremental', 'differential')",
            name="backup_policy_type_valid",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    retention_policy_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("retention_policies.id", ondelete="SET NULL"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    backup_type: Mapped[str] = mapped_column(
        String(24), nullable=False, default="incremental"
    )
    schedule_cron: Mapped[str] = mapped_column(
        String(64), nullable=False, default="0 2 * * *"
    )
    continuous_watch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    included_paths_json: Mapped[List[str]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    excluded_patterns_json: Mapped[List[str]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    bandwidth_limit_kbps: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dedup_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class BackupJob(Base):
    """Concrete backup execution record with retry, progress, and deduplication accounting."""

    __tablename__ = "backup_jobs"
    __table_args__ = (
        CheckConstraint(
            "backup_type IN ('full', 'incremental', 'differential')",
            name="backup_job_type_valid",
        ),
        CheckConstraint(
            "trigger_source IN ('scheduled', 'manual', 'event', 'retry')",
            name="backup_job_trigger_valid",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'paused', 'completed', 'failed', 'cancelled')",
            name="backup_job_status_valid",
        ),
        Index("ix_backup_jobs_owner_created", "owner_user_id", "created_at"),
        Index("ix_backup_jobs_org_created", "organization_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    policy_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("backup_policies.id", ondelete="SET NULL"),
        nullable=True,
    )
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
    )
    backup_type: Mapped[str] = mapped_column(
        String(24), nullable=False, default="incremental"
    )
    trigger_source: Mapped[str] = mapped_column(
        String(24), nullable=False, default="manual"
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running")
    total_files: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    processed_files: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_scanned: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bytes_uploaded: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bytes_deduplicated: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, default=utcnow
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    items: Mapped[List["BackupJobItem"]] = relationship(
        back_populates="backup_job", cascade="all, delete-orphan"
    )


class BackupJobItem(Base):
    """Per-file outcome within a backup job."""

    __tablename__ = "backup_job_items"
    __table_args__ = (
        CheckConstraint(
            "action IN ('uploaded', 'deduplicated', 'unchanged', 'failed', 'skipped')",
            name="backup_job_item_action_valid",
        ),
        Index("ix_backup_job_items_job", "backup_job_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    backup_job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("backup_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    file_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("files.id", ondelete="SET NULL"), nullable=True
    )
    file_version_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("file_versions.id", ondelete="SET NULL"),
        nullable=True,
    )
    relative_path: Mapped[str] = mapped_column(String(512), nullable=False)
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    bytes_transferred: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    error_detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    backup_job: Mapped["BackupJob"] = relationship(back_populates="items")


class RecoveryPoint(Base):
    """Immutable, verified point-in-time snapshot preservable against ransomware incidents."""

    __tablename__ = "recovery_points"
    __table_args__ = (
        Index("ix_recovery_points_owner_created", "owner_user_id", "created_at"),
        Index("ix_recovery_points_org_created", "organization_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
    )
    backup_job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("backup_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    manifest_json: Mapped[List[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    file_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    is_clean: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_preserved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    preservation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    verified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class RecoveryJob(Base):
    """Auditable file or point-in-time restoration operation with cryptographic verification proof."""

    __tablename__ = "recovery_jobs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'in_progress', 'verifying', 'completed', 'failed')",
            name="recovery_job_status_valid",
        ),
        Index("ix_recovery_jobs_owner_created", "owner_user_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    requested_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    recovery_point_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("recovery_points.id", ondelete="SET NULL"),
        nullable=True,
    )
    file_version_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("file_versions.id", ondelete="SET NULL"),
        nullable=True,
    )
    target_device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="verifying")
    integrity_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    restored_files_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_restored: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    verification_proof_sha256: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True
    )
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
