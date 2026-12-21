import uuid
from datetime import datetime, timezone
from typing import List, Optional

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
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    """Institutional or business multi-tenant workspace."""

    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'suspended', 'archived')",
            name="org_status_valid",
        ),
        CheckConstraint("storage_quota_bytes > 0", name="org_quota_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    storage_quota_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=107_374_182_400  # 100 GiB default
    )
    dedup_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    org_recovery_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    org_recovery_public_key_x25519: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    require_mfa_for_members: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    departments: Mapped[List["Department"]] = relationship(
        back_populates="organization", cascade="all, delete-orphan"
    )
    members: Mapped[List["OrganizationMember"]] = relationship(
        back_populates="organization", cascade="all, delete-orphan"
    )


class Department(Base):
    """Tenant-isolated organizational department with optional hierarchy and quota."""

    __tablename__ = "departments"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_departments_org_name"),
        Index("ix_departments_org", "organization_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    parent_department_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    storage_quota_bytes: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    organization: Mapped["Organization"] = relationship(back_populates="departments")


class OrganizationMember(Base):
    """Organization membership, RBAC role assignment, department scoping, and invitations."""

    __tablename__ = "organization_members"
    __table_args__ = (
        CheckConstraint(
            "status IN ('invited', 'active', 'suspended')",
            name="org_member_status_valid",
        ),
        Index("ix_org_members_org_user", "organization_id", "user_id"),
        Index("ix_org_members_invite_hash", "invitation_token_hash"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    invited_email: Mapped[str] = mapped_column(String(320), nullable=False)
    department_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="invited")
    invitation_token_hash: Mapped[Optional[str]] = mapped_column(
        String(64), unique=True, nullable=True
    )
    invitation_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    invited_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    joined_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    organization: Mapped["Organization"] = relationship(back_populates="members")


class Subscription(Base):
    """Individual or organization storage/device/member plan limits."""

    __tablename__ = "subscriptions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'past_due', 'cancelled')",
            name="subscription_status_valid",
        ),
        Index("ix_subscriptions_org", "organization_id"),
        Index("ix_subscriptions_user", "user_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    plan_code: Mapped[str] = mapped_column(String(64), nullable=False, default="enterprise_standard")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    storage_limit_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=107_374_182_400
    )
    device_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    member_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    starts_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    ends_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class UsageRecord(Base):
    """Tenant-isolated periodic storage, deduplication, and bandwidth accounting."""

    __tablename__ = "usage_records"
    __table_args__ = (
        Index("ix_usage_records_org_period", "organization_id", "period_start"),
        Index("ix_usage_records_user_period", "user_id", "period_start"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    logical_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    stored_ciphertext_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    dedup_saved_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bandwidth_upload_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bandwidth_download_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    active_devices_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
