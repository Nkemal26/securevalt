import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    BigInteger,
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


class Device(Base):
    """Authorized user or organizational endpoint enrolled with SecureVault."""

    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint(
            "device_type IN ('windows', 'linux', 'macos', 'web')",
            name="device_type_valid",
        ),
        CheckConstraint(
            "status IN ('active', 'isolated', 'revoked')",
            name="device_status_valid",
        ),
        Index("ix_devices_owner_status", "owner_user_id", "status"),
        Index("ix_devices_org_status", "organization_id", "status"),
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
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    device_type: Mapped[str] = mapped_column(String(24), nullable=False, default="windows")
    os_version: Mapped[str] = mapped_column(String(128), nullable=False)
    public_signing_key_ed25519: Mapped[str] = mapped_column(Text, nullable=False)
    public_exchange_key_x25519: Mapped[str] = mapped_column(Text, nullable=False)
    device_token_hash: Mapped[Optional[str]] = mapped_column(
        String(64), unique=True, nullable=True
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    isolation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    authorized_folders_json: Mapped[List[str]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    available_disk_bytes: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_backup_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    agent: Mapped[Optional["DeviceAgent"]] = relationship(
        back_populates="device", uselist=False, cascade="all, delete-orphan"
    )


class DeviceAgent(Base):
    """Desktop backup agent runtime health, version, and operational metrics."""

    __tablename__ = "device_agents"
    __table_args__ = (
        CheckConstraint(
            "health_status IN ('healthy', 'degraded', 'offline', 'compromised')",
            name="agent_health_valid",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("devices.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    agent_version: Mapped[str] = mapped_column(String(48), nullable=False)
    health_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="healthy"
    )
    watched_folders_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    offline_queue_depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    last_heartbeat_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    device: Mapped["Device"] = relationship(back_populates="agent")
