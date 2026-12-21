import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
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


class EncryptionKeyMetadata(Base):
    """
    Zero-knowledge key registry storing ONLY key identifiers, versions, algorithms,
    fingerprints, and public keys. NEVER stores plaintext symmetric or private keys.
    """

    __tablename__ = "encryption_key_metadata"
    __table_args__ = (
        CheckConstraint(
            "key_scope IN ('user_kek', 'file_dek', 'org_recovery', 'device_key', 'user_asymmetric')",
            name="key_scope_valid",
        ),
        CheckConstraint(
            "algorithm IN ('AES-256-GCM', 'X25519', 'Ed25519')",
            name="key_algorithm_allowlist",
        ),
        CheckConstraint(
            "status IN ('active', 'rotated', 'revoked')",
            name="key_status_valid",
        ),
        CheckConstraint("key_version >= 1", name="key_version_positive"),
        Index("ix_enc_keys_owner_scope", "owner_user_id", "key_scope"),
        Index("ix_enc_keys_org_scope", "organization_id", "key_scope"),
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
    key_scope: Mapped[str] = mapped_column(String(32), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    protocol_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="SV-ZK-V1"
    )
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    public_key_b64: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    key_fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    rotated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    envelopes: Mapped[List["KeyEnvelope"]] = relationship(
        back_populates="key_metadata", cascade="all, delete-orphan"
    )


class KeyEnvelope(Base):
    """Encrypted wrapped key blob readable ONLY by the intended recipient's private/wrapping key."""

    __tablename__ = "key_envelopes"
    __table_args__ = (
        CheckConstraint(
            "recipient_type IN ('user', 'device', 'organization_recovery', 'share')",
            name="envelope_recipient_type_valid",
        ),
        CheckConstraint(
            "wrapping_algorithm IN ('AES-256-GCM', 'X25519-HKDF-AES-256-GCM')",
            name="envelope_wrapping_alg_valid",
        ),
        Index("ix_key_envelopes_meta_recipient", "key_metadata_id", "recipient_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    key_metadata_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("encryption_key_metadata.id", ondelete="CASCADE"),
        nullable=False,
    )
    recipient_type: Mapped[str] = mapped_column(String(32), nullable=False)
    recipient_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    wrapping_algorithm: Mapped[str] = mapped_column(String(48), nullable=False)
    ephemeral_public_key_b64: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    nonce_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    wrapped_key_ciphertext_b64: Mapped[str] = mapped_column(Text, nullable=False)
    aad_b64: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    key_metadata: Mapped["EncryptionKeyMetadata"] = relationship(back_populates="envelopes")


class RecoveryCredential(Base):
    """Encrypted recovery key bundle and public commitment hash (never plaintext recovery key)."""

    __tablename__ = "recovery_credentials"
    __table_args__ = (
        CheckConstraint(
            "recovery_type IN ('personal_recovery_key', 'org_escrow')",
            name="recovery_type_valid",
        ),
        Index("ix_recovery_credentials_user", "user_id", "is_active"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    recovery_type: Mapped[str] = mapped_column(String(32), nullable=False)
    kdf_salt_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    kdf_params_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    wrapped_master_key_b64: Mapped[str] = mapped_column(Text, nullable=False)
    nonce_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    aad_b64: Mapped[str] = mapped_column(Text, nullable=False)
    key_commitment_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    last_verified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
