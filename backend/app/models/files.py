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


class VaultFile(Base):
    """Logical file or folder metadata (never stores plaintext file contents)."""

    __tablename__ = "files"
    __table_args__ = (
        Index("ix_files_owner_parent", "owner_user_id", "parent_folder_id", "is_deleted"),
        Index("ix_files_org_parent", "organization_id", "parent_folder_id", "is_deleted"),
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
    parent_folder_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("files.id", ondelete="SET NULL"), nullable=True
    )
    is_folder: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    encrypted_name_b64: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    mime_type: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    current_version_number: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    logical_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    is_deleted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    versions: Mapped[List["FileVersion"]] = relationship(
        back_populates="file",
        cascade="all, delete-orphan",
        order_by="FileVersion.version_number.desc()",
    )


class StorageObject(Base):
    """Physical encrypted ciphertext chunk object stored in AWS S3 or local encrypted vault."""

    __tablename__ = "storage_objects"
    __table_args__ = (
        CheckConstraint(
            "storage_provider IN ('aws_s3', 'local_encrypted_vault')",
            name="storage_provider_valid",
        ),
        Index("ix_storage_objects_org_dedup", "organization_id", "tenant_chunk_hash"),
        Index("ix_storage_objects_owner_dedup", "owner_user_id", "tenant_chunk_hash"),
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
    storage_provider: Mapped[str] = mapped_column(String(32), nullable=False)
    tenant_chunk_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    s3_bucket: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    s3_key: Mapped[str] = mapped_column(String(512), unique=True, nullable=False)
    s3_version_id: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    s3_etag: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    ciphertext_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ciphertext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    ref_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    verified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class FileVersion(Base):
    """Immutable version snapshot of an encrypted file."""

    __tablename__ = "file_versions"
    __table_args__ = (
        UniqueConstraint("file_id", "version_number", name="uq_file_versions_file_ver"),
        Index("ix_file_versions_file", "file_id", "version_number"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    file_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("files.id", ondelete="CASCADE"), nullable=False
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    key_metadata_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("encryption_key_metadata.id", ondelete="SET NULL"),
        nullable=True,
    )
    plaintext_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    compressed_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ciphertext_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plaintext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext_merkle_root_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    compression_algorithm: Mapped[str] = mapped_column(
        String(24), nullable=False, default="none"
    )
    chunk_count: Mapped[int] = mapped_column(Integer, nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    file: Mapped["VaultFile"] = relationship(back_populates="versions")
    chunks: Mapped[List["FileChunk"]] = relationship(
        back_populates="file_version",
        cascade="all, delete-orphan",
        order_by="FileChunk.chunk_index.asc()",
    )


class FileChunk(Base):
    """Ordered mapping of encrypted file version chunks to physical storage objects."""

    __tablename__ = "file_chunks"
    __table_args__ = (
        UniqueConstraint(
            "file_version_id", "chunk_index", name="uq_file_chunks_version_index"
        ),
        Index("ix_file_chunks_version", "file_version_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    file_version_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("file_versions.id", ondelete="CASCADE"),
        nullable=False,
    )
    storage_object_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("storage_objects.id", ondelete="RESTRICT"),
        nullable=False,
    )
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    plaintext_offset: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plaintext_length: Mapped[int] = mapped_column(Integer, nullable=False)
    compressed_length: Mapped[int] = mapped_column(Integer, nullable=False)
    compression_id: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    nonce_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    aad_b64: Mapped[str] = mapped_column(Text, nullable=False)
    ciphertext_length: Mapped[int] = mapped_column(Integer, nullable=False)

    file_version: Mapped["FileVersion"] = relationship(back_populates="chunks")
    storage_object: Mapped["StorageObject"] = relationship()
