"""Files, file_versions, storage_objects, file_chunks, and PostgreSQL RLS.

Revision ID: 0005_files_and_storage
Revises: 0004_zk_key_management
Create Date: 2026-12-21 12:00:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0005_files_and_storage"
down_revision: Union[str, None] = "0004_zk_key_management"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "files",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("parent_folder_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("is_folder", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("display_name", sa.String(length=255), nullable=False),
        sa.Column("encrypted_name_b64", sa.Text(), nullable=True),
        sa.Column("mime_type", sa.String(length=128), nullable=True),
        sa.Column(
            "current_version_number", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "logical_size_bytes", sa.BigInteger(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("is_deleted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_files_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_files_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["parent_folder_id"],
            ["files.id"],
            name="fk_files_parent_folder_id_files",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_files"),
    )
    op.create_index(
        "ix_files_owner_parent", "files", ["owner_user_id", "parent_folder_id", "is_deleted"]
    )
    op.create_index(
        "ix_files_org_parent", "files", ["organization_id", "parent_folder_id", "is_deleted"]
    )

    op.create_table(
        "storage_objects",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("storage_provider", sa.String(length=32), nullable=False),
        sa.Column("tenant_chunk_hash", sa.String(length=64), nullable=True),
        sa.Column("s3_bucket", sa.String(length=128), nullable=True),
        sa.Column("s3_key", sa.String(length=512), nullable=False),
        sa.Column("s3_version_id", sa.String(length=256), nullable=True),
        sa.Column("s3_etag", sa.String(length=128), nullable=True),
        sa.Column("ciphertext_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("ciphertext_sha256", sa.String(length=64), nullable=False),
        sa.Column("ref_count", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "storage_provider IN ('aws_s3', 'local_encrypted_vault')",
            name="ck_storage_objects_storage_provider_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_storage_objects_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_storage_objects_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_storage_objects"),
        sa.UniqueConstraint("s3_key", name="uq_storage_objects_s3_key"),
    )
    op.create_index(
        "ix_storage_objects_org_dedup",
        "storage_objects",
        ["organization_id", "tenant_chunk_hash"],
    )
    op.create_index(
        "ix_storage_objects_owner_dedup",
        "storage_objects",
        ["owner_user_id", "tenant_chunk_hash"],
    )

    op.create_table(
        "file_versions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("file_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("key_metadata_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("plaintext_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("compressed_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("ciphertext_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("plaintext_sha256", sa.String(length=64), nullable=False),
        sa.Column("ciphertext_merkle_root_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "compression_algorithm",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'none'"),
        ),
        sa.Column("chunk_count", sa.Integer(), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name="fk_file_versions_created_by_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["file_id"], ["files.id"], name="fk_file_versions_file_id_files", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["key_metadata_id"],
            ["encryption_key_metadata.id"],
            name="fk_file_versions_key_metadata_id_encryption_key_metadata",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_file_versions"),
        sa.UniqueConstraint("file_id", "version_number", name="uq_file_versions_file_ver"),
    )
    op.create_index("ix_file_versions_file", "file_versions", ["file_id", "version_number"])

    op.create_table(
        "file_chunks",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("file_version_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("storage_object_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("plaintext_offset", sa.BigInteger(), nullable=False),
        sa.Column("plaintext_length", sa.Integer(), nullable=False),
        sa.Column("compressed_length", sa.Integer(), nullable=False),
        sa.Column(
            "compression_id",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'none'"),
        ),
        sa.Column("nonce_b64", sa.String(length=64), nullable=False),
        sa.Column("aad_b64", sa.Text(), nullable=False),
        sa.Column("ciphertext_length", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["file_version_id"],
            ["file_versions.id"],
            name="fk_file_chunks_file_version_id_file_versions",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["storage_object_id"],
            ["storage_objects.id"],
            name="fk_file_chunks_storage_object_id_storage_objects",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_file_chunks"),
        sa.UniqueConstraint(
            "file_version_id", "chunk_index", name="uq_file_chunks_version_index"
        ),
    )
    op.create_index("ix_file_chunks_version", "file_chunks", ["file_version_id"])

    op.execute(
        """
        ALTER TABLE files ENABLE ROW LEVEL SECURITY;
        ALTER TABLE files FORCE ROW LEVEL SECURITY;

        CREATE POLICY tenant_isolation_files ON files
        USING (
            (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR
            (organization_id IS NULL AND owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        )
        WITH CHECK (
            (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR
            (organization_id IS NULL AND owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        );

        ALTER TABLE storage_objects ENABLE ROW LEVEL SECURITY;
        ALTER TABLE storage_objects FORCE ROW LEVEL SECURITY;

        CREATE POLICY tenant_isolation_storage_objects ON storage_objects
        USING (
            (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR
            (organization_id IS NULL AND owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        )
        WITH CHECK (
            (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR
            (organization_id IS NULL AND owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        );

        UPDATE system_settings
        SET value_json = '{"phase": 6, "revision": "0005_files_and_storage"}'::jsonb,
            updated_at = NOW()
        WHERE key = 'platform.schema_version';
        """
    )


def downgrade() -> None:
    op.drop_table("file_chunks")
    op.drop_table("file_versions")
    op.drop_table("storage_objects")
    op.drop_table("files")
