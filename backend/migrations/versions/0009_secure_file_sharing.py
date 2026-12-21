"""Secure end-to-end encrypted file sharing tables (shared_resources, sharing_recipients).

Revision ID: 0009_secure_file_sharing
Revises: 0008_security_ai_audit
Create Date: 2026-12-21 13:10:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0009_secure_file_sharing"
down_revision: Union[str, None] = "0008_security_ai_audit"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "shared_resources",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("file_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("file_version_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("share_token_hash", sa.String(length=64), nullable=False),
        sa.Column("allow_download", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "password_protected", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("password_hash", sa.Text(), nullable=True),
        sa.Column("max_downloads", sa.Integer(), nullable=True),
        sa.Column("download_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_shared_res_created_by", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["file_id"], ["files.id"], name="fk_shared_res_file_id", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["file_version_id"],
            ["file_versions.id"],
            name="fk_shared_res_file_ver_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_shared_res_org_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_shared_resources"),
        sa.UniqueConstraint("share_token_hash", name="uq_shared_res_token_hash"),
    )
    op.create_index("ix_shared_resources_creator", "shared_resources", ["created_by", "created_at"])
    op.create_index("ix_shared_resources_file", "shared_resources", ["file_id"])

    op.create_table(
        "sharing_recipients",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("shared_resource_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recipient_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("recipient_email", sa.String(length=320), nullable=False),
        sa.Column("key_envelope_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("can_download", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accessed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["key_envelope_id"],
            ["key_envelopes.id"],
            name="fk_sharing_recip_env_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["recipient_user_id"],
            ["users.id"],
            name="fk_sharing_recip_user_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["shared_resource_id"],
            ["shared_resources.id"],
            name="fk_sharing_recip_share_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_sharing_recipients"),
    )
    op.create_index("ix_sharing_recipients_email", "sharing_recipients", ["recipient_email"])
    op.create_index("ix_sharing_recipients_share", "sharing_recipients", ["shared_resource_id"])

    op.execute(
        """
        UPDATE system_settings
        SET value_json = '{"phase": 12, "revision": "0009_secure_file_sharing"}'::jsonb,
            updated_at = NOW()
        WHERE key = 'platform.schema_version';
        """
    )


def downgrade() -> None:
    op.drop_table("sharing_recipients")
    op.drop_table("shared_resources")
