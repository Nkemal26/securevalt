"""Devices and device_agents tables with PostgreSQL Row-Level Security.

Revision ID: 0006_devices_and_agents
Revises: 0005_files_and_storage
Create Date: 2026-12-21 12:15:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0006_devices_and_agents"
down_revision: Union[str, None] = "0005_files_and_storage"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "devices",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column(
            "device_type",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'windows'"),
        ),
        sa.Column("os_version", sa.String(length=128), nullable=False),
        sa.Column("public_signing_key_ed25519", sa.Text(), nullable=False),
        sa.Column("public_exchange_key_x25519", sa.Text(), nullable=False),
        sa.Column("device_token_hash", sa.String(length=64), nullable=True),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'active'")
        ),
        sa.Column("isolation_reason", sa.Text(), nullable=True),
        sa.Column(
            "authorized_folders_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("available_disk_bytes", sa.BigInteger(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_backup_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "registered_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "device_type IN ('windows', 'linux', 'macos', 'web')",
            name="ck_devices_device_type_valid",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'isolated', 'revoked')",
            name="ck_devices_device_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_devices_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_devices_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_devices"),
        sa.UniqueConstraint("device_token_hash", name="uq_devices_device_token_hash"),
    )
    op.create_index("ix_devices_owner_status", "devices", ["owner_user_id", "status"])
    op.create_index("ix_devices_org_status", "devices", ["organization_id", "status"])

    op.create_table(
        "device_agents",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("agent_version", sa.String(length=48), nullable=False),
        sa.Column(
            "health_status",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'healthy'"),
        ),
        sa.Column(
            "watched_folders_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "offline_queue_depth", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "metrics_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "health_status IN ('healthy', 'degraded', 'offline', 'compromised')",
            name="ck_device_agents_agent_health_valid",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["devices.id"],
            name="fk_device_agents_device_id_devices",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_device_agents"),
        sa.UniqueConstraint("device_id", name="uq_device_agents_device_id"),
    )

    op.execute(
        """
        ALTER TABLE devices ENABLE ROW LEVEL SECURITY;
        ALTER TABLE devices FORCE ROW LEVEL SECURITY;

        CREATE POLICY tenant_isolation_devices ON devices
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
        SET value_json = '{"phase": 7, "revision": "0006_devices_and_agents"}'::jsonb,
            updated_at = NOW()
        WHERE key = 'platform.schema_version';
        """
    )


def downgrade() -> None:
    op.drop_table("device_agents")
    op.drop_table("devices")
