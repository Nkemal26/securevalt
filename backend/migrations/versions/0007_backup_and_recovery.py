"""Backup policies, retention policies, backup jobs, recovery points, recovery jobs, and RLS.

Revision ID: 0007_backup_and_recovery
Revises: 0006_devices_and_agents
Create Date: 2026-12-21 12:30:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0007_backup_and_recovery"
down_revision: Union[str, None] = "0006_devices_and_agents"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "retention_policies",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("retain_days", sa.Integer(), nullable=False, server_default=sa.text("90")),
        sa.Column("max_versions", sa.Integer(), nullable=False, server_default=sa.text("30")),
        sa.Column(
            "immutability_mode",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'none'"),
        ),
        sa.Column("immutability_days", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "immutability_mode IN ('none', 'governance', 'compliance')",
            name="ck_retention_policies_retention_immutability_valid",
        ),
        sa.CheckConstraint("retain_days >= 1", name="ck_retention_policies_retention_days_positive"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_retention_policies_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_retention_policies_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_retention_policies"),
    )

    op.create_table(
        "backup_policies",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("retention_policy_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column(
            "backup_type",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'incremental'"),
        ),
        sa.Column(
            "schedule_cron",
            sa.String(length=64),
            nullable=False,
            server_default=sa.text("'0 2 * * *'"),
        ),
        sa.Column("continuous_watch", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "included_paths_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "excluded_patterns_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("bandwidth_limit_kbps", sa.Integer(), nullable=True),
        sa.Column("dedup_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "backup_type IN ('full', 'incremental', 'differential')",
            name="ck_backup_policies_backup_policy_type_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_backup_policies_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_backup_policies_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["retention_policy_id"],
            ["retention_policies.id"],
            name="fk_backup_policies_retention_policy_id_retention_policies",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_backup_policies"),
    )

    op.create_table(
        "backup_jobs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("policy_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "backup_type",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'incremental'"),
        ),
        sa.Column(
            "trigger_source",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'manual'"),
        ),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'running'")
        ),
        sa.Column("total_files", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("processed_files", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("bytes_scanned", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("bytes_uploaded", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "bytes_deduplicated", sa.BigInteger(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("retry_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "backup_type IN ('full', 'incremental', 'differential')",
            name="ck_backup_jobs_backup_job_type_valid",
        ),
        sa.CheckConstraint(
            "trigger_source IN ('scheduled', 'manual', 'event', 'retry')",
            name="ck_backup_jobs_backup_job_trigger_valid",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'paused', 'completed', 'failed', 'cancelled')",
            name="ck_backup_jobs_backup_job_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name="fk_backup_jobs_device_id_devices", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_backup_jobs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_backup_jobs_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["backup_policies.id"],
            name="fk_backup_jobs_policy_id_backup_policies",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_backup_jobs"),
    )
    op.create_index("ix_backup_jobs_owner_created", "backup_jobs", ["owner_user_id", "created_at"])
    op.create_index("ix_backup_jobs_org_created", "backup_jobs", ["organization_id", "created_at"])

    op.create_table(
        "backup_job_items",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("backup_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("file_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("file_version_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("relative_path", sa.String(length=512), nullable=False),
        sa.Column("action", sa.String(length=24), nullable=False),
        sa.Column(
            "bytes_transferred", sa.BigInteger(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column(
            "processed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "action IN ('uploaded', 'deduplicated', 'unchanged', 'failed', 'skipped')",
            name="ck_backup_job_items_backup_job_item_action_valid",
        ),
        sa.ForeignKeyConstraint(
            ["backup_job_id"],
            ["backup_jobs.id"],
            name="fk_backup_job_items_backup_job_id_backup_jobs",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["file_id"], ["files.id"], name="fk_backup_job_items_file_id_files", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["file_version_id"],
            ["file_versions.id"],
            name="fk_backup_job_items_file_version_id_file_versions",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_backup_job_items"),
    )
    op.create_index("ix_backup_job_items_job", "backup_job_items", ["backup_job_id"])

    op.create_table(
        "recovery_points",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("backup_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "manifest_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("file_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("total_bytes", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("is_clean", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("is_preserved", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("preservation_reason", sa.Text(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["backup_job_id"],
            ["backup_jobs.id"],
            name="fk_recovery_points_backup_job_id_backup_jobs",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["devices.id"],
            name="fk_recovery_points_device_id_devices",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_recovery_points_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_recovery_points_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_recovery_points"),
    )
    op.create_index(
        "ix_recovery_points_owner_created", "recovery_points", ["owner_user_id", "created_at"]
    )
    op.create_index(
        "ix_recovery_points_org_created", "recovery_points", ["organization_id", "created_at"]
    )

    op.create_table(
        "recovery_jobs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("requested_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recovery_point_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("file_version_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_device_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'verifying'")
        ),
        sa.Column(
            "integrity_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "restored_files_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("bytes_restored", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("verification_proof_sha256", sa.String(length=64), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'in_progress', 'verifying', 'completed', 'failed')",
            name="ck_recovery_jobs_recovery_job_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["file_version_id"],
            ["file_versions.id"],
            name="fk_recovery_jobs_file_version_id_file_versions",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_recovery_jobs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_recovery_jobs_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["recovery_point_id"],
            ["recovery_points.id"],
            name="fk_recovery_jobs_recovery_point_id_recovery_points",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"],
            ["users.id"],
            name="fk_recovery_jobs_requested_by_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_device_id"],
            ["devices.id"],
            name="fk_recovery_jobs_target_device_id_devices",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_recovery_jobs"),
    )
    op.create_index(
        "ix_recovery_jobs_owner_created", "recovery_jobs", ["owner_user_id", "created_at"]
    )

    for tbl in (
        "retention_policies",
        "backup_policies",
        "backup_jobs",
        "recovery_points",
        "recovery_jobs",
    ):
        op.execute(
            f"""
            ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;

            CREATE POLICY tenant_isolation_{tbl} ON {tbl}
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
            """
        )

    op.execute(
        """
        UPDATE system_settings
        SET value_json = '{"phase": 9, "revision": "0007_backup_and_recovery"}'::jsonb,
            updated_at = NOW()
        WHERE key = 'platform.schema_version';
        """
    )


def downgrade() -> None:
    op.drop_table("recovery_jobs")
    op.drop_table("recovery_points")
    op.drop_table("backup_job_items")
    op.drop_table("backup_jobs")
    op.drop_table("backup_policies")
    op.drop_table("retention_policies")
