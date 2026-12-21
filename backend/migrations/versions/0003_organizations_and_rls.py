"""Organizations, departments, members, subscriptions, usage_records, RBAC mappings, and PostgreSQL RLS.

Revision ID: 0003_organizations_and_rls
Revises: 0002_identity_access_management
Create Date: 2026-12-21 11:30:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0003_organizations_and_rls"
down_revision: Union[str, None] = "0002_identity_access_management"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "storage_quota_bytes",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("107374182400"),
        ),
        sa.Column("dedup_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "org_recovery_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("org_recovery_public_key_x25519", sa.Text(), nullable=True),
        sa.Column(
            "require_mfa_for_members",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default=sa.text("'active'")
        ),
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
        sa.CheckConstraint(
            "status IN ('active', 'suspended', 'archived')", name="ck_organizations_org_status_valid"
        ),
        sa.CheckConstraint("storage_quota_bytes > 0", name="ck_organizations_org_quota_positive"),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["users.id"], name="fk_organizations_owner_user_id_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_organizations"),
        sa.UniqueConstraint("slug", name="uq_organizations_slug"),
    )
    op.create_index("ix_organizations_slug", "organizations", ["slug"], unique=True)

    op.create_table(
        "departments",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("parent_department_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("storage_quota_bytes", sa.BigInteger(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_departments_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["parent_department_id"],
            ["departments.id"],
            name="fk_departments_parent_department_id_departments",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_departments"),
        sa.UniqueConstraint("organization_id", "name", name="uq_departments_org_name"),
    )
    op.create_index("ix_departments_org", "departments", ["organization_id"])

    op.create_table(
        "organization_members",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("invited_email", sa.String(length=320), nullable=False),
        sa.Column("department_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default=sa.text("'invited'")
        ),
        sa.Column("invitation_token_hash", sa.String(length=64), nullable=True),
        sa.Column("invitation_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("invited_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("joined_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "status IN ('invited', 'active', 'suspended')",
            name="ck_organization_members_org_member_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["department_id"],
            ["departments.id"],
            name="fk_organization_members_department_id_departments",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["invited_by"],
            ["users.id"],
            name="fk_organization_members_invited_by_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_organization_members_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["roles.id"],
            name="fk_organization_members_role_id_roles",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_organization_members_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_organization_members"),
        sa.UniqueConstraint(
            "invitation_token_hash", name="uq_organization_members_invitation_token_hash"
        ),
    )
    op.create_index(
        "ix_org_members_org_user", "organization_members", ["organization_id", "user_id"]
    )
    op.create_index(
        "ix_org_members_invite_hash", "organization_members", ["invitation_token_hash"]
    )

    op.create_table(
        "subscriptions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "plan_code",
            sa.String(length=64),
            nullable=False,
            server_default=sa.text("'enterprise_standard'"),
        ),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default=sa.text("'active'")
        ),
        sa.Column(
            "storage_limit_bytes",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("107374182400"),
        ),
        sa.Column("device_limit", sa.Integer(), nullable=False, server_default=sa.text("50")),
        sa.Column("member_limit", sa.Integer(), nullable=False, server_default=sa.text("100")),
        sa.Column(
            "starts_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('active', 'past_due', 'cancelled')",
            name="ck_subscriptions_subscription_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_subscriptions_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_subscriptions_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_subscriptions"),
    )
    op.create_index("ix_subscriptions_org", "subscriptions", ["organization_id"])
    op.create_index("ix_subscriptions_user", "subscriptions", ["user_id"])

    op.create_table(
        "usage_records",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("logical_bytes", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "stored_ciphertext_bytes", sa.BigInteger(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "dedup_saved_bytes", sa.BigInteger(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "bandwidth_upload_bytes", sa.BigInteger(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "bandwidth_download_bytes", sa.BigInteger(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "active_devices_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_usage_records_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_usage_records_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_usage_records"),
    )
    op.create_index(
        "ix_usage_records_org_period", "usage_records", ["organization_id", "period_start"]
    )
    op.create_index("ix_usage_records_user_period", "usage_records", ["user_id", "period_start"])

    # Seed role -> permission matrix in PostgreSQL
    op.execute(
        """
        INSERT INTO role_permissions (role_id, permission_id)
        SELECT r.id, p.id
        FROM roles r
        JOIN permissions p ON (
            (r.slug = 'individual_user' AND p.code IN ('users:read_self', 'users:update_self', 'orgs:create', 'files:manage', 'backups:manage', 'recovery:execute'))
            OR (r.slug = 'organization_owner' AND p.code IN ('users:read_self', 'users:update_self', 'orgs:create', 'orgs:manage', 'orgs:members_manage', 'files:manage', 'backups:manage', 'recovery:execute', 'security:monitor', 'security:respond', 'audit:read', 'reports:export'))
            OR (r.slug = 'organization_admin' AND p.code IN ('users:read_self', 'users:update_self', 'orgs:members_manage', 'files:manage', 'backups:manage', 'recovery:execute', 'reports:export'))
            OR (r.slug = 'backup_admin' AND p.code IN ('users:read_self', 'backups:manage', 'recovery:execute', 'reports:export'))
            OR (r.slug = 'security_admin' AND p.code IN ('users:read_self', 'security:monitor', 'security:respond', 'audit:read', 'reports:export'))
            OR (r.slug = 'auditor' AND p.code IN ('users:read_self', 'audit:read', 'reports:export'))
            OR (r.slug = 'platform_super_admin' AND p.code IN ('users:read_self', 'users:update_self', 'users:suspend', 'platform:manage', 'security:monitor', 'audit:read'))
        )
        ON CONFLICT DO NOTHING;
        """
    )

    # Enable and FORCE PostgreSQL Row-Level Security on tenant-scoped tables
    op.execute(
        """
        ALTER TABLE departments ENABLE ROW LEVEL SECURITY;
        ALTER TABLE departments FORCE ROW LEVEL SECURITY;

        CREATE POLICY tenant_isolation_departments ON departments
        USING (
            organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
        )
        WITH CHECK (
            organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
        );

        ALTER TABLE usage_records ENABLE ROW LEVEL SECURITY;
        ALTER TABLE usage_records FORCE ROW LEVEL SECURITY;

        CREATE POLICY tenant_isolation_usage_records ON usage_records
        USING (
            (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR
            (organization_id IS NULL AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        )
        WITH CHECK (
            (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR
            (organization_id IS NULL AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        );

        ALTER TABLE subscriptions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE subscriptions FORCE ROW LEVEL SECURITY;

        CREATE POLICY tenant_isolation_subscriptions ON subscriptions
        USING (
            (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR
            (organization_id IS NULL AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        )
        WITH CHECK (
            (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR
            (organization_id IS NULL AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        );

        UPDATE system_settings
        SET value_json = '{"phase": 3, "revision": "0003_organizations_and_rls"}'::jsonb,
            updated_at = NOW()
        WHERE key = 'platform.schema_version';
        """
    )


def downgrade() -> None:
    op.drop_table("usage_records")
    op.drop_table("subscriptions")
    op.drop_table("organization_members")
    op.drop_table("departments")
    op.drop_table("organizations")
