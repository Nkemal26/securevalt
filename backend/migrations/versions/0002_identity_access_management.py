"""Identity and Access Management tables, RBAC roles/permissions seed, and session/MFA schema.

Revision ID: 0002_identity_access_management
Revises: 0001_initial_bootstrap
Create Date: 2026-12-21 11:20:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0002_identity_access_management"
down_revision: Union[str, None] = "0001_initial_bootstrap"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("full_name", sa.String(length=160), nullable=False),
        sa.Column(
            "account_type",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'individual'"),
        ),
        sa.Column(
            "platform_role",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'user'"),
        ),
        sa.Column("kdf_salt_b64", sa.String(length=128), nullable=True),
        sa.Column(
            "kdf_params_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("public_identity_key_ed25519", sa.Text(), nullable=True),
        sa.Column("public_exchange_key_x25519", sa.Text(), nullable=True),
        sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("is_suspended", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("suspension_reason", sa.Text(), nullable=True),
        sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("failed_login_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_ip", sa.String(length=64), nullable=True),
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
            "account_type IN ('individual', 'organization_member')",
            name="ck_users_account_type_valid",
        ),
        sa.CheckConstraint(
            "platform_role IN ('user', 'platform_super_admin')",
            name="ck_users_platform_role_valid",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_users"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "roles",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "scope IN ('platform', 'organization', 'department', 'individual')",
            name="ck_roles_scope_valid",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_roles"),
        sa.UniqueConstraint("slug", name="uq_roles_slug"),
    )
    op.create_index("ix_roles_slug", "roles", ["slug"], unique=True)

    op.create_table(
        "permissions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("code", sa.String(length=96), nullable=False),
        sa.Column("resource", sa.String(length=48), nullable=False),
        sa.Column("action", sa.String(length=48), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_permissions"),
        sa.UniqueConstraint("code", name="uq_permissions_code"),
    )
    op.create_index("ix_permissions_code", "permissions", ["code"], unique=True)

    op.create_table(
        "role_permissions",
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("permission_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["permission_id"], ["permissions.id"], name="fk_role_permissions_permission_id_permissions", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["role_id"], ["roles.id"], name="fk_role_permissions_role_id_roles", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("role_id", "permission_id", name="pk_role_permissions"),
    )

    op.create_table(
        "user_sessions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "token_family_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("refresh_token_hash", sa.String(length=64), nullable=False),
        sa.Column("previous_refresh_token_hash", sa.String(length=64), nullable=True),
        sa.Column("rotation_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("device_name", sa.String(length=128), nullable=True),
        sa.Column("device_fingerprint", sa.String(length=128), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("is_revoked", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=128), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_user_sessions_user_id_users", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_user_sessions"),
        sa.UniqueConstraint("refresh_token_hash", name="uq_user_sessions_refresh_token_hash"),
    )
    op.create_index("ix_user_sessions_user_active", "user_sessions", ["user_id", "is_revoked"])
    op.create_index("ix_user_sessions_family", "user_sessions", ["token_family_id"])
    op.create_index("ix_user_sessions_prev_hash", "user_sessions", ["previous_refresh_token_hash"])

    op.create_table(
        "mfa_methods",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("method_type", sa.String(length=32), nullable=False),
        sa.Column("label", sa.String(length=120), nullable=False, server_default=sa.text("'Default'")),
        sa.Column("credential_id", sa.String(length=256), nullable=True),
        sa.Column(
            "secret_payload_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("sign_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("is_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_primary", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "method_type IN ('totp', 'webauthn', 'recovery_codes')",
            name="ck_mfa_methods_mfa_method_type_valid",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_mfa_methods_user_id_users", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_mfa_methods"),
        sa.UniqueConstraint("credential_id", name="uq_mfa_methods_credential_id"),
    )
    op.create_index("ix_mfa_methods_user_type", "mfa_methods", ["user_id", "method_type"])

    op.create_table(
        "auth_tokens",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "metadata_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "purpose IN ('email_verify', 'password_reset', 'webauthn_register', 'webauthn_auth')",
            name="ck_auth_tokens_auth_token_purpose_valid",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_auth_tokens_user_id_users", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_auth_tokens"),
        sa.UniqueConstraint("token_hash", name="uq_auth_tokens_token_hash"),
    )
    op.create_index("ix_auth_tokens_user_purpose", "auth_tokens", ["user_id", "purpose"])

    op.create_table(
        "login_history",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("attempted_email", sa.String(length=320), nullable=False),
        sa.Column("event_type", sa.String(length=48), nullable=False, server_default=sa.text("'login'")),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("failure_reason", sa.String(length=128), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("device_fingerprint", sa.String(length=128), nullable=True),
        sa.Column("is_suspicious", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "risk_factors_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_login_history_user_id_users", ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_login_history"),
    )
    op.create_index("ix_login_history_user_created", "login_history", ["user_id", "created_at"])
    op.create_index("ix_login_history_suspicious", "login_history", ["is_suspicious", "created_at"])
    op.create_index("ix_login_history_email", "login_history", ["attempted_email"])

    # Seed the 7 canonical system roles and baseline permissions
    op.execute(
        """
        INSERT INTO roles (name, slug, scope, description, is_system) VALUES
          ('Individual User', 'individual_user', 'individual', 'Personal zero-knowledge vault, devices, backups, and recovery.', true),
          ('Organization Owner', 'organization_owner', 'organization', 'Full organizational governance, departments, members, policies, quotas, and reports.', true),
          ('Organization Administrator', 'organization_admin', 'organization', 'Member management, department permissions, and backup policy administration.', true),
          ('Backup Administrator', 'backup_admin', 'organization', 'Manages backup policies, backup jobs, recovery points, and storage verification.', true),
          ('Security Administrator', 'security_admin', 'organization', 'Monitors AI threat detections, security events, device isolation, and SOC incidents.', true),
          ('Auditor', 'auditor', 'organization', 'Read-only access to permitted audit logs, verification proofs, and compliance reports.', true),
          ('Platform Super Admin', 'platform_super_admin', 'platform', 'Global platform operations, tenant health, and account suspension (zero cryptographic access to customer files).', true)
        ON CONFLICT (slug) DO NOTHING;

        INSERT INTO permissions (code, resource, action, description) VALUES
          ('users:read_self', 'users', 'read_self', 'Read own user profile and login history'),
          ('users:update_self', 'users', 'update_self', 'Update own profile and security preferences'),
          ('users:suspend', 'users', 'suspend', 'Suspend or unsuspend accounts (platform super admin)'),
          ('orgs:create', 'organizations', 'create', 'Create a new organization'),
          ('orgs:manage', 'organizations', 'manage', 'Manage organization settings, quotas, and departments'),
          ('orgs:members_manage', 'organizations', 'members_manage', 'Invite, update, and remove organization members'),
          ('files:manage', 'files', 'manage', 'Upload, version, share, and restore encrypted files'),
          ('backups:manage', 'backups', 'manage', 'Create and manage backup policies and jobs'),
          ('recovery:execute', 'recovery', 'execute', 'Restore files and recovery points'),
          ('security:monitor', 'security', 'monitor', 'View security events and AI threat detections'),
          ('security:respond', 'security', 'respond', 'Investigate incidents and isolate devices'),
          ('audit:read', 'audit', 'read', 'Read and verify tamper-evident audit logs'),
          ('reports:export', 'reports', 'export', 'Generate and export PDF/CSV reports'),
          ('platform:manage', 'platform', 'manage', 'Global platform health and system settings')
        ON CONFLICT (code) DO NOTHING;

        UPDATE system_settings
        SET value_json = '{"phase": 2, "revision": "0002_identity_access_management"}'::jsonb,
            updated_at = NOW()
        WHERE key = 'platform.schema_version';
        """
    )


def downgrade() -> None:
    op.drop_table("login_history")
    op.drop_table("auth_tokens")
    op.drop_table("mfa_methods")
    op.drop_table("user_sessions")
    op.drop_table("role_permissions")
    op.drop_table("permissions")
    op.drop_table("roles")
    op.drop_table("users")
