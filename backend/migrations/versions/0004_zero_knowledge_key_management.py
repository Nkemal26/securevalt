"""Zero-knowledge encryption key metadata, key envelopes, recovery credentials, and RLS.

Revision ID: 0004_zk_key_management
Revises: 0003_organizations_and_rls
Create Date: 2026-12-21 11:45:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0004_zk_key_management"
down_revision: Union[str, None] = "0003_organizations_and_rls"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "encryption_key_metadata",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("key_scope", sa.String(length=32), nullable=False),
        sa.Column("algorithm", sa.String(length=32), nullable=False),
        sa.Column(
            "protocol_version",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'SV-ZK-V1'"),
        ),
        sa.Column("key_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'active'")
        ),
        sa.Column("public_key_b64", sa.Text(), nullable=True),
        sa.Column("key_fingerprint_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "key_scope IN ('user_kek', 'file_dek', 'org_recovery', 'device_key', 'user_asymmetric')",
            name="ck_encryption_key_metadata_key_scope_valid",
        ),
        sa.CheckConstraint(
            "algorithm IN ('AES-256-GCM', 'X25519', 'Ed25519')",
            name="ck_encryption_key_metadata_key_algorithm_allowlist",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'rotated', 'revoked')",
            name="ck_encryption_key_metadata_key_status_valid",
        ),
        sa.CheckConstraint("key_version >= 1", name="ck_encryption_key_metadata_key_version_positive"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_encryption_key_metadata_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_encryption_key_metadata_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_encryption_key_metadata"),
    )
    op.create_index(
        "ix_enc_keys_owner_scope", "encryption_key_metadata", ["owner_user_id", "key_scope"]
    )
    op.create_index(
        "ix_enc_keys_org_scope", "encryption_key_metadata", ["organization_id", "key_scope"]
    )

    op.create_table(
        "key_envelopes",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("key_metadata_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recipient_type", sa.String(length=32), nullable=False),
        sa.Column("recipient_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("wrapping_algorithm", sa.String(length=48), nullable=False),
        sa.Column("ephemeral_public_key_b64", sa.Text(), nullable=True),
        sa.Column("nonce_b64", sa.String(length=64), nullable=False),
        sa.Column("wrapped_key_ciphertext_b64", sa.Text(), nullable=False),
        sa.Column("aad_b64", sa.Text(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("is_revoked", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "recipient_type IN ('user', 'device', 'organization_recovery', 'share')",
            name="ck_key_envelopes_envelope_recipient_type_valid",
        ),
        sa.CheckConstraint(
            "wrapping_algorithm IN ('AES-256-GCM', 'X25519-HKDF-AES-256-GCM')",
            name="ck_key_envelopes_envelope_wrapping_alg_valid",
        ),
        sa.ForeignKeyConstraint(
            ["key_metadata_id"],
            ["encryption_key_metadata.id"],
            name="fk_key_envelopes_key_metadata_id_encryption_key_metadata",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_key_envelopes"),
    )
    op.create_index(
        "ix_key_envelopes_meta_recipient",
        "key_envelopes",
        ["key_metadata_id", "recipient_id"],
    )

    op.create_table(
        "recovery_credentials",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("recovery_type", sa.String(length=32), nullable=False),
        sa.Column("kdf_salt_b64", sa.String(length=128), nullable=False),
        sa.Column(
            "kdf_params_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("wrapped_master_key_b64", sa.Text(), nullable=False),
        sa.Column("nonce_b64", sa.String(length=64), nullable=False),
        sa.Column("aad_b64", sa.Text(), nullable=False),
        sa.Column("key_commitment_hash", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "recovery_type IN ('personal_recovery_key', 'org_escrow')",
            name="ck_recovery_credentials_recovery_type_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_recovery_credentials_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_recovery_credentials_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_recovery_credentials"),
    )
    op.create_index(
        "ix_recovery_credentials_user", "recovery_credentials", ["user_id", "is_active"]
    )

    op.execute(
        """
        ALTER TABLE encryption_key_metadata ENABLE ROW LEVEL SECURITY;
        ALTER TABLE encryption_key_metadata FORCE ROW LEVEL SECURITY;

        CREATE POLICY tenant_isolation_enc_keys ON encryption_key_metadata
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

        ALTER TABLE recovery_credentials ENABLE ROW LEVEL SECURITY;
        ALTER TABLE recovery_credentials FORCE ROW LEVEL SECURITY;

        CREATE POLICY tenant_isolation_recovery_creds ON recovery_credentials
        USING (
            user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            OR (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        )
        WITH CHECK (
            user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            OR (organization_id IS NOT NULL AND organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        );

        UPDATE system_settings
        SET value_json = '{"phase": 4, "revision": "0004_zk_key_management"}'::jsonb,
            updated_at = NOW()
        WHERE key = 'platform.schema_version';
        """
    )


def downgrade() -> None:
    op.drop_table("recovery_credentials")
    op.drop_table("key_envelopes")
    op.drop_table("encryption_key_metadata")
