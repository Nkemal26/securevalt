"""Initial bootstrap: pgcrypto extension and system_settings table.

Revision ID: 0001_initial_bootstrap
Revises:
Create Date: 2026-12-20 11:00:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_bootstrap"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")

    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column(
            "value_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.PrimaryKeyConstraint("key", name="pk_system_settings"),
    )

    op.execute(
        """
        INSERT INTO system_settings (key, value_json, description)
        VALUES
          (
            'platform.schema_version',
            '{"phase": 1, "revision": "0001_initial_bootstrap"}'::jsonb,
            'Current SecureVault database schema phase and Alembic baseline revision.'
          ),
          (
            'platform.zero_knowledge_protocol',
            '{"version": "SV-CHUNK-V1", "cipher": "AES-256-GCM", "kdf": "Argon2id", "asymmetric": ["X25519", "Ed25519"]}'::jsonb,
            'Active zero-knowledge cryptographic protocol descriptor.'
          )
        ON CONFLICT (key) DO NOTHING;
        """
    )


def downgrade() -> None:
    op.drop_table("system_settings")
