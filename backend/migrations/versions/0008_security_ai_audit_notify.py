"""Security events, AI threat detections, SOC incidents, hash-chained audit_logs, notifications, and RLS.

Revision ID: 0008_security_ai_audit
Revises: 0007_backup_and_recovery
Create Date: 2026-12-21 12:45:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0008_security_ai_audit"
down_revision: Union[str, None] = "0007_backup_and_recovery"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "security_events",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column(
            "severity", sa.String(length=24), nullable=False, server_default=sa.text("'info'")
        ),
        sa.Column(
            "source", sa.String(length=24), nullable=False, server_default=sa.text("'agent'")
        ),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column(
            "indicators_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "ingested_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_security_events_sec_event_severity_valid",
        ),
        sa.CheckConstraint(
            "source IN ('auth', 'agent', 'backup', 'storage', 'api')",
            name="ck_security_events_sec_event_source_valid",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name="fk_security_events_device_id_devices", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_security_events_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_security_events_user_id_users", ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_security_events"),
    )
    op.create_index(
        "ix_security_events_org_time", "security_events", ["organization_id", "occurred_at"]
    )
    op.create_index(
        "ix_security_events_user_time", "security_events", ["user_id", "occurred_at"]
    )

    op.create_table(
        "threat_detections",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("security_event_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("model_name", sa.String(length=64), nullable=False),
        sa.Column("model_version", sa.String(length=32), nullable=False),
        sa.Column("detection_category", sa.String(length=64), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column(
            "supporting_features_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "recommended_actions_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("is_false_positive", sa.Boolean(), nullable=True),
        sa.Column(
            "detected_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "classification IN ('anomaly', 'suspected_attack', 'confirmed_incident')",
            name="ck_threat_detections_threat_classification_valid",
        ),
        sa.CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_threat_detections_threat_severity_valid",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name="fk_threat_detections_device_id_devices", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_threat_detections_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["security_event_id"],
            ["security_events.id"],
            name="fk_threat_detections_security_event_id_security_events",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_threat_detections_user_id_users", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_threat_detections"),
    )
    op.create_index(
        "ix_threat_detections_org_time", "threat_detections", ["organization_id", "detected_at"]
    )

    op.create_table(
        "security_incidents",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("threat_detection_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'open'")
        ),
        sa.Column("assigned_to", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("preserved_recovery_point_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "actions_taken_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "investigation_notes_json",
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
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('open', 'investigating', 'contained', 'resolved', 'false_positive')",
            name="ck_security_incidents_incident_status_valid",
        ),
        sa.CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_security_incidents_incident_severity_valid",
        ),
        sa.ForeignKeyConstraint(
            ["assigned_to"], ["users.id"], name="fk_security_incidents_assigned_to_users", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name="fk_security_incidents_device_id_devices", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_security_incidents_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["preserved_recovery_point_id"],
            ["recovery_points.id"],
            name="fk_sec_incidents_preserved_rp_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["threat_detection_id"],
            ["threat_detections.id"],
            name="fk_sec_incidents_threat_det_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_security_incidents_user_id_users", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_security_incidents"),
    )
    op.create_index(
        "ix_security_incidents_org_status", "security_incidents", ["organization_id", "status"]
    )

    op.create_table(
        "audit_logs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "sequence_number",
            sa.BigInteger(),
            sa.Identity(always=False),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_device_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=96), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column(
            "outcome", sa.String(length=24), nullable=False, server_default=sa.text("'success'")
        ),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column(
            "metadata_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("previous_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
        sa.Column("signature_ed25519_b64", sa.Text(), nullable=False),
        sa.Column("signing_key_id", sa.String(length=64), nullable=False),
        sa.Column("checkpoint_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "outcome IN ('success', 'failure', 'denied')",
            name="ck_audit_logs_audit_outcome_valid",
        ),
        sa.ForeignKeyConstraint(
            ["actor_device_id"], ["devices.id"], name="fk_audit_logs_actor_device_id_devices", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], name="fk_audit_logs_actor_user_id_users", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_audit_logs_organization_id_organizations",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
        sa.UniqueConstraint("entry_hash", name="uq_audit_logs_entry_hash"),
        sa.UniqueConstraint("sequence_number", name="uq_audit_logs_sequence_number"),
    )
    op.create_index("ix_audit_logs_org_seq", "audit_logs", ["organization_id", "sequence_number"])
    op.create_index("ix_audit_logs_actor_time", "audit_logs", ["actor_user_id", "created_at"])

    op.create_table(
        "notifications",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column(
            "severity", sa.String(length=24), nullable=False, server_default=sa.text("'info'")
        ),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column(
            "channel", sa.String(length=16), nullable=False, server_default=sa.text("'in_app'")
        ),
        sa.Column("is_read", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "metadata_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "channel IN ('in_app', 'email', 'both')",
            name="ck_notifications_notification_channel_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_notifications_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_notifications_user_id_users", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_notifications"),
    )
    op.create_index(
        "ix_notifications_user_read", "notifications", ["user_id", "is_read", "created_at"]
    )

    for tbl in ("security_events", "threat_detections", "security_incidents", "notifications"):
        op.execute(
            f"""
            ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;

            CREATE POLICY tenant_isolation_{tbl} ON {tbl}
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
            """
        )

    op.execute(
        """
        UPDATE system_settings
        SET value_json = '{"phase": 11, "revision": "0008_security_ai_audit"}'::jsonb,
            updated_at = NOW()
        WHERE key = 'platform.schema_version';
        """
    )


def downgrade() -> None:
    op.drop_table("notifications")
    op.drop_table("audit_logs")
    op.drop_table("security_incidents")
    op.drop_table("threat_detections")
    op.drop_table("security_events")
