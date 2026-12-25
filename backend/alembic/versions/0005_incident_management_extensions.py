"""Add incident evidence links, status/severity checks, and recommendation lifecycle columns.

Revision ID: 0005_incident_management
Revises: 0004_packet_sandbox_metadata
Create Date: 2026-12-26
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0005_incident_management"
down_revision = "0004_packet_sandbox_metadata"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()

    op.create_table(
        "incident_evidence_links",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "ingestion_job_id",
            sa.Uuid(),
            sa.ForeignKey("ingestion_jobs.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("evidence_sha256", sa.String(length=64), nullable=False),
        sa.Column("description", sa.String(length=512), nullable=False, server_default=""),
        sa.Column(
            "linked_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("incident_id", "ingestion_job_id", name="uq_incident_evidence_job"),
    )
    op.create_index(
        "ix_incident_evidence_links_incident_id", "incident_evidence_links", ["incident_id"]
    )
    op.create_index(
        "ix_incident_evidence_links_ingestion_job_id",
        "incident_evidence_links",
        ["ingestion_job_id"],
    )

    with op.batch_alter_table("response_recommendations") as batch_op:
        batch_op.add_column(sa.Column("created_by", sa.Uuid(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            )
        )
        batch_op.add_column(sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_foreign_key(
            "fk_response_rec_created_by_users",
            "users",
            ["created_by"],
            ["id"],
            ondelete="SET NULL",
        )
        if bind.dialect.name == "postgresql":
            batch_op.drop_constraint("ck_response_rec_status", type_="check")
            batch_op.create_check_constraint(
                "ck_response_rec_status",
                "status IN ('proposed', 'approved', 'rejected', 'cancelled', 'expired', 'exported')",
            )

    if bind.dialect.name == "postgresql":
        op.create_check_constraint(
            "ck_incidents_status",
            "incidents",
            "status IN ('open', 'investigating', 'contained', 'resolved', 'closed')",
        )
        op.create_check_constraint(
            "ck_incidents_severity",
            "incidents",
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
        )
        # Re-affirm append-only immutability on audit_logs & incident_notes
        op.execute("REVOKE UPDATE, DELETE ON TABLE audit_logs FROM cs_app")
        op.execute("REVOKE UPDATE, DELETE ON TABLE incident_notes FROM cs_app")


def downgrade() -> None:
    bind = op.get_bind()

    if bind.dialect.name == "postgresql":
        op.drop_constraint("ck_incidents_severity", "incidents", type_="check")
        op.drop_constraint("ck_incidents_status", "incidents", type_="check")

    with op.batch_alter_table("response_recommendations") as batch_op:
        if bind.dialect.name == "postgresql":
            batch_op.drop_constraint("ck_response_rec_status", type_="check")
            batch_op.create_check_constraint(
                "ck_response_rec_status",
                "status IN ('proposed', 'approved', 'rejected', 'exported')",
            )
        batch_op.drop_constraint("fk_response_rec_created_by_users", type_="foreignkey")
        batch_op.drop_column("expires_at")
        batch_op.drop_column("created_at")
        batch_op.drop_column("created_by")

    op.drop_index("ix_incident_evidence_links_ingestion_job_id", table_name="incident_evidence_links")
    op.drop_index("ix_incident_evidence_links_incident_id", table_name="incident_evidence_links")
    op.drop_table("incident_evidence_links")
