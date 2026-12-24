"""Add packet-sandbox provenance metadata columns to ingestion_jobs.

Revision ID: 0004_packet_sandbox_metadata
Revises: 0003_ingestion_job_queue
Create Date: 2026-12-25
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0004_packet_sandbox_metadata"
down_revision = "0003_ingestion_job_queue"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("ingestion_jobs") as batch_op:
        batch_op.add_column(sa.Column("capture_format", sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column("processing_engine", sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column("engine_version", sa.String(length=256), nullable=True))
        batch_op.add_column(
            sa.Column("engine_configuration_version", sa.String(length=64), nullable=True)
        )
        batch_op.add_column(sa.Column("ruleset_version", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("sandbox_job_id", sa.Uuid(), nullable=True))
        batch_op.add_column(
            sa.Column("sandbox_started_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column("sandbox_completed_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(sa.Column("sandbox_exit_code", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("sandbox_failure_reason", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("output_manifest_sha256", sa.String(length=64), nullable=True)
        )
        batch_op.add_column(sa.Column("zeek_output_sha256", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("suricata_output_sha256", sa.String(length=64), nullable=True)
        )
        batch_op.create_index("ix_ingestion_jobs_sandbox_job_id", ["sandbox_job_id"])


def downgrade() -> None:
    with op.batch_alter_table("ingestion_jobs") as batch_op:
        batch_op.drop_index("ix_ingestion_jobs_sandbox_job_id")
        batch_op.drop_column("suricata_output_sha256")
        batch_op.drop_column("zeek_output_sha256")
        batch_op.drop_column("output_manifest_sha256")
        batch_op.drop_column("sandbox_failure_reason")
        batch_op.drop_column("sandbox_exit_code")
        batch_op.drop_column("sandbox_completed_at")
        batch_op.drop_column("sandbox_started_at")
        batch_op.drop_column("sandbox_job_id")
        batch_op.drop_column("ruleset_version")
        batch_op.drop_column("engine_configuration_version")
        batch_op.drop_column("engine_version")
        batch_op.drop_column("processing_engine")
        batch_op.drop_column("capture_format")
