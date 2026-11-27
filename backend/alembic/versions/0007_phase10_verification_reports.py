"""Phase 10: Comprehensive verification reports table.

Revision ID: 0007_phase10
Revises: 0006_phase7
Create Date: 2026-11-27
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0007_phase10"
down_revision: Union[str, Sequence[str], None] = "0006_phase7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "verification_reports",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("report_code", sa.String(length=64), nullable=False),
        sa.Column("report_version", sa.String(length=16), nullable=False),
        sa.Column("document_id", sa.String(length=36), nullable=False),
        sa.Column("generated_by", sa.String(length=36), nullable=False),
        sa.Column("overall_status", sa.String(length=32), nullable=False),
        sa.Column("evidence_sha256", sa.String(length=64), nullable=False),
        sa.Column("report_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["document_id"], ["documents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["generated_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("report_code"),
    )
    op.create_index("ix_verification_reports_created_at", "verification_reports", ["created_at"], unique=False)
    op.create_index("ix_verification_reports_document_id", "verification_reports", ["document_id"], unique=False)
    op.create_index("ix_verification_reports_evidence_sha256", "verification_reports", ["evidence_sha256"], unique=False)
    op.create_index("ix_verification_reports_generated_by", "verification_reports", ["generated_by"], unique=False)
    op.create_index("ix_verification_reports_overall_status", "verification_reports", ["overall_status"], unique=False)
    op.create_index("ix_verification_reports_report_code", "verification_reports", ["report_code"], unique=True)


def downgrade() -> None:
    op.drop_table("verification_reports")
