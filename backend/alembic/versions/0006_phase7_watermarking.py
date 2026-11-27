"""Phase 7: Recipient-specific forensic watermarking and leak investigations.

Revision ID: 0006_phase7
Revises: 0005_phase6
Create Date: 2026-11-27
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0006_phase7"
down_revision: Union[str, Sequence[str], None] = "0005_phase6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "document_watermarks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("watermark_id", sa.String(length=64), nullable=False),
        sa.Column("document_id", sa.String(length=36), nullable=False),
        sa.Column("recipient_id", sa.String(length=36), nullable=False),
        sa.Column("manifest_id", sa.String(length=36), nullable=True),
        sa.Column("watermark_status", sa.String(length=32), nullable=False),
        sa.Column("algorithm", sa.String(length=64), nullable=False),
        sa.Column("algorithm_version", sa.String(length=16), nullable=False),
        sa.Column("original_sha256", sa.String(length=64), nullable=False),
        sa.Column("derivative_sha256", sa.String(length=64), nullable=False),
        sa.Column("derivative_storage_filename", sa.String(length=128), nullable=True),
        sa.Column("derivative_encryption_nonce", sa.String(length=64), nullable=True),
        sa.Column("derivative_document_aad", sa.Text(), nullable=True),
        sa.Column("derivative_encrypted_sha256", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["document_id"], ["documents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["manifest_id"], ["document_distribution_manifests.id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(["recipient_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("document_id", "recipient_id", name="uq_doc_recipient_watermark"),
        sa.UniqueConstraint("watermark_id"),
    )
    op.create_index("ix_document_watermarks_document_id", "document_watermarks", ["document_id"], unique=False)
    op.create_index("ix_document_watermarks_manifest_id", "document_watermarks", ["manifest_id"], unique=False)
    op.create_index("ix_document_watermarks_recipient_id", "document_watermarks", ["recipient_id"], unique=False)
    op.create_index("ix_document_watermarks_watermark_id", "document_watermarks", ["watermark_id"], unique=True)

    op.create_table(
        "leak_investigations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_code", sa.String(length=64), nullable=False),
        sa.Column("investigator_id", sa.String(length=36), nullable=False),
        sa.Column("suspected_filename", sa.String(length=255), nullable=False),
        sa.Column("file_extension", sa.String(length=16), nullable=False),
        sa.Column("file_size_bytes", sa.Integer(), nullable=False),
        sa.Column("suspected_sha256", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("extracted_watermark_id", sa.String(length=64), nullable=True),
        sa.Column("matched_document_id", sa.String(length=36), nullable=True),
        sa.Column("matched_recipient_id", sa.String(length=36), nullable=True),
        sa.Column("matched_manifest_id", sa.String(length=36), nullable=True),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["investigator_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["matched_document_id"], ["documents.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["matched_manifest_id"], ["document_distribution_manifests.id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(["matched_recipient_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("investigation_code"),
    )
    op.create_index("ix_leak_investigations_created_at", "leak_investigations", ["created_at"], unique=False)
    op.create_index("ix_leak_investigations_investigation_code", "leak_investigations", ["investigation_code"], unique=True)
    op.create_index("ix_leak_investigations_investigator_id", "leak_investigations", ["investigator_id"], unique=False)
    op.create_index("ix_leak_investigations_outcome", "leak_investigations", ["outcome"], unique=False)
    op.create_index("ix_leak_investigations_suspected_sha256", "leak_investigations", ["suspected_sha256"], unique=False)


def downgrade() -> None:
    op.drop_table("leak_investigations")
    op.drop_table("document_watermarks")
