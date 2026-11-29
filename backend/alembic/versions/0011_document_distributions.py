"""Normalized per-recipient document_distributions table.

Revision ID: 0011_doc_distributions
Revises: 0010_recipient_org_keys
Create Date: 2026-11-29
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0011_doc_distributions"
down_revision: Union[str, Sequence[str], None] = "0010_recipient_org_keys"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "document_distributions" not in set(inspector.get_table_names()):
        op.create_table(
            "document_distributions",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("document_id", sa.String(length=36), nullable=False),
            sa.Column("organization_id", sa.String(length=36), nullable=True),
            sa.Column("recipient_id", sa.String(length=36), nullable=False),
            sa.Column("key_id", sa.String(length=36), nullable=True),
            sa.Column("key_version", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("watermark_id", sa.String(length=64), nullable=True),
            sa.Column("derivative_storage_filename", sa.String(length=128), nullable=True),
            sa.Column("original_sha256", sa.String(length=64), nullable=False),
            sa.Column("derivative_sha256", sa.String(length=64), nullable=True),
            sa.Column("encrypted_storage_filename", sa.String(length=128), nullable=True),
            sa.Column("encrypted_sha256", sa.String(length=64), nullable=True),
            sa.Column("encryption_algorithm", sa.String(length=32), nullable=True),
            sa.Column("encryption_nonce", sa.String(length=64), nullable=True),
            sa.Column("document_aad", sa.Text(), nullable=True),
            sa.Column("envelope_id", sa.String(length=36), nullable=True),
            sa.Column("distribution_status", sa.String(length=32), nullable=False),
            sa.Column("verification_status", sa.String(length=32), nullable=False),
            sa.Column("failure_reason", sa.String(length=255), nullable=True),
            sa.Column("distributed_by", sa.String(length=36), nullable=True),
            sa.Column("distributed_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["document_id"], ["documents.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["organization_id"], ["organization_settings.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["recipient_id"], ["users.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["key_id"], ["user_keys.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["envelope_id"], ["document_key_envelopes.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["distributed_by"], ["users.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("document_id", "recipient_id", name="uq_doc_recipient_distribution"),
        )
        op.create_index("ix_document_distributions_document_id", "document_distributions", ["document_id"])
        op.create_index("ix_document_distributions_organization_id", "document_distributions", ["organization_id"])
        op.create_index("ix_document_distributions_recipient_id", "document_distributions", ["recipient_id"])
        op.create_index("ix_document_distributions_key_id", "document_distributions", ["key_id"])
        op.create_index("ix_document_distributions_watermark_id", "document_distributions", ["watermark_id"])
        op.create_index("ix_document_distributions_distribution_status", "document_distributions", ["distribution_status"])
        op.create_index("ix_document_distributions_distributed_at", "document_distributions", ["distributed_at"])


def downgrade() -> None:
    op.drop_table("document_distributions")
