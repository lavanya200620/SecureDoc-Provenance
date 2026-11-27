"""Phase 4: Document encryption metadata and per-recipient key envelopes.

Revision ID: 0003_phase4
Revises: 0002_phase3
Create Date: 2026-11-27
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0003_phase4"
down_revision: Union[str, Sequence[str], None] = "0002_phase3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("documents") as batch_op:
        batch_op.add_column(
            sa.Column("is_encrypted", sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.add_column(sa.Column("encryption_algorithm", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("encryption_nonce", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("document_aad", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("encrypted_sha256_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("encrypted_size_bytes", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("encrypted_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index("ix_documents_is_encrypted", ["is_encrypted"], unique=False)

    op.create_table(
        "document_key_envelopes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("document_id", sa.String(length=36), nullable=False),
        sa.Column("recipient_id", sa.String(length=36), nullable=False),
        sa.Column("recipient_key_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("key_wrap_algorithm", sa.String(length=64), nullable=False),
        sa.Column("ephemeral_public_key", sa.String(length=128), nullable=False),
        sa.Column("wrap_nonce", sa.String(length=64), nullable=False),
        sa.Column("wrapped_dek", sa.Text(), nullable=False),
        sa.Column("envelope_aad", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["document_id"], ["documents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["recipient_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("document_id", "recipient_id", name="uq_doc_recipient_envelope"),
    )
    op.create_index(
        "ix_document_key_envelopes_document_id",
        "document_key_envelopes",
        ["document_id"],
        unique=False,
    )
    op.create_index(
        "ix_document_key_envelopes_recipient_id",
        "document_key_envelopes",
        ["recipient_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("document_key_envelopes")
    with op.batch_alter_table("documents") as batch_op:
        batch_op.drop_index("ix_documents_is_encrypted")
        batch_op.drop_column("encrypted_at")
        batch_op.drop_column("encrypted_size_bytes")
        batch_op.drop_column("encrypted_sha256_hash")
        batch_op.drop_column("document_aad")
        batch_op.drop_column("encryption_nonce")
        batch_op.drop_column("encryption_algorithm")
        batch_op.drop_column("is_encrypted")
