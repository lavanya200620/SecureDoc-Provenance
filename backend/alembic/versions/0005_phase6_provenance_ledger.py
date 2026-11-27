"""Phase 6: Immutable hash-chained provenance ledger blocks.

Revision ID: 0005_phase6
Revises: 0004_phase5
Create Date: 2026-11-27
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005_phase6"
down_revision: Union[str, Sequence[str], None] = "0004_phase5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "provenance_ledger_blocks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("sequence_no", sa.Integer(), nullable=False),
        sa.Column("event_timestamp", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("document_id", sa.String(length=36), nullable=True),
        sa.Column("actor_id", sa.String(length=36), nullable=True),
        sa.Column("event_ref", sa.String(length=128), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("previous_hash", sa.String(length=64), nullable=False),
        sa.Column("block_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["document_id"], ["documents.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("block_hash"),
        sa.UniqueConstraint("event_ref"),
        sa.UniqueConstraint("sequence_no"),
    )
    op.create_index("ix_provenance_ledger_blocks_actor_id", "provenance_ledger_blocks", ["actor_id"], unique=False)
    op.create_index("ix_provenance_ledger_blocks_block_hash", "provenance_ledger_blocks", ["block_hash"], unique=True)
    op.create_index("ix_provenance_ledger_blocks_document_id", "provenance_ledger_blocks", ["document_id"], unique=False)
    op.create_index("ix_provenance_ledger_blocks_event_ref", "provenance_ledger_blocks", ["event_ref"], unique=True)
    op.create_index("ix_provenance_ledger_blocks_event_type", "provenance_ledger_blocks", ["event_type"], unique=False)
    op.create_index("ix_provenance_ledger_blocks_sequence_no", "provenance_ledger_blocks", ["sequence_no"], unique=True)


def downgrade() -> None:
    op.drop_table("provenance_ledger_blocks")
