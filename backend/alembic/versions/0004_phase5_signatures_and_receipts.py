"""Phase 5: Digital signatures, device-bound keys, distribution manifests, and decryption receipts.

Revision ID: 0004_phase5
Revises: 0003_phase4
Create Date: 2026-11-27
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0004_phase5"
down_revision: Union[str, Sequence[str], None] = "0003_phase4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("user_keys") as batch_op:
        batch_op.add_column(sa.Column("device_id", sa.String(length=36), nullable=True))
        batch_op.add_column(
            sa.Column("is_pop_verified", sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.create_index("ix_user_keys_device_id", ["device_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_user_keys_device_id", "recipient_devices", ["device_id"], ["id"], ondelete="SET NULL"
        )

    op.create_table(
        "document_distribution_manifests",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("document_id", sa.String(length=36), nullable=False),
        sa.Column("officer_id", sa.String(length=36), nullable=False),
        sa.Column("officer_key_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("manifest_json", sa.Text(), nullable=False),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=False),
        sa.Column("officer_signature", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["document_id"], ["documents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["officer_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("document_id"),
    )
    op.create_index(
        "ix_document_distribution_manifests_document_id",
        "document_distribution_manifests",
        ["document_id"],
        unique=True,
    )
    op.create_index(
        "ix_document_distribution_manifests_officer_id",
        "document_distribution_manifests",
        ["officer_id"],
        unique=False,
    )

    op.create_table(
        "decryption_receipts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("document_id", sa.String(length=36), nullable=False),
        sa.Column("recipient_id", sa.String(length=36), nullable=False),
        sa.Column("device_id", sa.String(length=36), nullable=False),
        sa.Column("device_sequence_no", sa.Integer(), nullable=False),
        sa.Column("document_sha256", sa.String(length=64), nullable=False),
        sa.Column("encrypted_sha256", sa.String(length=64), nullable=False),
        sa.Column("decryption_result", sa.String(length=32), nullable=False),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("recipient_signature", sa.String(length=128), nullable=False),
        sa.Column("signer_key_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("signature_verified", sa.Boolean(), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["recipient_devices.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["document_id"], ["documents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["recipient_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id", name="uq_receipt_event_id"),
        sa.UniqueConstraint(
            "recipient_id", "device_id", "device_sequence_no", name="uq_receipt_device_seq"
        ),
    )
    op.create_index("ix_decryption_receipts_device_id", "decryption_receipts", ["device_id"], unique=False)
    op.create_index("ix_decryption_receipts_document_id", "decryption_receipts", ["document_id"], unique=False)
    op.create_index("ix_decryption_receipts_event_id", "decryption_receipts", ["event_id"], unique=False)
    op.create_index("ix_decryption_receipts_received_at", "decryption_receipts", ["received_at"], unique=False)
    op.create_index("ix_decryption_receipts_recipient_id", "decryption_receipts", ["recipient_id"], unique=False)


def downgrade() -> None:
    op.drop_table("decryption_receipts")
    op.drop_table("document_distribution_manifests")
    with op.batch_alter_table("user_keys") as batch_op:
        batch_op.drop_constraint("fk_user_keys_device_id", type_="foreignkey")
        batch_op.drop_index("ix_user_keys_device_id")
        batch_op.drop_column("is_pop_verified")
        batch_op.drop_column("device_id")
