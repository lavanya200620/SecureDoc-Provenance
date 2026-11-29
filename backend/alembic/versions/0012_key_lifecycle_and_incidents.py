"""Recipient key lifecycle audit fields, key security incidents, and document-key mapping.

Revision ID: 0012_key_lifecycle
Revises: 0011_doc_distributions
Create Date: 2026-11-29
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0012_key_lifecycle"
down_revision: Union[str, Sequence[str], None] = "0011_doc_distributions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # 1. Extend user_keys with lifecycle audit columns
    user_key_cols = {col["name"] for col in inspector.get_columns("user_keys")}
    with op.batch_alter_table("user_keys") as batch_op:
        if "retired_at" not in user_key_cols:
            batch_op.add_column(sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True))
        if "retired_by" not in user_key_cols:
            batch_op.add_column(sa.Column("retired_by", sa.String(length=36), nullable=True))
        if "retirement_reason" not in user_key_cols:
            batch_op.add_column(sa.Column("retirement_reason", sa.String(length=255), nullable=True))
        if "revoked_by" not in user_key_cols:
            batch_op.add_column(sa.Column("revoked_by", sa.String(length=36), nullable=True))
        if "compromised_at" not in user_key_cols:
            batch_op.add_column(sa.Column("compromised_at", sa.DateTime(timezone=True), nullable=True))
        if "compromised_by" not in user_key_cols:
            batch_op.add_column(sa.Column("compromised_by", sa.String(length=36), nullable=True))
        if "compromise_reason" not in user_key_cols:
            batch_op.add_column(sa.Column("compromise_reason", sa.String(length=255), nullable=True))

    # 2. Create key_security_incidents table
    if "key_security_incidents" not in set(inspector.get_table_names()):
        op.create_table(
            "key_security_incidents",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("incident_code", sa.String(length=64), nullable=False),
            sa.Column("key_id", sa.String(length=36), nullable=False),
            sa.Column("recipient_id", sa.String(length=36), nullable=False),
            sa.Column("organization_id", sa.String(length=36), nullable=True),
            sa.Column("incident_type", sa.String(length=32), nullable=False, server_default="KEY_COMPROMISED"),
            sa.Column("severity", sa.String(length=16), nullable=False, server_default="CRITICAL"),
            sa.Column("reason", sa.String(length=500), nullable=False),
            sa.Column("affected_document_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("affected_document_ids", sa.Text(), nullable=False, server_default="[]"),
            sa.Column("limitation_notice", sa.Text(), nullable=False),
            sa.Column("replacement_key_id", sa.String(length=36), nullable=True),
            sa.Column(
                "redistribution_status",
                sa.String(length=32),
                nullable=False,
                server_default="PENDING_REPLACEMENT_KEY",
            ),
            sa.Column("reported_by", sa.String(length=36), nullable=True),
            sa.Column("reported_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
            sa.ForeignKeyConstraint(["key_id"], ["user_keys.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["replacement_key_id"], ["user_keys.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["recipient_id"], ["users.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["organization_id"], ["organization_settings.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["reported_by"], ["users.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("incident_code", name="uq_key_security_incidents_code"),
        )
        op.create_index("ix_key_security_incidents_incident_code", "key_security_incidents", ["incident_code"])
        op.create_index("ix_key_security_incidents_key_id", "key_security_incidents", ["key_id"])
        op.create_index("ix_key_security_incidents_recipient_id", "key_security_incidents", ["recipient_id"])
        op.create_index("ix_key_security_incidents_organization_id", "key_security_incidents", ["organization_id"])
        op.create_index("ix_key_security_incidents_reported_at", "key_security_incidents", ["reported_at"])

    # 3. Extend document_distributions with key_fingerprint & replace unique constraint
    if "document_distributions" in set(inspector.get_table_names()):
        dist_cols = {col["name"] for col in inspector.get_columns("document_distributions")}
        dist_uqs = {uc["name"] for uc in inspector.get_unique_constraints("document_distributions") if uc.get("name")}
        with op.batch_alter_table("document_distributions") as batch_op:
            if "key_fingerprint" not in dist_cols:
                batch_op.add_column(sa.Column("key_fingerprint", sa.String(length=64), nullable=True))
                batch_op.create_index("ix_document_distributions_key_fingerprint", ["key_fingerprint"])
            if "uq_doc_recipient_distribution" in dist_uqs:
                batch_op.drop_constraint("uq_doc_recipient_distribution", type_="unique")
            if "uq_doc_rec_key_dist" not in dist_uqs:
                batch_op.create_unique_constraint(
                    "uq_doc_rec_key_dist", ["document_id", "recipient_id", "key_id"]
                )

        # Backfill key_fingerprint from user_keys where missing
        bind.execute(
            sa.text(
                """
                UPDATE document_distributions
                SET key_fingerprint = (
                    SELECT user_keys.key_fingerprint
                    FROM user_keys
                    WHERE user_keys.id = document_distributions.key_id
                )
                WHERE key_fingerprint IS NULL AND key_id IS NOT NULL
                """
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "document_distributions" in set(inspector.get_table_names()):
        dist_uqs = {uc["name"] for uc in inspector.get_unique_constraints("document_distributions") if uc.get("name")}
        dist_cols = {col["name"] for col in inspector.get_columns("document_distributions")}
        with op.batch_alter_table("document_distributions") as batch_op:
            if "uq_doc_rec_key_dist" in dist_uqs:
                batch_op.drop_constraint("uq_doc_rec_key_dist", type_="unique")
            if "key_fingerprint" in dist_cols:
                batch_op.drop_index("ix_document_distributions_key_fingerprint")
                batch_op.drop_column("key_fingerprint")
    if "key_security_incidents" in set(inspector.get_table_names()):
        op.drop_table("key_security_incidents")
