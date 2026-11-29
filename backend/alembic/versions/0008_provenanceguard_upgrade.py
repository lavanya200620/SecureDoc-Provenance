"""ProvenanceGuard general-purpose upgrade: profiles, org settings, categories, key ref, watermark details.

Revision ID: 0008_provenanceguard
Revises: 0007_phase10
Create Date: 2026-11-29
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0008_provenanceguard"
down_revision: Union[str, Sequence[str], None] = "0007_phase10"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    user_cols = {c["name"] for c in inspector.get_columns("users")}
    with op.batch_alter_table("users") as batch_op:
        if "phone" not in user_cols:
            batch_op.add_column(sa.Column("phone", sa.String(length=32), nullable=True))
        if "organization" not in user_cols:
            batch_op.add_column(sa.Column("organization", sa.String(length=255), nullable=True))
        if "department" not in user_cols:
            batch_op.add_column(sa.Column("department", sa.String(length=128), nullable=True))
        if "designation" not in user_cols:
            batch_op.add_column(sa.Column("designation", sa.String(length=128), nullable=True))
        if "profile_picture" not in user_cols:
            batch_op.add_column(sa.Column("profile_picture", sa.Text(), nullable=True))

    # Replace legacy main_officer username with admin if admin does not already exist
    has_admin = bind.execute(sa.text("SELECT id FROM users WHERE username = 'admin'")).fetchone()
    if has_admin is None:
        bind.execute(
            sa.text(
                "UPDATE users SET username = 'admin', "
                "full_name = CASE WHEN full_name = 'Main Officer' THEN 'System Administrator' ELSE full_name END "
                "WHERE username = 'main_officer'"
            )
        )

    doc_cols = {c["name"] for c in inspector.get_columns("documents")}
    with op.batch_alter_table("documents") as batch_op:
        if "category" not in doc_cols:
            batch_op.add_column(sa.Column("category", sa.String(length=128), nullable=True))
        if "key_reference_id" not in doc_cols:
            batch_op.add_column(sa.Column("key_reference_id", sa.String(length=64), nullable=True))

    wm_cols = {c["name"] for c in inspector.get_columns("document_watermarks")}
    with op.batch_alter_table("document_watermarks") as batch_op:
        if "watermark_details" not in wm_cols:
            batch_op.add_column(sa.Column("watermark_details", sa.Text(), nullable=True))
        if "verification_status" not in wm_cols:
            batch_op.add_column(
                sa.Column(
                    "verification_status",
                    sa.String(length=32),
                    nullable=False,
                    server_default="VERIFIED",
                )
            )

    existing_tables = set(inspector.get_table_names())
    if "organization_settings" not in existing_tables:
        op.create_table(
            "organization_settings",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("organization_name", sa.String(length=255), nullable=False),
            sa.Column("industry_type", sa.String(length=64), nullable=False),
            sa.Column("custom_industry_name", sa.String(length=128), nullable=True),
            sa.Column("categories_json", sa.JSON(), nullable=False),
            sa.Column("setup_completed", sa.Boolean(), nullable=False),
            sa.Column("updated_by", sa.String(length=36), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
        )


def downgrade() -> None:
    op.drop_table("organization_settings")
    with op.batch_alter_table("document_watermarks") as batch_op:
        batch_op.drop_column("verification_status")
        batch_op.drop_column("watermark_details")
    with op.batch_alter_table("documents") as batch_op:
        batch_op.drop_column("key_reference_id")
        batch_op.drop_column("category")
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("profile_picture")
        batch_op.drop_column("designation")
        batch_op.drop_column("department")
        batch_op.drop_column("organization")
        batch_op.drop_column("phone")
