"""Multi-organization isolation, Super Admin support, and Admin Login History.

Revision ID: 0009_multi_org_super_admin
Revises: 0008_provenanceguard
Create Date: 2026-11-29
"""
from datetime import datetime, timezone
from typing import Sequence, Union
import uuid

from alembic import op
import sqlalchemy as sa

revision: str = "0009_multi_org_super_admin"
down_revision: Union[str, Sequence[str], None] = "0008_provenanceguard"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    org_cols = {c["name"] for c in inspector.get_columns("organization_settings")}
    with op.batch_alter_table("organization_settings") as batch_op:
        if "organization_type" not in org_cols:
            batch_op.add_column(sa.Column("organization_type", sa.String(length=64), nullable=True))
        if "department" not in org_cols:
            batch_op.add_column(sa.Column("department", sa.String(length=128), nullable=True))
        if "admin_user_id" not in org_cols:
            batch_op.add_column(sa.Column("admin_user_id", sa.String(length=36), nullable=True))

    user_cols = {c["name"] for c in inspector.get_columns("users")}
    with op.batch_alter_table("users") as batch_op:
        if "organization_id" not in user_cols:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
            batch_op.create_index("ix_users_organization_id", ["organization_id"], unique=False)

    doc_cols = {c["name"] for c in inspector.get_columns("documents")}
    with op.batch_alter_table("documents") as batch_op:
        if "organization_id" not in doc_cols:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
            batch_op.create_index("ix_documents_organization_id", ["organization_id"], unique=False)

    inv_cols = {c["name"] for c in inspector.get_columns("leak_investigations")}
    with op.batch_alter_table("leak_investigations") as batch_op:
        if "organization_id" not in inv_cols:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
            batch_op.create_index(
                "ix_leak_investigations_organization_id", ["organization_id"], unique=False
            )

    existing_tables = set(inspector.get_table_names())
    if "admin_login_history" not in existing_tables:
        op.create_table(
            "admin_login_history",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("login_id", sa.String(length=64), nullable=False),
            sa.Column("user_id", sa.String(length=36), nullable=False),
            sa.Column("admin_name", sa.String(length=255), nullable=False),
            sa.Column("username", sa.String(length=100), nullable=False),
            sa.Column("role", sa.String(length=32), nullable=False),
            sa.Column("organization_id", sa.String(length=36), nullable=True),
            sa.Column("organization_name", sa.String(length=255), nullable=True),
            sa.Column("industry_type", sa.String(length=64), nullable=True),
            sa.Column("login_status", sa.String(length=32), nullable=False),
            sa.Column("login_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["organization_id"], ["organization_settings.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("login_id"),
        )
        op.create_index("ix_admin_login_history_login_id", "admin_login_history", ["login_id"], unique=True)
        op.create_index("ix_admin_login_history_user_id", "admin_login_history", ["user_id"], unique=False)
        op.create_index("ix_admin_login_history_organization_id", "admin_login_history", ["organization_id"], unique=False)
        op.create_index("ix_admin_login_history_login_at", "admin_login_history", ["login_at"], unique=False)

    # Link existing ADMIN/RECIPIENT users, documents, and investigations to existing/default organization
    first_org = bind.execute(sa.text("SELECT id, organization_name FROM organization_settings LIMIT 1")).fetchone()
    first_admin = bind.execute(sa.text("SELECT id, organization FROM users WHERE role = 'ADMIN' LIMIT 1")).fetchone()
    if first_org is None and first_admin is not None:
        org_id = str(uuid.uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()
        org_name = first_admin[1] or "ProvenanceGuard Organization"
        bind.execute(
            sa.text(
                "INSERT INTO organization_settings "
                "(id, organization_name, industry_type, categories_json, setup_completed, admin_user_id, created_at, updated_at) "
                "VALUES (:id, :name, 'Corporate', :cats, 1, :admin_id, :now, :now)"
            ),
            {
                "id": org_id,
                "name": org_name,
                "cats": '["Board Resolution", "NDA / Contract", "Financial Statement", "HR Policy", "Other"]',
                "admin_id": first_admin[0],
                "now": now_iso,
            },
        )
        first_org = (org_id, org_name)

    if first_org is not None:
        org_id = first_org[0]
        if first_admin is not None:
            bind.execute(
                sa.text("UPDATE organization_settings SET admin_user_id = :aid WHERE id = :oid AND admin_user_id IS NULL"),
                {"aid": first_admin[0], "oid": org_id},
            )
        bind.execute(
            sa.text("UPDATE users SET organization_id = :oid WHERE role IN ('ADMIN', 'RECIPIENT') AND organization_id IS NULL"),
            {"oid": org_id},
        )
        bind.execute(
            sa.text("UPDATE documents SET organization_id = :oid WHERE organization_id IS NULL"),
            {"oid": org_id},
        )
        bind.execute(
            sa.text("UPDATE leak_investigations SET organization_id = :oid WHERE organization_id IS NULL"),
            {"oid": org_id},
        )


def downgrade() -> None:
    op.drop_table("admin_login_history")
    with op.batch_alter_table("leak_investigations") as batch_op:
        batch_op.drop_index("ix_leak_investigations_organization_id")
        batch_op.drop_column("organization_id")
    with op.batch_alter_table("documents") as batch_op:
        batch_op.drop_index("ix_documents_organization_id")
        batch_op.drop_column("organization_id")
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_index("ix_users_organization_id")
        batch_op.drop_column("organization_id")
    with op.batch_alter_table("organization_settings") as batch_op:
        batch_op.drop_column("admin_user_id")
        batch_op.drop_column("department")
        batch_op.drop_column("organization_type")
