"""Recipient per-organization uniqueness, key versioning/verification, and envelope metadata.

Revision ID: 0010_recipient_org_keys
Revises: 0009_multi_org_super_admin
Create Date: 2026-11-29
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0010_recipient_org_keys"
down_revision: Union[str, Sequence[str], None] = "0009_multi_org_super_admin"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # 1. Replace global UNIQUE(recipient_code) with per-organization UNIQUE(organization_id, recipient_code)
    if bind.dialect.name == "sqlite":
        bind.execute(sa.text("PRAGMA foreign_keys=OFF"))
        bind.execute(
            sa.text(
                """
                CREATE TABLE users_new (
                    id VARCHAR(36) NOT NULL,
                    username VARCHAR(100) NOT NULL,
                    email VARCHAR(255),
                    full_name VARCHAR(255) NOT NULL,
                    phone VARCHAR(32),
                    organization_id VARCHAR(36),
                    organization VARCHAR(255),
                    department VARCHAR(128),
                    designation VARCHAR(128),
                    profile_picture TEXT,
                    role VARCHAR(32) NOT NULL,
                    status VARCHAR(32) NOT NULL,
                    password_hash VARCHAR(255),
                    recipient_code VARCHAR(64),
                    vessel_or_unit VARCHAR(128),
                    enrollment_token_hash VARCHAR(128),
                    enrollment_expires_at DATETIME,
                    last_login_at DATETIME,
                    created_by VARCHAR(36),
                    created_at DATETIME NOT NULL,
                    updated_at DATETIME NOT NULL,
                    PRIMARY KEY (id),
                    FOREIGN KEY(created_by) REFERENCES users_new (id) ON DELETE SET NULL,
                    UNIQUE (email),
                    UNIQUE (username),
                    CONSTRAINT uq_org_recipient_code UNIQUE (organization_id, recipient_code)
                )
                """
            )
        )
        bind.execute(
            sa.text(
                """
                INSERT INTO users_new (
                    id, username, email, full_name, phone, organization_id, organization,
                    department, designation, profile_picture, role, status, password_hash,
                    recipient_code, vessel_or_unit, enrollment_token_hash, enrollment_expires_at,
                    last_login_at, created_by, created_at, updated_at
                )
                SELECT
                    id, username, email, full_name, phone, organization_id, organization,
                    department, designation, profile_picture, role, status, password_hash,
                    recipient_code, vessel_or_unit, enrollment_token_hash, enrollment_expires_at,
                    last_login_at, created_by, created_at, updated_at
                FROM users
                """
            )
        )
        bind.execute(sa.text("DROP TABLE users"))
        bind.execute(sa.text("ALTER TABLE users_new RENAME TO users"))
        bind.execute(sa.text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_username ON users (username)"))
        bind.execute(sa.text("CREATE INDEX IF NOT EXISTS ix_users_role ON users (role)"))
        bind.execute(sa.text("CREATE INDEX IF NOT EXISTS ix_users_status ON users (status)"))
        bind.execute(sa.text("CREATE INDEX IF NOT EXISTS ix_users_recipient_code ON users (recipient_code)"))
        bind.execute(sa.text("CREATE INDEX IF NOT EXISTS ix_users_organization_id ON users (organization_id)"))
        bind.execute(sa.text("PRAGMA foreign_keys=ON"))
    else:
        with op.batch_alter_table("users") as batch_op:
            batch_op.drop_index("ix_users_recipient_code")
            batch_op.create_index("ix_users_recipient_code", ["recipient_code"], unique=False)
            batch_op.create_unique_constraint(
                "uq_org_recipient_code", ["organization_id", "recipient_code"]
            )

    # 2. Extend user_keys for key_code, key_type, key_version, verification_status, key_status, organization_id
    uk_cols = {c["name"] for c in inspector.get_columns("user_keys")}
    with op.batch_alter_table("user_keys") as batch_op:
        if "organization_id" not in uk_cols:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
            batch_op.create_index("ix_user_keys_organization_id", ["organization_id"], unique=False)
        if "key_code" not in uk_cols:
            batch_op.add_column(sa.Column("key_code", sa.String(length=64), nullable=True))
            batch_op.create_index("ix_user_keys_key_code", ["key_code"], unique=True)
        if "key_type" not in uk_cols:
            batch_op.add_column(
                sa.Column("key_type", sa.String(length=32), nullable=False, server_default="X25519+Ed25519")
            )
        if "key_version" not in uk_cols:
            batch_op.add_column(
                sa.Column("key_version", sa.Integer(), nullable=False, server_default="1")
            )
        if "verification_status" not in uk_cols:
            batch_op.add_column(
                sa.Column("verification_status", sa.String(length=32), nullable=False, server_default="PENDING")
            )
            batch_op.create_index("ix_user_keys_verification_status", ["verification_status"], unique=False)
        if "key_status" not in uk_cols:
            batch_op.add_column(
                sa.Column("key_status", sa.String(length=32), nullable=False, server_default="ACTIVE")
            )
            batch_op.create_index("ix_user_keys_key_status", ["key_status"], unique=False)
        if "verified_by" not in uk_cols:
            batch_op.add_column(sa.Column("verified_by", sa.String(length=36), nullable=True))
        if "verified_at" not in uk_cols:
            batch_op.add_column(sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True))
        if "revocation_reason" not in uk_cols:
            batch_op.add_column(sa.Column("revocation_reason", sa.String(length=255), nullable=True))

    # Backfill existing user_keys safely
    bind.execute(
        sa.text(
            """
            UPDATE user_keys
            SET organization_id = (SELECT organization_id FROM users WHERE users.id = user_keys.user_id)
            WHERE organization_id IS NULL
            """
        )
    )
    bind.execute(
        sa.text(
            """
            UPDATE user_keys
            SET key_code = 'KEY-' || upper(substr(replace(id, '-', ''), 1, 8))
            WHERE key_code IS NULL
            """
        )
    )
    bind.execute(
        sa.text(
            """
            UPDATE user_keys
            SET verification_status = CASE WHEN is_pop_verified = 1 THEN 'VERIFIED' ELSE 'PENDING' END,
                key_status = CASE WHEN is_active = 1 THEN 'ACTIVE' ELSE 'REVOKED' END
            """
        )
    )

    # 3. Extend document_key_envelopes with organization, key_id, key_version, watermark_id, file ref/hash
    env_cols = {c["name"] for c in inspector.get_columns("document_key_envelopes")}
    with op.batch_alter_table("document_key_envelopes") as batch_op:
        if "organization_id" not in env_cols:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
            batch_op.create_index("ix_document_key_envelopes_organization_id", ["organization_id"], unique=False)
        if "key_id" not in env_cols:
            batch_op.add_column(sa.Column("key_id", sa.String(length=36), nullable=True))
            batch_op.create_index("ix_document_key_envelopes_key_id", ["key_id"], unique=False)
        if "key_version" not in env_cols:
            batch_op.add_column(
                sa.Column("key_version", sa.Integer(), nullable=False, server_default="1")
            )
        if "watermark_id" not in env_cols:
            batch_op.add_column(sa.Column("watermark_id", sa.String(length=64), nullable=True))
            batch_op.create_index("ix_document_key_envelopes_watermark_id", ["watermark_id"], unique=False)
        if "encrypted_file_reference" not in env_cols:
            batch_op.add_column(sa.Column("encrypted_file_reference", sa.String(length=128), nullable=True))
        if "file_sha256" not in env_cols:
            batch_op.add_column(sa.Column("file_sha256", sa.String(length=64), nullable=True))
        if "verification_status" not in env_cols:
            batch_op.add_column(
                sa.Column("verification_status", sa.String(length=32), nullable=False, server_default="VERIFIED")
            )

    bind.execute(
        sa.text(
            """
            UPDATE document_key_envelopes
            SET organization_id = (SELECT organization_id FROM documents WHERE documents.id = document_key_envelopes.document_id)
            WHERE organization_id IS NULL
            """
        )
    )


def downgrade() -> None:
    with op.batch_alter_table("document_key_envelopes") as batch_op:
        batch_op.drop_column("verification_status")
        batch_op.drop_column("file_sha256")
        batch_op.drop_column("encrypted_file_reference")
        batch_op.drop_index("ix_document_key_envelopes_watermark_id")
        batch_op.drop_column("watermark_id")
        batch_op.drop_column("key_version")
        batch_op.drop_index("ix_document_key_envelopes_key_id")
        batch_op.drop_column("key_id")
        batch_op.drop_index("ix_document_key_envelopes_organization_id")
        batch_op.drop_column("organization_id")

    with op.batch_alter_table("user_keys") as batch_op:
        batch_op.drop_column("revocation_reason")
        batch_op.drop_column("verified_at")
        batch_op.drop_column("verified_by")
        batch_op.drop_index("ix_user_keys_key_status")
        batch_op.drop_column("key_status")
        batch_op.drop_index("ix_user_keys_verification_status")
        batch_op.drop_column("verification_status")
        batch_op.drop_column("key_version")
        batch_op.drop_column("key_type")
        batch_op.drop_index("ix_user_keys_key_code")
        batch_op.drop_column("key_code")
        batch_op.drop_index("ix_user_keys_organization_id")
        batch_op.drop_column("organization_id")
