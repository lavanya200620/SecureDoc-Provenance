from __future__ import annotations

from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.orm import Session

from app.models.document import DocumentKeyEnvelope
from app.models.provenance import DocumentLineWatermark
from app.models.user import KeyDocumentAssignment, UserKey


def run_additive_migrations(engine: Engine) -> None:
    """Safely apply additive columns and backfill historical key-document assignments."""
    inspector = inspect(engine)
    if not inspector.has_table("user_keys"):
        return

    existing_cols = {col["name"] for col in inspector.get_columns("user_keys")}
    statements: list[str] = []
    if "assigned_document_id" not in existing_cols:
        statements.append(
            "ALTER TABLE user_keys ADD COLUMN assigned_document_id VARCHAR(36) REFERENCES documents(id) ON DELETE SET NULL"
        )
    if "assigned_at" not in existing_cols:
        statements.append("ALTER TABLE user_keys ADD COLUMN assigned_at DATETIME")
    if "assignment_status" not in existing_cols:
        statements.append(
            "ALTER TABLE user_keys ADD COLUMN assignment_status VARCHAR(32) NOT NULL DEFAULT 'AVAILABLE'"
        )

    if statements:
        with engine.begin() as conn:
            for stmt in statements:
                conn.execute(text(stmt))

    # Backfill historical key-document associations idempotently without altering existing records
    if inspector.has_table("document_key_envelopes") and inspector.has_table("key_document_assignments"):
        with Session(engine) as db:
            envelopes = db.scalars(
                select(DocumentKeyEnvelope)
                .where(DocumentKeyEnvelope.key_id.is_not(None))
                .order_by(DocumentKeyEnvelope.created_at.asc())
            ).all()

            seen_keys: set[str] = set()
            for env in envelopes:
                if not env.key_id or env.key_id in seen_keys:
                    continue
                seen_keys.add(env.key_id)

                existing_assign = db.scalar(
                    select(KeyDocumentAssignment).where(KeyDocumentAssignment.key_id == env.key_id)
                )
                if existing_assign is None:
                    db.add(
                        KeyDocumentAssignment(
                            key_id=env.key_id,
                            document_id=env.document_id,
                            recipient_id=env.recipient_id,
                            organization_id=env.organization_id,
                            assigned_at=env.created_at,
                        )
                    )

                key_row = db.scalar(select(UserKey).where(UserKey.id == env.key_id))
                if key_row is not None and key_row.assigned_document_id is None:
                    key_row.assigned_document_id = env.document_id
                    key_row.assigned_at = env.created_at
                    if key_row.key_status in ("ACTIVE", "RETIRED"):
                        key_row.assignment_status = "ASSIGNED"

            db.commit()

    # Additive access-control columns on documents (Phase 10 & 13)
    if inspector.has_table("documents"):
        doc_cols = {col["name"] for col in inspector.get_columns("documents")}
        doc_stmts: list[str] = []
        if "expires_at" not in doc_cols:
            doc_stmts.append("ALTER TABLE documents ADD COLUMN expires_at DATETIME")
        if "original_expires_at" not in doc_cols:
            doc_stmts.append("ALTER TABLE documents ADD COLUMN original_expires_at DATETIME")
        if "max_access_attempts" not in doc_cols:
            doc_stmts.append("ALTER TABLE documents ADD COLUMN max_access_attempts INTEGER")
        if "failed_access_attempts" not in doc_cols:
            doc_stmts.append(
                "ALTER TABLE documents ADD COLUMN failed_access_attempts INTEGER NOT NULL DEFAULT 0"
            )
        if "access_revoked" not in doc_cols:
            doc_stmts.append(
                "ALTER TABLE documents ADD COLUMN access_revoked BOOLEAN NOT NULL DEFAULT 0"
            )
        if "access_revoked_at" not in doc_cols:
            doc_stmts.append("ALTER TABLE documents ADD COLUMN access_revoked_at DATETIME")
        if "access_revocation_reason" not in doc_cols:
            doc_stmts.append(
                "ALTER TABLE documents ADD COLUMN access_revocation_reason VARCHAR(255)"
            )
        if doc_stmts:
            with engine.begin() as conn:
                for stmt in doc_stmts:
                    conn.execute(text(stmt))

    # Additive download_activity tracking columns
    if inspector.has_table("download_activity"):
        dl_cols = {col["name"] for col in inspector.get_columns("download_activity")}
        dl_stmts: list[str] = []
        if "save_status" not in dl_cols:
            dl_stmts.append(
                "ALTER TABLE download_activity ADD COLUMN save_status VARCHAR(24) NOT NULL DEFAULT 'SUCCESS'"
            )
        if "error_detail" not in dl_cols:
            dl_stmts.append("ALTER TABLE download_activity ADD COLUMN error_detail VARCHAR(512)")
        if "recipient_name" not in dl_cols:
            dl_stmts.append("ALTER TABLE download_activity ADD COLUMN recipient_name VARCHAR(255)")
        if "watermark_id" not in dl_cols:
            dl_stmts.append("ALTER TABLE download_activity ADD COLUMN watermark_id VARCHAR(64)")
        if "offline_event_id" not in dl_cols:
            dl_stmts.append("ALTER TABLE download_activity ADD COLUMN offline_event_id VARCHAR(64)")
        if dl_stmts:
            with engine.begin() as conn:
                for stmt in dl_stmts:
                    conn.execute(text(stmt))

    # Additive device_fingerprint column on recipient_devices
    if inspector.has_table("recipient_devices"):
        rd_cols = {col["name"] for col in inspector.get_columns("recipient_devices")}
        if "device_fingerprint" not in rd_cols:
            with engine.begin() as conn:
                conn.execute(
                    text("ALTER TABLE recipient_devices ADD COLUMN device_fingerprint VARCHAR(128)")
                )

    # Additive opaque_token, perceptual_hash, and line_count columns on document_watermarks
    if inspector.has_table("document_watermarks"):
        wm_cols = {col["name"] for col in inspector.get_columns("document_watermarks")}
        with engine.begin() as conn:
            if "opaque_token" not in wm_cols:
                conn.execute(
                    text("ALTER TABLE document_watermarks ADD COLUMN opaque_token VARCHAR(64)")
                )
            if "perceptual_hash" not in wm_cols:
                conn.execute(
                    text("ALTER TABLE document_watermarks ADD COLUMN perceptual_hash VARCHAR(64)")
                )
            if "line_count" not in wm_cols:
                conn.execute(
                    text("ALTER TABLE document_watermarks ADD COLUMN line_count INTEGER")
                )

    # Create additive document_line_watermarks table if upgrading an existing database
    if not inspector.has_table("document_line_watermarks"):
        DocumentLineWatermark.__table__.create(bind=engine, checkfirst=True)
