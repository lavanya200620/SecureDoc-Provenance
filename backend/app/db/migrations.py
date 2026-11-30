from __future__ import annotations

from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.orm import Session

from app.models.document import DocumentKeyEnvelope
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
