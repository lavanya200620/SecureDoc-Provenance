from typing import Any

from sqlalchemy.orm import Session

from app.models.audit import ActivityLog


def record_activity(
    db: Session,
    *,
    action: str,
    actor_id: str | None = None,
    target_user_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> ActivityLog:
    """Append an audit log entry. Never pass passwords, tokens, or private keys in details."""
    entry = ActivityLog(
        actor_id=actor_id,
        target_user_id=target_user_id,
        action=action,
        details_json=details or {},
    )
    db.add(entry)
    return entry
