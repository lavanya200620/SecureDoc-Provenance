import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class OrganizationSetting(Base):
    """Organization and industry configuration for ProvenanceGuard."""

    __tablename__ = "organization_settings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    organization_name: Mapped[str] = mapped_column(
        String(255), nullable=False, default="ProvenanceGuard Organization"
    )
    industry_type: Mapped[str] = mapped_column(String(64), nullable=False, default="Corporate")
    custom_industry_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    organization_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    department: Mapped[str | None] = mapped_column(String(128), nullable=True)
    admin_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL", use_alter=True, name="fk_org_admin_user"), nullable=True
    )
    categories_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    setup_completed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )
