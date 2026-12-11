import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class User(Base):
    """System user (SUPER_ADMIN, ADMIN = Organization Admin, RECIPIENT = Authorized Recipient)."""

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("organization_id", "recipient_code", name="uq_org_recipient_code"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    username: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    email: Mapped[str | None] = mapped_column(String(255), unique=True, nullable=True)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True)
    organization_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("organization_settings.id", ondelete="SET NULL", use_alter=True, name="fk_user_org_id"),
        nullable=True,
        index=True,
    )
    organization: Mapped[str | None] = mapped_column(String(255), nullable=True)
    department: Mapped[str | None] = mapped_column(String(128), nullable=True)
    designation: Mapped[str | None] = mapped_column(String(128), nullable=True)
    profile_picture: Mapped[str | None] = mapped_column(Text, nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE", index=True)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Recipient-specific fields (null for ADMIN)
    recipient_code: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    vessel_or_unit: Mapped[str | None] = mapped_column(String(128), nullable=True)
    enrollment_token_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    enrollment_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )

    keys: Mapped[list["UserKey"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", foreign_keys="UserKey.user_id"
    )
    devices: Mapped[list["RecipientDevice"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    sessions: Mapped[list["UserSession"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class UserKey(Base):
    """Cryptographic identity keys for a user (Ed25519 signing + X25519 encryption)."""

    __tablename__ = "user_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("organization_settings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    key_code: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True, index=True)
    key_type: Mapped[str] = mapped_column(String(32), nullable=False, default="X25519+Ed25519")
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    signing_public_key: Mapped[str] = mapped_column(String(128), nullable=False)
    encryption_public_key: Mapped[str] = mapped_column(String(128), nullable=False)
    encrypted_private_keys: Mapped[str] = mapped_column(
        Text, nullable=False, default="CLIENT_MANAGED_NO_SERVER_PRIVATE_KEY"
    )
    key_fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    device_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("recipient_devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    is_pop_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="PENDING", index=True
    )
    key_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="ACTIVE", index=True
    )
    verified_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retired_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    retirement_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    compromised_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    compromised_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    compromise_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    assigned_document_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assignment_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="AVAILABLE", index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    user: Mapped["User"] = relationship(back_populates="keys", foreign_keys=[user_id])


class KeyDocumentAssignment(Base):
    """Database-enforced 1:1 mapping guaranteeing each generated key is assigned to at most one document."""

    __tablename__ = "key_document_assignments"
    __table_args__ = (
        UniqueConstraint("key_id", name="uq_single_doc_per_key"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    key_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("user_keys.id", ondelete="CASCADE"), nullable=False, index=True
    )
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("organization_settings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class RecipientDevice(Base):
    """Registered client devices (Web or Android) for an Authorized Recipient."""

    __tablename__ = "recipient_devices"
    __table_args__ = (
        UniqueConstraint("user_id", "device_identifier", name="uq_recipient_device_ident"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_identifier: Mapped[str] = mapped_column(String(128), nullable=False)
    device_name: Mapped[str] = mapped_column(String(128), nullable=False)
    platform: Mapped[str] = mapped_column(String(32), nullable=False, default="WEB")
    device_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    user: Mapped["User"] = relationship(back_populates="devices")


class UserSession(Base):
    """Server-tracked JWT sessions enabling logout and immediate revocation."""

    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    user: Mapped["User"] = relationship(back_populates="sessions")


class AdminLoginHistory(Base):
    """Audit trail of successful Admin and Super Admin logins."""

    __tablename__ = "admin_login_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    login_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    admin_name: Mapped[str] = mapped_column(String(255), nullable=False)
    username: Mapped[str] = mapped_column(String(100), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    organization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("organization_settings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    organization_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    industry_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    login_status: Mapped[str] = mapped_column(String(32), nullable=False, default="SUCCESS")
    login_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class KeySecurityIncident(Base):
    """Incident log when a recipient cryptographic key is reported compromised or revoked for security."""

    __tablename__ = "key_security_incidents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    key_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("user_keys.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("organization_settings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    incident_type: Mapped[str] = mapped_column(String(32), nullable=False, default="KEY_COMPROMISED")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="CRITICAL")
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    affected_document_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    affected_document_ids: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    limitation_notice: Mapped[str] = mapped_column(Text, nullable=False)
    replacement_key_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("user_keys.id", ondelete="SET NULL"), nullable=True
    )
    redistribution_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="PENDING_REPLACEMENT_KEY"
    )
    reported_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    key = relationship("UserKey", foreign_keys=[key_id])
    replacement_key = relationship("UserKey", foreign_keys=[replacement_key_id])
    recipient = relationship("User", foreign_keys=[recipient_id])
