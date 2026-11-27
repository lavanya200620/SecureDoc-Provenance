import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class Document(Base):
    """Official maritime document metadata, SHA-256 hash, and AES-256-GCM encryption state."""

    __tablename__ = "documents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    document_code: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    document_type: Mapped[str] = mapped_column(String(64), nullable=False, default="OTHER")
    vessel_imo: Mapped[str | None] = mapped_column(String(32), nullable=True)
    voyage_ref: Mapped[str | None] = mapped_column(String(64), nullable=True)

    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_extension: Mapped[str] = mapped_column(String(16), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Server-generated UUID filename inside configured private storage directory.
    # Never exposed in API responses or logs.
    storage_filename: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)

    # Phase 4: AES-256-GCM encryption metadata (plaintext DEK is never stored)
    is_encrypted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    encryption_algorithm: Mapped[str | None] = mapped_column(String(32), nullable=True)
    encryption_nonce: Mapped[str | None] = mapped_column(String(64), nullable=True)
    document_aad: Mapped[str | None] = mapped_column(Text, nullable=True)
    encrypted_sha256_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    encrypted_size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    encrypted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    uploaded_by: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    assigned_recipient_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    last_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNVERIFIED", index=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )

    uploader = relationship("User", foreign_keys=[uploaded_by])
    assigned_recipient = relationship("User", foreign_keys=[assigned_recipient_id])
    key_envelopes: Mapped[list["DocumentKeyEnvelope"]] = relationship(
        back_populates="document", cascade="all, delete-orphan"
    )


class DocumentKeyEnvelope(Base):
    """Per-recipient wrapped DEK envelope (ephemeral X25519 + HKDF-SHA256 + AES-256-GCM)."""

    __tablename__ = "document_key_envelopes"
    __table_args__ = (
        UniqueConstraint("document_id", "recipient_id", name="uq_doc_recipient_envelope"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    key_wrap_algorithm: Mapped[str] = mapped_column(
        String(64), nullable=False, default="X25519-HKDF-SHA256-AES-256-GCM"
    )
    ephemeral_public_key: Mapped[str] = mapped_column(String(128), nullable=False)
    wrap_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    wrapped_dek: Mapped[str] = mapped_column(Text, nullable=False)
    envelope_aad: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    document: Mapped["Document"] = relationship(back_populates="key_envelopes")
    recipient = relationship("User", foreign_keys=[recipient_id])
