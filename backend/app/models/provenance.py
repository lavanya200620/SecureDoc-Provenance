import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class DocumentDistributionManifest(Base):
    """Officer-signed Ed25519 manifest attesting document encryption & authorized recipients."""

    __tablename__ = "document_distribution_manifests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    officer_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    officer_key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    officer_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    document = relationship("Document")
    officer = relationship("User", foreign_keys=[officer_id])


class DecryptionReceipt(Base):
    """Recipient-signed Ed25519 cryptographic evidence of local decryption & verification."""

    __tablename__ = "decryption_receipts"
    __table_args__ = (
        UniqueConstraint("event_id", name="uq_receipt_event_id"),
        UniqueConstraint("recipient_id", "device_id", "device_sequence_no", name="uq_receipt_device_seq"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    event_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("recipient_devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    document_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    decryption_result: Mapped[str] = mapped_column(String(32), nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    canonical_payload: Mapped[str] = mapped_column(Text, nullable=False)
    recipient_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    signer_key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="VERIFIED")
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    document = relationship("Document")
    recipient = relationship("User", foreign_keys=[recipient_id])
    device = relationship("RecipientDevice", foreign_keys=[device_id])


class DocumentWatermark(Base):
    """Recipient-specific forensic watermark metadata and encrypted derivative reference."""

    __tablename__ = "document_watermarks"
    __table_args__ = (
        UniqueConstraint("document_id", "recipient_id", name="uq_doc_recipient_watermark"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    watermark_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    manifest_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("document_distribution_manifests.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    watermark_status: Mapped[str] = mapped_column(String(32), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    algorithm_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    original_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    derivative_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    # Recipient-specific encrypted derivative blob (never exposed in APIs)
    derivative_storage_filename: Mapped[str | None] = mapped_column(String(128), nullable=True)
    derivative_encryption_nonce: Mapped[str | None] = mapped_column(String(64), nullable=True)
    derivative_document_aad: Mapped[str | None] = mapped_column(Text, nullable=True)
    derivative_encrypted_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    opaque_token: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    perceptual_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    line_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    watermark_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="VERIFIED"
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    document = relationship("Document")
    recipient = relationship("User", foreign_keys=[recipient_id])
    manifest = relationship("DocumentDistributionManifest", foreign_keys=[manifest_id])
    line_watermarks: Mapped[list["DocumentLineWatermark"]] = relationship(
        back_populates="watermark_record", cascade="all, delete-orphan"
    )


class DocumentLineWatermark(Base):
    """Server-side mapping for per-line authenticated PGW4 watermark identifiers."""

    __tablename__ = "document_line_watermarks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    watermark_record_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("document_watermarks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    distribution_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    page_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    line_index: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    line_watermark_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    line_opaque_token: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    line_token_tag: Mapped[str] = mapped_column(String(64), nullable=False)
    line_content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    band_bbox_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    watermark_record = relationship("DocumentWatermark", back_populates="line_watermarks")
    document = relationship("Document")
    recipient = relationship("User", foreign_keys=[recipient_id])


class LeakInvestigation(Base):
    """Admin-only forensic leak investigation record."""

    __tablename__ = "leak_investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_code: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    investigator_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    organization_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("organization_settings.id", ondelete="SET NULL", use_alter=True, name="fk_inv_org_id"),
        nullable=True,
        index=True,
    )
    suspected_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_extension: Mapped[str] = mapped_column(String(16), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    suspected_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    extracted_watermark_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    matched_document_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="SET NULL"), nullable=True
    )
    matched_recipient_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    matched_manifest_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("document_distribution_manifests.id", ondelete="SET NULL"),
        nullable=True,
    )
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    investigator = relationship("User", foreign_keys=[investigator_id])
    matched_document = relationship("Document", foreign_keys=[matched_document_id])
    matched_recipient = relationship("User", foreign_keys=[matched_recipient_id])
    matched_manifest = relationship(
        "DocumentDistributionManifest", foreign_keys=[matched_manifest_id]
    )


class VerificationReport(Base):
    """Persisted comprehensive document verification & cryptographic evidence report."""

    __tablename__ = "verification_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    report_code: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    report_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    generated_by: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    overall_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    evidence_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    report_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    document = relationship("Document")
    generator = relationship("User", foreign_keys=[generated_by])


class ProvenanceLedgerBlock(Base):
    """Append-only, SHA-256 hash-chained provenance ledger block."""

    __tablename__ = "provenance_ledger_blocks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    sequence_no: Mapped[int] = mapped_column(Integer, unique=True, nullable=False, index=True)
    event_timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    document_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event_ref: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    block_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class DecryptionActivityEvent(Base):
    """Comprehensive Admin-auditable decryption & key tracking log (online + offline, success + failure)."""

    __tablename__ = "decryption_activity"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    receipt_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("decryption_receipts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    organization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("organization_settings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    recipient_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    recipient_code: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    recipient_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    document_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    document_code: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    document_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    key_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("user_keys.id", ondelete="SET NULL"), nullable=True, index=True
    )
    key_code: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    key_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    key_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    device_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    encryption_algorithm: Mapped[str] = mapped_column(
        String(64), nullable=False, default="AES-256-GCM"
    )
    decryption_result: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    failure_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    plaintext_sha256_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    receipt_signature_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ledger_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_offline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    decrypted_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    synced_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DocumentExpiryExtension(Base):
    """Signed & audited per-document expiry extension history."""

    __tablename__ = "document_expiry_extensions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("organization_settings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    admin_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    original_expiry: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    previous_expiry: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    new_expiry: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    audit_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class DownloadActivityEvent(Base):
    """Tracks encrypted and decrypted document downloads across Admin and Recipients."""

    __tablename__ = "download_activity"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    organization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("organization_settings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_role: Mapped[str] = mapped_column(String(32), nullable=False)
    recipient_code: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    document_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    document_code: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    document_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    download_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # ENCRYPTED | DECRYPTED | REPORT_PDF
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_extension: Mapped[str] = mapped_column(String(32), nullable=False)
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    storage_location: Mapped[str | None] = mapped_column(String(255), nullable=True)
    save_status: Mapped[str] = mapped_column(String(24), nullable=False, default="SUCCESS", index=True)
    error_detail: Mapped[str | None] = mapped_column(String(512), nullable=True)
    recipient_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    watermark_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    offline_event_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    downloaded_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class DocumentAccessRequest(Base):
    """Per-document, per-recipient Admin approval workflow prior to decryption."""

    __tablename__ = "document_access_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    organization_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("organization_settings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="PENDING", index=True
    )  # PENDING | APPROVED | REJECTED | REVOKED | EXPIRED
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    decided_by_admin_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    authorization_signature: Mapped[str | None] = mapped_column(String(128), nullable=True)
