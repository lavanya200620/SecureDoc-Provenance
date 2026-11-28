from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.investigation import WatermarkSummaryOut
from app.schemas.provenance import DistributionManifestOut
from app.schemas.recipient import ActivityLogOut

VerificationStatus = Literal["UNVERIFIED", "VERIFIED", "TAMPERED", "MISSING"]


class DocumentEnvelopeSummaryOut(BaseModel):
    id: str
    recipient_id: str
    recipient_code: str
    recipient_name: str
    recipient_key_fingerprint: str
    key_wrap_algorithm: str
    is_active: bool
    created_at: datetime


class DocumentOut(BaseModel):
    id: str
    document_code: str
    title: str
    document_type: str
    vessel_imo: str | None
    voyage_ref: str | None
    original_filename: str
    file_extension: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str
    uploaded_by: str
    uploader_username: str
    uploader_full_name: str
    assigned_recipient_id: str | None
    assigned_recipient_code: str | None
    assigned_recipient_name: str | None
    assigned_at: datetime | None
    last_verified_at: datetime | None
    last_verification_status: VerificationStatus
    is_encrypted: bool
    encryption_algorithm: str | None
    encryption_nonce: str | None
    encrypted_sha256_hash: str | None
    encrypted_size_bytes: int | None
    encrypted_at: datetime | None
    envelope_count: int = 0
    created_at: datetime
    updated_at: datetime


class DocumentDetailOut(BaseModel):
    document: DocumentOut
    envelopes: list[DocumentEnvelopeSummaryOut]
    distribution_manifest: DistributionManifestOut | None = None
    watermarks: list[WatermarkSummaryOut] = []
    audit_trail: list[ActivityLogOut]


class DocumentAssignRequest(BaseModel):
    recipient_id: str | None = Field(
        default=None,
        description="Recipient user UUID to assign, or null to unassign.",
    )


class DocumentEncryptDistributeRequest(BaseModel):
    recipient_ids: list[str] = Field(
        min_length=1,
        description="One or more active Recipient user UUIDs to wrap the document DEK for.",
    )


class DocumentVerificationOut(BaseModel):
    document_id: str
    document_code: str
    status: VerificationStatus
    match: bool
    expected_sha256: str
    actual_sha256: str | None
    verified_at: datetime


class RecipientDocumentSummaryOut(BaseModel):
    id: str
    document_code: str
    title: str
    document_type: str
    vessel_imo: str | None
    voyage_ref: str | None
    original_filename: str
    file_extension: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str
    is_encrypted: bool
    encryption_algorithm: str | None
    encrypted_at: datetime | None
    watermark_status: str = "UNAVAILABLE"
    watermark_algorithm: str | None = None
    watermark_id: str | None = None
    derivative_sha256: str | None = None


class RecipientKeyEnvelopeOut(BaseModel):
    id: str
    document_id: str
    recipient_id: str
    recipient_key_fingerprint: str
    key_wrap_algorithm: str
    ephemeral_public_key: str
    wrap_nonce: str
    wrapped_dek: str
    envelope_aad: str


class EncryptedDocumentPackageOut(BaseModel):
    package_version: int = 1
    document_id: str
    document_code: str
    title: str
    document_type: str
    original_filename: str
    file_extension: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str
    original_sha256_hash: str | None = None
    watermark_status: str = "UNAVAILABLE"
    encrypted_sha256_hash: str
    encryption_algorithm: str
    encryption_nonce: str
    document_aad: str
    ciphertext_b64: str
    envelope: RecipientKeyEnvelopeOut
