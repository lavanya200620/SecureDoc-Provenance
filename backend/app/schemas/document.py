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
    category: str | None = None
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
    key_reference_id: str | None = None
    encryption_nonce: str | None
    encrypted_sha256_hash: str | None
    encrypted_size_bytes: int | None
    encrypted_at: datetime | None
    expires_at: datetime | None = None
    original_expires_at: datetime | None = None
    access_revoked: bool = False
    envelope_count: int = 0
    created_at: datetime
    updated_at: datetime


class DocumentDistributionOut(BaseModel):
    id: str
    document_id: str
    document_code: str
    document_title: str
    uploader_name: str
    organization_id: str | None
    recipient_id: str
    recipient_code: str
    recipient_name: str
    key_id: str | None
    key_version: int
    watermark_id: str | None
    original_sha256: str
    derivative_sha256: str | None
    encrypted_sha256: str | None
    encryption_algorithm: str | None
    distribution_status: str
    verification_status: str
    decryption_status: str = "PENDING"
    failure_reason: str | None = None
    distributed_at: datetime


class DocumentDetailOut(BaseModel):
    document: DocumentOut
    envelopes: list[DocumentEnvelopeSummaryOut]
    distribution_manifest: DistributionManifestOut | None = None
    watermarks: list[WatermarkSummaryOut] = []
    distributions: list[DocumentDistributionOut] = []
    audit_trail: list[ActivityLogOut]


class DocumentAssignRequest(BaseModel):
    recipient_id: str | None = Field(
        default=None,
        description="Recipient user UUID to assign, or null to unassign.",
    )


class KeySelectionMetadata(BaseModel):
    key_id: str
    key_version: int | None = None
    key_fingerprint: str | None = None


class DocumentEncryptDistributeRequest(BaseModel):
    recipient_ids: list[str] = Field(
        min_length=1,
        description="One or more active Recipient user UUIDs to wrap the document DEK for.",
    )
    key_ids: dict[str, str] | None = Field(
        default=None,
        description="Mapping of recipient_id -> specific active UserKey ID.",
    )
    key_selections: dict[str, KeySelectionMetadata] | None = Field(
        default=None,
        description="Optional explicit key ID, version, and fingerprint assertions per recipient.",
    )
    expires_at: datetime | None = Field(
        default=None,
        description="Optional timezone-aware UTC expiry timestamp for recipient access.",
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
    category: str | None = None
    vessel_imo: str | None
    voyage_ref: str | None
    original_filename: str
    file_extension: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str | None = None
    is_encrypted: bool
    encryption_algorithm: str | None = None
    encrypted_at: datetime | None
    distribution_id: str | None = None
    distribution_status: str | None = None
    distributed_at: datetime | None = None
    key_id: str | None = None
    key_code: str | None = None
    key_version: int | None = None
    expires_at: datetime | None = None
    original_expires_at: datetime | None = None
    access_revoked: bool = False
    watermark_id: str | None = None
    encrypted_size_bytes: int | None = None
    encrypted_sha256_hash: str | None = None
    permission_status: str = "NONE"
    permission_request_id: str | None = None
    permission_requested_at: datetime | None = None
    permission_decided_at: datetime | None = None


class RecipientKeyEnvelopeOut(BaseModel):
    id: str
    document_id: str
    recipient_id: str
    distribution_id: str | None = None
    key_id: str | None = None
    key_code: str | None = None
    key_version: int | None = None
    expires_at: datetime | None = None
    original_expires_at: datetime | None = None
    access_revoked: bool = False
    watermark_id: str | None = None
    encrypted_size_bytes: int | None = None
    encrypted_sha256_hash: str | None = None
    permission_status: str = "NONE"
    permission_request_id: str | None = None
    permission_requested_at: datetime | None = None
    permission_decided_at: datetime | None = None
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
    encrypted_sha256_hash: str
    encryption_algorithm: str
    encryption_nonce: str
    document_aad: str
    ciphertext_b64: str
    expires_at: datetime | None = None
    server_time_utc: datetime | None = None
    authorization_signature: str | None = None
    envelope: RecipientKeyEnvelopeOut


class EnvelopeViewerSummaryOut(BaseModel):
    recipient_id: str
    recipient_code: str
    recipient_name: str
    key_id: str | None = None
    key_version: int = 1
    recipient_key_fingerprint: str
    key_wrap_algorithm: str
    ephemeral_public_key: str
    wrap_nonce: str
    envelope_aad: str
    encrypted_file_reference: str | None = None
    file_sha256: str | None = None


class EncryptedDataViewerOut(BaseModel):
    document_id: str
    document_code: str
    title: str
    original_filename: str
    selected_recipient_id: str | None = None
    selected_recipient_code: str | None = None
    sha256_hash: str
    derivative_sha256: str | None = None
    encrypted_sha256_hash: str | None
    encryption_algorithm: str | None
    key_reference_id: str | None
    encryption_nonce: str | None
    document_aad: str | None
    gcm_auth_tag_hex: str | None = None
    gcm_auth_tag_b64: str | None = None
    integrity_verified: bool = False
    encrypted_size_bytes: int | None
    encrypted_at: datetime | None
    encryption_status: Literal["ENCRYPTED", "UNENCRYPTED"]
    ciphertext_preview_b64: str | None = None
    ciphertext_preview_hex: str | None = None
    envelopes: list[EnvelopeViewerSummaryOut] = []


class RecipientEncryptedViewerOut(BaseModel):
    document_id: str
    document_code: str
    title: str
    original_filename: str
    file_extension: str
    mime_type: str
    original_file_size_bytes: int
    encrypted_file_size_bytes: int | None
    encrypted_file_format: str = "AES-256-GCM (.enc)"
    encrypted_sha256: str | None = None
    encryption_algorithm: str | None = None
    encryption_timestamp: datetime | None = None
    encryption_nonce: str | None = None
    document_aad: str | None = None
    gcm_auth_tag_hex: str | None = None
    gcm_auth_tag_b64: str | None = None
    integrity_verified: bool = False
    is_decrypted: bool = False
    distribution_id: str | None = None
    key_id: str | None = None
    key_code: str | None = None
    key_version: int | None = None
    recipient_key_fingerprint: str | None = None
    key_wrap_algorithm: str | None = None
    envelope_aad: str | None = None
    wrap_nonce: str | None = None
    ciphertext_preview_b64: str | None = None
    ciphertext_preview_hex: str | None = None


class WatermarkAssignmentOut(BaseModel):
    id: str
    watermark_id: str
    document_id: str
    document_code: str
    document_title: str
    recipient_id: str
    recipient_code: str
    recipient_name: str
    watermark_status: str
    verification_status: str
    algorithm: str
    original_sha256: str
    derivative_sha256: str
    derivative_encrypted_sha256: str | None
    file_reference: str
    watermark_details: str | None
    created_at: datetime


class CategoryCountOut(BaseModel):
    category: str
    count: int


class StatusCountOut(BaseModel):
    status: str
    count: int


class AdminDashboardStatsOut(BaseModel):
    total_documents: int
    encrypted_documents: int
    unencrypted_documents: int
    verified_documents: int
    unverified_documents: int
    tampered_documents: int
    total_recipients: int
    active_recipients: int
    total_watermarks: int
    embedded_watermarks: int
    total_receipts: int
    total_ledger_blocks: int
    total_investigations: int
    matched_investigations: int
    documents_by_category: list[CategoryCountOut]
    documents_by_status: list[StatusCountOut]


class RecipientDashboardStatsOut(BaseModel):
    assigned_documents: int
    encrypted_documents: int
    verified_documents: int
    decryption_receipts: int
    active_devices: int
