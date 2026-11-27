from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class DistributionManifestOut(BaseModel):
    id: str
    document_id: str
    officer_id: str
    officer_name: str
    officer_key_fingerprint: str
    manifest_json: str
    manifest_sha256: str
    officer_signature: str
    created_at: datetime


class ManifestVerifyOut(BaseModel):
    document_id: str
    manifest_id: str
    officer_key_fingerprint: str
    signature_valid: bool
    verified_at: datetime


class DecryptionReceiptCreateRequest(BaseModel):
    event_id: str = Field(min_length=8, max_length=64)
    document_id: str = Field(min_length=8, max_length=36)
    device_identifier: str = Field(min_length=3, max_length=128)
    device_sequence_no: int = Field(ge=1)
    document_sha256: str = Field(min_length=64, max_length=64)
    encrypted_sha256: str = Field(min_length=64, max_length=64)
    decryption_result: Literal["SUCCESS", "AUTH_FAILED", "HASH_MISMATCH"]
    event_timestamp: str = Field(min_length=10, max_length=64)
    recipient_signature: str = Field(min_length=64, max_length=128)


class DecryptionReceiptOut(BaseModel):
    id: str
    event_id: str
    document_id: str
    recipient_id: str
    device_id: str
    device_sequence_no: int
    decryption_result: str
    signature_verified: bool
    verification_status: str
    event_timestamp: datetime
    received_at: datetime


class ReceiptSyncBatchRequest(BaseModel):
    receipts: list[DecryptionReceiptCreateRequest] = Field(min_length=1, max_length=100)


class ReceiptSyncItemResult(BaseModel):
    event_id: str
    device_sequence_no: int
    status: Literal["SYNCED_VERIFIED", "ALREADY_SYNCED", "REJECTED"]
    verification_status: str
    conflict_reason: str | None = None
    server_received_at: datetime | None = None


class ReceiptSyncBatchResponse(BaseModel):
    synced_count: int
    already_synced_count: int
    rejected_count: int
    server_time: datetime
    results: list[ReceiptSyncItemResult]


class RecipientSyncStatusOut(BaseModel):
    recipient_id: str
    recipient_code: str
    recipient_status: str
    device_identifier: str | None
    device_active: bool
    max_device_sequence_no: int
    server_time: datetime


class CryptographicActivityItemOut(BaseModel):
    id: str
    event_id: str
    document_id: str
    document_code: str
    document_title: str
    recipient_id: str
    recipient_code: str
    recipient_name: str
    device_id: str
    device_identifier: str
    device_name: str
    device_platform: str
    device_sequence_no: int
    decryption_result: str
    signature_verified: bool
    verification_status: str
    signer_key_fingerprint: str
    event_timestamp: datetime
    received_at: datetime
