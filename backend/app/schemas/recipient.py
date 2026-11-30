from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.validators import validate_indian_mobile


class RecipientCreateRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    recipient_id: str | None = Field(default=None, min_length=3, max_length=64)
    phone: str | None = Field(default=None, max_length=32)
    department: str | None = Field(default=None, max_length=128)
    designation: str | None = Field(default=None, max_length=128)
    vessel_or_unit: str | None = Field(default=None, max_length=128)
    initial_password: str | None = Field(default=None, min_length=8, max_length=128)
    status: Literal["ACTIVE", "INACTIVE", "PENDING_ENROLLMENT"] | None = None

    @field_validator("phone")
    @classmethod
    def _validate_phone(cls, v: str | None) -> str | None:
        return validate_indian_mobile(v)


class RecipientUpdateRequest(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    phone: str | None = Field(default=None, max_length=32)
    department: str | None = Field(default=None, max_length=128)
    designation: str | None = Field(default=None, max_length=128)
    vessel_or_unit: str | None = Field(default=None, max_length=128)

    @field_validator("phone")
    @classmethod
    def _validate_phone(cls, v: str | None) -> str | None:
        return validate_indian_mobile(v)


class RecipientResetPasswordRequest(BaseModel):
    new_password: str = Field(min_length=8, max_length=128)


class RecipientStatusUpdateRequest(BaseModel):
    status: Literal["ACTIVE", "INACTIVE", "REVOKED"]


class DeviceRegisterRequest(BaseModel):
    device_identifier: str = Field(min_length=3, max_length=128)
    device_name: str = Field(min_length=2, max_length=128)
    platform: Literal["WEB", "ANDROID"] = "WEB"


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    device_identifier: str
    device_name: str
    platform: str
    is_active: bool
    last_seen_at: datetime
    revoked_at: datetime | None
    created_at: datetime


class PublicKeyRegisterRequest(BaseModel):
    signing_public_key: str = Field(min_length=32, max_length=128)
    encryption_public_key: str = Field(min_length=32, max_length=128)
    device_identifier: str | None = Field(default=None, min_length=3, max_length=128)
    pop_signature: str | None = Field(default=None, min_length=64, max_length=128)


class PublicKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    key_code: str | None = None
    key_type: str = "X25519+Ed25519"
    key_version: int = 1
    organization_id: str | None = None
    signing_public_key: str
    encryption_public_key: str
    key_fingerprint: str
    device_id: str | None = None
    is_pop_verified: bool = False
    verification_status: str = "PENDING"
    key_status: str = "ACTIVE"
    is_active: bool
    verified_at: datetime | None = None
    revoked_at: datetime | None
    revocation_reason: str | None = None
    assigned_document_id: str | None = None
    assigned_at: datetime | None = None
    assignment_status: str = "AVAILABLE"
    created_at: datetime


class AdminKeyManagementOut(BaseModel):
    id: str
    key_code: str
    recipient_id: str
    recipient_code: str
    recipient_name: str
    organization_id: str | None
    organization_name: str
    key_type: str
    key_version: int
    signing_public_key: str
    encryption_public_key: str
    key_fingerprint: str
    is_pop_verified: bool
    verification_status: str
    key_status: str
    is_active: bool
    verified_at: datetime | None
    retired_at: datetime | None = None
    retirement_reason: str | None = None
    revoked_at: datetime | None
    revocation_reason: str | None
    compromised_at: datetime | None = None
    compromise_reason: str | None = None
    distribution_count: int = 0
    last_distributed_at: datetime | None = None
    assigned_document_id: str | None = None
    assigned_document_code: str | None = None
    assigned_document_title: str | None = None
    assigned_at: datetime | None = None
    assignment_status: str = "AVAILABLE"
    created_at: datetime


class AdminKeyVerifyRequest(BaseModel):
    decision: Literal["VERIFIED", "REJECTED"]
    reason: str | None = Field(default=None, max_length=255)


class AdminKeyRetireRequest(BaseModel):
    reason: str = Field(default="Planned key rotation / retirement", min_length=3, max_length=255)


class AdminKeyRevokeRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=255)


class AdminKeyCompromiseRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=500)
    confirm_compromise: bool = True


class KeyDocumentMappingOut(BaseModel):
    distribution_id: str
    document_id: str
    document_code: str
    document_title: str
    recipient_id: str
    recipient_code: str
    recipient_name: str
    key_id: str
    key_code: str
    key_version: int
    key_fingerprint: str | None
    key_status: str
    distribution_status: str
    distributed_at: datetime


class KeySecurityIncidentOut(BaseModel):
    id: str
    incident_code: str
    key_id: str
    key_code: str
    key_version: int
    key_fingerprint: str
    recipient_id: str
    recipient_code: str
    recipient_name: str
    organization_id: str | None
    incident_type: str
    severity: str
    reason: str
    affected_document_count: int
    affected_document_ids: list[str]
    limitation_notice: str
    replacement_key_id: str | None
    replacement_key_code: str | None
    redistribution_status: str
    reported_at: datetime
    resolved_at: datetime | None


class RedistributeCompromisedResponse(BaseModel):
    incident_id: str
    incident_code: str
    replacement_key_id: str
    replacement_key_version: int
    redistributed_document_ids: list[str]
    skipped_document_ids: list[str]
    redistribution_status: str


class RecipientKeyDocumentOut(BaseModel):
    document_id: str
    document_code: str
    title: str
    classification: str
    distributed_at: datetime
    distribution_status: str


class RecipientKeyHistoryItemOut(BaseModel):
    id: str
    key_code: str
    key_type: str
    key_version: int
    key_fingerprint: str
    verification_status: str
    key_status: str
    is_active: bool
    is_pop_verified: bool
    created_at: datetime
    verified_at: datetime | None
    retired_at: datetime | None = None
    retirement_reason: str | None = None
    revoked_at: datetime | None
    revocation_reason: str | None
    compromised_at: datetime | None = None
    compromise_reason: str | None = None
    assigned_document_id: str | None = None
    assigned_document_code: str | None = None
    assigned_document_title: str | None = None
    assigned_at: datetime | None = None
    assignment_status: str = "AVAILABLE"
    associated_documents: list[RecipientKeyDocumentOut] = Field(default_factory=list)


class ActivityLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    actor_id: str | None
    target_user_id: str | None
    action: str
    details_json: dict[str, Any]
    created_at: datetime


class RecipientSummaryOut(BaseModel):
    id: str
    recipient_code: str
    username: str
    full_name: str
    email: str | None
    phone: str | None = None
    department: str | None = None
    designation: str | None = None
    vessel_or_unit: str | None
    status: str
    key_fingerprint: str | None
    device_count: int
    last_login_at: datetime | None
    created_at: datetime


class RecipientCreateResponse(BaseModel):
    recipient: RecipientSummaryOut
    temporary_credential: str
    enrollment_expires_at: datetime
    public_key_fingerprint: str


class RecipientDetailOut(BaseModel):
    recipient: RecipientSummaryOut
    public_keys: list[PublicKeyOut]
    devices: list[DeviceOut]
    recent_activity: list[ActivityLogOut]


class RecipientProfileOut(BaseModel):
    id: str
    recipient_code: str
    username: str
    full_name: str
    email: str | None
    phone: str | None = None
    department: str | None = None
    designation: str | None = None
    profile_picture: str | None = None
    vessel_or_unit: str | None
    status: str
    last_login_at: datetime | None
    created_at: datetime
    public_keys: list[PublicKeyOut]
    devices: list[DeviceOut]


class RecipientActivityResponse(BaseModel):
    decryption_history: list[dict[str, Any]]
    account_activity: list[ActivityLogOut]


class DecryptionAttemptCreateRequest(BaseModel):
    document_id: str
    distribution_id: str | None = None
    key_id: str | None = None
    key_version: int | None = None
    event_type: Literal[
        "DOCUMENT_DECRYPTION_SUCCESS",
        "DOCUMENT_DECRYPTION_FAILED",
        "WRONG_KEY_REJECTED",
        "CIPHERTEXT_INTEGRITY_FAILED",
        "AUTHENTICATION_TAG_FAILED",
    ]
    result: Literal["SUCCESS", "FAILED"]
    failure_category: str | None = Field(default=None, max_length=128)
    ciphertext_integrity_verified: bool = False
    authentication_verified: bool = False
    detail: str | None = Field(default=None, max_length=500)
