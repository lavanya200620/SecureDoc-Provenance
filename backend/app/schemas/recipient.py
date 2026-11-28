from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class RecipientCreateRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    recipient_id: str | None = Field(default=None, min_length=4, max_length=64)
    vessel_or_unit: str | None = Field(default=None, max_length=128)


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
    signing_public_key: str
    encryption_public_key: str
    key_fingerprint: str
    device_id: str | None = None
    is_pop_verified: bool = False
    is_active: bool
    revoked_at: datetime | None
    created_at: datetime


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
    vessel_or_unit: str | None
    status: str
    last_login_at: datetime | None
    created_at: datetime
    public_keys: list[PublicKeyOut]
    devices: list[DeviceOut]


class RecipientActivityResponse(BaseModel):
    decryption_history: list[dict[str, Any]]
    account_activity: list[ActivityLogOut]
