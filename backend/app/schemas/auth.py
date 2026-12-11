from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.validators import validate_indian_mobile
from app.schemas.organization import IndustryType


class AdminLoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=8, max_length=128)


class SuperAdminLoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=8, max_length=128)


class OrganizationRegisterRequest(BaseModel):
    organization_name: str = Field(min_length=2, max_length=255)
    industry_type: IndustryType
    custom_industry_name: str | None = Field(default=None, max_length=128)
    organization_type: str | None = Field(default=None, max_length=64)
    department: str | None = Field(default=None, max_length=128)
    admin_full_name: str = Field(min_length=2, max_length=255)
    admin_username: str = Field(min_length=3, max_length=100)
    email: str | None = Field(default=None, max_length=255)
    phone: str | None = Field(default=None, max_length=32)
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)

    @field_validator("phone")
    @classmethod
    def _validate_phone(cls, v: str | None) -> str | None:
        return validate_indian_mobile(v)


class PublicOrganizationOptionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_name: str
    industry_type: str


class RecipientLoginRequest(BaseModel):
    organization_id: str | None = Field(default=None, max_length=36)
    recipient_id: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    device_identifier: str | None = Field(default=None, max_length=128)
    device_name: str | None = Field(default=None, max_length=128)
    device_fingerprint: str | None = Field(default=None, max_length=128)
    platform: Literal["WEB", "ANDROID"] = "WEB"


class RecipientEnrollRequest(BaseModel):
    organization_id: str | None = Field(default=None, max_length=36)
    recipient_id: str = Field(min_length=3, max_length=64)
    temporary_credential: str = Field(min_length=12, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)
    device_identifier: str | None = Field(default=None, max_length=128)
    device_name: str | None = Field(default=None, max_length=128)
    device_fingerprint: str | None = Field(default=None, max_length=128)
    platform: Literal["WEB", "ANDROID"] = "WEB"


class AuthenticatedUserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    full_name: str
    email: str | None
    phone: str | None = None
    organization_id: str | None = None
    organization: str | None = None
    department: str | None = None
    designation: str | None = None
    profile_picture: str | None = None
    role: Literal["SUPER_ADMIN", "ADMIN", "RECIPIENT"]
    status: str
    recipient_code: str | None
    vessel_or_unit: str | None
    last_login_at: datetime | None


class AdminProfileUpdateRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=255)
    username: str = Field(min_length=3, max_length=100)
    email: str | None = Field(default=None, max_length=255)
    phone: str | None = Field(default=None, max_length=32)
    organization: str | None = Field(default=None, max_length=255)
    department: str | None = Field(default=None, max_length=128)
    designation: str | None = Field(default=None, max_length=128)
    profile_picture: str | None = Field(default=None, max_length=500000)

    @field_validator("phone")
    @classmethod
    def _validate_phone(cls, v: str | None) -> str | None:
        return validate_indian_mobile(v)


class RecipientProfileUpdateRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    phone: str | None = Field(default=None, max_length=32)
    department: str | None = Field(default=None, max_length=128)
    designation: str | None = Field(default=None, max_length=128)
    profile_picture: str | None = Field(default=None, max_length=500000)

    @field_validator("phone")
    @classmethod
    def _validate_phone(cls, v: str | None) -> str | None:
        return validate_indian_mobile(v)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: AuthenticatedUserOut
