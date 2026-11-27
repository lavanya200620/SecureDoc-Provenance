from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AdminLoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=8, max_length=128)


class RecipientLoginRequest(BaseModel):
    recipient_id: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    device_identifier: str | None = Field(default=None, max_length=128)
    device_name: str | None = Field(default=None, max_length=128)
    platform: Literal["WEB", "ANDROID"] = "WEB"


class RecipientEnrollRequest(BaseModel):
    recipient_id: str = Field(min_length=3, max_length=64)
    temporary_credential: str = Field(min_length=12, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)
    device_identifier: str | None = Field(default=None, max_length=128)
    device_name: str | None = Field(default=None, max_length=128)
    platform: Literal["WEB", "ANDROID"] = "WEB"


class AuthenticatedUserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    full_name: str
    email: str | None
    role: Literal["ADMIN", "RECIPIENT"]
    status: str
    recipient_code: str | None
    vessel_or_unit: str | None
    last_login_at: datetime | None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: AuthenticatedUserOut
