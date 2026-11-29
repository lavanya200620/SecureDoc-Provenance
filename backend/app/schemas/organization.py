from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

IndustryType = Literal[
    "Government",
    "Defence",
    "Healthcare",
    "Education",
    "Banking",
    "Corporate",
    "Legal",
    "Research",
    "Custom",
]


class OrganizationSettingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_name: str
    industry_type: str
    custom_industry_name: str | None
    organization_type: str | None = None
    department: str | None = None
    categories: list[str]
    setup_completed: bool
    updated_at: datetime
    industry_presets: dict[str, list[str]]


class OrganizationSettingUpdateRequest(BaseModel):
    organization_name: str = Field(min_length=2, max_length=255)
    industry_type: IndustryType
    custom_industry_name: str | None = Field(default=None, max_length=128)
    organization_type: str | None = Field(default=None, max_length=64)
    department: str | None = Field(default=None, max_length=128)
    categories: list[str] | None = Field(default=None, max_length=30)
