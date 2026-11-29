from datetime import datetime
from pydantic import BaseModel


class SuperAdminIndustryCount(BaseModel):
    industry_type: str
    count: int


class SuperAdminOverviewOut(BaseModel):
    total_organizations: int
    total_org_admins: int
    total_successful_logins: int
    total_documents_protected: int
    total_recipients_enrolled: int
    total_ledger_blocks: int
    industry_breakdown: list[SuperAdminIndustryCount]


class SuperAdminOrganizationOut(BaseModel):
    id: str
    organization_name: str
    industry_type: str
    custom_industry_name: str | None
    organization_type: str | None
    department: str | None
    setup_completed: bool
    admin_name: str
    admin_username: str
    admin_email: str | None
    admin_phone: str | None
    document_count: int
    recipient_count: int
    created_at: datetime


class AdminLoginHistoryOut(BaseModel):
    id: str
    login_id: str
    admin_name: str
    username: str
    role: str
    organization_name: str | None
    industry_type: str | None
    login_status: str
    login_at: datetime
