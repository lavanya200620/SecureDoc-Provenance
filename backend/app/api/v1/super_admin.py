from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_super_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.super_admin import (
    AdminLoginHistoryOut,
    SuperAdminOrganizationOut,
    SuperAdminOverviewOut,
)
from app.services.super_admin_service import (
    create_org_admin_account,
    get_super_admin_overview,
    list_admin_login_history,
    list_org_admins,
    list_platform_activity,
    list_super_admin_organizations,
    update_org_admin_status,
)

router = APIRouter(prefix="/super-admin", tags=["super-admin"])


@router.get("/overview", response_model=SuperAdminOverviewOut)
def super_admin_overview(
    _super_admin: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> SuperAdminOverviewOut:
    """Platform-wide overview metrics for Super Admin only."""
    return get_super_admin_overview(db)


@router.get("/organizations", response_model=list[SuperAdminOrganizationOut])
def super_admin_organizations(
    _super_admin: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> list[SuperAdminOrganizationOut]:
    """List all registered organizations and their Admins (no private document contents)."""
    return list_super_admin_organizations(db)


@router.get("/login-history", response_model=list[AdminLoginHistoryOut])
def super_admin_login_history(
    limit: int = Query(default=100, ge=1, le=500),
    _super_admin: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> list[AdminLoginHistoryOut]:
    """View Admin & Super Admin login history with backend-generated timestamps."""
    return list_admin_login_history(db, limit=limit)


class CreateOrgAdminRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    full_name: str = Field(min_length=2, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    email: str | None = Field(default=None, max_length=255)
    phone: str | None = Field(default=None, max_length=32)
    organization_id: str | None = None
    organization_name: str | None = Field(default=None, max_length=255)
    industry_type: str = "Corporate"


class UpdateOrgAdminStatusRequest(BaseModel):
    status: str


@router.get("/admins")
def super_admin_list_admins(
    _super_admin: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> list[dict]:
    """List all Organization Admin accounts across the platform."""
    return list_org_admins(db)


@router.post("/admins", status_code=status.HTTP_201_CREATED)
def super_admin_create_admin(
    payload: CreateOrgAdminRequest,
    super_admin: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Create a new Organization Admin account (and optionally a new organization)."""
    return create_org_admin_account(
        db,
        super_admin=super_admin,
        username=payload.username,
        full_name=payload.full_name,
        password=payload.password,
        email=payload.email,
        phone=payload.phone,
        organization_id=payload.organization_id,
        organization_name=payload.organization_name,
        industry_type=payload.industry_type,
    )


@router.patch("/admins/{admin_id}/status")
def super_admin_update_admin_status(
    admin_id: str,
    payload: UpdateOrgAdminStatusRequest,
    super_admin: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Activate or deactivate an Organization Admin account."""
    return update_org_admin_status(
        db,
        super_admin=super_admin,
        admin_id=admin_id,
        new_status=payload.status,
    )


@router.get("/activity")
def super_admin_platform_activity(
    limit: int = Query(default=100, ge=1, le=500),
    _super_admin: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> list[dict]:
    """View platform-wide organization activity (Super Admin only)."""
    return list_platform_activity(db, limit=limit)
