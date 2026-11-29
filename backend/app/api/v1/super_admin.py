from fastapi import APIRouter, Depends, Query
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
    get_super_admin_overview,
    list_admin_login_history,
    list_super_admin_organizations,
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
