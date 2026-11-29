from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.organization import (
    OrganizationSettingOut,
    OrganizationSettingUpdateRequest,
)
from app.services.organization_service import (
    get_or_create_organization_settings,
    update_organization_settings,
)

router = APIRouter(prefix="/admin/organization", tags=["admin-organization"])


@router.get("", response_model=OrganizationSettingOut)
def admin_get_organization_settings(
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> OrganizationSettingOut:
    """Get current organization, industry type, and industry-specific document categories."""
    return get_or_create_organization_settings(db, admin_user=admin_user)


@router.put("", response_model=OrganizationSettingOut)
def admin_update_organization_settings(
    payload: OrganizationSettingUpdateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> OrganizationSettingOut:
    """Configure organization name, industry type, and document categories."""
    return update_organization_settings(db, admin_user=admin_user, payload=payload)
