from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_auth_context, require_admin, require_recipient
from app.core.rate_limit import auth_rate_limiter
from app.db.session import get_db
from app.models.organization import OrganizationSetting
from app.models.user import User
from app.schemas.auth import (
    AdminLoginRequest,
    AdminProfileUpdateRequest,
    AuthenticatedUserOut,
    OrganizationRegisterRequest,
    PasswordChangeRequest,
    PublicOrganizationOptionOut,
    RecipientEnrollRequest,
    RecipientLoginRequest,
    RecipientProfileUpdateRequest,
    SuperAdminLoginRequest,
    TokenResponse,
)
from app.services.auth_service import (
    authenticate_admin,
    authenticate_recipient,
    authenticate_super_admin,
    change_user_password,
    enroll_recipient,
    register_organization,
    revoke_session,
    update_admin_profile,
    update_recipient_profile,
)

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.get("/organizations", response_model=list[PublicOrganizationOptionOut])
def list_public_organizations(db: Session = Depends(get_db)) -> list[PublicOrganizationOptionOut]:
    """Return registered organizations for the Recipient Login organization selector."""
    orgs = db.scalars(
        select(OrganizationSetting).order_by(OrganizationSetting.organization_name.asc())
    ).all()
    return [PublicOrganizationOptionOut.model_validate(o) for o in orgs]


@router.post("/admin/login", response_model=TokenResponse)
def admin_login(
    payload: AdminLoginRequest, request: Request, db: Session = Depends(get_db)
) -> TokenResponse:
    """Existing Organization Admin authentication endpoint."""
    auth_rate_limiter.check(request, scope="admin_login")
    return authenticate_admin(db, payload)


@router.post(
    "/organization/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
)
def organization_register(
    payload: OrganizationRegisterRequest, request: Request, db: Session = Depends(get_db)
) -> TokenResponse:
    """Create a new Organization and its first Organization Admin account."""
    auth_rate_limiter.check(request, scope="org_register")
    return register_organization(db, payload)


@router.post("/super-admin/login", response_model=TokenResponse)
def super_admin_login(
    payload: SuperAdminLoginRequest, request: Request, db: Session = Depends(get_db)
) -> TokenResponse:
    """Permanent Platform Super Admin authentication endpoint."""
    auth_rate_limiter.check(request, scope="super_admin_login")
    return authenticate_super_admin(db, payload)


@router.post("/recipient/login", response_model=TokenResponse)
def recipient_login(
    payload: RecipientLoginRequest, request: Request, db: Session = Depends(get_db)
) -> TokenResponse:
    """Authorized Recipient authentication endpoint."""
    auth_rate_limiter.check(request, scope="recipient_login")
    return authenticate_recipient(db, payload)


@router.post("/recipient/enroll", response_model=TokenResponse)
def recipient_enroll(
    payload: RecipientEnrollRequest, request: Request, db: Session = Depends(get_db)
) -> TokenResponse:
    """Complete one-time recipient enrollment using temporary credentials."""
    auth_rate_limiter.check(request, scope="recipient_enroll")
    return enroll_recipient(db, payload)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> None:
    """Revoke the caller's active session token."""
    revoke_session(db, session_id=auth.session_id, user_id=auth.user.id)


@router.get("/me", response_model=AuthenticatedUserOut)
def get_me(auth: AuthContext = Depends(get_auth_context)) -> AuthenticatedUserOut:
    """Return the authenticated user's safe profile fields."""
    return AuthenticatedUserOut.model_validate(auth.user)


@router.patch("/admin/profile", response_model=AuthenticatedUserOut)
def patch_admin_profile(
    payload: AdminProfileUpdateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AuthenticatedUserOut:
    """Update authenticated Admin profile details."""
    return update_admin_profile(db, user=admin_user, payload=payload)


@router.patch("/recipient/profile", response_model=AuthenticatedUserOut)
def patch_recipient_profile(
    payload: RecipientProfileUpdateRequest,
    recipient_user: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> AuthenticatedUserOut:
    """Update authenticated Recipient personal details (cannot change ID or permissions)."""
    return update_recipient_profile(db, user=recipient_user, payload=payload)


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT)
def post_change_password(
    payload: PasswordChangeRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> None:
    """Change password after verifying current password (restricted to Admin / Super Admin)."""
    if auth.user.role == "RECIPIENT":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recipients cannot change passwords directly. Contact your Organization Admin.",
        )
    change_user_password(db, user=auth.user, payload=payload)
