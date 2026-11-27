from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_auth_context
from app.core.rate_limit import auth_rate_limiter
from app.db.session import get_db
from app.schemas.auth import (
    AdminLoginRequest,
    AuthenticatedUserOut,
    RecipientEnrollRequest,
    RecipientLoginRequest,
    TokenResponse,
)
from app.services.auth_service import (
    authenticate_admin,
    authenticate_recipient,
    enroll_recipient,
    revoke_session,
)

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/admin/login", response_model=TokenResponse)
def admin_login(
    payload: AdminLoginRequest, request: Request, db: Session = Depends(get_db)
) -> TokenResponse:
    """Main Officer (ADMIN) authentication endpoint."""
    auth_rate_limiter.check(request, scope="admin_login")
    return authenticate_admin(db, payload)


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
