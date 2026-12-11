from dataclasses import dataclass
from datetime import datetime, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import decode_access_token
from app.db.session import get_db
from app.models.user import User, UserSession

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthContext:
    user: User
    session_id: str


def get_auth_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> AuthContext:
    """Validate Bearer JWT, verify active server session, and load active User."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
        )

    try:
        claims = decode_access_token(credentials.credentials)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        ) from exc

    user_id = claims.get("sub")
    session_id = claims.get("jti")
    role = claims.get("role")
    if not user_id or not session_id or not role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication token.",
        )

    session = db.scalar(
        select(UserSession).where(UserSession.id == session_id, UserSession.user_id == user_id)
    )
    if session is None or session.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked.",
        )

    expires_at = session.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) > expires_at:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired.",
        )

    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or user.status != "ACTIVE" or user.role != role:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive or unauthorized.",
        )

    return AuthContext(user=user, session_id=session_id)


def require_admin(auth: AuthContext = Depends(get_auth_context)) -> User:
    """Enforce Organization Admin (ADMIN) role on protected endpoints."""
    if auth.user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization Admin (ADMIN) privileges required.",
        )
    return auth.user


def require_super_admin(auth: AuthContext = Depends(get_auth_context)) -> User:
    """Enforce Platform Super Admin (SUPER_ADMIN) role on protected endpoints."""
    if auth.user.role != "SUPER_ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Super Admin privileges required.",
        )
    return auth.user


def require_admin_or_super_admin(auth: AuthContext = Depends(get_auth_context)) -> User:
    """Enforce Organization Admin (ADMIN) or Super Admin (SUPER_ADMIN) role."""
    if auth.user.role not in ("ADMIN", "SUPER_ADMIN"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin or Super Admin privileges required.",
        )
    return auth.user


def require_recipient(auth: AuthContext = Depends(get_auth_context)) -> User:
    """Enforce Authorized Recipient (RECIPIENT) role on protected endpoints."""
    if auth.user.role != "RECIPIENT":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authorized Recipient (RECIPIENT) privileges required.",
        )
    return auth.user
