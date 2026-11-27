from datetime import datetime, timedelta, timezone
import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import (
    create_access_token,
    hash_password,
    verify_enrollment_token,
    verify_password,
)
from app.models.user import RecipientDevice, User, UserKey, UserSession
from app.schemas.auth import (
    AdminLoginRequest,
    AuthenticatedUserOut,
    RecipientEnrollRequest,
    RecipientLoginRequest,
    TokenResponse,
)
from app.services.audit_service import record_activity
from app.services.crypto_service import generate_recipient_identity_keys


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_initial_admin(
    db: Session,
    *,
    username: str,
    password: str,
    full_name: str = "Main Officer",
    email: str | None = None,
) -> User | None:
    """Create the initial ADMIN (Main Officer) if no ADMIN account exists yet."""
    existing_admin = db.scalar(select(User).where(User.role == "ADMIN").limit(1))
    if existing_admin is not None:
        return None

    admin = User(
        username=username.strip(),
        email=email.strip() if email else None,
        full_name=full_name.strip(),
        role="ADMIN",
        status="ACTIVE",
        password_hash=hash_password(password),
    )
    db.add(admin)
    db.flush()

    admin_keys = generate_recipient_identity_keys()
    db.add(
        UserKey(
            user_id=admin.id,
            signing_public_key=admin_keys.signing_public_key,
            encryption_public_key=admin_keys.encryption_public_key,
            encrypted_private_keys=admin_keys.encrypted_private_keys,
            key_fingerprint=admin_keys.key_fingerprint,
            is_pop_verified=True,
            is_active=True,
        )
    )

    record_activity(
        db,
        action="ADMIN_BOOTSTRAPPED",
        actor_id=admin.id,
        target_user_id=admin.id,
        details={"username": admin.username, "key_fingerprint": admin_keys.key_fingerprint},
    )
    db.commit()
    db.refresh(admin)
    return admin


def _issue_session_token(db: Session, user: User) -> TokenResponse:
    session_id = str(uuid.uuid4())
    expires_at = _utc_now() + timedelta(minutes=settings.access_token_expire_minutes)
    session = UserSession(
        id=session_id,
        user_id=user.id,
        role=user.role,
        expires_at=expires_at,
    )
    user.last_login_at = _utc_now()
    db.add(session)
    token, token_exp = create_access_token(
        user_id=user.id,
        role=user.role,
        session_id=session_id,
    )
    db.commit()
    db.refresh(user)
    return TokenResponse(
        access_token=token,
        expires_at=token_exp,
        user=AuthenticatedUserOut.model_validate(user),
    )


def authenticate_admin(db: Session, payload: AdminLoginRequest) -> TokenResponse:
    """Authenticate a Main Officer (ADMIN) account."""
    user = db.scalar(select(User).where(User.username == payload.username.strip()))
    if user is None or user.role != "ADMIN" or not verify_password(payload.password, user.password_hash):
        record_activity(
            db,
            action="ADMIN_LOGIN_FAILED",
            actor_id=user.id if user else None,
            details={"username": payload.username.strip()},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Main Officer credentials.",
        )

    if user.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator account is not active.",
        )

    record_activity(
        db,
        action="ADMIN_LOGIN_SUCCESS",
        actor_id=user.id,
        target_user_id=user.id,
        details={"username": user.username},
    )
    return _issue_session_token(db, user)


def _upsert_recipient_device(
    db: Session,
    *,
    user: User,
    device_identifier: str | None,
    device_name: str | None,
    platform: str,
) -> None:
    if not device_identifier:
        return
    ident = device_identifier.strip()
    existing = db.scalar(
        select(RecipientDevice).where(
            RecipientDevice.user_id == user.id,
            RecipientDevice.device_identifier == ident,
        )
    )
    now = _utc_now()
    if existing is not None:
        if not existing.is_active or existing.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This device has been revoked.",
            )
        existing.last_seen_at = now
        if device_name:
            existing.device_name = device_name.strip()
    else:
        device = RecipientDevice(
            user_id=user.id,
            device_identifier=ident,
            device_name=(device_name or f"{platform} Client").strip(),
            platform=platform,
            is_active=True,
            last_seen_at=now,
        )
        db.add(device)
        record_activity(
            db,
            action="DEVICE_REGISTERED",
            actor_id=user.id,
            target_user_id=user.id,
            details={"device_identifier": ident, "platform": platform},
        )


def enroll_recipient(db: Session, payload: RecipientEnrollRequest) -> TokenResponse:
    """Complete first-time recipient enrollment using temporary credentials."""
    code = payload.recipient_id.strip().upper()
    user = db.scalar(select(User).where(User.recipient_code == code, User.role == "RECIPIENT"))
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Recipient ID or temporary credential.",
        )

    if user.status != "PENDING_ENROLLMENT":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Recipient account cannot be enrolled in status '{user.status}'.",
        )

    if user.enrollment_expires_at is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Enrollment credential is missing or expired.",
        )

    expires_at = user.enrollment_expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if _utc_now() > expires_at:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Temporary enrollment credential has expired.",
        )

    if not verify_enrollment_token(payload.temporary_credential, user.enrollment_token_hash):
        record_activity(
            db,
            action="RECIPIENT_ENROLL_FAILED",
            target_user_id=user.id,
            details={"recipient_code": code},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Recipient ID or temporary credential.",
        )

    user.password_hash = hash_password(payload.new_password)
    user.status = "ACTIVE"
    user.enrollment_token_hash = None
    user.enrollment_expires_at = None

    _upsert_recipient_device(
        db,
        user=user,
        device_identifier=payload.device_identifier,
        device_name=payload.device_name,
        platform=payload.platform,
    )

    record_activity(
        db,
        action="RECIPIENT_ENROLLED",
        actor_id=user.id,
        target_user_id=user.id,
        details={"recipient_code": code},
    )
    return _issue_session_token(db, user)


def authenticate_recipient(db: Session, payload: RecipientLoginRequest) -> TokenResponse:
    """Authenticate an enrolled Authorized Recipient account."""
    code = payload.recipient_id.strip().upper()
    user = db.scalar(select(User).where(User.recipient_code == code, User.role == "RECIPIENT"))
    if user is None or not verify_password(payload.password, user.password_hash):
        record_activity(
            db,
            action="RECIPIENT_LOGIN_FAILED",
            target_user_id=user.id if user else None,
            details={"recipient_code": code},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Recipient ID or password.",
        )

    if user.status == "PENDING_ENROLLMENT":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recipient account requires enrollment before login.",
        )
    if user.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Recipient account is '{user.status}'.",
        )

    _upsert_recipient_device(
        db,
        user=user,
        device_identifier=payload.device_identifier,
        device_name=payload.device_name,
        platform=payload.platform,
    )

    record_activity(
        db,
        action="RECIPIENT_LOGIN_SUCCESS",
        actor_id=user.id,
        target_user_id=user.id,
        details={"recipient_code": code},
    )
    return _issue_session_token(db, user)


def revoke_session(db: Session, *, session_id: str, user_id: str) -> None:
    """Revoke an active user session on logout."""
    session = db.scalar(
        select(UserSession).where(UserSession.id == session_id, UserSession.user_id == user_id)
    )
    if session is not None and session.revoked_at is None:
        session.revoked_at = _utc_now()
        record_activity(
            db,
            action="USER_LOGOUT",
            actor_id=user_id,
            target_user_id=user_id,
            details={"session_id": session_id},
        )
        db.commit()
