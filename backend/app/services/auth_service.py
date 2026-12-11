from datetime import datetime, timedelta, timezone
import secrets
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
from app.models.organization import OrganizationSetting
from app.models.user import AdminLoginHistory, RecipientDevice, User, UserKey, UserSession
from app.schemas.auth import (
    AdminLoginRequest,
    AdminProfileUpdateRequest,
    AuthenticatedUserOut,
    OrganizationRegisterRequest,
    PasswordChangeRequest,
    RecipientEnrollRequest,
    RecipientLoginRequest,
    RecipientProfileUpdateRequest,
    SuperAdminLoginRequest,
    TokenResponse,
)
from app.services.audit_service import record_activity
from app.services.crypto_service import generate_recipient_identity_keys
from app.services.organization_service import INDUSTRY_CATEGORY_PRESETS


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_initial_admin(
    db: Session,
    *,
    username: str,
    password: str,
    full_name: str = "System Administrator",
    email: str | None = None,
) -> User | None:
    """Create the initial ADMIN account if no ADMIN account exists yet."""
    existing_admin = db.scalar(select(User).where(User.role == "ADMIN").limit(1))
    if existing_admin is not None:
        return None

    org = db.scalar(select(OrganizationSetting).limit(1))
    if org is None:
        org = OrganizationSetting(
            organization_name="ProvenanceGuard Organization",
            industry_type="Corporate",
            categories_json=list(INDUSTRY_CATEGORY_PRESETS["Corporate"]),
            setup_completed=False,
        )
        db.add(org)
        db.flush()

    admin = User(
        username=username.strip(),
        email=email.strip() if email else None,
        full_name=full_name.strip(),
        organization_id=org.id,
        organization=org.organization_name,
        role="ADMIN",
        status="ACTIVE",
        password_hash=hash_password(password),
    )
    db.add(admin)
    db.flush()
    if org.admin_user_id is None:
        org.admin_user_id = admin.id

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


def ensure_super_admin(
    db: Session,
    *,
    username: str,
    password: str,
    full_name: str = "Platform Super Admin",
    email: str | None = None,
) -> User | None:
    """Create the permanent SUPER_ADMIN account if no SUPER_ADMIN exists yet."""
    existing = db.scalar(select(User).where(User.role == "SUPER_ADMIN").limit(1))
    if existing is not None:
        return None

    super_admin = User(
        username=username.strip(),
        email=email.strip() if email else None,
        full_name=full_name.strip(),
        role="SUPER_ADMIN",
        status="ACTIVE",
        password_hash=hash_password(password),
    )
    db.add(super_admin)
    db.flush()
    record_activity(
        db,
        action="SUPER_ADMIN_BOOTSTRAPPED",
        actor_id=super_admin.id,
        target_user_id=super_admin.id,
        details={"username": super_admin.username},
    )
    db.commit()
    db.refresh(super_admin)
    return super_admin


def _record_admin_login_history(
    db: Session,
    *,
    user: User,
    org: OrganizationSetting | None,
) -> None:
    db.add(
        AdminLoginHistory(
            login_id=f"LGN-{secrets.token_hex(4).upper()}",
            user_id=user.id,
            admin_name=user.full_name,
            username=user.username,
            role=user.role,
            organization_id=org.id if org else None,
            organization_name=org.organization_name if org else (user.organization or "Platform"),
            industry_type=org.industry_type if org else "Platform",
            login_status="SUCCESS",
            login_at=_utc_now(),
        )
    )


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
            detail="Invalid Administrator credentials.",
        )

    if user.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator account is not active.",
        )

    org: OrganizationSetting | None = None
    if user.organization_id:
        org = db.scalar(
            select(OrganizationSetting).where(OrganizationSetting.id == user.organization_id)
        )
    if org is None:
        org = db.scalar(select(OrganizationSetting).limit(1))
        if org is None:
            org = OrganizationSetting(
                organization_name=user.organization or "ProvenanceGuard Organization",
                industry_type="Corporate",
                categories_json=list(INDUSTRY_CATEGORY_PRESETS["Corporate"]),
                setup_completed=False,
                admin_user_id=user.id,
            )
            db.add(org)
            db.flush()
        user.organization_id = org.id
        if not user.organization:
            user.organization = org.organization_name

    _record_admin_login_history(db, user=user, org=org)
    record_activity(
        db,
        action="ADMIN_LOGIN_SUCCESS",
        actor_id=user.id,
        target_user_id=user.id,
        details={"username": user.username, "organization_id": org.id},
    )
    return _issue_session_token(db, user)


def authenticate_super_admin(db: Session, payload: SuperAdminLoginRequest) -> TokenResponse:
    """Authenticate the permanent Platform Super Admin account."""
    user = db.scalar(select(User).where(User.username == payload.username.strip()))
    if (
        user is None
        or user.role != "SUPER_ADMIN"
        or not verify_password(payload.password, user.password_hash)
    ):
        record_activity(
            db,
            action="SUPER_ADMIN_LOGIN_FAILED",
            actor_id=user.id if user else None,
            details={"username": payload.username.strip()},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Super Admin credentials.",
        )

    if user.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Super Admin account is not active.",
        )

    _record_admin_login_history(db, user=user, org=None)
    record_activity(
        db,
        action="SUPER_ADMIN_LOGIN_SUCCESS",
        actor_id=user.id,
        target_user_id=user.id,
        details={"username": user.username},
    )
    return _issue_session_token(db, user)


def register_organization(db: Session, payload: OrganizationRegisterRequest) -> TokenResponse:
    """Register a new Organization and its first Organization Admin in one atomic transaction."""
    if payload.password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password and confirmation password do not match.",
        )

    if payload.industry_type == "Custom" and not (payload.custom_industry_name or "").strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a custom industry name when selecting Custom.",
        )

    clean_username = payload.admin_username.strip()
    if clean_username.lower() in {"super_admin", "superadmin"} or clean_username.lower() == settings.super_admin_username.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reserved username cannot be registered.",
        )

    if db.scalar(select(User.id).where(User.username == clean_username)) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{clean_username}' is already taken.",
        )

    clean_email = payload.email.strip().lower() if payload.email and payload.email.strip() else None
    if clean_email and db.scalar(select(User.id).where(User.email == clean_email)) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    org_name = payload.organization_name.strip()
    categories = list(
        INDUSTRY_CATEGORY_PRESETS.get(payload.industry_type, INDUSTRY_CATEGORY_PRESETS["Corporate"])
    )

    org = OrganizationSetting(
        organization_name=org_name,
        industry_type=payload.industry_type,
        custom_industry_name=(
            payload.custom_industry_name.strip()
            if payload.industry_type == "Custom" and payload.custom_industry_name
            else None
        ),
        organization_type=(
            payload.organization_type.strip()
            if payload.organization_type and payload.organization_type.strip()
            else None
        ),
        department=(
            payload.department.strip() if payload.department and payload.department.strip() else None
        ),
        categories_json=categories,
        setup_completed=True,
    )
    db.add(org)
    db.flush()

    admin = User(
        username=clean_username,
        email=clean_email,
        full_name=payload.admin_full_name.strip(),
        phone=payload.phone.strip() if payload.phone and payload.phone.strip() else None,
        organization_id=org.id,
        organization=org_name,
        department=org.department,
        designation="Organization Admin",
        role="ADMIN",
        status="ACTIVE",
        password_hash=hash_password(payload.password),
    )
    db.add(admin)
    db.flush()

    org.admin_user_id = admin.id
    org.updated_by = admin.id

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

    _record_admin_login_history(db, user=admin, org=org)
    record_activity(
        db,
        action="ORGANIZATION_REGISTERED",
        actor_id=admin.id,
        target_user_id=admin.id,
        details={
            "organization_id": org.id,
            "organization_name": org_name,
            "industry_type": org.industry_type,
            "username": admin.username,
        },
    )
    return _issue_session_token(db, admin)


def _upsert_recipient_device(
    db: Session,
    *,
    user: User,
    device_identifier: str | None,
    device_name: str | None,
    platform: str,
    device_fingerprint: str | None = None,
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
        if device_fingerprint:
            existing.device_fingerprint = device_fingerprint.strip()[:128]
    else:
        device = RecipientDevice(
            user_id=user.id,
            device_identifier=ident,
            device_name=(device_name or f"{platform} Client").strip(),
            platform=platform,
            device_fingerprint=device_fingerprint.strip()[:128] if device_fingerprint else None,
            is_active=True,
            last_seen_at=now,
        )
        db.add(device)
        record_activity(
            db,
            action="DEVICE_REGISTERED",
            actor_id=user.id,
            target_user_id=user.id,
            details={
                "device_identifier": ident,
                "platform": platform,
                "device_fingerprint": device_fingerprint,
            },
        )


def _find_recipient_for_auth(
    db: Session, *, recipient_code: str, organization_id: str | None
) -> User | None:
    if organization_id and organization_id.strip():
        return db.scalar(
            select(User).where(
                User.organization_id == organization_id.strip(),
                User.recipient_code == recipient_code,
                User.role == "RECIPIENT",
            )
        )
    matches = db.scalars(
        select(User).where(User.recipient_code == recipient_code, User.role == "RECIPIENT")
    ).all()
    if len(matches) > 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Multiple organizations use this Recipient ID. Please select your organization.",
        )
    return matches[0] if matches else None


def enroll_recipient(db: Session, payload: RecipientEnrollRequest) -> TokenResponse:
    """Complete first-time recipient enrollment using temporary credentials."""
    code = payload.recipient_id.strip().upper()
    user = _find_recipient_for_auth(
        db, recipient_code=code, organization_id=payload.organization_id
    )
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
        device_fingerprint=payload.device_fingerprint,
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
    user = _find_recipient_for_auth(
        db, recipient_code=code, organization_id=payload.organization_id
    )
    if user is None:
        record_activity(
            db,
            action="RECIPIENT_LOGIN_FAILED",
            target_user_id=None,
            details={"recipient_code": code, "organization_id": payload.organization_id, "reason": "NOT_FOUND"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Recipient account not found for this organization. Please contact your Organization Admin.",
        )

    if not verify_password(payload.password, user.password_hash):
        record_activity(
            db,
            action="RECIPIENT_LOGIN_FAILED",
            target_user_id=user.id,
            details={"recipient_code": code, "organization_id": payload.organization_id, "reason": "INVALID_PASSWORD"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Recipient ID or password. Please verify your credentials or contact your Organization Admin.",
        )

    if user.status == "PENDING_ENROLLMENT":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recipient account is not yet activated. Please contact your Organization Admin to set or reset your password.",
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
        device_fingerprint=payload.device_fingerprint,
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


def _validate_profile_picture(picture: str | None) -> str | None:
    if picture is None:
        return None
    val = picture.strip()
    if not val:
        return None
    if not (
        val.startswith("data:image/png;base64,")
        or val.startswith("data:image/jpeg;base64,")
        or val.startswith("data:image/webp;base64,")
        or val.startswith("https://")
        or val.startswith("http://")
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Profile picture must be a valid PNG/JPEG/WEBP data URL or HTTP(S) URL.",
        )
    return val


def update_admin_profile(
    db: Session, *, user: User, payload: AdminProfileUpdateRequest
) -> AuthenticatedUserOut:
    """Update Admin profile details in the database."""
    new_username = payload.username.strip()
    if new_username != user.username:
        existing_u = db.scalar(
            select(User.id).where(User.username == new_username, User.id != user.id)
        )
        if existing_u is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username is already taken.",
            )
        user.username = new_username

    new_email = payload.email.strip().lower() if payload.email and payload.email.strip() else None
    if new_email != user.email and new_email is not None:
        existing_e = db.scalar(select(User.id).where(User.email == new_email, User.id != user.id))
        if existing_e is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email is already in use.",
            )
    user.email = new_email
    user.full_name = payload.full_name.strip()
    user.phone = payload.phone.strip() if payload.phone and payload.phone.strip() else None
    user.organization = (
        payload.organization.strip() if payload.organization and payload.organization.strip() else None
    )
    user.department = (
        payload.department.strip() if payload.department and payload.department.strip() else None
    )
    user.designation = (
        payload.designation.strip() if payload.designation and payload.designation.strip() else None
    )
    if payload.profile_picture is not None:
        user.profile_picture = _validate_profile_picture(payload.profile_picture)

    record_activity(
        db,
        action="ADMIN_PROFILE_UPDATED",
        actor_id=user.id,
        target_user_id=user.id,
        details={"username": user.username},
    )
    db.commit()
    db.refresh(user)
    return AuthenticatedUserOut.model_validate(user)


def update_recipient_profile(
    db: Session, *, user: User, payload: RecipientProfileUpdateRequest
) -> AuthenticatedUserOut:
    """Update Recipient personal details (recipients cannot change ID, role, or permissions)."""
    new_email = payload.email.strip().lower() if payload.email and payload.email.strip() else None
    if new_email != user.email and new_email is not None:
        existing_e = db.scalar(select(User.id).where(User.email == new_email, User.id != user.id))
        if existing_e is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email is already in use.",
            )
    user.email = new_email
    user.full_name = payload.full_name.strip()
    user.phone = payload.phone.strip() if payload.phone and payload.phone.strip() else None
    dept = payload.department.strip() if payload.department and payload.department.strip() else None
    user.department = dept
    if dept is not None:
        user.vessel_or_unit = dept
    user.designation = (
        payload.designation.strip() if payload.designation and payload.designation.strip() else None
    )
    if payload.profile_picture is not None:
        user.profile_picture = _validate_profile_picture(payload.profile_picture)

    record_activity(
        db,
        action="RECIPIENT_PROFILE_UPDATED",
        actor_id=user.id,
        target_user_id=user.id,
        details={"recipient_code": user.recipient_code},
    )
    db.commit()
    db.refresh(user)
    return AuthenticatedUserOut.model_validate(user)


def change_user_password(
    db: Session, *, user: User, payload: PasswordChangeRequest
) -> None:
    """Verify current password and update to a new hashed password."""
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect.",
        )
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from current password.",
        )
    user.password_hash = hash_password(payload.new_password)
    record_activity(
        db,
        action="PASSWORD_CHANGED",
        actor_id=user.id,
        target_user_id=user.id,
        details={"role": user.role},
    )
    db.commit()
