from datetime import datetime, timedelta, timezone
import json
import secrets
import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import generate_temporary_credential, hash_enrollment_token, hash_password
from app.models.audit import ActivityLog
from app.models.document import Document, DocumentDistribution, DocumentKeyEnvelope
from app.models.organization import OrganizationSetting
from app.models.user import KeySecurityIncident, RecipientDevice, User, UserKey, UserSession
from app.schemas.recipient import (
    ActivityLogOut,
    AdminKeyCompromiseRequest,
    AdminKeyManagementOut,
    AdminKeyRetireRequest,
    AdminKeyRevokeRequest,
    AdminKeyVerifyRequest,
    DeviceOut,
    DeviceRegisterRequest,
    KeyDocumentMappingOut,
    KeySecurityIncidentOut,
    PublicKeyOut,
    RecipientCreateRequest,
    RecipientCreateResponse,
    RecipientDetailOut,
    RecipientKeyDocumentOut,
    RecipientKeyHistoryItemOut,
    RecipientProfileOut,
    RecipientResetPasswordRequest,
    RecipientSummaryOut,
    RecipientUpdateRequest,
    RedistributeCompromisedResponse,
)
from app.services.audit_service import record_activity
from app.services.crypto_service import generate_recipient_identity_keys
from app.services.ledger_service import append_ledger_block


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _generate_unique_recipient_code(db: Session) -> str:
    for _ in range(10):
        candidate = f"RCP-{secrets.token_hex(4).upper()}"
        exists = db.scalar(select(User.id).where(User.recipient_code == candidate))
        if exists is None:
            return candidate
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Unable to allocate a unique Recipient ID.",
    )


def _to_recipient_summary(db: Session, user: User) -> RecipientSummaryOut:
    active_key = db.scalar(
        select(UserKey)
        .where(UserKey.user_id == user.id, UserKey.is_active.is_(True))
        .order_by(UserKey.created_at.desc())
        .limit(1)
    )
    device_count = (
        db.scalar(
            select(func.count(RecipientDevice.id)).where(
                RecipientDevice.user_id == user.id, RecipientDevice.is_active.is_(True)
            )
        )
        or 0
    )
    return RecipientSummaryOut(
        id=user.id,
        recipient_code=user.recipient_code or "",
        username=user.username,
        full_name=user.full_name,
        email=user.email,
        phone=user.phone,
        department=user.department or user.vessel_or_unit,
        designation=user.designation,
        vessel_or_unit=user.vessel_or_unit or user.department,
        status=user.status,
        key_fingerprint=active_key.key_fingerprint if active_key else None,
        device_count=int(device_count),
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def create_recipient(
    db: Session,
    *,
    admin_user: User,
    payload: RecipientCreateRequest,
) -> RecipientCreateResponse:
    """Create a new Authorized Recipient with a unique Recipient ID, temp credential, and keys."""
    if payload.recipient_id:
        recipient_code = payload.recipient_id.strip().upper()
        existing_code = db.scalar(
            select(User.id).where(
                User.organization_id == admin_user.organization_id,
                User.recipient_code == recipient_code,
            )
        )
        if existing_code is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Recipient ID '{recipient_code}' already exists in this organization.",
            )
    else:
        recipient_code = _generate_unique_recipient_code(db)

    email = payload.email.strip().lower() if payload.email else None
    if email:
        existing_email = db.scalar(select(User.id).where(User.email == email))
        if existing_email is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A user with this email already exists.",
            )

    temp_credential = generate_temporary_credential()
    enrollment_expires_at = _utc_now() + timedelta(hours=settings.enrollment_token_expire_hours)
    dept = (
        payload.department.strip()
        if payload.department and payload.department.strip()
        else (payload.vessel_or_unit.strip() if payload.vessel_or_unit and payload.vessel_or_unit.strip() else None)
    )

    if payload.initial_password:
        initial_status = payload.status if payload.status in ("ACTIVE", "INACTIVE") else "ACTIVE"
        pw_hash = hash_password(payload.initial_password)
        enroll_hash = None
        enroll_exp = None
    else:
        initial_status = "PENDING_ENROLLMENT"
        pw_hash = None
        enroll_hash = hash_enrollment_token(temp_credential)
        enroll_exp = enrollment_expires_at

    scoped_username = (
        f"{admin_user.organization_id}:{recipient_code.lower()}"
        if admin_user.organization_id
        else recipient_code.lower()
    )
    recipient = User(
        username=scoped_username,
        email=email,
        full_name=payload.full_name.strip(),
        phone=payload.phone.strip() if payload.phone and payload.phone.strip() else None,
        organization_id=admin_user.organization_id,
        organization=admin_user.organization,
        department=dept,
        designation=(
            payload.designation.strip()
            if payload.designation and payload.designation.strip()
            else None
        ),
        role="RECIPIENT",
        status=initial_status,
        password_hash=pw_hash,
        recipient_code=recipient_code,
        vessel_or_unit=dept,
        enrollment_token_hash=enroll_hash,
        enrollment_expires_at=enroll_exp,
        created_by=admin_user.id,
    )
    db.add(recipient)
    db.flush()

    generated_keys = generate_recipient_identity_keys()
    user_key = UserKey(
        user_id=recipient.id,
        organization_id=admin_user.organization_id,
        key_code=f"KEY-{secrets.token_hex(4).upper()}",
        key_type="X25519+Ed25519",
        key_version=1,
        signing_public_key=generated_keys.signing_public_key,
        encryption_public_key=generated_keys.encryption_public_key,
        encrypted_private_keys=generated_keys.encrypted_private_keys,
        key_fingerprint=generated_keys.key_fingerprint,
        verification_status="VERIFIED",
        key_status="ACTIVE",
        is_active=True,
    )
    db.add(user_key)

    record_activity(
        db,
        action="RECIPIENT_CREATED",
        actor_id=admin_user.id,
        target_user_id=recipient.id,
        details={
            "recipient_code": recipient_code,
            "key_fingerprint": generated_keys.key_fingerprint,
        },
    )
    db.commit()
    db.refresh(recipient)

    return RecipientCreateResponse(
        recipient=_to_recipient_summary(db, recipient),
        temporary_credential=temp_credential,
        enrollment_expires_at=enrollment_expires_at,
        public_key_fingerprint=generated_keys.key_fingerprint,
    )


def list_recipients(db: Session, *, organization_id: str | None = None) -> list[RecipientSummaryOut]:
    stmt = select(User).where(User.role == "RECIPIENT")
    if organization_id is not None:
        stmt = stmt.where(User.organization_id == organization_id)
    users = db.scalars(stmt.order_by(User.created_at.desc())).all()
    return [_to_recipient_summary(db, u) for u in users]


def _get_org_recipient_or_404(
    db: Session, *, recipient_id: str, organization_id: str | None = None
) -> User:
    user = db.scalar(select(User).where(User.id == recipient_id, User.role == "RECIPIENT"))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")
    if organization_id is not None and user.organization_id != organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recipient belongs to another organization.",
        )
    return user


def get_recipient_detail(
    db: Session, *, recipient_id: str, organization_id: str | None = None
) -> RecipientDetailOut:
    user = _get_org_recipient_or_404(db, recipient_id=recipient_id, organization_id=organization_id)

    keys = db.scalars(
        select(UserKey).where(UserKey.user_id == user.id).order_by(UserKey.created_at.desc())
    ).all()
    devices = db.scalars(
        select(RecipientDevice)
        .where(RecipientDevice.user_id == user.id)
        .order_by(RecipientDevice.last_seen_at.desc())
    ).all()
    logs = db.scalars(
        select(ActivityLog)
        .where((ActivityLog.target_user_id == user.id) | (ActivityLog.actor_id == user.id))
        .order_by(ActivityLog.created_at.desc())
        .limit(25)
    ).all()

    return RecipientDetailOut(
        recipient=_to_recipient_summary(db, user),
        public_keys=[PublicKeyOut.model_validate(k) for k in keys],
        devices=[DeviceOut.model_validate(d) for d in devices],
        recent_activity=[ActivityLogOut.model_validate(a) for a in logs],
    )


def update_recipient_status(
    db: Session,
    *,
    admin_user: User,
    recipient_id: str,
    new_status: str,
) -> RecipientSummaryOut:
    user = _get_org_recipient_or_404(
        db, recipient_id=recipient_id, organization_id=admin_user.organization_id
    )

    if user.status == "REVOKED" and new_status != "REVOKED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Revoked recipient accounts cannot be reactivated.",
        )

    if new_status == "ACTIVE" and user.password_hash is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Recipient must complete enrollment before activation.",
        )

    old_status = user.status
    user.status = new_status
    now = _utc_now()

    if new_status in ("INACTIVE", "REVOKED"):
        active_sessions = db.scalars(
            select(UserSession).where(
                UserSession.user_id == user.id, UserSession.revoked_at.is_(None)
            )
        ).all()
        for sess in active_sessions:
            sess.revoked_at = now

    if new_status == "REVOKED":
        user.enrollment_token_hash = None
        user.enrollment_expires_at = None
        for key in db.scalars(select(UserKey).where(UserKey.user_id == user.id, UserKey.is_active.is_(True))).all():
            key.is_active = False
            key.revoked_at = now
        for dev in db.scalars(
            select(RecipientDevice).where(RecipientDevice.user_id == user.id, RecipientDevice.is_active.is_(True))
        ).all():
            dev.is_active = False
            dev.revoked_at = now
        for env in db.scalars(
            select(DocumentKeyEnvelope).where(
                DocumentKeyEnvelope.recipient_id == user.id, DocumentKeyEnvelope.is_active.is_(True)
            )
        ).all():
            env.is_active = False

    record_activity(
        db,
        action=f"RECIPIENT_{new_status}",
        actor_id=admin_user.id,
        target_user_id=user.id,
        details={"previous_status": old_status, "new_status": new_status},
    )
    if new_status == "REVOKED":
        append_ledger_block(
            db,
            event_type="RECIPIENT_REVOKED",
            event_ref=f"REVOKE:{user.id}:{uuid.uuid4()}",
            document_id=None,
            actor_id=admin_user.id,
            payload={"recipient_id": user.id, "recipient_code": user.recipient_code},
        )
    db.commit()
    db.refresh(user)
    return _to_recipient_summary(db, user)


def register_device_for_user(
    db: Session,
    *,
    actor: User,
    target_user: User,
    payload: DeviceRegisterRequest,
) -> DeviceOut:
    ident = payload.device_identifier.strip()
    existing = db.scalar(
        select(RecipientDevice).where(
            RecipientDevice.user_id == target_user.id,
            RecipientDevice.device_identifier == ident,
        )
    )
    now = _utc_now()
    if existing is not None:
        if not existing.is_active or existing.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Device is revoked and cannot be re-registered.",
            )
        existing.device_name = payload.device_name.strip()
        existing.platform = payload.platform
        existing.last_seen_at = now
        device = existing
    else:
        device = RecipientDevice(
            user_id=target_user.id,
            device_identifier=ident,
            device_name=payload.device_name.strip(),
            platform=payload.platform,
            is_active=True,
            last_seen_at=now,
        )
        db.add(device)

    record_activity(
        db,
        action="DEVICE_REGISTERED",
        actor_id=actor.id,
        target_user_id=target_user.id,
        details={"device_identifier": ident, "platform": payload.platform},
    )
    db.commit()
    db.refresh(device)
    return DeviceOut.model_validate(device)


def get_recipient_profile(db: Session, *, recipient: User) -> RecipientProfileOut:
    keys = db.scalars(
        select(UserKey).where(UserKey.user_id == recipient.id).order_by(UserKey.created_at.desc())
    ).all()
    devices = db.scalars(
        select(RecipientDevice)
        .where(RecipientDevice.user_id == recipient.id)
        .order_by(RecipientDevice.last_seen_at.desc())
    ).all()
    return RecipientProfileOut(
        id=recipient.id,
        recipient_code=recipient.recipient_code or "",
        username=recipient.username,
        full_name=recipient.full_name,
        email=recipient.email,
        phone=recipient.phone,
        department=recipient.department or recipient.vessel_or_unit,
        designation=recipient.designation,
        profile_picture=recipient.profile_picture,
        vessel_or_unit=recipient.vessel_or_unit or recipient.department,
        status=recipient.status,
        last_login_at=recipient.last_login_at,
        created_at=recipient.created_at,
        public_keys=[PublicKeyOut.model_validate(k) for k in keys],
        devices=[DeviceOut.model_validate(d) for d in devices],
    )


def update_recipient_details(
    db: Session,
    *,
    admin_user: User,
    recipient_id: str,
    payload: RecipientUpdateRequest,
) -> RecipientSummaryOut:
    user = _get_org_recipient_or_404(
        db, recipient_id=recipient_id, organization_id=admin_user.organization_id
    )

    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.email is not None:
        new_email = payload.email.strip().lower() if payload.email.strip() else None
        if new_email is not None:
            existing_email = db.scalar(
                select(User.id).where(User.email == new_email, User.id != user.id)
            )
            if existing_email is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A user with this email already exists.",
                )
        user.email = new_email
    if payload.phone is not None:
        user.phone = payload.phone.strip() if payload.phone.strip() else None
    if payload.department is not None or payload.vessel_or_unit is not None:
        raw_dept = payload.department if payload.department is not None else payload.vessel_or_unit
        dept = raw_dept.strip() if raw_dept and raw_dept.strip() else None
        user.department = dept
        user.vessel_or_unit = dept
    if payload.designation is not None:
        user.designation = payload.designation.strip() if payload.designation.strip() else None

    record_activity(
        db,
        action="RECIPIENT_UPDATED",
        actor_id=admin_user.id,
        target_user_id=user.id,
        details={"recipient_code": user.recipient_code},
    )
    db.commit()
    db.refresh(user)
    return _to_recipient_summary(db, user)


def reset_recipient_password(
    db: Session,
    *,
    admin_user: User,
    recipient_id: str,
    payload: RecipientResetPasswordRequest,
) -> RecipientSummaryOut:
    user = _get_org_recipient_or_404(
        db, recipient_id=recipient_id, organization_id=admin_user.organization_id
    )
    if user.status == "REVOKED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot reset password for a revoked recipient.",
        )

    user.password_hash = hash_password(payload.new_password)
    user.enrollment_token_hash = None
    user.enrollment_expires_at = None
    if user.status == "PENDING_ENROLLMENT":
        user.status = "ACTIVE"

    now = _utc_now()
    for sess in db.scalars(
        select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
    ).all():
        sess.revoked_at = now

    record_activity(
        db,
        action="RECIPIENT_PASSWORD_RESET",
        actor_id=admin_user.id,
        target_user_id=user.id,
        details={"recipient_code": user.recipient_code},
    )
    db.commit()
    db.refresh(user)
    return _to_recipient_summary(db, user)


def list_recent_activity(
    db: Session, *, limit: int = 50, organization_id: str | None = None
) -> list[ActivityLogOut]:
    stmt = select(ActivityLog)
    if organization_id is not None:
        org_user_ids = select(User.id).where(User.organization_id == organization_id)
        stmt = stmt.where(
            ActivityLog.actor_id.in_(org_user_ids)
            | ActivityLog.target_user_id.in_(org_user_ids)
        )
    rows = db.scalars(stmt.order_by(ActivityLog.created_at.desc()).limit(limit)).all()
    return [ActivityLogOut.model_validate(r) for r in rows]


def _resolve_key_assignment_status(key: UserKey) -> str:
    if key.verification_status == "PENDING":
        return "PENDING_VERIFICATION"
    if key.assigned_document_id:
        return "ASSIGNED"
    if key.key_status in ("REVOKED", "COMPROMISED", "RETIRED"):
        return key.key_status
    if not key.is_active:
        return "REVOKED"
    return "AVAILABLE"


def _to_admin_key_out(
    db: Session, key: UserKey, recipient: User, org_name: str
) -> AdminKeyManagementOut:
    dist_count, last_dist = db.execute(
        select(
            func.count(DocumentDistribution.id),
            func.max(DocumentDistribution.distributed_at),
        ).where(DocumentDistribution.key_id == key.id)
    ).one()
    assigned_doc = (
        db.scalar(select(Document).where(Document.id == key.assigned_document_id))
        if key.assigned_document_id
        else None
    )
    return AdminKeyManagementOut(
        id=key.id,
        key_code=key.key_code or f"KEY-{key.id[:8].upper()}",
        recipient_id=recipient.id,
        recipient_code=recipient.recipient_code or "",
        recipient_name=recipient.full_name,
        organization_id=key.organization_id or recipient.organization_id,
        organization_name=org_name,
        key_type=key.key_type,
        key_version=key.key_version,
        signing_public_key=key.signing_public_key,
        encryption_public_key=key.encryption_public_key,
        key_fingerprint=key.key_fingerprint,
        is_pop_verified=key.is_pop_verified,
        verification_status=key.verification_status,
        key_status=key.key_status,
        is_active=key.is_active,
        verified_at=key.verified_at,
        retired_at=key.retired_at,
        retirement_reason=key.retirement_reason,
        revoked_at=key.revoked_at,
        revocation_reason=key.revocation_reason,
        compromised_at=key.compromised_at,
        compromise_reason=key.compromise_reason,
        distribution_count=int(dist_count or 0),
        last_distributed_at=last_dist,
        assigned_document_id=key.assigned_document_id,
        assigned_document_code=assigned_doc.document_code if assigned_doc else None,
        assigned_document_title=assigned_doc.title if assigned_doc else None,
        assigned_at=key.assigned_at,
        assignment_status=_resolve_key_assignment_status(key),
        created_at=key.created_at,
    )


def list_organization_recipient_keys(
    db: Session, *, admin_user: User, recipient_id: str | None = None
) -> list[AdminKeyManagementOut]:
    stmt = (
        select(UserKey, User)
        .join(User, User.id == UserKey.user_id)
        .where(User.role == "RECIPIENT")
        .order_by(UserKey.created_at.desc())
    )
    if admin_user.organization_id is not None:
        stmt = stmt.where(User.organization_id == admin_user.organization_id)
    if recipient_id and recipient_id.strip():
        stmt = stmt.where(User.id == recipient_id.strip())

    org_name = admin_user.organization or "Organization"
    if admin_user.organization_id:
        org_row = db.scalar(
            select(OrganizationSetting).where(OrganizationSetting.id == admin_user.organization_id)
        )
        if org_row:
            org_name = org_row.organization_name

    rows = db.execute(stmt).all()
    return [_to_admin_key_out(db, key, rec, org_name) for key, rec in rows]


def _get_org_key_or_404(
    db: Session, *, key_id: str, admin_user: User
) -> tuple[UserKey, User]:
    row = db.execute(
        select(UserKey, User)
        .join(User, User.id == UserKey.user_id)
        .where(UserKey.id == key_id, User.role == "RECIPIENT")
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Public key not found.")
    key, rec = row
    if admin_user.organization_id is not None and rec.organization_id != admin_user.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public key belongs to another organization.",
        )
    return key, rec


def verify_recipient_key(
    db: Session,
    *,
    admin_user: User,
    key_id: str,
    payload: AdminKeyVerifyRequest,
) -> AdminKeyManagementOut:
    key, rec = _get_org_key_or_404(db, key_id=key_id, admin_user=admin_user)
    now = _utc_now()
    if payload.decision == "VERIFIED":
        if (
            key.key_status in {"REVOKED", "COMPROMISED", "RETIRED"}
            or key.revoked_at is not None
            or key.compromised_at is not None
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Keys with status '{key.key_status}' cannot be verified or reactivated.",
            )
        if key.device_id is not None and not key.is_pop_verified:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Key failed Proof-of-Possession validation and cannot be approved.",
            )
        key.verification_status = "VERIFIED"
        key.key_status = "ACTIVE"
        key.is_active = True
        key.verified_by = admin_user.id
        key.verified_at = now
    else:
        if key.key_status == "COMPROMISED":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Compromised keys cannot be transitioned back to rejected.",
            )
        key.verification_status = "REJECTED"
        key.key_status = "REVOKED"
        key.is_active = False
        key.revoked_at = now
        key.revoked_by = admin_user.id
        key.revocation_reason = payload.reason or "Rejected by Organization Admin"

    record_activity(
        db,
        action=f"RECIPIENT_KEY_{payload.decision}",
        actor_id=admin_user.id,
        target_user_id=rec.id,
        details={
            "key_id": key.id,
            "key_code": key.key_code,
            "key_version": key.key_version,
            "fingerprint": key.key_fingerprint,
            "key_status": key.key_status,
        },
    )
    append_ledger_block(
        db,
        event_type=f"RECIPIENT_KEY_{payload.decision}",
        event_ref=f"KEYVER:{payload.decision}:{key.id}:v{key.key_version}",
        actor_id=admin_user.id,
        payload={
            "key_id": key.id,
            "key_code": key.key_code,
            "key_version": key.key_version,
            "recipient_id": rec.id,
            "organization_id": key.organization_id or rec.organization_id,
            "key_fingerprint": key.key_fingerprint,
            "key_status": key.key_status,
            "verification_status": key.verification_status,
        },
    )
    db.commit()
    db.refresh(key)
    return _to_admin_key_out(db, key, rec, admin_user.organization or "Organization")


def retire_recipient_key(
    db: Session,
    *,
    admin_user: User,
    key_id: str,
    payload: AdminKeyRetireRequest,
) -> AdminKeyManagementOut:
    key, rec = _get_org_key_or_404(db, key_id=key_id, admin_user=admin_user)
    if key.key_status in {"REVOKED", "COMPROMISED"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot retire a key that is already {key.key_status}.",
        )
    if key.key_status == "RETIRED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Key is already retired.",
        )

    now = _utc_now()
    key.is_active = False
    key.key_status = "RETIRED"
    key.retired_at = now
    key.retired_by = admin_user.id
    key.retirement_reason = payload.reason.strip()

    record_activity(
        db,
        action="RECIPIENT_KEY_RETIRED",
        actor_id=admin_user.id,
        target_user_id=rec.id,
        details={
            "key_id": key.id,
            "key_code": key.key_code,
            "key_version": key.key_version,
            "fingerprint": key.key_fingerprint,
            "reason": key.retirement_reason,
        },
    )
    append_ledger_block(
        db,
        event_type="RECIPIENT_KEY_RETIRED",
        event_ref=f"KEYRET:{key.id}:v{key.key_version}",
        actor_id=admin_user.id,
        payload={
            "key_id": key.id,
            "key_code": key.key_code,
            "key_version": key.key_version,
            "recipient_id": rec.id,
            "organization_id": key.organization_id or rec.organization_id,
            "key_fingerprint": key.key_fingerprint,
            "reason": key.retirement_reason,
        },
    )
    db.commit()
    db.refresh(key)
    return _to_admin_key_out(db, key, rec, admin_user.organization or "Organization")


def revoke_recipient_key(
    db: Session,
    *,
    admin_user: User,
    key_id: str,
    payload: AdminKeyRevokeRequest,
) -> AdminKeyManagementOut:
    key, rec = _get_org_key_or_404(db, key_id=key_id, admin_user=admin_user)
    if key.key_status == "COMPROMISED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Key is already marked COMPROMISED and cannot be downgraded to REVOKED.",
        )
    now = _utc_now()
    key.is_active = False
    key.key_status = "REVOKED"
    key.revoked_at = now
    key.revoked_by = admin_user.id
    key.revocation_reason = (payload.reason or "Revoked by Organization Admin").strip()

    record_activity(
        db,
        action="RECIPIENT_KEY_REVOKED",
        actor_id=admin_user.id,
        target_user_id=rec.id,
        details={
            "key_id": key.id,
            "key_code": key.key_code,
            "key_version": key.key_version,
            "fingerprint": key.key_fingerprint,
            "reason": key.revocation_reason,
        },
    )
    append_ledger_block(
        db,
        event_type="RECIPIENT_KEY_REVOKED",
        event_ref=f"KEYREV:{key.id}:v{key.key_version}",
        actor_id=admin_user.id,
        payload={
            "key_id": key.id,
            "key_code": key.key_code,
            "key_version": key.key_version,
            "recipient_id": rec.id,
            "organization_id": key.organization_id or rec.organization_id,
            "key_fingerprint": key.key_fingerprint,
            "reason": key.revocation_reason,
        },
    )
    db.commit()
    db.refresh(key)
    return _to_admin_key_out(db, key, rec, admin_user.organization or "Organization")


_COMPROMISE_LIMITATION_NOTICE = (
    "Cryptographic limitation: Previously decrypted files already held outside the system cannot be "
    "remotely un-decrypted after private key compromise. Historical distributions under this key "
    "remain preserved in the immutable audit ledger; future distributions with this key are blocked "
    "and require a new verified replacement key."
)


def _to_incident_out(
    db: Session, inc: KeySecurityIncident, key: UserKey, recipient: User
) -> KeySecurityIncidentOut:
    rep_key_code: str | None = None
    if inc.replacement_key_id:
        rep_key = db.scalar(select(UserKey).where(UserKey.id == inc.replacement_key_id))
        if rep_key:
            rep_key_code = rep_key.key_code or f"KEY-{rep_key.id[:8].upper()}"
    try:
        doc_ids = json.loads(inc.affected_document_ids or "[]")
        if not isinstance(doc_ids, list):
            doc_ids = []
    except Exception:
        doc_ids = []

    return KeySecurityIncidentOut(
        id=inc.id,
        incident_code=inc.incident_code,
        key_id=inc.key_id,
        key_code=key.key_code or f"KEY-{key.id[:8].upper()}",
        key_version=key.key_version,
        key_fingerprint=key.key_fingerprint,
        recipient_id=recipient.id,
        recipient_code=recipient.recipient_code or "",
        recipient_name=recipient.full_name,
        organization_id=inc.organization_id,
        incident_type=inc.incident_type,
        severity=inc.severity,
        reason=inc.reason,
        affected_document_count=inc.affected_document_count,
        affected_document_ids=[str(x) for x in doc_ids],
        limitation_notice=inc.limitation_notice,
        replacement_key_id=inc.replacement_key_id,
        replacement_key_code=rep_key_code,
        redistribution_status=inc.redistribution_status,
        reported_at=inc.reported_at,
        resolved_at=inc.resolved_at,
    )


def report_compromised_key(
    db: Session,
    *,
    admin_user: User,
    key_id: str,
    payload: AdminKeyCompromiseRequest,
) -> KeySecurityIncidentOut:
    if not payload.confirm_compromise:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit compromise confirmation is required.",
        )

    key, rec = _get_org_key_or_404(db, key_id=key_id, admin_user=admin_user)
    now = _utc_now()
    reason = payload.reason.strip()

    key.is_active = False
    key.key_status = "COMPROMISED"
    key.compromised_at = key.compromised_at or now
    key.compromised_by = admin_user.id
    key.compromise_reason = reason
    if key.revoked_at is None:
        key.revoked_at = now
        key.revoked_by = admin_user.id
        key.revocation_reason = f"COMPROMISED: {reason}"[:255]

    # Deactivate active envelopes wrapped with the compromised key
    active_envelopes = db.scalars(
        select(DocumentKeyEnvelope).where(
            DocumentKeyEnvelope.key_id == key.id,
            DocumentKeyEnvelope.is_active.is_(True),
        )
    ).all()
    for env in active_envelopes:
        env.is_active = False

    # Identify all affected documents mapped to this compromised key
    affected_doc_ids = list(
        dict.fromkeys(
            db.scalars(
                select(DocumentDistribution.document_id)
                .where(DocumentDistribution.key_id == key.id)
                .order_by(DocumentDistribution.distributed_at.desc())
            ).all()
        )
    )

    incident = KeySecurityIncident(
        incident_code=f"INC-{now.strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}",
        key_id=key.id,
        recipient_id=rec.id,
        organization_id=key.organization_id or rec.organization_id,
        incident_type="KEY_COMPROMISED",
        severity="CRITICAL",
        reason=reason,
        affected_document_count=len(affected_doc_ids),
        affected_document_ids=json.dumps(affected_doc_ids),
        limitation_notice=_COMPROMISE_LIMITATION_NOTICE,
        redistribution_status="PENDING_REPLACEMENT_KEY",
        reported_by=admin_user.id,
        reported_at=now,
    )
    db.add(incident)
    db.flush()

    record_activity(
        db,
        action="RECIPIENT_KEY_COMPROMISED",
        actor_id=admin_user.id,
        target_user_id=rec.id,
        details={
            "incident_id": incident.id,
            "incident_code": incident.incident_code,
            "key_id": key.id,
            "key_code": key.key_code,
            "key_version": key.key_version,
            "fingerprint": key.key_fingerprint,
            "affected_document_count": len(affected_doc_ids),
            "reason": reason,
        },
    )
    append_ledger_block(
        db,
        event_type="KEY_COMPROMISED_INCIDENT",
        event_ref=incident.incident_code,
        actor_id=admin_user.id,
        payload={
            "incident_id": incident.id,
            "incident_code": incident.incident_code,
            "key_id": key.id,
            "key_code": key.key_code,
            "key_version": key.key_version,
            "key_fingerprint": key.key_fingerprint,
            "recipient_id": rec.id,
            "organization_id": incident.organization_id,
            "affected_document_count": len(affected_doc_ids),
            "affected_document_ids": affected_doc_ids,
            "reason": reason,
        },
    )
    db.commit()
    db.refresh(incident)
    return _to_incident_out(db, incident, key, rec)


def list_key_associated_documents(
    db: Session,
    *,
    admin_user: User,
    key_id: str,
) -> list[KeyDocumentMappingOut]:
    key, rec = _get_org_key_or_404(db, key_id=key_id, admin_user=admin_user)
    rows = db.execute(
        select(DocumentDistribution, Document)
        .join(Document, Document.id == DocumentDistribution.document_id)
        .where(DocumentDistribution.key_id == key.id)
        .order_by(DocumentDistribution.distributed_at.desc())
    ).all()
    return [
        KeyDocumentMappingOut(
            distribution_id=dist.id,
            document_id=doc.id,
            document_code=doc.document_code,
            document_title=doc.title,
            recipient_id=rec.id,
            recipient_code=rec.recipient_code or "",
            recipient_name=rec.full_name,
            key_id=key.id,
            key_code=key.key_code or f"KEY-{key.id[:8].upper()}",
            key_version=dist.key_version,
            key_fingerprint=dist.key_fingerprint or key.key_fingerprint,
            key_status=key.key_status,
            distribution_status=dist.distribution_status,
            distributed_at=dist.distributed_at,
        )
        for dist, doc in rows
    ]


def list_key_security_incidents(
    db: Session,
    *,
    admin_user: User,
    key_id: str | None = None,
    recipient_id: str | None = None,
) -> list[KeySecurityIncidentOut]:
    stmt = (
        select(KeySecurityIncident, UserKey, User)
        .join(UserKey, UserKey.id == KeySecurityIncident.key_id)
        .join(User, User.id == KeySecurityIncident.recipient_id)
        .order_by(KeySecurityIncident.reported_at.desc())
    )
    if admin_user.organization_id is not None:
        stmt = stmt.where(KeySecurityIncident.organization_id == admin_user.organization_id)
    if key_id and key_id.strip():
        stmt = stmt.where(KeySecurityIncident.key_id == key_id.strip())
    if recipient_id and recipient_id.strip():
        stmt = stmt.where(KeySecurityIncident.recipient_id == recipient_id.strip())

    rows = db.execute(stmt).all()
    return [_to_incident_out(db, inc, key, rec) for inc, key, rec in rows]


def redistribute_compromised_key_documents(
    db: Session,
    *,
    admin_user: User,
    incident_id: str,
) -> RedistributeCompromisedResponse:
    from app.services.document_service import encrypt_and_distribute_document

    row = db.execute(
        select(KeySecurityIncident, UserKey, User)
        .join(UserKey, UserKey.id == KeySecurityIncident.key_id)
        .join(User, User.id == KeySecurityIncident.recipient_id)
        .where(KeySecurityIncident.id == incident_id)
    ).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Key security incident not found.",
        )
    inc, comp_key, rec = row
    if admin_user.organization_id is not None and inc.organization_id != admin_user.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Incident belongs to another organization.",
        )

    replacement_key = db.scalar(
        select(UserKey)
        .where(
            UserKey.user_id == rec.id,
            UserKey.id != comp_key.id,
            UserKey.is_active.is_(True),
            UserKey.key_status == "ACTIVE",
            UserKey.verification_status == "VERIFIED",
        )
        .order_by(UserKey.key_version.desc(), UserKey.created_at.desc())
        .limit(1)
    )
    if replacement_key is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Recipient must register and receive Admin verification for a new ACTIVE replacement key before redistribution.",
        )

    try:
        affected_doc_ids = [str(x) for x in json.loads(inc.affected_document_ids or "[]")]
    except Exception:
        affected_doc_ids = []

    redistributed_ids: list[str] = []
    skipped_ids: list[str] = []

    for doc_id in affected_doc_ids:
        already = db.scalar(
            select(DocumentDistribution).where(
                DocumentDistribution.document_id == doc_id,
                DocumentDistribution.recipient_id == rec.id,
                DocumentDistribution.key_id == replacement_key.id,
            )
        )
        if already is not None:
            redistributed_ids.append(doc_id)
            continue

        doc = db.scalar(select(Document).where(Document.id == doc_id))
        if doc is None or doc.is_encrypted:
            skipped_ids.append(doc_id)
            continue

        encrypt_and_distribute_document(
            db,
            admin_user=admin_user,
            document_id=doc.id,
            recipient_ids=[rec.id],
            recipient_key_map={rec.id: replacement_key.id},
            notes=f"Redistributed after compromise incident {inc.incident_code}",
        )
        redistributed_ids.append(doc_id)

    now = _utc_now()
    inc.replacement_key_id = replacement_key.id
    if not affected_doc_ids or len(redistributed_ids) == len(affected_doc_ids):
        inc.redistribution_status = "COMPLETED"
        inc.resolved_at = now
    elif redistributed_ids:
        inc.redistribution_status = "PARTIALLY_COMPLETED"
    else:
        inc.redistribution_status = "REQUIRES_ADMIN_REUPLOAD"

    record_activity(
        db,
        action="COMPROMISED_KEY_REDISTRIBUTION_EVALUATED",
        actor_id=admin_user.id,
        target_user_id=rec.id,
        details={
            "incident_id": inc.id,
            "incident_code": inc.incident_code,
            "replacement_key_id": replacement_key.id,
            "replacement_key_version": replacement_key.key_version,
            "redistributed_document_ids": redistributed_ids,
            "skipped_document_ids": skipped_ids,
            "redistribution_status": inc.redistribution_status,
        },
    )
    append_ledger_block(
        db,
        event_type="KEY_COMPROMISE_REDISTRIBUTION",
        event_ref=f"KEYREDIST:{inc.incident_code}:{replacement_key.id[:8]}",
        actor_id=admin_user.id,
        payload={
            "incident_id": inc.id,
            "incident_code": inc.incident_code,
            "compromised_key_id": comp_key.id,
            "replacement_key_id": replacement_key.id,
            "replacement_key_version": replacement_key.key_version,
            "redistributed_document_ids": redistributed_ids,
            "skipped_document_ids": skipped_ids,
            "redistribution_status": inc.redistribution_status,
        },
    )
    db.commit()

    return RedistributeCompromisedResponse(
        incident_id=inc.id,
        incident_code=inc.incident_code,
        replacement_key_id=replacement_key.id,
        replacement_key_version=replacement_key.key_version,
        redistributed_document_ids=redistributed_ids,
        skipped_document_ids=skipped_ids,
        redistribution_status=inc.redistribution_status,
    )


def get_recipient_key_history(
    db: Session,
    *,
    recipient: User,
) -> list[RecipientKeyHistoryItemOut]:
    """Return recipient's own key versions and associated documents (NO private keys, NO watermark metadata)."""
    keys = db.scalars(
        select(UserKey)
        .where(UserKey.user_id == recipient.id)
        .order_by(UserKey.key_version.desc(), UserKey.created_at.desc())
    ).all()

    result: list[RecipientKeyHistoryItemOut] = []
    for k in keys:
        dist_rows = db.execute(
            select(DocumentDistribution, Document)
            .join(Document, Document.id == DocumentDistribution.document_id)
            .where(
                DocumentDistribution.key_id == k.id,
                DocumentDistribution.recipient_id == recipient.id,
            )
            .order_by(DocumentDistribution.distributed_at.desc())
        ).all()
        docs = [
            RecipientKeyDocumentOut(
                document_id=doc.id,
                document_code=doc.document_code,
                title=doc.title,
                classification=doc.category or doc.document_type,
                distributed_at=dist.distributed_at,
                distribution_status=dist.distribution_status,
            )
            for dist, doc in dist_rows
        ]
        assigned_doc = (
            db.scalar(select(Document).where(Document.id == k.assigned_document_id))
            if k.assigned_document_id
            else None
        )
        result.append(
            RecipientKeyHistoryItemOut(
                id=k.id,
                key_code=k.key_code or f"KEY-{k.id[:8].upper()}",
                key_type=k.key_type,
                key_version=k.key_version,
                key_fingerprint=k.key_fingerprint,
                verification_status=k.verification_status,
                key_status=k.key_status,
                is_active=k.is_active,
                is_pop_verified=k.is_pop_verified,
                created_at=k.created_at,
                verified_at=k.verified_at,
                retired_at=k.retired_at,
                retirement_reason=k.retirement_reason,
                revoked_at=k.revoked_at,
                revocation_reason=k.revocation_reason,
                compromised_at=k.compromised_at,
                compromise_reason=k.compromise_reason,
                assigned_document_id=k.assigned_document_id,
                assigned_document_code=assigned_doc.document_code if assigned_doc else None,
                assigned_document_title=assigned_doc.title if assigned_doc else None,
                assigned_at=k.assigned_at,
                assignment_status=_resolve_key_assignment_status(k),
                associated_documents=docs,
            )
        )
    return result
