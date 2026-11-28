from datetime import datetime, timedelta, timezone
import secrets
import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import generate_temporary_credential, hash_enrollment_token
from app.models.audit import ActivityLog
from app.models.document import DocumentKeyEnvelope
from app.models.user import RecipientDevice, User, UserKey, UserSession
from app.schemas.recipient import (
    ActivityLogOut,
    DeviceOut,
    DeviceRegisterRequest,
    PublicKeyOut,
    RecipientCreateRequest,
    RecipientCreateResponse,
    RecipientDetailOut,
    RecipientProfileOut,
    RecipientSummaryOut,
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
        vessel_or_unit=user.vessel_or_unit,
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
        existing_code = db.scalar(select(User.id).where(User.recipient_code == recipient_code))
        if existing_code is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Recipient ID '{recipient_code}' already exists.",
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

    recipient = User(
        username=recipient_code.lower(),
        email=email,
        full_name=payload.full_name.strip(),
        role="RECIPIENT",
        status="PENDING_ENROLLMENT",
        recipient_code=recipient_code,
        vessel_or_unit=payload.vessel_or_unit.strip() if payload.vessel_or_unit else None,
        enrollment_token_hash=hash_enrollment_token(temp_credential),
        enrollment_expires_at=enrollment_expires_at,
        created_by=admin_user.id,
    )
    db.add(recipient)
    db.flush()

    generated_keys = generate_recipient_identity_keys()
    user_key = UserKey(
        user_id=recipient.id,
        signing_public_key=generated_keys.signing_public_key,
        encryption_public_key=generated_keys.encryption_public_key,
        encrypted_private_keys=generated_keys.encrypted_private_keys,
        key_fingerprint=generated_keys.key_fingerprint,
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


def list_recipients(db: Session) -> list[RecipientSummaryOut]:
    users = db.scalars(
        select(User).where(User.role == "RECIPIENT").order_by(User.created_at.desc())
    ).all()
    return [_to_recipient_summary(db, u) for u in users]


def get_recipient_detail(db: Session, *, recipient_id: str) -> RecipientDetailOut:
    user = db.scalar(select(User).where(User.id == recipient_id, User.role == "RECIPIENT"))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")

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
    user = db.scalar(select(User).where(User.id == recipient_id, User.role == "RECIPIENT"))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")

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
        vessel_or_unit=recipient.vessel_or_unit,
        status=recipient.status,
        last_login_at=recipient.last_login_at,
        created_at=recipient.created_at,
        public_keys=[PublicKeyOut.model_validate(k) for k in keys],
        devices=[DeviceOut.model_validate(d) for d in devices],
    )


def list_recent_activity(db: Session, *, limit: int = 50) -> list[ActivityLogOut]:
    rows = db.scalars(
        select(ActivityLog).order_by(ActivityLog.created_at.desc()).limit(limit)
    ).all()
    return [ActivityLogOut.model_validate(r) for r in rows]
