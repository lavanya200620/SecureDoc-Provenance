from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.provenance import CryptographicActivityItemOut
from app.schemas.recipient import (
    ActivityLogOut,
    DeviceOut,
    DeviceRegisterRequest,
    RecipientCreateRequest,
    RecipientCreateResponse,
    RecipientDetailOut,
    RecipientStatusUpdateRequest,
    RecipientSummaryOut,
)
from app.services.provenance_service import list_cryptographic_activity
from app.services.recipient_service import (
    create_recipient,
    get_recipient_detail,
    list_recent_activity,
    list_recipients,
    register_device_for_user,
    update_recipient_status,
)
from fastapi import HTTPException
from sqlalchemy import select

router = APIRouter(prefix="/admin", tags=["admin-recipients"])


@router.post(
    "/recipients",
    response_model=RecipientCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
def admin_create_recipient(
    payload: RecipientCreateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RecipientCreateResponse:
    """Create a new Authorized Recipient with cryptographic keys and temp credentials."""
    return create_recipient(db, admin_user=admin_user, payload=payload)


@router.get("/recipients", response_model=list[RecipientSummaryOut])
def admin_list_recipients(
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[RecipientSummaryOut]:
    """List all Authorized Recipients and their current status."""
    return list_recipients(db)


@router.get("/recipients/{recipient_id}", response_model=RecipientDetailOut)
def admin_get_recipient(
    recipient_id: str,
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RecipientDetailOut:
    """Get detailed recipient status, public keys, devices, and activity."""
    return get_recipient_detail(db, recipient_id=recipient_id)


@router.patch("/recipients/{recipient_id}/status", response_model=RecipientSummaryOut)
def admin_update_recipient_status(
    recipient_id: str,
    payload: RecipientStatusUpdateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> RecipientSummaryOut:
    """Activate, deactivate, or revoke a recipient account."""
    return update_recipient_status(
        db,
        admin_user=admin_user,
        recipient_id=recipient_id,
        new_status=payload.status,
    )


@router.post(
    "/recipients/{recipient_id}/devices",
    response_model=DeviceOut,
    status_code=status.HTTP_201_CREATED,
)
def admin_register_recipient_device(
    recipient_id: str,
    payload: DeviceRegisterRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DeviceOut:
    """Register or update a device for a recipient."""
    target = db.scalar(select(User).where(User.id == recipient_id, User.role == "RECIPIENT"))
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")
    return register_device_for_user(db, actor=admin_user, target_user=target, payload=payload)


@router.get("/activity", response_model=list[ActivityLogOut])
def admin_list_activity(
    limit: int = Query(default=50, ge=1, le=200),
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[ActivityLogOut]:
    """View recent authentication and recipient lifecycle activity."""
    return list_recent_activity(db, limit=limit)


@router.get("/cryptographic-activity", response_model=list[CryptographicActivityItemOut])
def admin_list_cryptographic_activity(
    limit: int = Query(default=50, ge=1, le=200),
    _admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[CryptographicActivityItemOut]:
    """View recipient-signed Ed25519 decryption receipts & cryptographic attribution."""
    return list_cryptographic_activity(db, limit=limit)
