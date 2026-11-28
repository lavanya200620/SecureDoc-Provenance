import base64
import hashlib

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_recipient
from app.db.session import get_db
from app.models.audit import ActivityLog
from app.models.provenance import DecryptionReceipt
from app.models.user import RecipientDevice, User, UserKey
from app.schemas.document import EncryptedDocumentPackageOut, RecipientDocumentSummaryOut
from app.schemas.provenance import (
    DecryptionReceiptCreateRequest,
    DecryptionReceiptOut,
    ReceiptSyncBatchRequest,
    ReceiptSyncBatchResponse,
    RecipientSyncStatusOut,
)
from app.schemas.recipient import (
    ActivityLogOut,
    DeviceOut,
    DeviceRegisterRequest,
    PublicKeyOut,
    PublicKeyRegisterRequest,
    RecipientActivityResponse,
    RecipientProfileOut,
)
from app.services.audit_service import record_activity
from app.services.crypto_service import verify_ed25519_signature
from app.services.document_service import get_recipient_document_package, list_recipient_documents
from app.services.provenance_service import (
    get_recipient_sync_status,
    submit_decryption_receipt,
    sync_decryption_receipts_batch,
)
from app.services.recipient_service import get_recipient_profile, register_device_for_user

router = APIRouter(prefix="/recipient", tags=["recipient-self-service"])


@router.get("/profile", response_model=RecipientProfileOut)
def recipient_get_profile(
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> RecipientProfileOut:
    """Return the authenticated recipient's own profile, public keys, and devices."""
    return get_recipient_profile(db, recipient=recipient)


@router.post("/devices", response_model=DeviceOut, status_code=status.HTTP_201_CREATED)
def recipient_register_device(
    payload: DeviceRegisterRequest,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> DeviceOut:
    """Register or update the authenticated recipient's own device."""
    return register_device_for_user(
        db, actor=recipient, target_user=recipient, payload=payload
    )


@router.post("/keys/register", response_model=PublicKeyOut, status_code=status.HTTP_201_CREATED)
def recipient_register_public_key(
    payload: PublicKeyRegisterRequest,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> PublicKeyOut:
    """Register a client-generated X25519 + Ed25519 public keypair (private keys stay on client)."""
    try:
        enc_raw = base64.b64decode(payload.encryption_public_key, validate=True)
        sig_raw = base64.b64decode(payload.signing_public_key, validate=True)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Public keys must be valid Base64.",
        ) from exc

    if len(enc_raw) != 32 or len(sig_raw) != 32:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Ed25519 and X25519 public keys must be 32 raw bytes.",
        )

    bound_device_id: str | None = None
    pop_verified = False
    if payload.device_identifier or payload.pop_signature:
        if not payload.device_identifier or not payload.pop_signature:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Both device_identifier and pop_signature are required for device-bound key registration.",
            )
        ident = payload.device_identifier.strip()
        device = db.scalar(
            select(RecipientDevice).where(
                RecipientDevice.user_id == recipient.id,
                RecipientDevice.device_identifier == ident,
            )
        )
        if device is None or not device.is_active or device.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Device is not registered or has been revoked.",
            )
        pop_message = (
            f"KEY_REGISTER:{recipient.id}:{ident}:{payload.signing_public_key}:{payload.encryption_public_key}"
        ).encode("utf-8")
        if not verify_ed25519_signature(
            signing_public_key_b64=payload.signing_public_key,
            message_bytes=pop_message,
            signature_b64=payload.pop_signature,
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Proof-of-Possession signature for Ed25519 signing key.",
            )
        bound_device_id = device.id
        pop_verified = True

    fingerprint = hashlib.sha256(
        f"{payload.signing_public_key}:{payload.encryption_public_key}".encode("ascii")
    ).hexdigest()

    for old in db.scalars(
        select(UserKey).where(UserKey.user_id == recipient.id, UserKey.is_active.is_(True))
    ).all():
        old.is_active = False

    new_key = UserKey(
        user_id=recipient.id,
        signing_public_key=payload.signing_public_key,
        encryption_public_key=payload.encryption_public_key,
        encrypted_private_keys="CLIENT_MANAGED_NO_SERVER_PRIVATE_KEY",
        key_fingerprint=fingerprint,
        device_id=bound_device_id,
        is_pop_verified=pop_verified,
        is_active=True,
    )
    db.add(new_key)
    record_activity(
        db,
        action="RECIPIENT_PUBLIC_KEY_REGISTERED",
        actor_id=recipient.id,
        target_user_id=recipient.id,
        details={
            "key_fingerprint": fingerprint,
            "device_id": bound_device_id,
            "pop_verified": pop_verified,
        },
    )
    db.commit()
    db.refresh(new_key)
    return PublicKeyOut.model_validate(new_key)


@router.get("/documents", response_model=list[RecipientDocumentSummaryOut])
def recipient_list_documents(
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> list[RecipientDocumentSummaryOut]:
    """List encrypted documents assigned to the authenticated recipient."""
    return list_recipient_documents(db, recipient=recipient)


@router.get("/documents/{document_id}/package", response_model=EncryptedDocumentPackageOut)
def recipient_get_document_package(
    document_id: str,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> EncryptedDocumentPackageOut:
    """Download the encrypted document package & key envelope for local client-side decryption."""
    return get_recipient_document_package(db, recipient=recipient, document_id=document_id)


@router.post("/receipts", response_model=DecryptionReceiptOut, status_code=status.HTTP_201_CREATED)
def recipient_submit_decryption_receipt(
    payload: DecryptionReceiptCreateRequest,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> DecryptionReceiptOut:
    """Verify and store a recipient-signed Ed25519 decryption receipt."""
    return submit_decryption_receipt(db, recipient=recipient, payload=payload)


@router.get("/sync/status", response_model=RecipientSyncStatusOut)
def recipient_sync_status(
    device_identifier: str | None = None,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> RecipientSyncStatusOut:
    """Refresh recipient & device authorization state and sequence counter upon reconnection."""
    return get_recipient_sync_status(
        db, recipient=recipient, device_identifier=device_identifier
    )


@router.post("/sync/receipts", response_model=ReceiptSyncBatchResponse)
def recipient_sync_receipts_batch(
    payload: ReceiptSyncBatchRequest,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> ReceiptSyncBatchResponse:
    """Idempotently synchronize a batch of offline-signed decryption receipts."""
    return sync_decryption_receipts_batch(
        db, recipient=recipient, receipts=payload.receipts
    )


@router.get("/activity", response_model=RecipientActivityResponse)
def recipient_get_own_activity(
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> RecipientActivityResponse:
    """Return only the authenticated recipient's own decryption history and account activity."""
    receipts = db.scalars(
        select(DecryptionReceipt)
        .where(DecryptionReceipt.recipient_id == recipient.id)
        .order_by(DecryptionReceipt.received_at.desc())
        .limit(50)
    ).all()
    logs = db.scalars(
        select(ActivityLog)
        .where(
            (ActivityLog.actor_id == recipient.id)
            | (ActivityLog.target_user_id == recipient.id)
        )
        .order_by(ActivityLog.created_at.desc())
        .limit(50)
    ).all()

    decryption_history = [
        {
            "id": r.id,
            "event_id": r.event_id,
            "document_id": r.document_id,
            "document_code": r.document.document_code if r.document else "",
            "document_title": r.document.title if r.document else "",
            "device_name": r.device.device_name if r.device else "",
            "device_sequence_no": r.device_sequence_no,
            "decryption_result": r.decryption_result,
            "signature_verified": r.signature_verified,
            "verification_status": r.verification_status,
            "event_timestamp": r.event_timestamp.isoformat(),
            "received_at": r.received_at.isoformat(),
        }
        for r in receipts
    ]

    return RecipientActivityResponse(
        decryption_history=decryption_history,
        account_activity=[ActivityLogOut.model_validate(a) for a in logs],
    )
