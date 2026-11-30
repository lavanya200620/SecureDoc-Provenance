import base64
import hashlib
import secrets

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_recipient
from app.db.session import get_db
from app.models.audit import ActivityLog
from app.models.document import Document, DocumentDistribution, DocumentKeyEnvelope
from app.models.provenance import DecryptionReceipt
from app.models.user import RecipientDevice, User, UserKey
from app.schemas.document import (
    EncryptedDocumentPackageOut,
    RecipientDashboardStatsOut,
    RecipientDocumentSummaryOut,
    RecipientEncryptedViewerOut,
)
from app.schemas.provenance import (
    DecryptionReceiptCreateRequest,
    DecryptionReceiptOut,
    ReceiptSyncBatchRequest,
    ReceiptSyncBatchResponse,
    RecipientSyncStatusOut,
)
from app.schemas.recipient import (
    ActivityLogOut,
    DecryptionAttemptCreateRequest,
    DeviceOut,
    DeviceRegisterRequest,
    PublicKeyOut,
    PublicKeyRegisterRequest,
    RecipientActivityResponse,
    RecipientKeyHistoryItemOut,
    RecipientProfileOut,
)
from app.services.audit_service import record_activity
from app.services.crypto_service import verify_ed25519_signature
from app.services.document_service import (
    get_recipient_dashboard_stats,
    get_recipient_document_package,
    get_recipient_encrypted_download_bytes,
    get_recipient_encrypted_viewer,
    list_recipient_documents,
)
from app.services.ledger_service import append_ledger_block
from app.services.provenance_service import (
    get_recipient_sync_status,
    submit_decryption_receipt,
    sync_decryption_receipts_batch,
)
from app.services.recipient_service import (
    get_recipient_key_history,
    get_recipient_profile,
    register_device_for_user,
)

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

    existing_fp = db.scalar(select(UserKey).where(UserKey.key_fingerprint == fingerprint))
    if existing_fp is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This public key pair is already registered.",
        )

    max_ver = (
        db.scalar(select(func.max(UserKey.key_version)).where(UserKey.user_id == recipient.id))
        or 0
    )

    new_key = UserKey(
        user_id=recipient.id,
        organization_id=recipient.organization_id,
        key_code=f"KEY-{secrets.token_hex(4).upper()}",
        key_type="X25519+Ed25519",
        key_version=int(max_ver) + 1,
        signing_public_key=payload.signing_public_key,
        encryption_public_key=payload.encryption_public_key,
        encrypted_private_keys="CLIENT_MANAGED_NO_SERVER_PRIVATE_KEY",
        key_fingerprint=fingerprint,
        device_id=bound_device_id,
        is_pop_verified=pop_verified,
        verification_status="PENDING",
        key_status="PENDING_VERIFICATION",
        assignment_status="PENDING_VERIFICATION",
        is_active=False,
    )
    db.add(new_key)
    db.flush()
    record_activity(
        db,
        action="RECIPIENT_PUBLIC_KEY_REGISTERED",
        actor_id=recipient.id,
        target_user_id=recipient.id,
        details={
            "key_id": new_key.id,
            "key_code": new_key.key_code,
            "key_version": new_key.key_version,
            "key_fingerprint": fingerprint,
            "device_id": bound_device_id,
            "pop_verified": pop_verified,
        },
    )
    append_ledger_block(
        db,
        event_type="RECIPIENT_KEY_REGISTERED",
        event_ref=f"KEYREG:{new_key.id}:v{new_key.key_version}",
        actor_id=recipient.id,
        payload={
            "key_id": new_key.id,
            "key_code": new_key.key_code,
            "key_version": new_key.key_version,
            "recipient_id": recipient.id,
            "organization_id": recipient.organization_id,
            "key_fingerprint": fingerprint,
            "pop_verified": pop_verified,
        },
    )
    db.commit()
    db.refresh(new_key)
    return PublicKeyOut.model_validate(new_key)


@router.get("/keys/history", response_model=list[RecipientKeyHistoryItemOut])
def recipient_key_history(
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> list[RecipientKeyHistoryItemOut]:
    """List the recipient's own key lifecycle history and associated documents (privacy-safe)."""
    return get_recipient_key_history(db, recipient=recipient)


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


@router.get(
    "/documents/{document_id}/encrypted-viewer",
    response_model=RecipientEncryptedViewerOut,
)
def recipient_get_encrypted_viewer(
    document_id: str,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> RecipientEncryptedViewerOut:
    """Inspect encrypted artifact metadata & ciphertext preview prior to decryption."""
    return get_recipient_encrypted_viewer(db, recipient=recipient, document_id=document_id)


@router.get("/documents/{document_id}/encrypted-download")
def recipient_download_encrypted_artifact(
    document_id: str,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> Response:
    """Download the raw recipient-specific encrypted artifact (.enc)."""
    filename, raw = get_recipient_encrypted_download_bytes(
        db, recipient=recipient, document_id=document_id
    )
    return Response(
        content=raw,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/documents/{document_id}/encrypted-report-pdf")
def recipient_download_encrypted_report_pdf(
    document_id: str,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> Response:
    """Download the readable ProvenanceGuard Encrypted Data Report (.pdf) for an authorized Recipient."""
    from app.services.encrypted_report_pdf_service import generate_recipient_encrypted_report_pdf

    filename, pdf_bytes = generate_recipient_encrypted_report_pdf(
        db, recipient=recipient, document_id=document_id
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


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


_DECRYPTION_EVENT_TYPES = {
    "DOCUMENT_DECRYPTION_SUCCESS",
    "DOCUMENT_DECRYPTION_FAILED",
    "WRONG_KEY_REJECTED",
    "CIPHERTEXT_INTEGRITY_FAILED",
    "AUTHENTICATION_TAG_FAILED",
}


@router.post("/decryption-attempts", response_model=ActivityLogOut, status_code=status.HTTP_201_CREATED)
def recipient_record_decryption_attempt(
    payload: DecryptionAttemptCreateRequest,
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> ActivityLogOut:
    """Record a genuine client-side decryption attempt (success or failure) in the audit log."""
    doc = db.scalar(select(Document).where(Document.id == payload.document_id))
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    if recipient.organization_id is not None and doc.organization_id != recipient.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Document belongs to another organization.",
        )

    env_exists = db.scalar(
        select(DocumentKeyEnvelope.id).where(
            DocumentKeyEnvelope.document_id == doc.id,
            DocumentKeyEnvelope.recipient_id == recipient.id,
        )
    )
    if env_exists is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized for this document.",
        )

    key_code: str | None = None
    if payload.key_id:
        key_obj = db.scalar(select(UserKey).where(UserKey.id == payload.key_id))
        if key_obj:
            key_code = key_obj.key_code

    entry = record_activity(
        db,
        action=payload.event_type,
        actor_id=recipient.id,
        target_user_id=recipient.id,
        details={
            "organization_id": recipient.organization_id,
            "document_id": doc.id,
            "document_code": doc.document_code,
            "document_title": doc.title,
            "distribution_id": payload.distribution_id,
            "key_id": payload.key_id,
            "key_code": key_code,
            "key_version": payload.key_version,
            "result": payload.result,
            "failure_category": payload.failure_category,
            "ciphertext_integrity_verified": payload.ciphertext_integrity_verified,
            "authentication_verified": payload.authentication_verified,
            "detail": payload.detail,
        },
    )
    db.commit()
    db.refresh(entry)
    return ActivityLogOut.model_validate(entry)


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
        .limit(100)
    ).all()

    decryption_history: list[dict] = []
    seen_doc_times: set[tuple[str, str]] = set()

    for r in receipts:
        dist = db.scalar(
            select(DocumentDistribution)
            .where(
                DocumentDistribution.document_id == r.document_id,
                DocumentDistribution.recipient_id == recipient.id,
            )
            .order_by(DocumentDistribution.distributed_at.desc())
            .limit(1)
        )
        key_obj = (
            db.scalar(select(UserKey).where(UserKey.id == dist.key_id))
            if dist and dist.key_id
            else None
        )
        event_type = (
            "DOCUMENT_DECRYPTION_SUCCESS"
            if r.decryption_result == "SUCCESS"
            else "DOCUMENT_DECRYPTION_FAILED"
        )
        seen_doc_times.add((r.document_id, r.received_at.strftime("%Y-%m-%dT%H:%M")))
        decryption_history.append(
            {
                "id": r.id,
                "event_id": r.event_id,
                "event_type": event_type,
                "document_id": r.document_id,
                "document_code": r.document.document_code if r.document else "",
                "document_title": r.document.title if r.document else "",
                "recipient_id": recipient.recipient_code or recipient.id,
                "distribution_id": dist.id if dist else None,
                "key_id": dist.key_id if dist else None,
                "key_code": key_obj.key_code if key_obj else None,
                "key_version": dist.key_version if dist else None,
                "device_name": r.device.device_name if r.device else "",
                "device_sequence_no": r.device_sequence_no,
                "decryption_result": "SUCCESS" if r.decryption_result == "SUCCESS" else "FAILED",
                "failure_category": None if r.decryption_result == "SUCCESS" else r.decryption_result,
                "ciphertext_integrity_verified": r.decryption_result == "SUCCESS",
                "authentication_verified": r.decryption_result == "SUCCESS",
                "signature_verified": r.signature_verified,
                "verification_status": r.verification_status,
                "event_timestamp": r.event_timestamp.isoformat(),
                "received_at": r.received_at.isoformat(),
            }
        )

    for log in logs:
        if log.action not in _DECRYPTION_EVENT_TYPES:
            continue
        details = log.details_json if isinstance(log.details_json, dict) else {}
        doc_id = str(details.get("document_id") or "")
        minute_bucket = log.created_at.strftime("%Y-%m-%dT%H:%M")
        # Avoid duplicating a receipt-backed success in the exact same minute bucket
        if log.action == "DOCUMENT_DECRYPTION_SUCCESS" and (doc_id, minute_bucket) in seen_doc_times:
            continue
        decryption_history.append(
            {
                "id": log.id,
                "event_id": log.id,
                "event_type": log.action,
                "document_id": doc_id,
                "document_code": str(details.get("document_code") or ""),
                "document_title": str(details.get("document_title") or ""),
                "recipient_id": recipient.recipient_code or recipient.id,
                "distribution_id": details.get("distribution_id"),
                "key_id": details.get("key_id"),
                "key_code": details.get("key_code"),
                "key_version": details.get("key_version"),
                "device_name": "Client Device",
                "device_sequence_no": 0,
                "decryption_result": str(details.get("result") or ("SUCCESS" if log.action == "DOCUMENT_DECRYPTION_SUCCESS" else "FAILED")),
                "failure_category": details.get("failure_category"),
                "ciphertext_integrity_verified": bool(details.get("ciphertext_integrity_verified")),
                "authentication_verified": bool(details.get("authentication_verified")),
                "signature_verified": log.action == "DOCUMENT_DECRYPTION_SUCCESS",
                "verification_status": "VERIFIED" if log.action == "DOCUMENT_DECRYPTION_SUCCESS" else "FAILED",
                "event_timestamp": log.created_at.isoformat(),
                "received_at": log.created_at.isoformat(),
            }
        )

    decryption_history.sort(key=lambda item: item["received_at"], reverse=True)

    return RecipientActivityResponse(
        decryption_history=decryption_history,
        account_activity=[ActivityLogOut.model_validate(a) for a in logs],
    )


@router.get("/dashboard/stats", response_model=RecipientDashboardStatsOut)
def recipient_dashboard_stats(
    recipient: User = Depends(require_recipient),
    db: Session = Depends(get_db),
) -> RecipientDashboardStatsOut:
    """Return real database statistics for the authenticated recipient's dashboard."""
    return get_recipient_dashboard_stats(db, recipient=recipient)
