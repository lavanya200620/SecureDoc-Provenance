from datetime import datetime, timezone
import hashlib
import secrets
import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.document import Document, DocumentKeyEnvelope
from app.models.provenance import (
    DecryptionReceipt,
    DocumentDistributionManifest,
    DocumentWatermark,
)
from app.models.user import RecipientDevice, User, UserKey
from app.schemas.provenance import (
    CryptographicActivityItemOut,
    DecryptionReceiptCreateRequest,
    DecryptionReceiptOut,
    DistributionManifestOut,
    ManifestVerifyOut,
    ReceiptSyncBatchResponse,
    ReceiptSyncItemResult,
    RecipientSyncStatusOut,
)
from app.services.audit_service import record_activity
from app.services.ledger_service import append_ledger_block
from app.services.crypto_service import (
    build_canonical_manifest_json,
    build_canonical_receipt_json,
    can_unwrap_encrypted_user_key,
    generate_recipient_identity_keys,
    sign_with_encrypted_user_key,
    verify_ed25519_signature,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_admin_signing_key(db: Session, admin_user: User) -> UserKey:
    active_key = db.scalar(
        select(UserKey)
        .where(UserKey.user_id == admin_user.id, UserKey.is_active.is_(True))
        .order_by(UserKey.key_version.desc(), UserKey.created_at.desc())
        .limit(1)
    )
    if active_key is not None:
        if can_unwrap_encrypted_user_key(
            encrypted_private_keys_json=active_key.encrypted_private_keys,
            key_fingerprint=active_key.key_fingerprint,
        ):
            return active_key

        # Preserve historical key row (for manifest public-key verification) and rotate safely
        now = _utc_now()
        active_key.is_active = False
        active_key.key_status = "ROTATED_UNRECOVERABLE"
        active_key.revoked_at = now
        active_key.revocation_reason = (
            "Rotated because prior ephemeral wrapping secret was unavailable after restart."
        )
        record_activity(
            db,
            action="ADMIN_SIGNING_KEY_ROTATED",
            actor_id=admin_user.id,
            target_user_id=admin_user.id,
            details={"previous_key_fingerprint": active_key.key_fingerprint},
        )

    max_ver = (
        db.scalar(select(func.max(UserKey.key_version)).where(UserKey.user_id == admin_user.id))
        or 0
    )
    generated = generate_recipient_identity_keys()
    new_key = UserKey(
        user_id=admin_user.id,
        organization_id=admin_user.organization_id,
        key_code=f"KEY-{secrets.token_hex(4).upper()}",
        key_type="X25519+Ed25519",
        key_version=int(max_ver) + 1,
        signing_public_key=generated.signing_public_key,
        encryption_public_key=generated.encryption_public_key,
        encrypted_private_keys=generated.encrypted_private_keys,
        key_fingerprint=generated.key_fingerprint,
        is_pop_verified=True,
        verification_status="VERIFIED",
        key_status="ACTIVE",
        is_active=True,
    )
    db.add(new_key)
    db.flush()
    return new_key


def create_and_sign_distribution_manifest(
    db: Session,
    *,
    admin_user: User,
    doc: Document,
    recipient_ids: list[str],
) -> DocumentDistributionManifest:
    """Create and Ed25519-sign an official distribution manifest for an encrypted document."""
    officer_key = _ensure_admin_signing_key(db, admin_user)
    timestamp_iso = _utc_now().isoformat().replace("+00:00", "Z")
    manifest_json = build_canonical_manifest_json(
        document_id=doc.id,
        document_code=doc.document_code,
        sha256_hash=doc.sha256_hash,
        encrypted_sha256_hash=doc.encrypted_sha256_hash or "",
        recipient_ids=recipient_ids,
        encryption_algorithm=doc.encryption_algorithm or "AES-256-GCM",
        encryption_nonce=doc.encryption_nonce or "",
        timestamp_iso=timestamp_iso,
        officer_id=admin_user.id,
        officer_key_fingerprint=officer_key.key_fingerprint,
    )
    manifest_bytes = manifest_json.encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    signature = sign_with_encrypted_user_key(
        encrypted_private_keys_json=officer_key.encrypted_private_keys,
        key_fingerprint=officer_key.key_fingerprint,
        message_bytes=manifest_bytes,
    )

    manifest = DocumentDistributionManifest(
        document_id=doc.id,
        officer_id=admin_user.id,
        officer_key_fingerprint=officer_key.key_fingerprint,
        manifest_json=manifest_json,
        manifest_sha256=manifest_sha256,
        officer_signature=signature,
    )
    db.add(manifest)
    return manifest


def get_manifest_out(manifest: DocumentDistributionManifest | None) -> DistributionManifestOut | None:
    if manifest is None:
        return None
    return DistributionManifestOut(
        id=manifest.id,
        document_id=manifest.document_id,
        officer_id=manifest.officer_id,
        officer_name=manifest.officer.full_name if manifest.officer else "",
        officer_key_fingerprint=manifest.officer_key_fingerprint,
        manifest_json=manifest.manifest_json,
        manifest_sha256=manifest.manifest_sha256,
        officer_signature=manifest.officer_signature,
        created_at=manifest.created_at,
    )


def verify_distribution_manifest(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
) -> ManifestVerifyOut:
    manifest = db.scalar(
        select(DocumentDistributionManifest).where(
            DocumentDistributionManifest.document_id == document_id
        )
    )
    if manifest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Distribution manifest not found for this document.",
        )

    officer_key = db.scalar(
        select(UserKey).where(
            UserKey.user_id == manifest.officer_id,
            UserKey.key_fingerprint == manifest.officer_key_fingerprint,
        )
    )
    if officer_key is None:
        valid = False
    else:
        valid = verify_ed25519_signature(
            signing_public_key_b64=officer_key.signing_public_key,
            message_bytes=manifest.manifest_json.encode("utf-8"),
            signature_b64=manifest.officer_signature,
        )

    record_activity(
        db,
        action="MANIFEST_SIGNATURE_VERIFIED" if valid else "MANIFEST_SIGNATURE_FAILED",
        actor_id=admin_user.id,
        details={
            "document_id": document_id,
            "manifest_id": manifest.id,
            "signature_valid": valid,
        },
    )
    if not valid:
        append_ledger_block(
            db,
            event_type="VERIFICATION_FAILED",
            event_ref=f"MANIFEST_FAIL:{manifest.id}:{uuid.uuid4()}",
            document_id=document_id,
            actor_id=admin_user.id,
            payload={"manifest_id": manifest.id, "reason": "invalid_manifest_signature"},
        )
    db.commit()

    return ManifestVerifyOut(
        document_id=document_id,
        manifest_id=manifest.id,
        officer_key_fingerprint=manifest.officer_key_fingerprint,
        signature_valid=valid,
        verified_at=_utc_now(),
    )


def submit_decryption_receipt(
    db: Session,
    *,
    recipient: User,
    payload: DecryptionReceiptCreateRequest,
) -> DecryptionReceiptOut:
    """Verify and record a recipient-signed Ed25519 decryption receipt."""
    try:
        parsed_ts = datetime.fromisoformat(payload.event_timestamp.replace("Z", "+00:00"))
        if parsed_ts.tzinfo is None:
            parsed_ts = parsed_ts.replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid event_timestamp format (ISO-8601 required).",
        ) from exc

    doc = db.scalar(
        select(Document).where(Document.id == payload.document_id, Document.is_encrypted.is_(True))
    )
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted document not found.",
        )

    envelope = db.scalar(
        select(DocumentKeyEnvelope).where(
            DocumentKeyEnvelope.document_id == doc.id,
            DocumentKeyEnvelope.recipient_id == recipient.id,
            DocumentKeyEnvelope.is_active.is_(True),
        )
    )
    if envelope is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recipient is not authorized for this document.",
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
            detail="Unknown or revoked recipient device.",
        )

    # Duplicate event_id check
    if db.scalar(select(DecryptionReceipt.id).where(DecryptionReceipt.event_id == payload.event_id)) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate decryption receipt event_id.",
        )

    # Strict monotonic device sequence check (anti-replay)
    max_seq = db.scalar(
        select(func.max(DecryptionReceipt.device_sequence_no)).where(
            DecryptionReceipt.recipient_id == recipient.id,
            DecryptionReceipt.device_id == device.id,
        )
    )
    if max_seq is not None and payload.device_sequence_no <= max_seq:
        record_activity(
            db,
            action="RECEIPT_REPLAY_REJECTED",
            actor_id=recipient.id,
            target_user_id=recipient.id,
            details={
                "document_id": doc.id,
                "device_id": device.id,
                "device_sequence_no": payload.device_sequence_no,
                "expected_gt": max_seq,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Replay detected: device_sequence_no must be > {max_seq}.",
        )

    # Hash consistency check for SUCCESS receipts (supports recipient-specific watermarked derivatives)
    if payload.decryption_result == "SUCCESS":
        wm = db.scalar(
            select(DocumentWatermark).where(
                DocumentWatermark.document_id == doc.id,
                DocumentWatermark.recipient_id == recipient.id,
                DocumentWatermark.watermark_status == "EMBEDDED",
            )
        )
        expected_doc_sha = wm.derivative_sha256 if wm else doc.sha256_hash
        expected_enc_sha = (
            (wm.derivative_encrypted_sha256 or "") if wm else (doc.encrypted_sha256_hash or "")
        )
        if not secrets.compare_digest(payload.document_sha256, expected_doc_sha) or not secrets.compare_digest(
            payload.encrypted_sha256, expected_enc_sha
        ):
            record_activity(
                db,
                action="RECEIPT_HASH_MISMATCH_REJECTED",
                actor_id=recipient.id,
                target_user_id=recipient.id,
                details={"document_id": doc.id, "event_id": payload.event_id},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Receipt document hashes do not match registered document hashes.",
            )

    # Look up active Ed25519 signing key bound to this device (or fallback to recipient's active key)
    signer_key = db.scalar(
        select(UserKey)
        .where(
            UserKey.user_id == recipient.id,
            UserKey.device_id == device.id,
            UserKey.is_active.is_(True),
        )
        .order_by(UserKey.created_at.desc())
        .limit(1)
    )
    if signer_key is None:
        signer_key = db.scalar(
            select(UserKey)
            .where(
                UserKey.user_id == recipient.id,
                UserKey.device_id.is_(None),
                UserKey.is_active.is_(True),
            )
            .order_by(UserKey.created_at.desc())
            .limit(1)
        )
    if signer_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No active signing public key registered for this recipient/device.",
        )

    canonical_payload = build_canonical_receipt_json(
        event_id=payload.event_id,
        document_id=doc.id,
        recipient_id=recipient.id,
        device_identifier=ident,
        device_sequence_no=payload.device_sequence_no,
        document_sha256=payload.document_sha256,
        encrypted_sha256=payload.encrypted_sha256,
        decryption_result=payload.decryption_result,
        event_timestamp_iso=payload.event_timestamp,
    )

    sig_valid = verify_ed25519_signature(
        signing_public_key_b64=signer_key.signing_public_key,
        message_bytes=canonical_payload.encode("utf-8"),
        signature_b64=payload.recipient_signature,
    )
    if not sig_valid:
        record_activity(
            db,
            action="RECEIPT_SIGNATURE_INVALID",
            actor_id=recipient.id,
            target_user_id=recipient.id,
            details={"document_id": doc.id, "event_id": payload.event_id, "device_id": device.id},
        )
        append_ledger_block(
            db,
            event_type="VERIFICATION_FAILED",
            event_ref=f"RECEIPT_SIG_FAIL:{payload.event_id}:{uuid.uuid4()}",
            document_id=doc.id,
            actor_id=recipient.id,
            payload={"event_id": payload.event_id, "device_id": device.id, "reason": "invalid_signature"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid Ed25519 receipt signature.",
        )

    receipt = DecryptionReceipt(
        event_id=payload.event_id,
        document_id=doc.id,
        recipient_id=recipient.id,
        device_id=device.id,
        device_sequence_no=payload.device_sequence_no,
        document_sha256=payload.document_sha256,
        encrypted_sha256=payload.encrypted_sha256,
        decryption_result=payload.decryption_result,
        event_timestamp=parsed_ts,
        canonical_payload=canonical_payload,
        recipient_signature=payload.recipient_signature,
        signer_key_fingerprint=signer_key.key_fingerprint,
        signature_verified=True,
        verification_status="VERIFIED" if payload.decryption_result == "SUCCESS" else payload.decryption_result,
    )
    db.add(receipt)
    db.flush()
    device.last_seen_at = _utc_now()

    record_activity(
        db,
        action="RECEIPT_VERIFIED",
        actor_id=recipient.id,
        target_user_id=recipient.id,
        details={
            "document_id": doc.id,
            "event_id": payload.event_id,
            "device_id": device.id,
            "decryption_result": payload.decryption_result,
        },
    )
    blk = append_ledger_block(
        db,
        event_type="DECRYPTION_RECEIPT_RECORDED",
        event_ref=f"RECEIPT:{receipt.id}",
        document_id=doc.id,
        actor_id=recipient.id,
        payload={
            "receipt_id": receipt.id,
            "event_id": payload.event_id,
            "device_id": device.id,
            "device_sequence_no": payload.device_sequence_no,
            "signer_key_fingerprint": signer_key.key_fingerprint,
        },
    )
    from app.services.decryption_activity_service import record_decryption_activity_event

    env_key = (
        db.scalar(select(UserKey).where(UserKey.id == envelope.key_id))
        if envelope and envelope.key_id
        else signer_key
    )
    is_offline_sync = abs((_utc_now() - parsed_ts).total_seconds()) > 30
    record_decryption_activity_event(
        db,
        event_id=payload.event_id,
        receipt_id=receipt.id,
        organization_id=doc.organization_id or recipient.organization_id,
        recipient=recipient,
        doc=doc,
        key_row=env_key,
        key_id=envelope.key_id if envelope else None,
        key_version=envelope.key_version if envelope else None,
        device_reference=ident,
        decryption_result="SUCCESS" if payload.decryption_result == "SUCCESS" else payload.decryption_result,
        plaintext_sha256_verified=(payload.document_sha256.lower() == doc.sha256_hash.lower()),
        receipt_signature_verified=True,
        ledger_reference=f"Block #{blk.sequence_no} ({blk.block_hash[:12]}...)",
        is_offline=is_offline_sync,
        decrypted_at_utc=parsed_ts,
        synced_at_utc=_utc_now() if is_offline_sync else None,
    )
    db.commit()
    db.refresh(receipt)

    return DecryptionReceiptOut(
        id=receipt.id,
        event_id=receipt.event_id,
        document_id=receipt.document_id,
        recipient_id=receipt.recipient_id,
        device_id=receipt.device_id,
        device_sequence_no=receipt.device_sequence_no,
        decryption_result=receipt.decryption_result,
        signature_verified=receipt.signature_verified,
        verification_status=receipt.verification_status,
        event_timestamp=receipt.event_timestamp,
        received_at=receipt.received_at,
    )


def list_cryptographic_activity(db: Session, *, limit: int = 50) -> list[CryptographicActivityItemOut]:
    rows = db.scalars(
        select(DecryptionReceipt).order_by(DecryptionReceipt.received_at.desc()).limit(limit)
    ).all()
    return [
        CryptographicActivityItemOut(
            id=r.id,
            event_id=r.event_id,
            document_id=r.document_id,
            document_code=r.document.document_code if r.document else "",
            document_title=r.document.title if r.document else "",
            recipient_id=r.recipient_id,
            recipient_code=r.recipient.recipient_code if r.recipient and r.recipient.recipient_code else "",
            recipient_name=r.recipient.full_name if r.recipient else "",
            device_id=r.device_id,
            device_identifier=r.device.device_identifier if r.device else "",
            device_name=r.device.device_name if r.device else "",
            device_platform=r.device.platform if r.device else "",
            device_sequence_no=r.device_sequence_no,
            decryption_result=r.decryption_result,
            signature_verified=r.signature_verified,
            verification_status=r.verification_status,
            signer_key_fingerprint=r.signer_key_fingerprint,
            event_timestamp=r.event_timestamp,
            received_at=r.received_at,
        )
        for r in rows
    ]


def get_recipient_sync_status(
    db: Session, *, recipient: User, device_identifier: str | None = None
) -> RecipientSyncStatusOut:
    """Return authoritative server authorization & device sequence state on reconnect."""
    device_active = False
    max_seq = 0
    ident = device_identifier.strip() if device_identifier else None
    if ident:
        device = db.scalar(
            select(RecipientDevice).where(
                RecipientDevice.user_id == recipient.id,
                RecipientDevice.device_identifier == ident,
            )
        )
        if device is not None:
            device_active = bool(device.is_active and device.revoked_at is None)
            max_seq = (
                db.scalar(
                    select(func.max(DecryptionReceipt.device_sequence_no)).where(
                        DecryptionReceipt.recipient_id == recipient.id,
                        DecryptionReceipt.device_id == device.id,
                    )
                )
                or 0
            )
    return RecipientSyncStatusOut(
        recipient_id=recipient.id,
        recipient_code=recipient.recipient_code or "",
        recipient_status=recipient.status,
        device_identifier=ident,
        device_active=device_active,
        max_device_sequence_no=int(max_seq),
        server_time=_utc_now(),
    )


def sync_decryption_receipts_batch(
    db: Session,
    *,
    recipient: User,
    receipts: list[DecryptionReceiptCreateRequest],
) -> ReceiptSyncBatchResponse:
    """Idempotently synchronize queued offline decryption receipts with conflict handling."""
    ordered = sorted(receipts, key=lambda r: r.device_sequence_no)
    results: list[ReceiptSyncItemResult] = []
    synced_count = 0
    already_synced_count = 0
    rejected_count = 0

    for item in ordered:
        existing = db.scalar(
            select(DecryptionReceipt).where(DecryptionReceipt.event_id == item.event_id)
        )
        if existing is not None:
            if existing.recipient_id == recipient.id:
                already_synced_count += 1
                results.append(
                    ReceiptSyncItemResult(
                        event_id=item.event_id,
                        device_sequence_no=item.device_sequence_no,
                        status="ALREADY_SYNCED",
                        verification_status=existing.verification_status,
                        server_received_at=existing.received_at,
                    )
                )
            else:
                rejected_count += 1
                results.append(
                    ReceiptSyncItemResult(
                        event_id=item.event_id,
                        device_sequence_no=item.device_sequence_no,
                        status="REJECTED",
                        verification_status="CONFLICT",
                        conflict_reason="DUPLICATE_EVENT_ID_CONFLICT",
                    )
                )
            continue

        # Check for missing sequence gap before submitting
        ident = item.device_identifier.strip()
        device = db.scalar(
            select(RecipientDevice).where(
                RecipientDevice.user_id == recipient.id,
                RecipientDevice.device_identifier == ident,
            )
        )
        prev_max_seq = None
        if device is not None:
            prev_max_seq = db.scalar(
                select(func.max(DecryptionReceipt.device_sequence_no)).where(
                    DecryptionReceipt.recipient_id == recipient.id,
                    DecryptionReceipt.device_id == device.id,
                )
            )

        try:
            saved = submit_decryption_receipt(db, recipient=recipient, payload=item)
            conflict_reason = None
            ver_status = saved.verification_status
            if prev_max_seq is not None and item.device_sequence_no > prev_max_seq + 1:
                conflict_reason = (
                    f"MISSING_SEQUENCE_GAP (expected {prev_max_seq + 1}, got {item.device_sequence_no})"
                )
                ver_status = "SEQUENCE_GAP_DETECTED"
                row = db.scalar(select(DecryptionReceipt).where(DecryptionReceipt.id == saved.id))
                if row is not None:
                    row.verification_status = ver_status
                record_activity(
                    db,
                    action="RECEIPT_SEQUENCE_GAP_DETECTED",
                    actor_id=recipient.id,
                    target_user_id=recipient.id,
                    details={
                        "event_id": item.event_id,
                        "expected_seq": prev_max_seq + 1,
                        "actual_seq": item.device_sequence_no,
                    },
                )
                db.commit()

            synced_count += 1
            results.append(
                ReceiptSyncItemResult(
                    event_id=item.event_id,
                    device_sequence_no=item.device_sequence_no,
                    status="SYNCED_VERIFIED",
                    verification_status=ver_status,
                    conflict_reason=conflict_reason,
                    server_received_at=saved.received_at,
                )
            )
        except HTTPException as exc:
            rejected_count += 1
            results.append(
                ReceiptSyncItemResult(
                    event_id=item.event_id,
                    device_sequence_no=item.device_sequence_no,
                    status="REJECTED",
                    verification_status="REJECTED",
                    conflict_reason=str(exc.detail),
                )
            )

    record_activity(
        db,
        action="SYNC_BATCH_COMPLETED",
        actor_id=recipient.id,
        target_user_id=recipient.id,
        details={
            "synced_count": synced_count,
            "already_synced_count": already_synced_count,
            "rejected_count": rejected_count,
        },
    )
    db.commit()

    return ReceiptSyncBatchResponse(
        synced_count=synced_count,
        already_synced_count=already_synced_count,
        rejected_count=rejected_count,
        server_time=_utc_now(),
        results=results,
    )
