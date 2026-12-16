import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import secrets
import uuid
import zipfile

from fastapi import HTTPException, UploadFile, status
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.time_utils import ensure_utc
from app.models.audit import ActivityLog
from app.models.document import Document, DocumentDistribution, DocumentKeyEnvelope
from app.models.provenance import (
    DecryptionReceipt,
    DocumentDistributionManifest,
    DocumentLineWatermark,
    DocumentWatermark,
    LeakInvestigation,
    ProvenanceLedgerBlock,
)
from app.models.user import KeyDocumentAssignment, RecipientDevice, User, UserKey
from app.schemas.document import (
    AdminDashboardStatsOut,
    CategoryCountOut,
    DocumentDetailOut,
    DocumentDistributionOut,
    DocumentEnvelopeSummaryOut,
    DocumentOut,
    DocumentVerificationOut,
    EncryptedDataViewerOut,
    EncryptedDocumentPackageOut,
    EnvelopeViewerSummaryOut,
    RecipientDashboardStatsOut,
    RecipientDocumentSummaryOut,
    RecipientEncryptedViewerOut,
    RecipientKeyEnvelopeOut,
    StatusCountOut,
    WatermarkAssignmentOut,
)
from app.schemas.investigation import WatermarkSummaryOut
from app.schemas.recipient import ActivityLogOut
from app.services.audit_service import record_activity
from app.services.crypto_service import encrypt_document_bytes, wrap_dek_for_recipient
from app.services.ledger_service import append_ledger_block
from app.services.provenance_service import create_and_sign_distribution_manifest, get_manifest_out
from app.services.watermark_service import (
    WATERMARK_MAC_BITS,
    WATERMARK_VERSION,
    build_encrypted_forensic_references,
    embed_forensic_watermark,
    generate_opaque_watermark_token,
)

ALLOWED_EXTENSIONS: dict[str, str] = {
    "pdf": "application/pdf",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "txt": "text/plain",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "xls": "application/vnd.ms-excel",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt": "application/vnd.ms-powerpoint",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "zip": "application/zip",
}

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _storage_root() -> Path:
    root = Path(settings.document_storage_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _safe_storage_path(storage_filename: str) -> Path:
    root = _storage_root()
    candidate = (root / storage_filename).resolve()
    if not candidate.is_relative_to(root):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid storage reference.",
        )
    return candidate


def _sanitize_original_filename(raw_filename: str | None) -> tuple[str, str]:
    """Strip paths, block traversal/null-bytes, and validate supported extension."""
    if not raw_filename or "\x00" in raw_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename.",
        )

    # Check both POSIX and Windows separators before taking basename
    if ".." in raw_filename.replace("\\", "/").split("/"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Path traversal in filename is not permitted.",
        )

    name = PureWindowsPath(PurePosixPath(raw_filename).name).name.strip()
    if not name or name in {".", ".."}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Filename cannot be empty.",
        )

    if "." not in name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must have a valid extension.",
        )

    ext = name.rsplit(".", 1)[-1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '.{ext}'.",
        )

    return name[:255], ext


def _validate_file_content(ext: str, content: bytes) -> None:
    """Verify actual binary content matches the declared file extension."""
    if ext == "pdf":
        if not content.startswith(b"%PDF-"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File content does not match PDF signature.",
            )
    elif ext == "png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File content does not match PNG signature.",
            )
    elif ext in {"jpg", "jpeg"}:
        if not content.startswith(b"\xff\xd8\xff"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File content does not match JPEG signature.",
            )
    elif ext in {"doc", "xls", "ppt"}:
        if not content.startswith(_OLE2_MAGIC):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File content does not match legacy Office (.{ext}) signature.",
            )
    elif ext in {"zip", "docx", "xlsx", "pptx"}:
        if not (content.startswith(b"PK\x03\x04") or content.startswith(b"PK\x05\x06")):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File content does not match .{ext} archive signature.",
            )
        try:
            with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
                names = set(zf.namelist())
                if ext in {"docx", "xlsx", "pptx"} and "[Content_Types].xml" not in names:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Invalid Office Open XML structure for .{ext}.",
                    )
        except zipfile.BadZipFile as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Corrupted or invalid .{ext} archive.",
            ) from exc
    elif ext == "txt":
        if b"\x00" in content:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Binary data is not allowed in .txt files.",
            )
        try:
            content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Text file must be valid UTF-8.",
            ) from exc


def _generate_unique_document_code(db: Session) -> str:
    for _ in range(10):
        candidate = f"DOC-{secrets.token_hex(6).upper()}"
        if db.scalar(select(Document.id).where(Document.document_code == candidate)) is None:
            return candidate
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Unable to allocate a unique Document ID.",
    )


def _to_document_out(doc: Document) -> DocumentOut:
    active_envelopes = [e for e in (doc.key_envelopes or []) if e.is_active]
    return DocumentOut(
        id=doc.id,
        document_code=doc.document_code,
        title=doc.title,
        document_type=doc.document_type,
        category=doc.category or doc.document_type,
        vessel_imo=doc.vessel_imo,
        voyage_ref=doc.voyage_ref,
        original_filename=doc.original_filename,
        file_extension=doc.file_extension,
        mime_type=doc.mime_type,
        file_size_bytes=doc.file_size_bytes,
        sha256_hash=doc.sha256_hash,
        uploaded_by=doc.uploaded_by,
        uploader_username=doc.uploader.username if doc.uploader else "",
        uploader_full_name=doc.uploader.full_name if doc.uploader else "",
        assigned_recipient_id=doc.assigned_recipient_id,
        assigned_recipient_code=(
            doc.assigned_recipient.recipient_code if doc.assigned_recipient else None
        ),
        assigned_recipient_name=(
            doc.assigned_recipient.full_name if doc.assigned_recipient else None
        ),
        assigned_at=doc.assigned_at,
        last_verified_at=doc.last_verified_at,
        last_verification_status=doc.last_verification_status,  # type: ignore[arg-type]
        is_encrypted=doc.is_encrypted,
        encryption_algorithm=doc.encryption_algorithm,
        key_reference_id=doc.key_reference_id,
        encryption_nonce=doc.encryption_nonce,
        encrypted_sha256_hash=doc.encrypted_sha256_hash,
        encrypted_size_bytes=doc.encrypted_size_bytes,
        encrypted_at=doc.encrypted_at,
        expires_at=ensure_utc(doc.expires_at),
        original_expires_at=ensure_utc(doc.original_expires_at),
        access_revoked=bool(doc.access_revoked),
        envelope_count=len(active_envelopes),
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


def _validate_assignable_recipient(
    db: Session, recipient_id: str | None, *, organization_id: str | None = None
) -> User | None:
    if not recipient_id:
        return None
    recipient = db.scalar(
        select(User).where(User.id == recipient_id.strip(), User.role == "RECIPIENT")
    )
    if recipient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assigned recipient not found.",
        )
    if organization_id is not None and recipient.organization_id != organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot assign a document to a recipient from another organization.",
        )
    if recipient.status == "REVOKED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot assign a document to a revoked recipient.",
        )
    return recipient


def _get_org_document_or_404(
    db: Session, *, document_id: str, organization_id: str | None = None
) -> Document:
    doc = db.scalar(select(Document).where(Document.id == document_id))
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    if organization_id is not None and doc.organization_id != organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Document belongs to another organization.",
        )
    return doc


async def upload_document(
    db: Session,
    *,
    admin_user: User,
    file: UploadFile,
    title: str,
    document_type: str = "OTHER",
    category: str | None = None,
    vessel_imo: str | None = None,
    voyage_ref: str | None = None,
    assigned_recipient_id: str | None = None,
) -> DocumentOut:
    """Validate, SHA-256 hash, and securely store an uploaded official document."""
    original_filename, ext = _sanitize_original_filename(file.filename)
    clean_title = title.strip()
    if len(clean_title) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Document title must be at least 2 characters.",
        )

    # Read up to max_document_size_bytes + 1 to enforce configurable size limit
    max_bytes = settings.max_document_size_bytes
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {max_bytes} bytes.",
        )

    _validate_file_content(ext, raw_bytes)
    recipient = _validate_assignable_recipient(
        db, assigned_recipient_id, organization_id=admin_user.organization_id
    )

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    document_code = _generate_unique_document_code(db)
    storage_filename = f"{uuid.uuid4()}.{ext}"
    dest_path = _safe_storage_path(storage_filename)

    # Write exact original binary bytes unmodified
    dest_path.write_bytes(raw_bytes)

    now = _utc_now()
    doc = Document(
        document_code=document_code,
        title=clean_title[:255],
        document_type=(document_type.strip().upper() or "OTHER")[:64],
        category=(category.strip()[:128] if category and category.strip() else document_type.strip()[:128]),
        vessel_imo=vessel_imo.strip()[:32] if vessel_imo and vessel_imo.strip() else None,
        voyage_ref=voyage_ref.strip()[:64] if voyage_ref and voyage_ref.strip() else None,
        original_filename=original_filename,
        file_extension=ext,
        mime_type=ALLOWED_EXTENSIONS[ext],
        file_size_bytes=len(raw_bytes),
        sha256_hash=sha256_hex,
        storage_filename=storage_filename,
        uploaded_by=admin_user.id,
        organization_id=admin_user.organization_id,
        assigned_recipient_id=recipient.id if recipient else None,
        assigned_at=now if recipient else None,
        last_verified_at=now,
        last_verification_status="VERIFIED",
    )

    try:
        db.add(doc)
        db.flush()
        record_activity(
            db,
            action="DOCUMENT_UPLOADED",
            actor_id=admin_user.id,
            target_user_id=recipient.id if recipient else None,
            details={
                "document_id": doc.id,
                "document_code": doc.document_code,
                "original_filename": doc.original_filename,
                "file_extension": doc.file_extension,
                "file_size_bytes": doc.file_size_bytes,
                "sha256_hash": doc.sha256_hash,
            },
        )
        append_ledger_block(
            db,
            event_type="DOCUMENT_UPLOADED",
            event_ref=f"UPLOAD:{doc.id}",
            document_id=doc.id,
            actor_id=admin_user.id,
            payload={
                "document_code": doc.document_code,
                "original_filename": doc.original_filename,
                "file_size_bytes": doc.file_size_bytes,
            },
        )
        append_ledger_block(
            db,
            event_type="SHA256_GENERATED",
            event_ref=f"SHA256:{doc.id}",
            document_id=doc.id,
            actor_id=admin_user.id,
            payload={"sha256_hash": doc.sha256_hash},
        )
        if recipient is not None:
            append_ledger_block(
                db,
                event_type="RECIPIENT_ASSIGNED",
                event_ref=f"ASSIGN:{doc.id}:{recipient.id}:{uuid.uuid4()}",
                document_id=doc.id,
                actor_id=admin_user.id,
                payload={"recipient_id": recipient.id, "recipient_code": recipient.recipient_code},
            )
        db.commit()
        db.refresh(doc)
    except Exception:
        dest_path.unlink(missing_ok=True)
        db.rollback()
        raise

    return _to_document_out(doc)


def list_documents(
    db: Session,
    *,
    q: str | None = None,
    document_type: str | None = None,
    verification_status: str | None = None,
    organization_id: str | None = None,
) -> list[DocumentOut]:
    stmt = select(Document).order_by(Document.created_at.desc())
    if organization_id is not None:
        stmt = stmt.where(Document.organization_id == organization_id)

    if q and q.strip():
        term = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Document.document_code.ilike(term),
                Document.title.ilike(term),
                Document.original_filename.ilike(term),
                Document.vessel_imo.ilike(term),
                Document.voyage_ref.ilike(term),
            )
        )
    if document_type and document_type.strip():
        stmt = stmt.where(Document.document_type == document_type.strip().upper())
    if verification_status and verification_status.strip():
        stmt = stmt.where(
            Document.last_verification_status == verification_status.strip().upper()
        )

    docs = db.scalars(stmt).all()
    return [_to_document_out(d) for d in docs]


def get_document_detail(
    db: Session, *, document_id: str, organization_id: str | None = None
) -> DocumentDetailOut:
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=organization_id
    )

    envelopes = db.scalars(
        select(DocumentKeyEnvelope)
        .where(DocumentKeyEnvelope.document_id == doc.id)
        .order_by(DocumentKeyEnvelope.created_at.desc())
    ).all()
    envelope_summaries = [
        DocumentEnvelopeSummaryOut(
            id=env.id,
            recipient_id=env.recipient_id,
            recipient_code=env.recipient.recipient_code if env.recipient else "",
            recipient_name=env.recipient.full_name if env.recipient else "",
            recipient_key_fingerprint=env.recipient_key_fingerprint,
            key_wrap_algorithm=env.key_wrap_algorithm,
            is_active=env.is_active,
            created_at=env.created_at,
        )
        for env in envelopes
    ]

    logs = db.scalars(
        select(ActivityLog)
        .where(ActivityLog.action.like("DOCUMENT_%"))
        .order_by(ActivityLog.created_at.desc())
        .limit(100)
    ).all()
    doc_logs = [
        ActivityLogOut.model_validate(entry)
        for entry in logs
        if entry.details_json.get("document_id") == doc.id
    ][:25]

    manifest = db.scalar(
        select(DocumentDistributionManifest).where(
            DocumentDistributionManifest.document_id == doc.id
        )
    )
    wm_rows = db.scalars(
        select(DocumentWatermark)
        .where(DocumentWatermark.document_id == doc.id)
        .order_by(DocumentWatermark.created_at.desc())
    ).all()
    wm_summaries = [
        WatermarkSummaryOut(
            id=w.id,
            watermark_id=w.watermark_id,
            document_id=w.document_id,
            recipient_id=w.recipient_id,
            recipient_code=w.recipient.recipient_code if w.recipient and w.recipient.recipient_code else "",
            recipient_name=w.recipient.full_name if w.recipient else "",
            manifest_id=w.manifest_id,
            watermark_status=w.watermark_status,
            algorithm=w.algorithm,
            algorithm_version=w.algorithm_version,
            original_sha256=w.original_sha256,
            derivative_sha256=w.derivative_sha256,
            created_at=w.created_at,
        )
        for w in wm_rows
    ]

    dist_rows = db.scalars(
        select(DocumentDistribution)
        .where(DocumentDistribution.document_id == doc.id)
        .order_by(DocumentDistribution.distributed_at.desc())
    ).all()

    return DocumentDetailOut(
        document=_to_document_out(doc),
        envelopes=envelope_summaries,
        distribution_manifest=get_manifest_out(manifest),
        watermarks=wm_summaries,
        distributions=[_to_distribution_out(db, d) for d in dist_rows],
        audit_trail=doc_logs,
    )


def _to_distribution_out(db: Session, dist: DocumentDistribution) -> DocumentDistributionOut:
    dec_receipt = db.scalar(
        select(DecryptionReceipt)
        .where(
            DecryptionReceipt.document_id == dist.document_id,
            DecryptionReceipt.recipient_id == dist.recipient_id,
            DecryptionReceipt.decryption_result == "SUCCESS",
        )
        .limit(1)
    )
    return DocumentDistributionOut(
        id=dist.id,
        document_id=dist.document_id,
        document_code=dist.document.document_code if dist.document else "",
        document_title=dist.document.title if dist.document else "",
        uploader_name=(
            dist.document.uploader.full_name
            if dist.document and dist.document.uploader
            else ""
        ),
        organization_id=dist.organization_id,
        recipient_id=dist.recipient_id,
        recipient_code=dist.recipient.recipient_code or "" if dist.recipient else "",
        recipient_name=dist.recipient.full_name if dist.recipient else "",
        key_id=dist.key_id,
        key_version=dist.key_version,
        watermark_id=dist.watermark_id,
        original_sha256=dist.original_sha256,
        derivative_sha256=dist.derivative_sha256,
        encrypted_sha256=dist.encrypted_sha256,
        encryption_algorithm=dist.encryption_algorithm,
        distribution_status=dist.distribution_status,
        verification_status=dist.verification_status,
        decryption_status="DECRYPTED" if dec_receipt is not None else "PENDING",
        failure_reason=dist.failure_reason,
        distributed_at=dist.distributed_at,
    )


def assign_document_recipient(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
    recipient_id: str | None,
) -> DocumentOut:
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )

    recipient = _validate_assignable_recipient(
        db, recipient_id, organization_id=admin_user.organization_id
    )
    doc.assigned_recipient_id = recipient.id if recipient else None
    doc.assigned_at = _utc_now() if recipient else None

    record_activity(
        db,
        action="DOCUMENT_ASSIGNED",
        actor_id=admin_user.id,
        target_user_id=recipient.id if recipient else None,
        details={
            "document_id": doc.id,
            "document_code": doc.document_code,
            "assigned_recipient_code": recipient.recipient_code if recipient else None,
        },
    )
    append_ledger_block(
        db,
        event_type="RECIPIENT_ASSIGNED",
        event_ref=f"ASSIGN:{doc.id}:{recipient.id if recipient else 'NONE'}:{uuid.uuid4()}",
        document_id=doc.id,
        actor_id=admin_user.id,
        payload={
            "recipient_id": recipient.id if recipient else None,
            "recipient_code": recipient.recipient_code if recipient else None,
        },
    )
    db.commit()
    db.refresh(doc)
    return _to_document_out(doc)


def verify_document_integrity(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
) -> DocumentVerificationOut:
    """Recalculate SHA-256 of stored file (encrypted or plaintext) and compare with registered hash."""
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )

    file_path = _safe_storage_path(doc.storage_filename)
    now = _utc_now()
    expected_hash = (
        doc.encrypted_sha256_hash if doc.is_encrypted and doc.encrypted_sha256_hash else doc.sha256_hash
    )

    if not file_path.is_file():
        actual_hash = None
        new_status = "MISSING"
        matched = False
    else:
        hasher = hashlib.sha256()
        with file_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                hasher.update(chunk)
        actual_hash = hasher.hexdigest()
        matched = secrets.compare_digest(actual_hash, expected_hash)
        new_status = "VERIFIED" if matched else "TAMPERED"

    doc.last_verified_at = now
    doc.last_verification_status = new_status

    record_activity(
        db,
        action="DOCUMENT_INTEGRITY_VERIFIED" if matched else "DOCUMENT_INTEGRITY_FAILED",
        actor_id=admin_user.id,
        target_user_id=doc.assigned_recipient_id,
        details={
            "document_id": doc.id,
            "document_code": doc.document_code,
            "status": new_status,
            "is_encrypted": doc.is_encrypted,
            "expected_sha256": expected_hash,
            "actual_sha256": actual_hash,
        },
    )
    if not matched:
        append_ledger_block(
            db,
            event_type="VERIFICATION_FAILED",
            event_ref=f"VERIFY_FAIL:{doc.id}:{uuid.uuid4()}",
            document_id=doc.id,
            actor_id=admin_user.id,
            payload={"status": new_status, "expected_sha256": expected_hash, "actual_sha256": actual_hash},
        )
    db.commit()

    return DocumentVerificationOut(
        document_id=doc.id,
        document_code=doc.document_code,
        status=new_status,  # type: ignore[arg-type]
        match=matched,
        expected_sha256=expected_hash,
        actual_sha256=actual_hash,
        verified_at=now,
    )


def _secure_remove_file(path: Path) -> None:
    """Overwrite plaintext file with zeros before unlinking (best-effort)."""
    if path.is_file():
        size = path.stat().st_size
        if size > 0:
            with path.open("r+b") as fh:
                fh.write(b"\x00" * size)
                fh.flush()
                os.fsync(fh.fileno())
        path.unlink(missing_ok=True)


def encrypt_and_distribute_document(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
    recipient_ids: list[str],
    key_ids: dict[str, str] | None = None,
    key_selections: dict[str, Any] | None = None,
    expires_at: datetime | None = None,
) -> DocumentDetailOut:
    """Encrypt document with AES-256-GCM, wrap DEK per recipient, and remove plaintext."""
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )

    if doc.is_encrypted:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Document is already encrypted.",
        )

    unique_recipient_ids = list(dict.fromkeys(rid.strip() for rid in recipient_ids if rid.strip()))
    if not unique_recipient_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one active recipient must be selected.",
        )

    recipient_targets: list[tuple[User, UserKey]] = []
    failed_targets: list[tuple[User | None, int, str]] = []
    for rid in unique_recipient_ids:
        rec = db.scalar(select(User).where(User.id == rid, User.role == "RECIPIENT"))
        if rec is None:
            failed_targets.append((None, status.HTTP_404_NOT_FOUND, f"Recipient '{rid}' not found."))
            continue
        if admin_user.organization_id is not None and rec.organization_id != admin_user.organization_id:
            failed_targets.append(
                (
                    None,
                    status.HTTP_403_FORBIDDEN,
                    f"Recipient '{rec.recipient_code}' belongs to another organization.",
                )
            )
            continue
        if rec.status != "ACTIVE":
            failed_targets.append(
                (
                    rec,
                    status.HTTP_409_CONFLICT,
                    f"Recipient '{rec.recipient_code}' is not ACTIVE (status: {rec.status}).",
                )
            )
            continue
        sel_meta = key_selections.get(rec.id) if key_selections else None
        requested_key_id = (
            sel_meta.key_id
            if sel_meta is not None and hasattr(sel_meta, "key_id")
            else (sel_meta.get("key_id") if isinstance(sel_meta, dict) else None)
        ) or (key_ids.get(rec.id) if key_ids else None)

        if requested_key_id:
            candidate_key = db.scalar(select(UserKey).where(UserKey.id == requested_key_id))
            if candidate_key is None:
                failed_targets.append(
                    (rec, status.HTTP_404_NOT_FOUND, f"Selected key '{requested_key_id}' for '{rec.recipient_code}' not found.")
                )
                continue
            if candidate_key.user_id != rec.id:
                failed_targets.append(
                    (rec, status.HTTP_403_FORBIDDEN, f"Selected key '{candidate_key.key_code or candidate_key.id}' does not belong to recipient '{rec.recipient_code}'.")
                )
                continue
            if (
                not candidate_key.is_active
                or candidate_key.key_status != "ACTIVE"
                or candidate_key.verification_status != "VERIFIED"
            ):
                failed_targets.append(
                    (
                        rec,
                        status.HTTP_409_CONFLICT,
                        f"Selected key '{candidate_key.key_code}' for '{rec.recipient_code}' is not ACTIVE and VERIFIED (status: {candidate_key.key_status}/{candidate_key.verification_status}).",
                    )
                )
                continue
            if "X25519" not in (candidate_key.key_type or ""):
                failed_targets.append(
                    (rec, status.HTTP_400_BAD_REQUEST, f"Selected key '{candidate_key.key_code}' does not support X25519 encryption.")
                )
                continue
            exp_ver = (
                sel_meta.key_version
                if sel_meta is not None and hasattr(sel_meta, "key_version")
                else (sel_meta.get("key_version") if isinstance(sel_meta, dict) else None)
            )
            exp_fp = (
                sel_meta.key_fingerprint
                if sel_meta is not None and hasattr(sel_meta, "key_fingerprint")
                else (sel_meta.get("key_fingerprint") if isinstance(sel_meta, dict) else None)
            )
            if exp_ver is not None and int(exp_ver) != int(candidate_key.key_version):
                failed_targets.append(
                    (rec, status.HTTP_409_CONFLICT, f"Key version mismatch for '{rec.recipient_code}': expected v{exp_ver}, database has v{candidate_key.key_version}.")
                )
                continue
            if exp_fp is not None and exp_fp.strip() != candidate_key.key_fingerprint:
                failed_targets.append(
                    (rec, status.HTTP_409_CONFLICT, f"Key fingerprint mismatch for '{rec.recipient_code}'.")
                )
                continue
            existing_kda = db.scalar(
                select(KeyDocumentAssignment).where(KeyDocumentAssignment.key_id == candidate_key.id)
            )
            if (
                (candidate_key.assigned_document_id is not None and candidate_key.assigned_document_id != doc.id)
                or (existing_kda is not None and existing_kda.document_id != doc.id)
            ):
                failed_targets.append(
                    (
                        rec,
                        status.HTTP_409_CONFLICT,
                        "This encryption key is already assigned to another document. Generate or select a new available key.",
                    )
                )
                continue
            active_key = candidate_key
        else:
            existing_same_doc = db.scalar(
                select(UserKey)
                .join(KeyDocumentAssignment, KeyDocumentAssignment.key_id == UserKey.id)
                .where(
                    KeyDocumentAssignment.document_id == doc.id,
                    KeyDocumentAssignment.recipient_id == rec.id,
                    UserKey.is_active.is_(True),
                    UserKey.key_status == "ACTIVE",
                    UserKey.verification_status == "VERIFIED",
                )
                .limit(1)
            )
            if existing_same_doc is not None:
                active_key = existing_same_doc
            else:
                active_key = db.scalar(
                    select(UserKey)
                    .where(
                        UserKey.user_id == rec.id,
                        UserKey.is_active.is_(True),
                        UserKey.key_status == "ACTIVE",
                        UserKey.verification_status == "VERIFIED",
                        UserKey.assigned_document_id.is_(None),
                    )
                    .order_by(UserKey.key_version.desc(), UserKey.created_at.desc())
                    .limit(1)
                )
        if active_key is None:
            failed_targets.append(
                (
                    rec,
                    status.HTTP_409_CONFLICT,
                    f"Recipient '{rec.recipient_code}' has no verified active encryption public key.",
                )
            )
            continue
        recipient_targets.append((rec, active_key))

    has_security_or_strict_failure = bool(key_selections) or any(
        code in (status.HTTP_403_FORBIDDEN, status.HTTP_404_NOT_FOUND, status.HTTP_400_BAD_REQUEST)
        for _, code, _ in failed_targets
    )
    if not recipient_targets or (failed_targets and has_security_or_strict_failure):
        first_status = failed_targets[0][1] if failed_targets else status.HTTP_409_CONFLICT
        reasons = "; ".join(reason for _, _, reason in failed_targets) or "No eligible recipients."
        raise HTTPException(status_code=first_status, detail=reasons)

    plaintext_path = _safe_storage_path(doc.storage_filename)
    if not plaintext_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Original document file is missing from storage.",
        )

    plaintext_bytes = plaintext_path.read_bytes()
    if not secrets.compare_digest(hashlib.sha256(plaintext_bytes).hexdigest(), doc.sha256_hash):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Original file failed SHA-256 integrity check prior to encryption.",
        )

    dek, enc_result = encrypt_document_bytes(
        plaintext_bytes,
        document_id=doc.id,
        document_code=doc.document_code,
        sha256_hash=doc.sha256_hash,
        original_filename=doc.original_filename,
        file_extension=doc.file_extension,
    )

    enc_storage_filename = f"{uuid.uuid4()}.enc"
    enc_path = _safe_storage_path(enc_storage_filename)
    enc_path.write_bytes(enc_result.ciphertext)
    created_enc_paths: list[Path] = [enc_path]

    forensic_ref_filename: str | None = None
    forensic_ref_blob = build_encrypted_forensic_references(
        plaintext_bytes,
        file_extension=doc.file_extension,
        document_id=doc.id,
    )
    if forensic_ref_blob is not None:
        forensic_ref_filename = f"{uuid.uuid4()}.fref"
        fref_path = _safe_storage_path(forensic_ref_filename)
        fref_path.write_bytes(forensic_ref_blob)
        created_enc_paths.append(fref_path)

    now = _utc_now()
    try:
        doc.storage_filename = enc_storage_filename
        doc.is_encrypted = True
        doc.encryption_algorithm = "AES-256-GCM"
        doc.key_reference_id = f"KREF-{secrets.token_hex(6).upper()}"
        doc.encryption_nonce = enc_result.nonce_b64
        doc.document_aad = enc_result.document_aad
        doc.encrypted_sha256_hash = enc_result.encrypted_sha256_hash
        doc.encrypted_size_bytes = len(enc_result.ciphertext)
        doc.encrypted_at = now
        if expires_at is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Document expiry date and time is required for recipient assignment.",
            )
        norm_exp_aware = (
            expires_at.astimezone(timezone.utc)
            if expires_at.tzinfo is not None
            else expires_at.replace(tzinfo=timezone.utc)
        )
        if norm_exp_aware <= now:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Expiry timestamp must be in the future (UTC).",
            )
        norm_exp = norm_exp_aware.replace(tzinfo=None)
        doc.expires_at = norm_exp
        if doc.original_expires_at is None:
            doc.original_expires_at = norm_exp
        doc.last_verified_at = now
        doc.last_verification_status = "VERIFIED"
        if doc.assigned_recipient_id is None:
            doc.assigned_recipient_id = recipient_targets[0][0].id
            doc.assigned_at = now

        manifest = create_and_sign_distribution_manifest(
            db,
            admin_user=admin_user,
            doc=doc,
            recipient_ids=[rec.id for rec, _ in recipient_targets],
        )
        db.flush()

        for rec, active_key in recipient_targets:
            watermark_id = secrets.token_hex(16)
            opaque_hex, token = generate_opaque_watermark_token()
            wm_res = embed_forensic_watermark(
                plaintext_bytes,
                file_extension=doc.file_extension,
                token=token,
                opaque_token=opaque_hex,
            )

            if wm_res.supported:
                deriv_sha256 = hashlib.sha256(wm_res.derivative_bytes).hexdigest()
                deriv_dek, deriv_enc = encrypt_document_bytes(
                    wm_res.derivative_bytes,
                    document_id=doc.id,
                    document_code=doc.document_code,
                    sha256_hash=deriv_sha256,
                    original_filename=doc.original_filename,
                    file_extension=doc.file_extension,
                )
                deriv_filename = f"{uuid.uuid4()}.enc"
                deriv_path = _safe_storage_path(deriv_filename)
                deriv_path.write_bytes(deriv_enc.ciphertext)
                created_enc_paths.append(deriv_path)

                wrapped = wrap_dek_for_recipient(
                    deriv_dek,
                    recipient_encryption_public_key_b64=active_key.encryption_public_key,
                    document_id=doc.id,
                    document_code=doc.document_code,
                    recipient_id=rec.id,
                    organization_id=doc.organization_id or admin_user.organization_id,
                    key_id=active_key.id,
                    key_version=active_key.key_version,
                )
                wm_row = DocumentWatermark(
                    watermark_id=watermark_id,
                    document_id=doc.id,
                    recipient_id=rec.id,
                    manifest_id=manifest.id,
                    watermark_status="EMBEDDED",
                    algorithm=wm_res.algorithm,
                    algorithm_version=WATERMARK_VERSION,
                    original_sha256=doc.sha256_hash,
                    derivative_sha256=deriv_sha256,
                    derivative_storage_filename=deriv_filename,
                    derivative_encryption_nonce=deriv_enc.nonce_b64,
                    derivative_document_aad=deriv_enc.document_aad,
                    derivative_encrypted_sha256=deriv_enc.encrypted_sha256_hash,
                    opaque_token=wm_res.opaque_token or opaque_hex,
                    perceptual_hash=wm_res.perceptual_hash,
                    line_count=len(wm_res.line_records),
                    watermark_details=json.dumps(
                        {
                            "recipient_code": rec.recipient_code,
                            "document_code": doc.document_code,
                            "manifest_id": manifest.id,
                            "algorithm": wm_res.algorithm,
                            "mac_bits": WATERMARK_MAC_BITS,
                            "line_count": len(wm_res.line_records),
                            "embedded_at": now.isoformat().replace("+00:00", "Z"),
                            "forensic_ref_filename": forensic_ref_filename,
                        }
                    ),
                    verification_status="VERIFIED",
                )
                db.add(wm_row)
                db.flush()
                append_ledger_block(
                    db,
                    event_type="WATERMARK_GENERATED",
                    event_ref=f"WM:{watermark_id}",
                    document_id=doc.id,
                    actor_id=admin_user.id,
                    payload={
                        "watermark_id": watermark_id,
                        "recipient_id": rec.id,
                        "algorithm": wm_res.algorithm,
                        "line_count": len(wm_res.line_records),
                        "original_sha256": doc.sha256_hash,
                        "derivative_sha256": deriv_sha256,
                    },
                )
            else:
                wm_row = None
                wrapped = wrap_dek_for_recipient(
                    dek,
                    recipient_encryption_public_key_b64=active_key.encryption_public_key,
                    document_id=doc.id,
                    document_code=doc.document_code,
                    recipient_id=rec.id,
                    organization_id=doc.organization_id or admin_user.organization_id,
                    key_id=active_key.id,
                    key_version=active_key.key_version,
                )
                db.add(
                    DocumentWatermark(
                        watermark_id=watermark_id,
                        document_id=doc.id,
                        recipient_id=rec.id,
                        manifest_id=manifest.id,
                        watermark_status="UNAVAILABLE",
                        algorithm="NONE",
                        algorithm_version="1.0",
                        original_sha256=doc.sha256_hash,
                        derivative_sha256=doc.sha256_hash,
                        watermark_details=json.dumps(
                            {
                                "recipient_code": rec.recipient_code,
                                "document_code": doc.document_code,
                                "manifest_id": manifest.id,
                                "note": "File format not watermark-embeddable; original encrypted copy bound.",
                            }
                        ),
                        verification_status="NOT_APPLICABLE",
                    )
                )

            assign_now = _utc_now()
            updated_rows = db.execute(
                update(UserKey)
                .where(
                    UserKey.id == active_key.id,
                    or_(
                        UserKey.assigned_document_id.is_(None),
                        UserKey.assigned_document_id == doc.id,
                    ),
                )
                .values(
                    assigned_document_id=doc.id,
                    assigned_at=assign_now,
                    assignment_status="ASSIGNED",
                )
            ).rowcount
            if not updated_rows:
                db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This encryption key is already assigned to another document. Generate or select a new available key.",
                )

            existing_kda = db.scalar(
                select(KeyDocumentAssignment).where(KeyDocumentAssignment.key_id == active_key.id)
            )
            if existing_kda is None:
                try:
                    db.add(
                        KeyDocumentAssignment(
                            key_id=active_key.id,
                            document_id=doc.id,
                            recipient_id=rec.id,
                            organization_id=doc.organization_id or admin_user.organization_id,
                            assigned_at=assign_now,
                        )
                    )
                    db.flush()
                except IntegrityError as exc:
                    db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="This encryption key is already assigned to another document. Generate or select a new available key.",
                    ) from exc
            elif existing_kda.document_id != doc.id:
                db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This encryption key is already assigned to another document. Generate or select a new available key.",
                )

            env = DocumentKeyEnvelope(
                document_id=doc.id,
                recipient_id=rec.id,
                organization_id=doc.organization_id or admin_user.organization_id,
                key_id=active_key.id,
                key_version=active_key.key_version,
                watermark_id=watermark_id,
                encrypted_file_reference=deriv_filename if wm_res.supported else enc_storage_filename,
                file_sha256=(
                    deriv_enc.encrypted_sha256_hash
                    if wm_res.supported
                    else enc_result.encrypted_sha256_hash
                ),
                verification_status="VERIFIED",
                recipient_key_fingerprint=active_key.key_fingerprint,
                key_wrap_algorithm="X25519-HKDF-SHA256-AES-256-GCM",
                ephemeral_public_key=wrapped.ephemeral_public_key_b64,
                wrap_nonce=wrapped.wrap_nonce_b64,
                wrapped_dek=wrapped.wrapped_dek_b64,
                envelope_aad=wrapped.envelope_aad,
                is_active=True,
            )
            db.add(env)
            db.flush()
            append_ledger_block(
                db,
                event_type="RECIPIENT_KEY_PACKAGE_CREATED",
                event_ref=f"KEYPKG_NEW:{env.id}",
                document_id=doc.id,
                actor_id=admin_user.id,
                payload={
                    "envelope_id": env.id,
                    "organization_id": doc.organization_id,
                    "document_id": doc.id,
                    "document_code": doc.document_code,
                    "recipient_id": rec.id,
                    "recipient_code": rec.recipient_code,
                    "key_id": active_key.id,
                    "key_version": active_key.key_version,
                    "key_wrap_algorithm": "X25519-HKDF-SHA256-AES-256-GCM",
                },
            )

            dist_row = DocumentDistribution(
                document_id=doc.id,
                organization_id=doc.organization_id or admin_user.organization_id,
                recipient_id=rec.id,
                key_id=active_key.id,
                key_version=active_key.key_version,
                key_fingerprint=active_key.key_fingerprint,
                watermark_id=watermark_id,
                derivative_storage_filename=deriv_filename if wm_res.supported else None,
                original_sha256=doc.sha256_hash,
                derivative_sha256=deriv_sha256 if wm_res.supported else doc.sha256_hash,
                encrypted_storage_filename=(
                    deriv_filename if wm_res.supported else enc_storage_filename
                ),
                encrypted_sha256=(
                    deriv_enc.encrypted_sha256_hash
                    if wm_res.supported
                    else enc_result.encrypted_sha256_hash
                ),
                encryption_algorithm="AES-256-GCM",
                encryption_nonce=(
                    deriv_enc.nonce_b64 if wm_res.supported else enc_result.nonce_b64
                ),
                document_aad=(
                    deriv_enc.document_aad if wm_res.supported else enc_result.document_aad
                ),
                envelope_id=env.id,
                distribution_status="DISTRIBUTED",
                verification_status="VERIFIED",
                distributed_by=admin_user.id,
                distributed_at=now,
            )
            db.add(dist_row)
            db.flush()
            if wm_res.supported and wm_row is not None and wm_res.line_records:
                org_id_val = doc.organization_id or admin_user.organization_id
                for lspec in wm_res.line_records:
                    db.add(
                        DocumentLineWatermark(
                            watermark_record_id=wm_row.id,
                            document_id=doc.id,
                            recipient_id=rec.id,
                            organization_id=org_id_val,
                            distribution_id=dist_row.id,
                            page_number=lspec.page_number,
                            line_index=lspec.line_index,
                            line_watermark_id=lspec.line_watermark_id,
                            line_opaque_token=lspec.line_opaque_token,
                            line_token_tag=lspec.line_token_tag,
                            line_content_hash=lspec.line_content_hash,
                            band_bbox_json=json.dumps(lspec.band_bbox) if lspec.band_bbox else None,
                        )
                    )

        for failed_rec, _code, reason in failed_targets:
            if failed_rec is not None:
                db.add(
                    DocumentDistribution(
                        document_id=doc.id,
                        organization_id=doc.organization_id or admin_user.organization_id,
                        recipient_id=failed_rec.id,
                        original_sha256=doc.sha256_hash,
                        distribution_status="FAILED",
                        verification_status="FAILED",
                        failure_reason=reason[:255],
                        distributed_by=admin_user.id,
                        distributed_at=now,
                    )
                )

        append_ledger_block(
            db,
            event_type="DOCUMENT_ENCRYPTED",
            event_ref=f"ENCRYPT:{doc.id}",
            document_id=doc.id,
            actor_id=admin_user.id,
            payload={
                "algorithm": "AES-256-GCM",
                "encrypted_sha256_hash": enc_result.encrypted_sha256_hash,
                "recipient_count": len(recipient_targets),
            },
        )
        append_ledger_block(
            db,
            event_type="MANIFEST_CREATED",
            event_ref=f"MANIFEST:{manifest.id}",
            document_id=doc.id,
            actor_id=admin_user.id,
            payload={
                "manifest_id": manifest.id,
                "manifest_sha256": manifest.manifest_sha256,
                "officer_key_fingerprint": manifest.officer_key_fingerprint,
            },
        )

        record_activity(
            db,
            action="DOCUMENT_ENCRYPTED_DISTRIBUTED",
            actor_id=admin_user.id,
            details={
                "document_id": doc.id,
                "document_code": doc.document_code,
                "algorithm": "AES-256-GCM",
                "recipient_count": len(recipient_targets),
                "encrypted_sha256_hash": enc_result.encrypted_sha256_hash,
            },
        )
        db.commit()
    except Exception:
        for p in created_enc_paths:
            p.unlink(missing_ok=True)
        db.rollback()
        raise

    # Securely remove the original plaintext file once encrypted storage is committed
    _secure_remove_file(plaintext_path)
    return get_document_detail(db, document_id=doc.id)


def list_recipient_documents(db: Session, *, recipient: User) -> list[RecipientDocumentSummaryOut]:
    """List encrypted documents in the recipient's organization for which they hold an active envelope."""
    stmt = (
        select(Document)
        .join(DocumentKeyEnvelope, DocumentKeyEnvelope.document_id == Document.id)
        .where(
            DocumentKeyEnvelope.recipient_id == recipient.id,
            DocumentKeyEnvelope.is_active.is_(True),
            Document.is_encrypted.is_(True),
        )
    )
    if recipient.organization_id is not None:
        stmt = stmt.where(Document.organization_id == recipient.organization_id)
    docs = db.scalars(stmt.order_by(Document.created_at.desc())).all()

    from app.services.permission_service import get_latest_permission_map

    perm_map = get_latest_permission_map(
        db, recipient_id=recipient.id, document_ids=[d.id for d in docs]
    )
    results: list[RecipientDocumentSummaryOut] = []
    for d in docs:
        dist = db.scalar(
            select(DocumentDistribution)
            .where(
                DocumentDistribution.document_id == d.id,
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
        perm = perm_map.get(d.id)
        results.append(
            RecipientDocumentSummaryOut(
                id=d.id,
                document_code=d.document_code,
                title=d.title,
                document_type=d.document_type,
                category=d.category or d.document_type,
                vessel_imo=d.vessel_imo,
                voyage_ref=d.voyage_ref,
                original_filename=d.original_filename,
                file_extension=d.file_extension,
                mime_type=d.mime_type,
                file_size_bytes=d.file_size_bytes,
                sha256_hash=None,
                is_encrypted=d.is_encrypted,
                encryption_algorithm=None,
                encrypted_at=d.encrypted_at,
                distribution_id=None,
                distribution_status=dist.distribution_status if dist else None,
                distributed_at=dist.distributed_at if dist else None,
                key_id=None,
                key_code=None,
                key_version=None,
                expires_at=ensure_utc(d.expires_at),
                original_expires_at=ensure_utc(d.original_expires_at),
                access_revoked=bool(getattr(d, "access_revoked", False)),
                watermark_id=None,
                encrypted_size_bytes=d.encrypted_size_bytes,
                encrypted_sha256_hash=None,
                permission_status=perm.status if perm else "NONE",
                permission_request_id=perm.id if perm else None,
                permission_requested_at=perm.requested_at if perm else None,
                permission_decided_at=perm.decided_at if perm else None,
            )
        )
    return results


def get_recipient_document_package(
    db: Session, *, recipient: User, document_id: str
) -> EncryptedDocumentPackageOut:
    """Return the encrypted document package & recipient key envelope for client-side decryption."""
    doc = db.scalar(select(Document).where(Document.id == document_id, Document.is_encrypted.is_(True)))
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted document not found.",
        )
    if recipient.organization_id is not None and doc.organization_id != recipient.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to access documents from another organization.",
        )

    from app.services.decryption_activity_service import record_decryption_activity_event
    from app.services.permission_service import verify_recipient_decryption_permission

    if getattr(doc, "access_revoked", False):
        record_decryption_activity_event(
            db,
            recipient=recipient,
            doc=doc,
            decryption_result="REVOKED",
            failure_reason=doc.access_revocation_reason or "Document access revoked by Admin.",
            is_suspicious=True,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access to this document has been revoked by your Administrator.",
        )
    if getattr(doc, "expires_at", None) is not None:
        exp = doc.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if _utc_now() > exp:
            record_decryption_activity_event(
                db,
                recipient=recipient,
                doc=doc,
                decryption_result="EXPIRED",
                failure_reason="Document access window has expired.",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access to this document has expired.",
            )
    if (
        getattr(doc, "max_access_attempts", None) is not None
        and getattr(doc, "failed_access_attempts", 0) >= doc.max_access_attempts
    ):
        record_decryption_activity_event(
            db,
            recipient=recipient,
            doc=doc,
            decryption_result="ATTEMPT_LIMIT_EXCEEDED",
            failure_reason="Maximum decryption attempt limit exceeded.",
            is_suspicious=True,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Maximum decryption attempt limit exceeded for this document.",
        )

    envelope = db.scalar(
        select(DocumentKeyEnvelope)
        .where(
            DocumentKeyEnvelope.document_id == doc.id,
            DocumentKeyEnvelope.recipient_id == recipient.id,
            DocumentKeyEnvelope.is_active.is_(True),
        )
        .order_by(DocumentKeyEnvelope.created_at.desc())
        .limit(1)
    )
    if envelope is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to access this encrypted document.",
        )

    dist_row = db.scalar(
        select(DocumentDistribution)
        .where(
            DocumentDistribution.document_id == doc.id,
            DocumentDistribution.recipient_id == recipient.id,
            DocumentDistribution.envelope_id == envelope.id,
        )
        .limit(1)
    )
    env_key = (
        db.scalar(select(UserKey).where(UserKey.id == envelope.key_id))
        if envelope.key_id
        else None
    )

    wm = db.scalar(
        select(DocumentWatermark).where(
            DocumentWatermark.document_id == doc.id,
            DocumentWatermark.recipient_id == recipient.id,
        )
    )
    if (
        wm is not None
        and wm.watermark_status == "EMBEDDED"
        and wm.derivative_storage_filename
    ):
        payload_filename = wm.derivative_storage_filename
        pkg_sha256 = wm.derivative_sha256
        pkg_enc_sha256 = wm.derivative_encrypted_sha256 or ""
        pkg_nonce = wm.derivative_encryption_nonce or ""
        pkg_aad = wm.derivative_document_aad or ""
        wm_status = "EMBEDDED"
    else:
        payload_filename = doc.storage_filename
        pkg_sha256 = doc.sha256_hash
        pkg_enc_sha256 = doc.encrypted_sha256_hash or ""
        pkg_nonce = doc.encryption_nonce or ""
        pkg_aad = doc.document_aad or ""
        wm_status = wm.watermark_status if wm else "UNAVAILABLE"

    enc_path = _safe_storage_path(payload_filename)
    if not enc_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted document payload is missing from storage.",
        )

    ciphertext_bytes = enc_path.read_bytes()
    record_activity(
        db,
        action="DOCUMENT_PACKAGE_FETCHED",
        actor_id=recipient.id,
        target_user_id=recipient.id,
        details={"document_id": doc.id, "document_code": doc.document_code},
    )
    db.commit()

    verify_recipient_decryption_permission(db, recipient=recipient, doc=doc)
    append_ledger_block(
        db,
        event_type="RECIPIENT_KEY_PACKAGE_RECOVERED",
        event_ref=f"KEYPKG_REC:{envelope.id}:{secrets.token_hex(4)}",
        document_id=doc.id,
        actor_id=recipient.id,
        payload={
            "envelope_id": envelope.id,
            "organization_id": doc.organization_id,
            "document_id": doc.id,
            "document_code": doc.document_code,
            "recipient_id": recipient.id,
            "recipient_code": recipient.recipient_code,
            "key_id": envelope.key_id,
            "key_version": envelope.key_version,
            "key_wrap_algorithm": envelope.key_wrap_algorithm,
        },
    )
    db.commit()
    server_now = _utc_now()
    exp_str = doc.expires_at.isoformat() if doc.expires_at else "NONE"
    srv_str = server_now.isoformat()
    import hmac as _hmac

    auth_sig = _hmac.new(
        settings.watermark_hmac_secret.encode("utf-8"),
        f"{doc.id}|{recipient.id}|{exp_str}|{srv_str}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return EncryptedDocumentPackageOut(
        document_id=doc.id,
        document_code=doc.document_code,
        title=doc.title,
        document_type=doc.document_type,
        original_filename=doc.original_filename,
        file_extension=doc.file_extension,
        mime_type=doc.mime_type,
        file_size_bytes=doc.file_size_bytes,
        sha256_hash=pkg_sha256,
        encrypted_sha256_hash=pkg_enc_sha256,
        encryption_algorithm=doc.encryption_algorithm or "AES-256-GCM",
        encryption_nonce=pkg_nonce,
        document_aad=pkg_aad,
        ciphertext_b64=base64.b64encode(ciphertext_bytes).decode("ascii"),
        expires_at=ensure_utc(doc.expires_at),
        server_time_utc=server_now,
        authorization_signature=auth_sig,
        envelope=RecipientKeyEnvelopeOut(
            id=envelope.id,
            document_id=envelope.document_id,
            recipient_id=envelope.recipient_id,
            distribution_id=dist_row.id if dist_row else None,
            key_id=envelope.key_id,
            key_code=env_key.key_code if env_key else None,
            key_version=envelope.key_version,
            recipient_key_fingerprint=envelope.recipient_key_fingerprint,
            key_wrap_algorithm=envelope.key_wrap_algorithm,
            ephemeral_public_key=envelope.ephemeral_public_key,
            wrap_nonce=envelope.wrap_nonce,
            wrapped_dek=envelope.wrapped_dek,
            envelope_aad=envelope.envelope_aad,
        ),
    )


def _resolve_recipient_encrypted_artifact(
    db: Session, *, recipient: User, document_id: str
) -> tuple[Document, DocumentKeyEnvelope, DocumentDistribution | None, UserKey | None, bytes, str | None, str | None, str | None]:
    doc = db.scalar(select(Document).where(Document.id == document_id, Document.is_encrypted.is_(True)))
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted document not found.",
        )
    if recipient.organization_id is not None and doc.organization_id != recipient.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to access documents from another organization.",
        )

    from app.services.decryption_activity_service import record_decryption_activity_event
    from app.services.permission_service import verify_recipient_decryption_permission

    if getattr(doc, "access_revoked", False):
        record_decryption_activity_event(
            db,
            recipient=recipient,
            doc=doc,
            decryption_result="REVOKED",
            failure_reason=doc.access_revocation_reason or "Document access revoked by Admin.",
            is_suspicious=True,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access to this document has been revoked by your Administrator.",
        )
    if getattr(doc, "expires_at", None) is not None:
        exp = doc.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if _utc_now() > exp:
            record_decryption_activity_event(
                db,
                recipient=recipient,
                doc=doc,
                decryption_result="EXPIRED",
                failure_reason="Document access window has expired.",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access to this document has expired.",
            )
    if (
        getattr(doc, "max_access_attempts", None) is not None
        and getattr(doc, "failed_access_attempts", 0) >= doc.max_access_attempts
    ):
        record_decryption_activity_event(
            db,
            recipient=recipient,
            doc=doc,
            decryption_result="ATTEMPT_LIMIT_EXCEEDED",
            failure_reason="Maximum decryption attempt limit exceeded.",
            is_suspicious=True,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Maximum decryption attempt limit exceeded for this document.",
        )

    envelope = db.scalar(
        select(DocumentKeyEnvelope)
        .where(
            DocumentKeyEnvelope.document_id == doc.id,
            DocumentKeyEnvelope.recipient_id == recipient.id,
            DocumentKeyEnvelope.is_active.is_(True),
        )
        .order_by(DocumentKeyEnvelope.created_at.desc())
        .limit(1)
    )
    if envelope is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to access this encrypted document.",
        )

    dist_row = db.scalar(
        select(DocumentDistribution)
        .where(
            DocumentDistribution.document_id == doc.id,
            DocumentDistribution.recipient_id == recipient.id,
            DocumentDistribution.envelope_id == envelope.id,
        )
        .limit(1)
    )
    env_key = (
        db.scalar(select(UserKey).where(UserKey.id == envelope.key_id))
        if envelope.key_id
        else None
    )

    wm = db.scalar(
        select(DocumentWatermark).where(
            DocumentWatermark.document_id == doc.id,
            DocumentWatermark.recipient_id == recipient.id,
        )
    )
    if (
        wm is not None
        and wm.watermark_status == "EMBEDDED"
        and wm.derivative_storage_filename
    ):
        payload_filename = wm.derivative_storage_filename
        target_enc_sha = wm.derivative_encrypted_sha256
        target_nonce = wm.derivative_encryption_nonce
        target_aad = wm.derivative_document_aad
    else:
        payload_filename = doc.storage_filename
        target_enc_sha = doc.encrypted_sha256_hash
        target_nonce = doc.encryption_nonce
        target_aad = doc.document_aad

    enc_path = _safe_storage_path(payload_filename)
    if not enc_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted document artifact is missing from storage.",
        )
    raw = enc_path.read_bytes()
    return doc, envelope, dist_row, env_key, raw, target_enc_sha, target_nonce, target_aad


def get_recipient_encrypted_viewer(
    db: Session, *, recipient: User, document_id: str
) -> RecipientEncryptedViewerOut:
    """Return recipient-scoped encrypted artifact metadata & ciphertext preview (no plaintext, no watermark IDs)."""
    doc, envelope, dist_row, env_key, raw, target_enc_sha, target_nonce, target_aad = (
        _resolve_recipient_encrypted_artifact(db, recipient=recipient, document_id=document_id)
    )
    preview_b64 = base64.b64encode(raw[:1024]).decode("ascii")
    preview_hex = raw[:128].hex()
    tag_hex: str | None = None
    tag_b64: str | None = None
    if len(raw) >= 16:
        tag_bytes = raw[-16:]
        tag_hex = tag_bytes.hex()
        tag_b64 = base64.b64encode(tag_bytes).decode("ascii")
    integrity_verified = bool(
        target_enc_sha and secrets.compare_digest(hashlib.sha256(raw).hexdigest(), target_enc_sha)
    )

    return RecipientEncryptedViewerOut(
        document_id=doc.id,
        document_code=doc.document_code,
        title=doc.title,
        original_filename=doc.original_filename,
        file_extension=doc.file_extension,
        mime_type=doc.mime_type,
        original_file_size_bytes=doc.file_size_bytes,
        encrypted_file_size_bytes=len(raw),
        encrypted_file_format="Encrypted Package (.enc)",
        encrypted_sha256=None,
        encryption_algorithm=None,
        encryption_timestamp=doc.encrypted_at,
        encryption_nonce=None,
        document_aad=None,
        gcm_auth_tag_hex=None,
        gcm_auth_tag_b64=None,
        integrity_verified=integrity_verified,
        is_decrypted=False,
        distribution_id=None,
        key_id=None,
        key_code=None,
        key_version=None,
        recipient_key_fingerprint=None,
        key_wrap_algorithm=None,
        envelope_aad=None,
        wrap_nonce=None,
        ciphertext_preview_b64=preview_b64,
        ciphertext_preview_hex=preview_hex,
    )


def get_recipient_encrypted_download_bytes(
    db: Session, *, recipient: User, document_id: str
) -> tuple[str, bytes]:
    """Return raw encrypted derivative bytes (.enc) for an authorized recipient."""
    doc, _, _, _, raw, _, _, _ = _resolve_recipient_encrypted_artifact(
        db, recipient=recipient, document_id=document_id
    )
    filename = f"{doc.document_code}-{recipient.recipient_code or 'REC'}.enc"
    return filename, raw


def get_encrypted_data_viewer(
    db: Session,
    *,
    document_id: str,
    organization_id: str | None = None,
    recipient_id: str | None = None,
) -> EncryptedDataViewerOut:
    """Return safe ciphertext metadata and preview for Admin Encrypted Data Viewer (never raw keys)."""
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=organization_id
    )

    target_storage = doc.storage_filename
    target_enc_sha = doc.encrypted_sha256_hash
    target_nonce = doc.encryption_nonce
    target_aad = doc.document_aad
    target_deriv_sha: str | None = None
    sel_rec_id: str | None = None
    sel_rec_code: str | None = None

    if recipient_id and recipient_id.strip():
        sel_rec_id = recipient_id.strip()
        wm = db.scalar(
            select(DocumentWatermark).where(
                DocumentWatermark.document_id == doc.id,
                DocumentWatermark.recipient_id == sel_rec_id,
            )
        )
        if wm is not None:
            sel_rec_code = wm.recipient.recipient_code if wm.recipient else None
            target_deriv_sha = wm.derivative_sha256
            if wm.derivative_storage_filename:
                target_storage = wm.derivative_storage_filename
                target_enc_sha = wm.derivative_encrypted_sha256
                target_nonce = wm.derivative_encryption_nonce
                target_aad = wm.derivative_document_aad

    preview_b64: str | None = None
    preview_hex: str | None = None
    tag_hex: str | None = None
    tag_b64: str | None = None
    integrity_verified = False
    actual_size = doc.encrypted_size_bytes
    if doc.is_encrypted:
        enc_path = _safe_storage_path(target_storage)
        if enc_path.is_file():
            raw = enc_path.read_bytes()
            actual_size = len(raw)
            preview_b64 = base64.b64encode(raw[:1024]).decode("ascii")
            preview_hex = raw[:128].hex()
            if len(raw) >= 16:
                tag_bytes = raw[-16:]
                tag_hex = tag_bytes.hex()
                tag_b64 = base64.b64encode(tag_bytes).decode("ascii")
            if target_enc_sha:
                integrity_verified = secrets.compare_digest(
                    hashlib.sha256(raw).hexdigest(), target_enc_sha
                )

    env_rows = db.scalars(
        select(DocumentKeyEnvelope)
        .where(DocumentKeyEnvelope.document_id == doc.id, DocumentKeyEnvelope.is_active.is_(True))
        .order_by(DocumentKeyEnvelope.created_at.desc())
    ).all()
    envelopes = [
        EnvelopeViewerSummaryOut(
            recipient_id=e.recipient_id,
            recipient_code=e.recipient.recipient_code or "" if e.recipient else "",
            recipient_name=e.recipient.full_name if e.recipient else "",
            key_id=e.key_id,
            key_version=e.key_version,
            recipient_key_fingerprint=e.recipient_key_fingerprint,
            key_wrap_algorithm=e.key_wrap_algorithm,
            ephemeral_public_key=e.ephemeral_public_key,
            wrap_nonce=e.wrap_nonce,
            envelope_aad=e.envelope_aad,
            encrypted_file_reference=e.encrypted_file_reference,
            file_sha256=e.file_sha256,
        )
        for e in env_rows
    ]

    return EncryptedDataViewerOut(
        document_id=doc.id,
        document_code=doc.document_code,
        title=doc.title,
        original_filename=doc.original_filename,
        selected_recipient_id=sel_rec_id,
        selected_recipient_code=sel_rec_code,
        sha256_hash=doc.sha256_hash,
        derivative_sha256=target_deriv_sha,
        encrypted_sha256_hash=target_enc_sha,
        encryption_algorithm=doc.encryption_algorithm,
        key_reference_id=doc.key_reference_id,
        encryption_nonce=target_nonce,
        document_aad=target_aad,
        gcm_auth_tag_hex=tag_hex,
        gcm_auth_tag_b64=tag_b64,
        integrity_verified=integrity_verified,
        encrypted_size_bytes=actual_size,
        encrypted_at=doc.encrypted_at,
        encryption_status="ENCRYPTED" if doc.is_encrypted else "UNENCRYPTED",
        ciphertext_preview_b64=preview_b64,
        ciphertext_preview_hex=preview_hex,
        envelopes=envelopes,
    )


def get_encrypted_download_bytes(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
    recipient_id: str | None = None,
) -> tuple[str, bytes]:
    """Return encrypted ciphertext bytes for authorized Admin download."""
    doc = _get_org_document_or_404(
        db, document_id=document_id, organization_id=admin_user.organization_id
    )
    if not doc.is_encrypted:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Document has not been encrypted yet.",
        )

    target_storage = doc.storage_filename
    suffix = ""
    if recipient_id and recipient_id.strip():
        wm = db.scalar(
            select(DocumentWatermark).where(
                DocumentWatermark.document_id == doc.id,
                DocumentWatermark.recipient_id == recipient_id.strip(),
            )
        )
        if wm and wm.derivative_storage_filename:
            target_storage = wm.derivative_storage_filename
            rec_code = wm.recipient.recipient_code if wm.recipient else recipient_id.strip()
            suffix = f"-{rec_code}"

    enc_path = _safe_storage_path(target_storage)
    if not enc_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted file is missing from storage.",
        )
    record_activity(
        db,
        action="ENCRYPTED_DATA_DOWNLOADED",
        actor_id=admin_user.id,
        details={"document_id": doc.id, "document_code": doc.document_code, "recipient_id": recipient_id},
    )
    db.commit()
    return f"{doc.document_code}{suffix}.enc", enc_path.read_bytes()


def list_document_distributions(
    db: Session,
    *,
    organization_id: str | None = None,
    document_id: str | None = None,
    recipient_id: str | None = None,
    distribution_status: str | None = None,
    q: str | None = None,
) -> list[DocumentDistributionOut]:
    stmt = select(DocumentDistribution).order_by(DocumentDistribution.distributed_at.desc())
    if organization_id is not None:
        stmt = stmt.where(DocumentDistribution.organization_id == organization_id)
    if document_id and document_id.strip():
        stmt = stmt.where(DocumentDistribution.document_id == document_id.strip())
    if recipient_id and recipient_id.strip():
        stmt = stmt.where(DocumentDistribution.recipient_id == recipient_id.strip())
    if distribution_status and distribution_status.strip():
        stmt = stmt.where(
            DocumentDistribution.distribution_status == distribution_status.strip().upper()
        )
    rows = db.scalars(stmt).all()
    items = [_to_distribution_out(db, r) for r in rows]
    if q and q.strip():
        needle = q.strip().lower()
        items = [
            it
            for it in items
            if needle in it.document_code.lower()
            or needle in it.document_title.lower()
            or needle in it.recipient_code.lower()
            or needle in it.recipient_name.lower()
            or needle in (it.watermark_id or "").lower()
        ]
    return items


def _to_watermark_assignment_out(wm: DocumentWatermark) -> WatermarkAssignmentOut:
    return WatermarkAssignmentOut(
        id=wm.id,
        watermark_id=wm.watermark_id,
        document_id=wm.document_id,
        document_code=wm.document.document_code if wm.document else "",
        document_title=wm.document.title if wm.document else "",
        recipient_id=wm.recipient_id,
        recipient_code=wm.recipient.recipient_code or "" if wm.recipient else "",
        recipient_name=wm.recipient.full_name if wm.recipient else "",
        watermark_status=wm.watermark_status,
        verification_status=wm.verification_status,
        algorithm=wm.algorithm,
        original_sha256=wm.original_sha256,
        derivative_sha256=wm.derivative_sha256,
        derivative_encrypted_sha256=wm.derivative_encrypted_sha256,
        file_reference=wm.derivative_storage_filename or "ORIGINAL_ENCRYPTED",
        watermark_details=wm.watermark_details,
        created_at=wm.created_at,
    )


def list_watermark_assignments(
    db: Session,
    *,
    q: str | None = None,
    watermark_status: str | None = None,
    recipient_id: str | None = None,
    document_id: str | None = None,
    organization_id: str | None = None,
) -> list[WatermarkAssignmentOut]:
    stmt = select(DocumentWatermark).order_by(DocumentWatermark.created_at.desc())
    if organization_id is not None:
        org_doc_ids = select(Document.id).where(Document.organization_id == organization_id)
        stmt = stmt.where(DocumentWatermark.document_id.in_(org_doc_ids))
    if watermark_status and watermark_status.strip():
        stmt = stmt.where(DocumentWatermark.watermark_status == watermark_status.strip().upper())
    if recipient_id and recipient_id.strip():
        stmt = stmt.where(DocumentWatermark.recipient_id == recipient_id.strip())
    if document_id and document_id.strip():
        stmt = stmt.where(DocumentWatermark.document_id == document_id.strip())
    rows = db.scalars(stmt).all()
    items = [_to_watermark_assignment_out(w) for w in rows]
    if q and q.strip():
        needle = q.strip().lower()
        items = [
            item
            for item in items
            if needle in item.watermark_id.lower()
            or needle in item.document_code.lower()
            or needle in item.document_title.lower()
            or needle in item.recipient_code.lower()
            or needle in item.recipient_name.lower()
        ]
    return items


def list_recipient_watermarks(db: Session, *, recipient: User) -> list[WatermarkAssignmentOut]:
    rows = db.scalars(
        select(DocumentWatermark)
        .where(DocumentWatermark.recipient_id == recipient.id)
        .order_by(DocumentWatermark.created_at.desc())
    ).all()
    return [_to_watermark_assignment_out(w) for w in rows]


def get_admin_dashboard_stats(
    db: Session, *, organization_id: str | None = None
) -> AdminDashboardStatsOut:
    doc_stmt = select(Document)
    if organization_id is not None:
        doc_stmt = doc_stmt.where(Document.organization_id == organization_id)
    docs = db.scalars(doc_stmt).all()
    total_docs = len(docs)
    encrypted_docs = sum(1 for d in docs if d.is_encrypted)
    verified_docs = sum(1 for d in docs if d.last_verification_status == "VERIFIED")
    unverified_docs = sum(1 for d in docs if d.last_verification_status == "UNVERIFIED")
    tampered_docs = sum(1 for d in docs if d.last_verification_status in ("TAMPERED", "MISSING"))

    cat_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    for d in docs:
        cat = d.category or d.document_type or "Other"
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        st = d.last_verification_status or "UNVERIFIED"
        status_counts[st] = status_counts.get(st, 0) + 1

    rec_filter = [User.role == "RECIPIENT"]
    if organization_id is not None:
        rec_filter.append(User.organization_id == organization_id)

    total_recipients = db.scalar(select(func.count(User.id)).where(*rec_filter)) or 0
    active_recipients = (
        db.scalar(select(func.count(User.id)).where(*rec_filter, User.status == "ACTIVE")) or 0
    )

    if organization_id is not None:
        org_doc_ids = select(Document.id).where(Document.organization_id == organization_id)
        total_watermarks = (
            db.scalar(
                select(func.count(DocumentWatermark.id)).where(
                    DocumentWatermark.document_id.in_(org_doc_ids)
                )
            )
            or 0
        )
        embedded_watermarks = (
            db.scalar(
                select(func.count(DocumentWatermark.id)).where(
                    DocumentWatermark.document_id.in_(org_doc_ids),
                    DocumentWatermark.watermark_status == "EMBEDDED",
                )
            )
            or 0
        )
        total_receipts = (
            db.scalar(
                select(func.count(DecryptionReceipt.id)).where(
                    DecryptionReceipt.document_id.in_(org_doc_ids)
                )
            )
            or 0
        )
        total_investigations = (
            db.scalar(
                select(func.count(LeakInvestigation.id)).where(
                    LeakInvestigation.organization_id == organization_id
                )
            )
            or 0
        )
        matched_investigations = (
            db.scalar(
                select(func.count(LeakInvestigation.id)).where(
                    LeakInvestigation.organization_id == organization_id,
                    LeakInvestigation.outcome == "MATCHED",
                )
            )
            or 0
        )
    else:
        total_watermarks = db.scalar(select(func.count(DocumentWatermark.id))) or 0
        embedded_watermarks = (
            db.scalar(
                select(func.count(DocumentWatermark.id)).where(
                    DocumentWatermark.watermark_status == "EMBEDDED"
                )
            )
            or 0
        )
        total_receipts = db.scalar(select(func.count(DecryptionReceipt.id))) or 0
        total_investigations = db.scalar(select(func.count(LeakInvestigation.id))) or 0
        matched_investigations = (
            db.scalar(
                select(func.count(LeakInvestigation.id)).where(
                    LeakInvestigation.outcome == "MATCHED"
                )
            )
            or 0
        )
    total_ledger_blocks = db.scalar(select(func.count(ProvenanceLedgerBlock.id))) or 0

    return AdminDashboardStatsOut(
        total_documents=total_docs,
        encrypted_documents=encrypted_docs,
        unencrypted_documents=total_docs - encrypted_docs,
        verified_documents=verified_docs,
        unverified_documents=unverified_docs,
        tampered_documents=tampered_docs,
        total_recipients=int(total_recipients),
        active_recipients=int(active_recipients),
        total_watermarks=int(total_watermarks),
        embedded_watermarks=int(embedded_watermarks),
        total_receipts=int(total_receipts),
        total_ledger_blocks=int(total_ledger_blocks),
        total_investigations=int(total_investigations),
        matched_investigations=int(matched_investigations),
        documents_by_category=[
            CategoryCountOut(category=k, count=v)
            for k, v in sorted(cat_counts.items(), key=lambda x: (-x[1], x[0]))
        ],
        documents_by_status=[
            StatusCountOut(status=k, count=v) for k, v in sorted(status_counts.items())
        ],
    )


def get_recipient_dashboard_stats(db: Session, *, recipient: User) -> RecipientDashboardStatsOut:
    docs = list_recipient_documents(db, recipient=recipient)
    assigned_documents = len(docs)
    encrypted_documents = sum(1 for d in docs if d.is_encrypted)
    verified_documents = sum(1 for d in docs if d.is_encrypted)
    decryption_receipts = (
        db.scalar(
            select(func.count(DecryptionReceipt.id)).where(
                DecryptionReceipt.recipient_id == recipient.id
            )
        )
        or 0
    )
    active_devices = (
        db.scalar(
            select(func.count(RecipientDevice.id)).where(
                RecipientDevice.user_id == recipient.id,
                RecipientDevice.is_active.is_(True),
            )
        )
        or 0
    )
    return RecipientDashboardStatsOut(
        assigned_documents=assigned_documents,
        encrypted_documents=encrypted_documents,
        verified_documents=verified_documents,
        decryption_receipts=int(decryption_receipts),
        active_devices=int(active_devices),
    )
