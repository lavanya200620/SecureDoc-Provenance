import base64
from datetime import datetime, timezone
import hashlib
import io
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import secrets
import uuid
import zipfile

from fastapi import HTTPException, UploadFile, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.audit import ActivityLog
from app.models.document import Document, DocumentKeyEnvelope
from app.models.provenance import DocumentDistributionManifest, DocumentWatermark
from app.models.user import User, UserKey
from app.schemas.document import (
    DocumentDetailOut,
    DocumentEnvelopeSummaryOut,
    DocumentOut,
    DocumentVerificationOut,
    EncryptedDocumentPackageOut,
    RecipientDocumentSummaryOut,
    RecipientKeyEnvelopeOut,
)
from app.schemas.investigation import WatermarkSummaryOut
from app.schemas.recipient import ActivityLogOut
from app.services.audit_service import record_activity
from app.services.crypto_service import encrypt_document_bytes, wrap_dek_for_recipient
from app.services.ledger_service import append_ledger_block
from app.services.provenance_service import create_and_sign_distribution_manifest, get_manifest_out
from app.services.watermark_service import build_watermark_token, embed_forensic_watermark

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
        encryption_nonce=doc.encryption_nonce,
        encrypted_sha256_hash=doc.encrypted_sha256_hash,
        encrypted_size_bytes=doc.encrypted_size_bytes,
        encrypted_at=doc.encrypted_at,
        envelope_count=len(active_envelopes),
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


def _validate_assignable_recipient(db: Session, recipient_id: str | None) -> User | None:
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
    if recipient.status == "REVOKED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot assign a document to a revoked recipient.",
        )
    return recipient


async def upload_document(
    db: Session,
    *,
    admin_user: User,
    file: UploadFile,
    title: str,
    document_type: str = "OTHER",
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
    recipient = _validate_assignable_recipient(db, assigned_recipient_id)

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
        vessel_imo=vessel_imo.strip()[:32] if vessel_imo and vessel_imo.strip() else None,
        voyage_ref=voyage_ref.strip()[:64] if voyage_ref and voyage_ref.strip() else None,
        original_filename=original_filename,
        file_extension=ext,
        mime_type=ALLOWED_EXTENSIONS[ext],
        file_size_bytes=len(raw_bytes),
        sha256_hash=sha256_hex,
        storage_filename=storage_filename,
        uploaded_by=admin_user.id,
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
) -> list[DocumentOut]:
    stmt = select(Document).order_by(Document.created_at.desc())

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


def get_document_detail(db: Session, *, document_id: str) -> DocumentDetailOut:
    doc = db.scalar(select(Document).where(Document.id == document_id))
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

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

    return DocumentDetailOut(
        document=_to_document_out(doc),
        envelopes=envelope_summaries,
        distribution_manifest=get_manifest_out(manifest),
        watermarks=wm_summaries,
        audit_trail=doc_logs,
    )


def assign_document_recipient(
    db: Session,
    *,
    admin_user: User,
    document_id: str,
    recipient_id: str | None,
) -> DocumentOut:
    doc = db.scalar(select(Document).where(Document.id == document_id))
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    recipient = _validate_assignable_recipient(db, recipient_id)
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
    doc = db.scalar(select(Document).where(Document.id == document_id))
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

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
) -> DocumentDetailOut:
    """Encrypt document with AES-256-GCM, wrap DEK per recipient, and remove plaintext."""
    doc = db.scalar(select(Document).where(Document.id == document_id))
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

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
    for rid in unique_recipient_ids:
        rec = db.scalar(select(User).where(User.id == rid, User.role == "RECIPIENT"))
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Recipient '{rid}' not found.",
            )
        if rec.status != "ACTIVE":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Recipient '{rec.recipient_code}' is not ACTIVE (status: {rec.status}).",
            )
        active_key = db.scalar(
            select(UserKey)
            .where(UserKey.user_id == rec.id, UserKey.is_active.is_(True))
            .order_by(UserKey.created_at.desc())
            .limit(1)
        )
        if active_key is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Recipient '{rec.recipient_code}' has no active encryption public key.",
            )
        recipient_targets.append((rec, active_key))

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

    now = _utc_now()
    try:
        doc.storage_filename = enc_storage_filename
        doc.is_encrypted = True
        doc.encryption_algorithm = "AES-256-GCM"
        doc.encryption_nonce = enc_result.nonce_b64
        doc.document_aad = enc_result.document_aad
        doc.encrypted_sha256_hash = enc_result.encrypted_sha256_hash
        doc.encrypted_size_bytes = len(enc_result.ciphertext)
        doc.encrypted_at = now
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
            token = build_watermark_token(
                watermark_id=watermark_id,
                document_id=doc.id,
                document_code=doc.document_code,
                recipient_id=rec.id,
                manifest_id=manifest.id,
                timestamp_iso=now.isoformat().replace("+00:00", "Z"),
            )
            wm_res = embed_forensic_watermark(
                plaintext_bytes, file_extension=doc.file_extension, token=token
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
                )
                db.add(
                    DocumentWatermark(
                        watermark_id=watermark_id,
                        document_id=doc.id,
                        recipient_id=rec.id,
                        manifest_id=manifest.id,
                        watermark_status="EMBEDDED",
                        algorithm=wm_res.algorithm,
                        algorithm_version="1.0",
                        original_sha256=doc.sha256_hash,
                        derivative_sha256=deriv_sha256,
                        derivative_storage_filename=deriv_filename,
                        derivative_encryption_nonce=deriv_enc.nonce_b64,
                        derivative_document_aad=deriv_enc.document_aad,
                        derivative_encrypted_sha256=deriv_enc.encrypted_sha256_hash,
                    )
                )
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
                        "original_sha256": doc.sha256_hash,
                        "derivative_sha256": deriv_sha256,
                    },
                )
            else:
                wrapped = wrap_dek_for_recipient(
                    dek,
                    recipient_encryption_public_key_b64=active_key.encryption_public_key,
                    document_id=doc.id,
                    document_code=doc.document_code,
                    recipient_id=rec.id,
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
                    )
                )

            env = DocumentKeyEnvelope(
                document_id=doc.id,
                recipient_id=rec.id,
                recipient_key_fingerprint=active_key.key_fingerprint,
                key_wrap_algorithm="X25519-HKDF-SHA256-AES-256-GCM",
                ephemeral_public_key=wrapped.ephemeral_public_key_b64,
                wrap_nonce=wrapped.wrap_nonce_b64,
                wrapped_dek=wrapped.wrapped_dek_b64,
                envelope_aad=wrapped.envelope_aad,
                is_active=True,
            )
            db.add(env)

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
    """List encrypted documents for which the authenticated recipient holds an active envelope."""
    docs = db.scalars(
        select(Document)
        .join(DocumentKeyEnvelope, DocumentKeyEnvelope.document_id == Document.id)
        .where(
            DocumentKeyEnvelope.recipient_id == recipient.id,
            DocumentKeyEnvelope.is_active.is_(True),
            Document.is_encrypted.is_(True),
        )
        .order_by(Document.created_at.desc())
    ).all()

    results: list[RecipientDocumentSummaryOut] = []
    for d in docs:
        wm = db.scalar(
            select(DocumentWatermark).where(
                DocumentWatermark.document_id == d.id,
                DocumentWatermark.recipient_id == recipient.id,
            )
        )
        results.append(
            RecipientDocumentSummaryOut(
                id=d.id,
                document_code=d.document_code,
                title=d.title,
                document_type=d.document_type,
                vessel_imo=d.vessel_imo,
                voyage_ref=d.voyage_ref,
                original_filename=d.original_filename,
                file_extension=d.file_extension,
                mime_type=d.mime_type,
                file_size_bytes=d.file_size_bytes,
                sha256_hash=d.sha256_hash,
                is_encrypted=d.is_encrypted,
                encryption_algorithm=d.encryption_algorithm,
                encrypted_at=d.encrypted_at,
                watermark_status=wm.watermark_status if wm else "UNAVAILABLE",
                watermark_algorithm=wm.algorithm if wm else None,
                watermark_id=wm.watermark_id if wm else None,
                derivative_sha256=wm.derivative_sha256 if wm else None,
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
            detail="You are not authorized to access this encrypted document.",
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
        original_sha256_hash=doc.sha256_hash,
        watermark_status=wm_status,
        encrypted_sha256_hash=pkg_enc_sha256,
        encryption_algorithm=doc.encryption_algorithm or "AES-256-GCM",
        encryption_nonce=pkg_nonce,
        document_aad=pkg_aad,
        ciphertext_b64=base64.b64encode(ciphertext_bytes).decode("ascii"),
        envelope=RecipientKeyEnvelopeOut(
            id=envelope.id,
            document_id=envelope.document_id,
            recipient_id=envelope.recipient_id,
            recipient_key_fingerprint=envelope.recipient_key_fingerprint,
            key_wrap_algorithm=envelope.key_wrap_algorithm,
            ephemeral_public_key=envelope.ephemeral_public_key,
            wrap_nonce=envelope.wrap_nonce,
            wrapped_dek=envelope.wrapped_dek,
            envelope_aad=envelope.envelope_aad,
        ),
    )
